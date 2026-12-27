//! Fixed-width quotients of intermediate byte vectors on a closed HGraph path.
//! The caller establishes pure pointwise semantics for each reader, including
//! any language conversion. A table is a model, never execution authority.
use super::retention::infer_finite_retention;
use crate::hgraph::{
    ConstraintOp, EdgeId, ExecutableOp, HEdgeKind, HGraph, NodeId, Port, PortRole,
};
use crate::ir::PlanNodeId;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct ByteBoundary {
    pub producer: PlanNodeId,
    pub reader: PlanNodeId,
    pub value: NodeId,
    pub crossing: EdgeId,
    pub from: String,
    pub to: String,
    /// Class ID by original byte and a right inverse on the classes.
    pub encoder: Vec<u8>,
    pub representatives: Vec<u8>,
    pub bits: u32,
    /// Number of distinctions made by just the immediate operation.
    pub immediate_classes: usize,
}

fn backend(graph: &HGraph, edge: EdgeId) -> Result<String, String> {
    let Some(HEdgeKind::Execute(ExecutableOp::EvalBackend { lang, env })) =
        graph.exec_edge(edge).map(|e| &e.op)
    else {
        return Err("expected a backend evaluation".into());
    };
    if *env != crate::environment::EPHEMERAL_ENV_ID {
        return Err("shared evaluator state is outside byte retention".into());
    }
    Ok(lang.clone())
}

impl HGraph {
    /// A total 256-entry table per reader, keyed by graph operation identity.
    /// Non-terminal outputs index the next table. Terminal labels must preserve
    /// exactly the observable distinctions, including result types.
    ///
    /// Every entry of every local byte domain is considered possible. Start
    /// at the only observable result, then pull its equivalence relation back
    /// through each reader. Any unaccounted use or additional path is an error.
    pub fn plan_byte_boundaries(
        &self,
        tables: &BTreeMap<PlanNodeId, Vec<u64>>,
    ) -> Result<Vec<ByteBoundary>, String> {
        self.validate_execution_graph()?;
        let ops = self.exec_ops_ordered();
        if !(2..=32).contains(&ops.len())
            || tables.len() + 1 != ops.len()
            || tables.values().any(|t| t.len() != 256)
        {
            return Err("expected a closed path with one total byte table per reader".into());
        }
        let roots: Vec<_> = ops
            .iter()
            .filter(|op| self.root_nodes().contains(&op.value_output))
            .collect();
        let [root] = roots.as_slice() else {
            return Err("expected exactly one observable operation".into());
        };
        let mut reader = *root;
        let mut suffix: Option<Vec<u8>> = None;
        let mut cuts = Vec::new();
        // Bounded even if a malformed caller constructs a cycle.
        for _ in 1..ops.len() {
            let table = tables
                .get(&reader.plan_node)
                .ok_or("missing reader semantics")?;
            let values: Vec<_> = reader
                .inputs
                .iter()
                .filter_map(|&n| self.node(n))
                .filter(|n| n.is_value() && n.producer.is_some())
                .collect();
            let [value] = values.as_slice() else {
                return Err("reader needs exactly one computed input".into());
            };
            if value.consumers != [reader.edge] || self.root_nodes().contains(&value.id) {
                return Err("private byte value has another observer".into());
            }
            let producer = value
                .plan_node
                .and_then(|p| self.op_for(p))
                .filter(|p| p.value_output == value.id && Some(p.edge) == value.producer)
                .ok_or("unknown byte producer")?;
            let from = backend(self, producer.edge)?;
            let to = backend(self, reader.edge)?;
            let ports = [
                Port {
                    node: value.id,
                    role: PortRole::Input,
                },
                Port {
                    node: reader.value_output,
                    role: PortRole::Output,
                },
            ];
            // OIR marks the source of a hosted crossing as O. Resolve the
            // actual guest identity via the producer of its ordinary value.
            let crossings: Vec<_> = value.incident.iter().copied().filter(|&id| {
                self.edge(id).is_some_and(|e| e.ports == ports && matches!(
                    &e.op, HEdgeKind::Constraint(ConstraintOp::BackendCrossing{to_lang,..}) if to_lang==&to
                ))
            }).collect();
            let [crossing] = crossings.as_slice() else {
                return Err("missing or ambiguous backend crossing".into());
            };
            let observations = if let Some(next) = &suffix {
                table
                    .iter()
                    .map(|&v| {
                        let byte = u8::try_from(v).map_err(|_| "intermediate is not a byte")?;
                        Ok(u64::from(next[byte as usize]))
                    })
                    .collect::<Result<Vec<_>, String>>()?
            } else {
                table.clone()
            };
            let q = infer_finite_retention(observations, BTreeMap::new())?;
            let mut representatives = vec![];
            let mut encoder = Vec::with_capacity(256);
            for x in 0..256 {
                let id = q.encode(x).ok_or("incomplete partition")?;
                if id == representatives.len() {
                    representatives.push(x as u8);
                }
                encoder.push(id as u8);
            }
            suffix = Some(encoder.clone());
            cuts.push(ByteBoundary {
                producer: producer.plan_node,
                reader: reader.plan_node,
                value: value.id,
                crossing: *crossing,
                from,
                to,
                encoder,
                representatives,
                bits: q.bits(),
                immediate_classes: table
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
            });
            reader = producer;
        }
        if tables.contains_key(&reader.plan_node)
            || reader
                .inputs
                .iter()
                .filter_map(|&n| self.node(n))
                .any(|n| n.is_value() && n.producer.is_some())
        {
            return Err("unaccounted source or reader".into());
        }
        cuts.reverse();
        Ok(cuts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        backend_catalog::BackendRegistry,
        ir::{OIr, OIrProgram},
    };
    fn guest(lang: &str, body: Vec<OIr>) -> OIr {
        OIr::Exec {
            lang: lang.into(),
            env_id: crate::environment::EPHEMERAL_ENV_ID,
            attr: None,
            backend: BackendRegistry::global().interface_for(lang),
            body,
        }
    }
    fn input() -> OIr {
        guest("python", vec![OIr::Text("[1,2]".into())])
    }
    fn table(f: impl Fn(u64) -> u64) -> Vec<u64> {
        (0..256).map(f).collect()
    }
    #[test]
    fn pulls_terminal_classes_back_across_both_crossings() {
        let mid = guest(
            "javascript",
            vec![
                OIr::Text("(".into()),
                input(),
                OIr::Text(").map(x => x%16)".into()),
            ],
        );
        let graph = OIrProgram {
            nodes: vec![guest(
                "python",
                vec![
                    OIr::Text("[x%2 for x in (".into()),
                    mid,
                    OIr::Text(")]".into()),
                ],
            )],
        }
        .hgraph();
        let mut model = BTreeMap::from([
            (PlanNodeId(2), table(|x| x % 16)),
            (PlanNodeId(0), table(|x| x % 2)),
        ]);
        let cuts = graph.plan_byte_boundaries(&model).unwrap();
        assert_eq!(
            (
                cuts.len(),
                cuts[0].immediate_classes,
                cuts[0].bits,
                cuts[1].bits
            ),
            (2, 16, 1, 1)
        );
        for x in 0..256 {
            let mut y = x;
            for c in &cuts {
                let v = c.representatives[c.encoder[y] as usize];
                y = model[&c.reader][v as usize] as usize;
            }
            assert_eq!(x % 2, y);
        }
        model.insert(PlanNodeId(0), table(|x| x));
        let cuts = graph.plan_byte_boundaries(&model).unwrap();
        assert_eq!((cuts[0].bits, cuts[1].bits), (4, 8));
        model.get_mut(&PlanNodeId(2)).unwrap()[255] = 256;
        assert!(graph.plan_byte_boundaries(&model).is_err());
        model.remove(&PlanNodeId(2));
        assert!(graph.plan_byte_boundaries(&model).is_err());
    }
    #[test]
    fn rejects_a_second_input_and_unaccounted_roots() {
        let table = table(|x| x % 2);
        let g = OIrProgram {
            nodes: vec![guest("javascript", vec![input(), input()])],
        }
        .hgraph();
        let m = BTreeMap::from([(PlanNodeId(0), table.clone()), (PlanNodeId(1), table)]);
        assert!(g.plan_byte_boundaries(&m).is_err());
        let g = OIrProgram {
            nodes: vec![guest("javascript", vec![input()]), input()],
        }
        .hgraph();
        assert!(g.plan_byte_boundaries(&m).is_err());
    }
}
