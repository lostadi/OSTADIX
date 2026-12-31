//! Fixed-width quotients of intermediate byte vectors on a closed HGraph.
//! The caller establishes pure pointwise semantics for each reader, including
//! any language conversion. A table is a model, never execution authority.
use super::retention::labels;
use crate::environment::EPHEMERAL_ENV_ID;
use crate::hgraph::{
    ConstraintOp, EdgeId, ExecInfo, ExecutableOp, HEdgeKind, HGraph, NodeId, OpKind, Port, PortRole,
};
use crate::ir::{InvokeMode, OIr, OIrProgram, PlanNodeId};
use crate::value::GroupMode;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct ByteBoundary {
    pub producer: PlanNodeId,
    pub reader: PlanNodeId,
    /// The ordinary value on the crossing (possibly a private Store).
    pub value: NodeId,
    pub crossing: EdgeId,
    pub from: String,
    pub to: String,
    /// Sorted support of this value. The source is always the entire byte domain.
    pub reachable: Vec<u8>,
    /// All edges leaving one value have the same codebook. Unreachable slots
    /// are zero padding, not licensed substitutions outside the support.
    pub encoder: Vec<u8>,
    pub representatives: Vec<u8>,
    pub bits: u32,
    /// Distinctions made by just this immediate operation on its input support.
    pub immediate_classes: usize,
}

fn backend(graph: &HGraph, edge: EdgeId) -> Result<String, String> {
    let Some(HEdgeKind::Execute(ExecutableOp::EvalBackend { lang, env })) =
        graph.exec_edge(edge).map(|e| &e.op)
    else {
        return Err("expected a backend evaluation".into());
    };
    if *env != EPHEMERAL_ENV_ID {
        return Err("shared evaluator state is outside byte retention".into());
    }
    Ok(lang.clone())
}

fn inputs(graph: &HGraph, op: &ExecInfo) -> Vec<NodeId> {
    op.inputs
        .iter()
        .copied()
        .filter(|&n| {
            graph
                .node(n)
                .is_some_and(|v| v.is_value() && v.producer.is_some())
        })
        .collect()
}

// The only administrative operations we can look through are the private
// bindings of a closed O sequence followed by an ordered, successful all().
// Its last non-null result is the group. A top-level Store escapes to the
// caller, and a competing or lazy group has different observation semantics.
fn private_group(graph: &HGraph) -> Result<Option<EdgeId>, String> {
    let roots: Vec<_> = graph
        .root_nodes()
        .iter()
        .filter(|&&id| graph.node(id).is_some_and(|n| n.producer.is_some()))
        .collect();
    let [root] = roots.as_slice() else {
        return Ok(None);
    };
    let Some(OIr::Exec {
        lang,
        env_id,
        attr: None,
        body,
        ..
    }) = graph.ir_map.get(root)
    else {
        return Ok(None);
    };
    if lang != "O" {
        return Ok(None);
    }
    let children = body
        .iter()
        .filter(|ir| !matches!(ir, OIr::Text(t) if t.trim().is_empty()))
        .collect::<Vec<_>>();
    let Some((
        OIr::Invoke {
            fn_name,
            mode: InvokeMode::Group(GroupMode::All),
            args,
        },
        stores,
    )) = children.split_last()
    else {
        return Err("expected a final all group".into());
    };
    // Every initializer and every group member must be a leaf guest block,
    // including on a full-width pass-through. Only the outer O is structural.
    let plain = |op: &OIr| {
        matches!(
            op,
            OIr::Exec { lang, env_id, attr: None, body, .. }
                if lang != "O"
                    && *env_id == EPHEMERAL_ENV_ID
                    && matches!(body.as_slice(), [OIr::Text(_)])
        )
    };
    if *env_id != EPHEMERAL_ENV_ID
        || fn_name != "all"
        || stores.is_empty()
        || !stores
            .iter()
            .all(|s| matches!(s, OIr::Store { expr, .. } if plain(expr)))
        || args.len() < 2
        || !args.iter().all(plain)
    {
        return Err("expected private byte bindings followed by all readers".into());
    }
    // For this wrapper, no inferred alias or additional data edge may stand
    // in for the lexical bindings and the structural group edges.
    let ir = OIrProgram {
        nodes: graph
            .root_nodes()
            .iter()
            .map(|id| graph.ir_map.get(id).cloned().ok_or("missing source root"))
            .collect::<Result<_, _>>()?,
    };
    if ir.hgraph_for_plan(&ir.plan())? != *graph {
        return Err("private byte graph does not match its source".into());
    }
    let groups = graph
        .exec_ops_ordered()
        .into_iter()
        .filter(|op| {
            matches!(
                graph.exec_edge(op.edge).map(|e| &e.op),
                Some(HEdgeKind::Execute(ExecutableOp::Group {
                    mode: GroupMode::All
                }))
            )
        })
        .collect::<Vec<_>>();
    let [group] = groups.as_slice() else {
        return Err("expected a single all group".into());
    };
    Ok(Some(group.edge))
}

fn crossing(
    graph: &HGraph,
    value: NodeId,
    output: NodeId,
    from: &str,
    to: &str,
) -> Result<EdgeId, String> {
    let ports = [
        Port {
            node: value,
            role: PortRole::Input,
        },
        Port {
            node: output,
            role: PortRole::Output,
        },
    ];
    let mut matches = graph.edges.iter().filter(|(_, e)| {
        e.ports == ports
            && matches!(
                &e.op,
                HEdgeKind::Constraint(ConstraintOp::BackendCrossing { .. })
            )
    });
    let Some((&id, e)) = matches.next() else {
        return Err("missing backend crossing".into());
    };
    if matches.next().is_some()
        || id != e.id
        || !ports
            .iter()
            .all(|p| graph.node(p.node).is_some_and(|n| n.incident.contains(&id)))
        || !matches!((&e.kind,&e.op),
            (OpKind::BackendCrossing{from_lang:a,to_lang:b},
             HEdgeKind::Constraint(ConstraintOp::BackendCrossing{from_lang:c,to_lang:d}))
             if a==c && b==d && b==to && (a=="O" || a==from))
    {
        return Err("ambiguous or inconsistent backend crossing".into());
    }
    Ok(id)
}

struct Codebook {
    encoder: Vec<u8>,
    representatives: Vec<u8>,
}

impl HGraph {
    /// Plan a connected, single-source tree of unary byte maps. Readers may
    /// share a producer. Each leaf is observable. Provide a total table keyed
    /// by each reader's plan identity, with type-sensitive terminal labels.
    /// Nonterminal tables must return bytes even on unreachable arguments.
    pub fn plan_byte_boundaries(
        &self,
        tables: &BTreeMap<PlanNodeId, Vec<u64>>,
    ) -> Result<Vec<ByteBoundary>, String> {
        self.validate_execution_graph()?;
        let ops = self.exec_ops_ordered();
        if !(2..=32).contains(&ops.len()) || tables.values().any(|t| t.len() != 256) {
            return Err("expected 2..32 operations and total byte tables".into());
        }
        let group = private_group(self)?;
        let mut stores = BTreeMap::new();
        let mut guests = BTreeMap::new();
        let mut names = BTreeMap::new();
        for op in &ops {
            if let Some(all) = group {
                match &self.exec_edge(op.edge).ok_or("missing operation")?.op {
                    HEdgeKind::Execute(ExecutableOp::Store) => {
                        let [v] = inputs(self, op)[..] else {
                            return Err("ambiguous byte binding".into());
                        };
                        if self.node(v).ok_or("missing binding source")?.consumers != [op.edge]
                            || stores.insert(v, op.value_output).is_some()
                        {
                            return Err("private initializer has another observer".into());
                        }
                        continue;
                    }
                    HEdgeKind::Execute(ExecutableOp::InlineBackend { lang }) if lang == "O" => {
                        continue
                    }
                    _ if op.edge == all => continue,
                    _ => {}
                }
            }
            names.insert(op.plan_node, backend(self, op.edge)?);
            guests.insert(op.plan_node, op);
        }
        // Contract only the verified Store aliases. Keep actual node/edge IDs
        // in the plan so all of a sender's readers use the very same code.
        let mut producers = BTreeMap::new();
        let mut leaves = BTreeSet::new();
        for (&id, op) in &guests {
            let value = op.value_output;
            let terminal = match group {
                Some(all) => self.node(value).ok_or("unknown group reader")?.consumers == [all],
                None => self.root_nodes().contains(&value),
            };
            if terminal {
                leaves.insert(id);
            }
            let wire = stores.get(&value).copied().unwrap_or(value);
            if producers.insert(wire, id).is_some() {
                return Err("ambiguous byte producer".into());
            }
        }
        let mut source = None;
        let mut readers: BTreeMap<PlanNodeId, Vec<PlanNodeId>> = BTreeMap::new();
        let mut incoming = BTreeMap::new();
        let mut used = BTreeSet::new();
        for (&id, op) in &guests {
            let values = inputs(self, op);
            match values.as_slice() {
                [] if !tables.contains_key(&id) && source.is_none() => source = Some(id),
                [value] if tables.contains_key(&id) => {
                    let p = *producers.get(value).ok_or("unknown byte producer")?;
                    let edge = crossing(self, *value, op.value_output, &names[&p], &names[&id])?;
                    used.insert(edge);
                    incoming.insert(id, (p, *value, edge));
                    readers.entry(p).or_default().push(id);
                }
                _ => {
                    return Err("expected one byte source and one computed input per reader".into())
                }
            }
        }
        let source = source.ok_or("missing byte source")?;
        if tables.len() != incoming.len()
            || !readers.contains_key(&source)
            || guests
                .keys()
                .any(|id| leaves.contains(id) == readers.contains_key(id))
        {
            return Err("unaccounted byte input, observer or result".into());
        }
        // Crossing constraints are separate from executable provenance. Only
        // the canonical O wrapper may also see private bindings structurally.
        if group.is_none()
            && self.edges.iter().any(|(id, e)| {
                (matches!(
                    e.op,
                    HEdgeKind::Constraint(ConstraintOp::BackendCrossing { .. })
                ) || matches!(e.kind, OpKind::BackendCrossing { .. }))
                    && !used.contains(id)
                    && e.ports
                        .iter()
                        .any(|p| p.role == PortRole::Input && producers.contains_key(&p.node))
            })
        {
            return Err("unaccounted backend crossing".into());
        }

        // Forward: use the full source domain, never a sampled input. The
        // image of each nonterminal map is exact because it is unary.
        let mut domains = BTreeMap::from([(source, (0..=u8::MAX).collect::<Vec<_>>())]);
        let mut order = vec![source];
        let mut cursor = 0;
        while cursor < order.len() {
            let p = order[cursor];
            cursor += 1;
            let Some(children) = readers.get(&p) else {
                continue;
            };
            for &child in children {
                order.push(child);
                if !leaves.contains(&child) {
                    let t = &tables[&child];
                    if t.iter().any(|&x| x > 255) {
                        return Err("intermediate is not a byte".into());
                    }
                    let image = domains[&p]
                        .iter()
                        .map(|&x| t[x as usize] as u8)
                        .collect::<BTreeSet<_>>();
                    domains.insert(child, image.into_iter().collect());
                }
            }
        }
        if order.len() != guests.len() {
            return Err("disconnected byte region".into());
        }

        // Backward: the signature at x is the tuple of all observable child
        // classes. Prefixes may share a code iff every component agrees.
        let mut books = BTreeMap::<PlanNodeId, Codebook>::new();
        for &p in order.iter().rev() {
            let Some(children) = readers.get(&p) else {
                continue;
            };
            let xs = &domains[&p];
            let classes = labels(xs.iter().map(|&x| {
                children
                    .iter()
                    .map(|child| {
                        let y = tables[child][x as usize];
                        match books.get(child) {
                            Some(next) => u64::from(next.encoder[y as usize]),
                            None => y,
                        }
                    })
                    .collect::<Vec<_>>()
            }));
            let mut book = Codebook {
                encoder: vec![0; 256],
                representatives: Vec::new(),
            };
            for (&x, c) in xs.iter().zip(classes) {
                if c as usize == book.representatives.len() {
                    book.representatives.push(x)
                }
                book.encoder[x as usize] = c as u8;
            }
            books.insert(p, book);
        }

        let mut cuts = Vec::new();
        for &reader in &order[1..] {
            let (producer, value, crossing) = incoming[&reader];
            let xs = &domains[&producer];
            let book = &books[&producer];
            let immediate_classes = xs
                .iter()
                .map(|&x| tables[&reader][x as usize])
                .collect::<BTreeSet<_>>()
                .len();
            cuts.push(ByteBoundary {
                producer,
                reader,
                value,
                crossing,
                from: names[&producer].clone(),
                to: names[&reader].clone(),
                reachable: xs.clone(),
                encoder: book.encoder.clone(),
                representatives: book.representatives.clone(),
                bits: usize::BITS - (book.representatives.len() - 1).leading_zeros(),
                immediate_classes,
            });
        }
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
            env_id: EPHEMERAL_ENV_ID,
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
        assert_eq!((cuts[0].bits, cuts[1].bits), (4, 4));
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
    #[test]
    fn reaches_only_actual_prefix_images() {
        let inner = guest("javascript", vec![input()]);
        let g = OIrProgram {
            nodes: vec![guest("python", vec![inner])],
        }
        .hgraph();
        let mut m = BTreeMap::from([
            (PlanNodeId(1), table(|x| 100 + 7 * (x % 3))),
            (PlanNodeId(0), table(|x| x)),
        ]);
        let cuts = g.plan_byte_boundaries(&m).unwrap();
        assert_eq!(cuts[1].reachable, [100, 107, 114]);
        assert_eq!(cuts[1].representatives, [100, 107, 114]);
        assert_eq!((cuts[0].bits, cuts[1].bits), (2, 2));
        m.insert(PlanNodeId(0), table(|x| u64::from(x < 100)));
        let cuts = g.plan_byte_boundaries(&m).unwrap();
        assert_eq!((cuts[0].bits, cuts[1].bits), (0, 0));
        assert_eq!(cuts[1].representatives, [100]);
        m.get_mut(&PlanNodeId(1)).unwrap().pop();
        assert!(g.plan_byte_boundaries(&m).is_err());
    }

    #[test]
    fn joint_partition_preserves_two_independent_subtrees() {
        // The first two readers distinguish 16 and 32 states. Only their
        // low two bits and bit 4, respectively, survive to the final group.
        let source = "O^(\nlet xs = python^([0])_python\nlet lo = javascript^( (xs).map(x => x % 16) )_javascript\nlet hi = python^( [x % 32 for x in (xs)] )_python\nall(python^( [x % 4 for x in (lo)] )_python, javascript^( (hi).map(x => x & 16) )_javascript)\n)_O";
        let tags = BackendRegistry::global().registered_backend_tags();
        let mut parser = crate::parser::Parser::new(source, &tags);
        let g = OIrProgram::lower(&parser.parse().unwrap()).hgraph();
        let mut tables = BTreeMap::from([
            (PlanNodeId(7), table(|x| x % 16)),
            (PlanNodeId(11), table(|x| x % 32)),
            (PlanNodeId(15), table(|x| x % 4)),
            (PlanNodeId(17), table(|x| x & 16)),
        ]);
        let cuts = g.plan_byte_boundaries(&tables).unwrap();
        assert_eq!(
            cuts.iter().map(|c| c.bits).collect::<Vec<_>>(),
            [3, 3, 2, 1]
        );
        assert_eq!(cuts[0].encoder, cuts[1].encoder);
        assert_eq!(cuts[0].representatives, cuts[1].representatives);
        for x in 0..256 {
            for (a, b) in [(0, 2), (1, 3)] {
                let decode =
                    |c: &ByteBoundary, i: usize| c.representatives[c.encoder[i] as usize] as usize;
                let step = &tables[&cuts[a].reader];
                let last = &tables[&cuts[b].reader];
                let y = step[decode(&cuts[a], x)] as usize;
                assert_eq!(last[decode(&cuts[b], y)], last[step[x] as usize]);
            }
        }
        tables.get_mut(&PlanNodeId(7)).unwrap()[201] = 256;
        assert!(g.plan_byte_boundaries(&tables).is_err());
        tables.remove(&PlanNodeId(7));
        assert!(g.plan_byte_boundaries(&tables).is_err());
    }

    #[test]
    fn refuses_inconsistent_crossing_evidence() {
        let mut graph = OIrProgram {
            nodes: vec![guest("javascript", vec![input()])],
        }
        .hgraph();
        let m = BTreeMap::from([(PlanNodeId(0), table(|x| x % 2))]);
        let cut = graph.plan_byte_boundaries(&m).unwrap().remove(0);
        let edge = graph.edges.get_mut(&cut.crossing).unwrap();
        let original = edge.clone();
        edge.kind = OpKind::DataFlow;
        assert!(graph.plan_byte_boundaries(&m).is_err());
        graph.edges.insert(cut.crossing, original.clone());
        graph.add_edge(original);
        assert!(graph.plan_byte_boundaries(&m).is_err());
    }
}
