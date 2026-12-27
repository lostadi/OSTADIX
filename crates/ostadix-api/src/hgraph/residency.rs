//! Opt-in inference-region specialization on a validated source HGraph.
//! A structural refinement of an ephemeral region is consumed at compile time.
//! The source Execute edges, including all effect and control ports, are immutable.
//! Nothing here admits a backend, authorizes a dispatch, or unmaps an address.
use super::{
    EdgeId, ExecutableOp, HEdge, HEdgeKind, HGraph, HNode, NodeId, OpKind, Port, PortRole,
};
use crate::environment::EPHEMERAL_ENV_ID;
use crate::ir::{ExecutionPlan, OIrProgram};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub model_bytes: u64,
    pub stable: bool,
    pub readonly: bool,
    pub repacked: bool,
    /// Basis points of loader progress, anonymous KiB, file KiB, process KiB.
    pub trace: Vec<[u64; 4]>,
}
#[derive(Deserialize)]
pub struct Region {
    pub params: [String; 2],
    pub ops: Vec<Call>,
    pub exports: Vec<String>,
}
#[derive(Deserialize)]
pub struct Call {
    pub dst: String,
    pub obj: String,
    pub op: String,
    pub args: Vec<Value>,
}
pub struct Decision {
    pub generated: u32,
    pub state_escapes: bool,
    pub scores_escape: bool,
    pub loader: Option<String>,
    pub evidence: Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Repack,
    Prefill,
    Last,
    Argmax,
    Greedy(u32),
    Export,
}
struct Refinement {
    input: NodeId,
    prompt: NodeId,
    origin: NodeId,
    annotations: BTreeMap<EdgeId, Operation>,
    defs: BTreeMap<NodeId, EdgeId>,
}

impl Refinement {
    fn add(&mut self, g: &mut HGraph, op: Operation, inputs: &[NodeId], out: NodeId) -> Result<()> {
        ensure!(!self.defs.contains_key(&out), "multiple region writers");
        let mut ports: Vec<_> = inputs
            .iter()
            .map(|&node| Port {
                node,
                role: PortRole::Input,
            })
            .collect();
        ports.push(Port {
            node: out,
            role: PortRole::Output,
        });
        let edge = g.add_edge(HEdge::constraint(OpKind::StructuralBarrier, ports));
        self.annotations.insert(edge, op);
        self.defs.insert(out, edge);
        Ok(())
    }
    fn lower(g: &mut HGraph, origin: NodeId, f: Region) -> Result<Self> {
        let input = g.add_node(HNode::fresh());
        let prompt = g.add_node(HNode::fresh());
        let mut this = Self {
            input,
            prompt,
            origin,
            annotations: BTreeMap::new(),
            defs: BTreeMap::new(),
        };
        let packed = g.add_node(HNode::fresh());
        this.add(g, Operation::Repack, &[input], packed)?;
        let mut symbols =
            BTreeMap::from([(f.params[0].clone(), packed), (f.params[1].clone(), prompt)]);
        ensure!(symbols.len() == 2 && f.ops.len() <= 64, "invalid region");
        for call in f.ops {
            let obj = *symbols.get(&call.obj).context("unbound receiver")?;
            let mut args = vec![obj];
            let op = match (call.op.as_str(), call.args.as_slice()) {
                ("prefill", [Value::String(name)]) => {
                    args.push(*symbols.get(name).context("missing prompt")?);
                    // The checkpoint remains readable for sparse embedding reads.
                    args.push(input);
                    Operation::Prefill
                }
                ("last_logits", []) => Operation::Last,
                ("argmax", []) => Operation::Argmax,
                ("greedy", [Value::String(name), steps]) => {
                    args.push(*symbols.get(name).context("unbound seed")?);
                    args.push(input);
                    let n = steps.as_u64().context("nonconstant budget")?;
                    ensure!((1..=255).contains(&n), "unsupported budget");
                    Operation::Greedy(n as u32)
                }
                _ => bail!("opaque operation or unsupported reader"),
            };
            let out = g.add_node(HNode::fresh());
            ensure!(symbols.insert(call.dst, out).is_none(), "rebinding");
            this.add(g, op, &args, out)?;
        }
        let exports = f
            .exports
            .iter()
            .map(|name| symbols.get(name).copied().context("undefined export"))
            .collect::<Result<Vec<_>>>()?;
        this.add(g, Operation::Export, &exports, origin)?;
        Ok(this)
    }
    fn read(&self, g: &HGraph, id: NodeId) -> Result<(Operation, Vec<NodeId>)> {
        let e = self.defs.get(&id).context("unresolved region value")?;
        let edge = g.edge(*e).context("missing edge")?;
        ensure!(
            edge.ports.last()
                == Some(&Port {
                    node: id,
                    role: PortRole::Output
                }),
            "wrong result"
        );
        let mut inputs = vec![];
        for p in &edge.ports[..edge.ports.len() - 1] {
            ensure!(
                p.role == PortRole::Input && g.node(p.node).is_some_and(|n| n.incident.contains(e)),
                "inconsistent use"
            );
            inputs.push(p.node);
        }
        Ok((self.annotations[e], inputs))
    }
    fn resolve(&self, g: &HGraph, m: &Mapping) -> Result<Decision> {
        // Work backwards from the original HGraph result through actual ports.
        let (Operation::Export, exports) = self.read(g, self.origin)? else {
            bail!("no export")
        };
        let (&tokens, extras) = exports.split_first().context("no tokens")?;
        let (Operation::Greedy(steps), decode) = self.read(g, tokens)? else {
            bail!("expected greedy output")
        };
        let [state, seed, map] = decode[..] else {
            bail!("decode inputs")
        };
        let (Operation::Argmax, select) = self.read(g, seed)? else {
            bail!("unsupported selection")
        };
        let [scores] = select[..] else {
            bail!("select inputs")
        };
        let (Operation::Last, last) = self.read(g, scores)? else {
            bail!("unsupported score view")
        };
        let (Operation::Prefill, prefill) = self.read(g, state)? else {
            bail!("invalid state")
        };
        let [packed, prompt, backing] = prefill[..] else {
            bail!("prefill inputs")
        };
        ensure!(
            last == [state]
                && map == self.input
                && backing == map
                && prompt == self.prompt
                && self.read(g, packed)? == (Operation::Repack, vec![map]),
            "broken lineage"
        );
        let reachable = BTreeSet::from([self.origin, tokens, seed, scores, state, packed]);
        ensure!(
            self.defs.keys().copied().collect::<BTreeSet<_>>() == reachable,
            "unaccounted operation"
        );
        ensure!(
            extras.iter().all(|x| *x == state || *x == scores)
                && extras.iter().collect::<BTreeSet<_>>().len() == extras.len(),
            "unsupported alias or duplicate"
        );
        let mut readers = Vec::new();
        for &edge in &g.nodes[&map].incident {
            match self.annotations.get(&edge) {
                Some(Operation::Repack | Operation::Prefill | Operation::Greedy(_)) => {
                    readers.push(edge.0)
                }
                _ => bail!("unclassified mapping use"),
            }
        }
        let escaped = !extras.is_empty();
        let (loader, why) = if escaped {
            (None, json!({"blocked":"escaping view or continuation"}))
        } else {
            residency(m)?
        };
        let graph = self
            .annotations
            .iter()
            .map(|(e, op)| {
                json!({"edge":e.0,"operation":format!("{op:?}"),
            "ports":g.edges[e].ports.iter().map(|p|p.node.0).collect::<Vec<_>>()})
            })
            .collect::<Vec<_>>();
        Ok(Decision {
            generated: steps + 1,
            state_escapes: extras.contains(&state),
            scores_escape: extras.contains(&scores),
            loader,
            evidence: json!({"root":self.origin.0,"source_execute":g.nodes[&self.origin].producer.map(|e|e.0),
            "backing":map.0,"mapping_consumers":readers,"region":graph,"residency":why}),
        })
    }
}

impl HGraph {
    /// Consume this compiler projection. Never submit a refined graph for execution.
    pub fn optimize_inference_residency(
        mut self,
        program: &OIrProgram,
        plan: &ExecutionPlan,
        import: impl FnOnce(&str) -> Result<Region>,
        m: &Mapping,
    ) -> Result<Decision> {
        self.validate_execution_source(program, plan)
            .map_err(anyhow::Error::msg)?;
        ensure!(
            self.execution_operation_count() == 1,
            "need exactly one closed execution region"
        );
        let info = self
            .op_map
            .values()
            .next()
            .context("no executable region")?;
        let origin = info.value_output;
        ensure!(
            self.root_nodes.contains(&origin) && self.nodes[&origin].consumers.is_empty(),
            "result has outside observers"
        );
        let edge = &self.exec_edges[&info.edge];
        ensure!(
            matches!(&edge.op,HEdgeKind::Execute(ExecutableOp::EvalBackend{lang,env}) if
            lang=="python" && *env==EPHEMERAL_ENV_ID),
            "unsupported evaluator"
        );
        let mut code = String::new();
        use crate::ir::OIr;
        for &n in &self.root_nodes {
            if n != origin {
                ensure!(
                    matches!(self.ir_map.get(&n),Some(OIr::Text(s)) if s.trim().is_empty()),
                    "sibling operation"
                );
            }
        }
        let Some(OIr::Exec {
            body, attr: None, ..
        }) = self.ir_map.get(&origin)
        else {
            bail!("unsupported region")
        };
        for op in body {
            let OIr::Text(text) = op else {
                bail!("splice in inference body")
            };
            code.push_str(text);
        }
        let refinement = Refinement::lower(&mut self, origin, import(&code)?)?;
        // The analysis-only nodes have no source-plan IDs. Check their incidence
        // here. The executable source was validated before this refinement
        // and this consumed projection can never reach execution admission.
        for &id in refinement.annotations.keys() {
            let edge = self.edge(id).context("missing structural edge")?;
            ensure!(
                edge.ports
                    .iter()
                    .all(|p| self.node(p.node).is_some_and(|n| n.incident.contains(&id))),
                "invalid region incidence"
            );
        }
        refinement.resolve(&self, m)
    }
}

// Estimate the file working set regained between callbacks by the fraction
// traversed. This predicts cost only. Reloadability comes from the contract.
fn residency(m: &Mapping) -> Result<(Option<String>, Value)> {
    if !m.readonly || !m.stable || !m.repacked {
        return Ok((
            None,
            json!({"blocked":"requires a stable readonly independently packed model"}),
        ));
    }
    let trace = &m.trace;
    ensure!(
        (3..=10002).contains(&trace.len()) && (1..=1u64 << 46).contains(&m.model_bytes),
        "invalid trace bounds"
    );
    ensure!(
        trace[0][0] == 0 && trace.last().unwrap()[0] == 10000,
        "incomplete trace"
    );
    let mut prev = 0;
    for &[bp, anon, file, rss] in trace {
        ensure!(
            prev <= bp && bp <= 10000 && rss > 0 && rss <= (1 << 40) && anon <= rss && file <= rss,
            "invalid observation"
        );
        prev = bp;
    }
    let file_kib = m.model_bytes.div_ceil(1024);
    let anon_peak = trace.iter().map(|r| r[1]).max().unwrap();
    let largest = trace
        .windows(2)
        .map(|w| w[1][1].saturating_sub(w[0][1]))
        .max()
        .unwrap();
    let untrimmed = trace.iter().map(|r| r[3]).max().unwrap();
    // Leave one measured repacking increment of slack above the unavoidable
    // file-at-entry or packed-storage high water. Extend each interval as far
    // as the model allows, then release at the last available safe boundary.
    let target = trace[0][3].max(anon_peak + largest);
    if target >= untrimmed || largest == 0 || trace[0][2] < file_kib / 2 {
        return Ok((
            None,
            json!({"blocked":"insufficient evidence of overlapping residency"}),
        ));
    }
    let mut points = Vec::new();
    let mut last: Option<u64> = None;
    for pair in trace.windows(2) {
        let [next, _, file, rss] = pair[1];
        let estimate = match last {
            None => rss,
            Some(p) => rss - file.min(file_kib) + ((next - p) * file_kib).div_ceil(10000),
        };
        let bp = pair[0][0];
        if estimate > target && bp < 10000 && last != Some(bp) {
            points.push(bp);
            last = Some(bp);
        }
    }
    if points.len() > 128 {
        return Ok((None, json!({"blocked":"excessive callback cost"})));
    }
    let loader = if points.is_empty() {
        "end".to_owned()
    } else {
        format!(
            "at:{}",
            points
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    Ok((
        Some(loader),
        json!({"predicted_target_kib":target,"observed_load_peak_kib":untrimmed,
        "largest_anon_increment_kib":largest,"trigger_basis_points":points,"final_release":true}),
    ))
}
