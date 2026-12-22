//! Read one JSON request from stdin. Default: decide whether to offer an
//! append to a backend with one recurrent slot. --slice: derive the complete
//! per-session key for a fixed traced CPU projection DAG.
//!
//! Execute edges here construct logical dependency tuples, not tensors.
//! Eligibility is never permission to read a slot or to skip verification.
use ostadix_api::{
    effects::EffectSummary,
    hgraph::{reuse::ReusePlan, ExecutableOp, HGraph, HNode, NodeId},
    ir::PlanNodeId,
    value::{GroupMode, OValue},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
};

fn leaf(g: &mut HGraph, label: &str) -> NodeId {
    g.add_node(HNode::with_value(OValue::text(label)))
}

fn tuple(g: &mut HGraph, inputs: Vec<NodeId>) -> Result<NodeId, String> {
    let id = PlanNodeId(g.execution_operation_count());
    let value = g.add_node(HNode::fresh());
    let done = g.add_completion_node(id)?;
    g.set_effect_summary(id, EffectSummary::pure());
    g.add_exec_edge(
        id,
        ExecutableOp::Group {
            mode: GroupMode::All,
        },
        inputs,
        vec![value, done],
        value,
        id.0 as u64,
    )?;
    Ok(value)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    scope: String,
    tokens: Vec<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Append {
    old: Option<Snapshot>,
    new: Snapshot,
    resident: bool,
}

fn append(req: Append) -> Result<Value, String> {
    let Append { old, new, resident } = req;
    if new.tokens.len() > 16384 || new.scope.is_empty() {
        return Err("missing session or context beyond test profile".into());
    }
    let Some(old) = old else {
        return Ok(json!({"allow_cache":false,"eligible_tokens":0,"equal_prefix":0}));
    };
    if old.tokens.len() > 16384 || old.scope.is_empty() {
        return Err("invalid old snapshot".into());
    }
    // Specialize the recurrent HGraph chain to one scan. State i depends
    // only on state i-1 and token i, so equality ends at the first mismatch.
    // The slot holds only the final nonempty state. Earlier states are not
    // checkpoints, even when equal_prefix reports a partial match.
    let equal = if old.scope == new.scope {
        old.tokens
            .iter()
            .zip(&new.tokens)
            .take_while(|(a, b)| a == b)
            .count()
    } else {
        0
    };
    let allow = resident && equal > 0 && equal == old.tokens.len() && equal < new.tokens.len();
    Ok(json!({
        "allow_cache": allow,
        "eligible_tokens": if allow { equal } else { 0 },
        "equal_prefix": equal,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tensor {
    id: usize,
    name: String,
    op: String,
    inputs: Vec<usize>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slice {
    nodes: Vec<Tensor>,
    outputs: Vec<usize>,
    #[serde(default)]
    changed: Vec<usize>,
}

fn slice(trace: Slice) -> Result<Value, String> {
    // The producer is the local fixed ggml test harness. It owns a single
    // immutable weights mapping and one execution profile for its lifetime.
    // Recognizing an op name alone never establishes backend purity.
    if trace.nodes.len() > 256 {
        return Err("slice too large".into());
    }
    let mut g = HGraph::default();
    let mut map = Vec::new();
    let mut labels = BTreeMap::new();
    let mut names = BTreeSet::new();
    for t in trace.nodes {
        let arity = match t.op.as_str() {
            "NONE" => 0,
            "GET_ROWS" | "MUL" | "MUL_MAT" | "CONCAT" | "SSM_CONV" => 2,
            "RMS_NORM" | "RESHAPE" | "PERMUTE" | "TRANSPOSE" | "CONT" => 1,
            _ => return Err("unsupported CPU slice operation".into()),
        };
        if t.id != map.len()
            || t.inputs.len() != arity
            || t.name.is_empty()
            || !names.insert(t.name.clone())
        {
            return Err("invalid tensor identity or arity".into());
        }
        let id = if arity == 0 {
            let id = leaf(&mut g, &t.name);
            labels.insert(id, t.name);
            id
        } else {
            // A binary tensor op can read one tensor twice, e.g. MUL(x, x).
            // Validate both operands, then track each dependency only once.
            let mut args = Vec::with_capacity(arity);
            for i in t.inputs {
                let input = *map.get(i).ok_or("non-topological input")?;
                if !args.contains(&input) {
                    args.push(input);
                }
            }
            tuple(&mut g, args)?
        };
        map.push(id);
    }
    let outputs = trace
        .outputs
        .iter()
        .map(|&i| map.get(i).copied().ok_or("missing output"))
        .collect::<Result<Vec<_>, _>>()?;
    let plan = ReusePlan::derive(&g)?;
    let before: BTreeMap<_, _> = labels.keys().map(|&id| (id, 0u8)).collect();
    let mut after = before.clone();
    for i in trace.changed {
        let id = map.get(i).ok_or("missing changed tensor")?;
        *after.get_mut(id).ok_or("changed tensor must be a leaf")? = 1;
    }
    if outputs.is_empty() || outputs.iter().any(|id| labels.contains_key(id)) {
        return Err("expected derived outputs".into());
    }
    // A hypothetical change to one or more source tensors exposes the
    // invariant subset. Physical storage is handled separately by the caller.
    let report = plan.compare(&before, &after, &BTreeSet::new());
    let selected: Vec<_> = outputs
        .iter()
        .copied()
        .filter(|id| report.equivalent.contains(id))
        .collect();
    let eligible: Vec<_> = trace
        .outputs
        .iter()
        .copied()
        .filter(|&i| report.equivalent.contains(&map[i]))
        .collect();
    let deps = if selected.is_empty() {
        BTreeSet::new()
    } else {
        plan.key_inputs(&selected).ok_or("ineligible region")?
    };
    let keys: Vec<_> = deps.iter().map(|id| &labels[id]).collect();
    Ok(json!({"inputs":keys,"op_count":g.execution_operation_count(),"outputs":eligible}))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut data = Vec::new();
    io::stdin().take(1_048_577).read_to_end(&mut data)?;
    if data.len() > 1_048_576 {
        return Err("request too large".into());
    }
    let result = match std::env::args().nth(1).as_deref() {
        None => append(serde_json::from_slice(&data)?)?,
        Some("--slice") => slice(serde_json::from_slice(&data)?)?,
        _ => return Err("usage: token_reuse [--slice]".into()),
    };
    println!("{result}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Original HGraph implementation, retained as a small-input oracle.
    fn graph_append(old: &Snapshot, new: &Snapshot, resident: bool) -> Result<Value, String> {
        // A node's position is its identity in this immutable unrolled graph.
        // Each step reads the previous state key, never just a matching suffix.
        let mut g = HGraph::default();
        let scope = leaf(&mut g, "session");
        let mut before = BTreeMap::from([(scope, old.scope.clone())]);
        let mut after = BTreeMap::from([(scope, new.scope.clone())]);
        let mut states = Vec::new();
        let mut state = scope;
        for (i, t) in old.tokens.iter().enumerate() {
            let token = leaf(&mut g, "token");
            before.insert(token, t.to_string());
            if let Some(next) = new.tokens.get(i) {
                after.insert(token, next.to_string());
            }
            state = tuple(&mut g, vec![state, token])?;
            states.push(state);
        }
        // The backend has exactly one live frontier, not rewindable checkpoints.
        let mut live = BTreeSet::new();
        if resident && !states.is_empty() {
            live.insert(state);
        }
        let plan = ReusePlan::derive(&g)?;
        let result = plan.compare(&before, &after, &live);
        let equal = states
            .iter()
            .take_while(|id| result.equivalent.contains(id))
            .count();
        let allow = new.tokens.len() > old.tokens.len() && result.reusable.contains(&state);
        Ok(
            json!({"allow_cache":allow, "eligible_tokens":if allow {states.len()} else {0},
                  "equal_prefix":equal}),
        )
    }

    #[test]
    fn linear_scan_matches_hgraph() {
        // A leading sentinel bit enumerates all binary sequences of length 0..=3.
        let tokens = |bits: u32| (0..bits.ilog2()).map(|i| (bits >> i) & 1).collect();
        for a in 1..16 {
            for b in 1..16 {
                for scope in ["same", "other"] {
                    for resident in [false, true] {
                        let old = Snapshot {
                            scope: "same".into(),
                            tokens: tokens(a),
                        };
                        let new = Snapshot {
                            scope: scope.into(),
                            tokens: tokens(b),
                        };
                        let expected = graph_append(&old, &new, resident).unwrap();
                        let actual = append(Append {
                            old: Some(old),
                            new,
                            resident,
                        })
                        .unwrap();
                        assert_eq!(actual, expected, "{a} {b} {scope} {resident}");
                    }
                }
            }
        }
    }

    #[test]
    fn context_bound_and_missing_state() {
        let request = |old: Option<usize>, new| {
            let snapshot = |len| Snapshot {
                scope: "a".into(),
                tokens: vec![u32::MAX; len],
            };
            append(Append {
                old: old.map(snapshot),
                new: snapshot(new),
                resident: true,
            })
        };
        let cold = json!({"allow_cache":false,"eligible_tokens":0,"equal_prefix":0});
        assert_eq!(request(None, 16384).unwrap(), cold);
        assert_eq!(request(Some(0), 1).unwrap(), cold);
        assert_eq!(
            request(Some(16383), 16384).unwrap()["eligible_tokens"],
            16383
        );
        assert!(request(Some(16385), 1).is_err());
        assert!(request(None, 16385).is_err());
    }

    #[test]
    fn strict_append_only() {
        for (new, scope, resident, expected, equal) in [
            (vec![5, 8, 5, 9], "a", true, true, 3),
            (vec![5, 9, 5, 9], "a", true, false, 1),
            (vec![5, 8, 5], "a", true, false, 3),
            (vec![5, 8], "a", true, false, 2),
            (vec![5, 8, 5, 9], "a", false, false, 3),
            (vec![5, 8, 5, 9], "b", true, false, 0),
        ] {
            let r = append(Append {
                old: Some(Snapshot {
                    scope: "a".into(),
                    tokens: vec![5, 8, 5],
                }),
                new: Snapshot {
                    scope: scope.into(),
                    tokens: new,
                },
                resident,
            })
            .unwrap();
            assert_eq!(r["allow_cache"], expected);
            assert_eq!(r["equal_prefix"], equal);
        }
    }

    #[test]
    fn graph_not_tensor_name_determines_dependency() {
        let make = |op: &str, input: usize| Slice {
            nodes: vec![
                Tensor {
                    id: 0,
                    name: "token".into(),
                    op: "NONE".into(),
                    inputs: vec![],
                },
                Tensor {
                    id: 1,
                    name: "context".into(),
                    op: "NONE".into(),
                    inputs: vec![],
                },
                Tensor {
                    id: 2,
                    name: "weight".into(),
                    op: "NONE".into(),
                    inputs: vec![],
                },
                Tensor {
                    id: 3,
                    name: "out".into(),
                    op: op.into(),
                    inputs: vec![input, 2],
                },
            ],
            outputs: vec![3],
            changed: vec![],
        };
        assert_eq!(
            slice(make("MUL", 0)).unwrap()["inputs"],
            json!(["token", "weight"])
        );
        assert_eq!(
            slice(make("MUL", 1)).unwrap()["inputs"],
            json!(["context", "weight"])
        );
        let mut contextual = make("MUL", 1);
        contextual.changed = vec![1];
        assert_eq!(slice(contextual).unwrap()["outputs"], json!([]));
        assert_eq!(slice(make("MUL", 2)).unwrap()["inputs"], json!(["weight"]));
        let mut square = make("MUL", 2);
        square.changed = vec![2];
        assert_eq!(slice(square).unwrap()["outputs"], json!([]));
        let mut invalid = make("MUL", 2);
        invalid.nodes[3].inputs.pop();
        assert!(slice(invalid).is_err());
        assert!(slice(make("OPAQUE", 0)).is_err());
        assert!(slice(make("MUL", 3)).is_err());
    }
}
