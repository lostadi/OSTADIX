//! Cross-step value analysis for one immutable executable HGraph.
//!
//! Keys describe exact ordinary input values, including representation. They
//! must come from the same graph instance and execution profile. Hidden model,
//! layout or adapter changes must be explicit inputs or start a new session.
//! This analysis grants no permission to skip admission or to synthesize a
//! completion, state transition, effect or control token.

use super::{ExecInfo, HGraph, NodeId, ReadySchedule, ValueState};
use std::collections::{BTreeMap, BTreeSet};

/// Verified pure operations in dependency order. A barrier stays a barrier
/// through every ordinary consumer even if its own output has a known ID.
pub struct ReusePlan<'g> {
    graph: &'g HGraph,
    ops: Vec<&'g ExecInfo>,
    leaves: BTreeSet<NodeId>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReuseReport {
    /// Derived outputs whose values are forced equal by their dependencies.
    pub equivalent: BTreeSet<NodeId>,
    /// The subset also backed by a previous, still live result.
    pub reusable: BTreeSet<NodeId>,
}

impl<'g> ReusePlan<'g> {
    /// Validate the graph first. Never derive order from IDs or source order.
    pub fn derive(graph: &'g HGraph) -> Result<Self, String> {
        let schedule = ReadySchedule::derive(graph)?;
        let ordinary = |id: &NodeId| {
            graph
                .node(*id)
                .is_some_and(|n| n.is_value() && n.actor.is_none())
        };
        let mut ops = Vec::new();
        let mut leaves = BTreeSet::new();
        for id in schedule.waves()?.into_iter().flatten() {
            let op = graph.op_for(id).ok_or("missing scheduled operation")?;
            if !graph.effect_summary(id).is_some_and(|s| s.is_verified_pure_infallible())
                || op.outputs.len() != 2 // Value and its mandatory Completion only
                || !ordinary(&op.value_output)
                || !op.inputs.iter().all(ordinary)
            {
                continue;
            }
            for &input in &op.inputs {
                let node = graph.node(input).ok_or("missing input")?;
                if node.producer.is_none() && node.state == ValueState::Materialized {
                    leaves.insert(input);
                }
            }
            ops.push(op);
        }
        Ok(Self { graph, ops, leaves })
    }

    /// Exact input tuple needed to key the requested outputs. A traversal
    /// reaching a barrier, absent node or non-output gives no key. Work is
    /// linear in the graph up to ordered-set operations. No transitive
    /// dependency matrix is constructed.
    pub fn key_inputs(&self, outputs: &[NodeId]) -> Option<BTreeSet<NodeId>> {
        if outputs.is_empty()
            || outputs
                .iter()
                .any(|id| self.graph.node(*id).is_none_or(|n| n.producer.is_none()))
        {
            return None;
        }
        let mut needed: BTreeSet<_> = outputs.iter().copied().collect();
        for op in self.ops.iter().rev() {
            if needed.remove(&op.value_output) {
                needed.extend(op.inputs.iter().copied());
            }
        }
        needed.is_subset(&self.leaves).then_some(needed)
    }

    /// Compare two complete or partial key snapshots. Missing on both sides
    /// is unknown. An evicted intermediate can still imply equality for a
    /// cached descendant. Only the latter may be served from storage.
    pub fn compare<K: Eq>(
        &self,
        before: &BTreeMap<NodeId, K>,
        after: &BTreeMap<NodeId, K>,
        live: &BTreeSet<NodeId>,
    ) -> ReuseReport {
        let mut equal = BTreeSet::new();
        for &id in &self.leaves {
            if matches!((before.get(&id), after.get(&id)), (Some(a), Some(b)) if a == b) {
                equal.insert(id);
            }
        }
        let mut report = ReuseReport::default();
        for op in &self.ops {
            if op.inputs.iter().all(|id| equal.contains(id)) {
                let id = op.value_output;
                equal.insert(id);
                report.equivalent.insert(id);
                if live.contains(&id) {
                    report.reusable.insert(id);
                }
            }
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        effects::EffectSummary,
        hgraph::{ExecutableOp, HNode},
        ir::PlanNodeId,
        value::{GroupMode, OValue},
    };

    fn leaf(g: &mut HGraph) -> NodeId {
        g.add_node(HNode::with_value(OValue::text("input")))
    }
    fn join(g: &mut HGraph, inputs: &[NodeId]) -> NodeId {
        let id = PlanNodeId(g.op_map.len());
        let v = g.add_node(HNode::fresh());
        let c = g.add_completion_node(id).unwrap();
        g.set_effect_summary(id, EffectSummary::pure());
        g.add_exec_edge(
            id,
            ExecutableOp::Group {
                mode: GroupMode::All,
            },
            inputs.to_vec(),
            vec![v, c],
            v,
            u64::MAX - id.0 as u64,
        )
        .unwrap();
        v
    }

    #[test]
    fn position_and_history_do_not_contaminate_independent_branches() {
        let mut g = HGraph::default();
        let model = leaf(&mut g);
        let token = leaf(&mut g);
        let history = leaf(&mut g);
        let position = leaf(&mut g);
        let emb = join(&mut g, &[token, model]);
        let projected = join(&mut g, &[emb, model]);
        let contextual = join(&mut g, &[projected, history, position]);
        let plan = ReusePlan::derive(&g).unwrap();
        assert_eq!(
            plan.key_inputs(&[projected]),
            Some(BTreeSet::from([token, model]))
        );
        assert_eq!(
            plan.key_inputs(&[contextual]),
            Some(BTreeSet::from([token, model, history, position]))
        );
        let before = BTreeMap::from([(model, 1), (token, 3), (history, 2), (position, 5)]);
        for mask in 0..16 {
            let mut after = before.clone();
            for (i, id) in [model, token, history, position].iter().enumerate() {
                if mask & (1 << i) != 0 {
                    *after.get_mut(id).unwrap() += 1;
                }
            }
            let r = plan.compare(&before, &after, &BTreeSet::from([projected, contextual]));
            assert_eq!(r.equivalent.contains(&emb), mask & 3 == 0);
            assert!(!r.reusable.contains(&emb));
            assert_eq!(r.reusable.contains(&projected), mask & 3 == 0);
            assert_eq!(r.reusable.contains(&contextual), mask == 0);
        }
    }

    #[test]
    fn missing_leaf_or_forged_output_cannot_create_hits() {
        let mut g = HGraph::default();
        let input = leaf(&mut g);
        let x = join(&mut g, &[input]);
        let y = join(&mut g, &[x]);
        let p = ReusePlan::derive(&g).unwrap();
        let forged = BTreeMap::from([(x, 1), (y, 2)]);
        assert_eq!(
            p.compare(&forged, &forged, &BTreeSet::from([x, y])),
            ReuseReport::default()
        );
        let full = BTreeMap::from([(input, 1)]);
        let r = p.compare(&full, &full, &BTreeSet::new());
        assert!(r.reusable.is_empty());
        assert_eq!(r.equivalent, BTreeSet::from([x, y]));
        assert!(p.key_inputs(&[input]).is_none());
        assert!(p.key_inputs(&[NodeId(u64::MAX)]).is_none());
        assert!(p.key_inputs(&[]).is_none());
    }

    #[test]
    fn nondeterminism_taints_its_dependents_only() {
        let mut g = HGraph::default();
        let a = leaf(&mut g);
        let x = join(&mut g, &[a]);
        let y = join(&mut g, &[x]);
        let z = join(&mut g, &[a]);
        g.effect_summaries
            .get_mut(&PlanNodeId(0))
            .unwrap()
            .deterministic = false;
        let p = ReusePlan::derive(&g).unwrap();
        let keys = BTreeMap::from([(a, 3), (x, 4)]);
        assert_eq!(
            p.compare(&keys, &keys, &BTreeSet::from([x, y, z])).reusable,
            BTreeSet::from([z])
        );
        assert!(p.key_inputs(&[x]).is_none());
        assert!(p.key_inputs(&[y, z]).is_none());
    }

    #[test]
    fn completion_is_a_barrier_and_invalid_graph_is_rejected() {
        let mut g = HGraph::default();
        let a = leaf(&mut g);
        let x = join(&mut g, &[a]);
        let c = g.completion_node(PlanNodeId(0)).unwrap();
        let y = join(&mut g, &[x, c]);
        let p = ReusePlan::derive(&g).unwrap();
        assert!(p.key_inputs(&[c]).is_none());
        assert!(p.key_inputs(&[y]).is_none());
        let keys = BTreeMap::from([(a, 3), (c, 1)]);
        assert_eq!(
            p.compare(&keys, &keys, &BTreeSet::from([x, y, c])).reusable,
            BTreeSet::from([x])
        );
        g.effect_summaries.clear();
        assert!(ReusePlan::derive(&g).is_err());
    }
}
