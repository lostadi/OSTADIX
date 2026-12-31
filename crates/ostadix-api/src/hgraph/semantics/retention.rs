//! Minimum fixed-width retained state under unrestricted future words.
//!
//! Deterministic, total, finite models only. Every declared operation may be
//! repeated, and observation is allowed after any prefix, including the empty
//! one. This can overestimate the needs of a particular scheduled suffix.
//! The encoder has no side channel to the original state. Code, model tables,
//! and compile-time certificates are not included in the per-instance width.
//!
//! This analysis is descriptive. A table is a specification, not a proof
//! about an arbitrary guest evaluator. It never authorizes a rewrite.
use super::FiniteTransitionModel;
use crate::ir::PlanNodeId;
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct FiniteRetention {
    model: FiniteTransitionModel,
    // Layers before the final partition enable shortest distinguishing words.
    earlier: Vec<Vec<u64>>,
    outputs: Vec<u64>,
    steps: BTreeMap<PlanNodeId, Vec<usize>>,
}

pub(super) fn labels<T: Ord>(keys: impl Iterator<Item = T>) -> Vec<u64> {
    let mut ids = BTreeMap::new();
    keys.map(|key| {
        let next = ids.len() as u64;
        *ids.entry(key).or_insert(next)
    })
    .collect()
}

/// Infer the equivalence classes that check_finite_confluence takes as input.
/// Class numbers follow first occurrence in state order. Observation labels
/// must describe exact equality of outcomes, including relevant effects.
pub fn infer_finite_retention(
    observations: Vec<u64>,
    transitions: BTreeMap<PlanNodeId, Vec<usize>>,
) -> Result<FiniteRetention, String> {
    let n = observations.len();
    if !(1..=256).contains(&n) || transitions.len() > 256 {
        return Err("expected 1..=256 states and at most 256 actions".into());
    }
    for (op, t) in &transitions {
        if t.len() != n || t.iter().any(|&x| x >= n) {
            return Err(format!("P{} is not total on this domain", op.0));
        }
    }
    let mut part = labels(observations.iter().copied());
    let mut earlier = Vec::new();
    // After d strict rounds, equality means agreement on all words of
    // length at most d. Each strict split adds at least one class. At the
    // fixed point, induction on word length proves agreement for all words.
    loop {
        let next = labels((0..n).map(|x| {
            let successors: Vec<_> = transitions.values().map(|t| part[t[x]]).collect();
            (part[x], successors)
        }));
        if next == part {
            break;
        }
        earlier.push(part);
        part = next;
    }
    // Compile the smaller machine. No decoder needs an original state.
    let mut representatives = Vec::new();
    for (x, &c) in part.iter().enumerate() {
        if c as usize == representatives.len() {
            representatives.push(x);
        }
    }
    let outputs = representatives.iter().map(|&x| observations[x]).collect();
    let steps = transitions
        .iter()
        .map(|(&key, t)| {
            (
                key,
                representatives
                    .iter()
                    .map(|&x| part[t[x]] as usize)
                    .collect(),
            )
        })
        .collect();
    Ok(FiniteRetention {
        model: FiniteTransitionModel {
            observations,
            equivalence_classes: part,
            transitions,
        },
        earlier,
        outputs,
        steps,
    })
}

impl FiniteRetention {
    /// Supply this original model with inferred labels to check_finite_confluence.
    /// Its operation coverage, graph readiness and commutation tests remain necessary.
    pub fn model(&self) -> &FiniteTransitionModel {
        &self.model
    }

    pub fn classes(&self) -> usize {
        self.outputs.len()
    }

    /// Payload width only. One possible class requires zero bits.
    pub fn bits(&self) -> u32 {
        usize::BITS - (self.classes() - 1).leading_zeros()
    }

    pub fn encode(&self, state: usize) -> Option<usize> {
        self.model
            .equivalence_classes
            .get(state)
            .map(|&c| c as usize)
    }

    pub fn observe(&self, class: usize) -> Option<u64> {
        self.outputs.get(class).copied()
    }

    pub fn step(&self, class: usize, action: PlanNodeId) -> Option<usize> {
        self.steps.get(&action)?.get(class).copied()
    }

    /// None means equivalent. Some(empty) means immediately distinguishable.
    /// Otherwise return a shortest separating sequence of operation IDs.
    pub fn witness(&self, mut x: usize, mut y: usize) -> Result<Option<Vec<PlanNodeId>>, String> {
        let final_part = &self.model.equivalence_classes;
        if x >= final_part.len() || y >= final_part.len() {
            return Err("state outside the carrier".into());
        }
        if final_part[x] == final_part[y] {
            return Ok(None);
        }
        let mut word = Vec::new();
        for prev in self.earlier.iter().rev() {
            if prev[x] != prev[y] {
                continue;
            }
            let (&action, table) = self
                .model
                .transitions
                .iter()
                .find(|(_, t)| prev[t[x]] != prev[t[y]])
                .ok_or("missing refinement witness")?;
            word.push(action);
            x = table[x];
            y = table[y];
        }
        if self.model.observations[x] == self.model.observations[y] {
            return Err("invalid refinement witness".into());
        }
        Ok(Some(word))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SHIFT: PlanNodeId = PlanNodeId(0);
    const INC: PlanNodeId = PlanNodeId(1);
    fn check_tables(q: &FiniteRetention) {
        let m = q.model();
        for (x, &o) in m.observations.iter().enumerate() {
            let c = q.encode(x).unwrap();
            assert_eq!(q.observe(c), Some(o));
            for (&action, t) in &m.transitions {
                assert_eq!(q.step(c, action), q.encode(t[x]));
            }
        }
    }

    #[test]
    fn parity_depends_on_future_operations() {
        let parity = || (0..256).map(|i| i % 2).collect();
        let inc = (0..256).map(|i| (i + 1) % 256).collect();
        let q = infer_finite_retention(parity(), BTreeMap::from([(INC, inc)])).unwrap();
        check_tables(&q);
        assert_eq!((q.classes(), q.bits()), (2, 1));
        assert_eq!(q.witness(0, 128).unwrap(), None);
        let shift = (0..256).map(|i| i / 2).collect();
        let q = infer_finite_retention(parity(), BTreeMap::from([(SHIFT, shift)])).unwrap();
        check_tables(&q);
        assert_eq!((q.classes(), q.bits()), (256, 8));
        assert_eq!(q.witness(0, 128).unwrap(), Some(vec![SHIFT; 7]));
        assert_eq!(q.witness(0, 1).unwrap(), Some(vec![]));
    }

    #[test]
    fn constants_multiple_readers_and_full_observer() {
        for (obs, k, bits) in [
            (vec![5u64; 256], 1, 0),
            ((0..256).map(|x| u64::from(x > 0)).collect(), 2, 1),
            ((0..256).map(|x| (x % 2) * 3 + x % 3).collect(), 6, 3),
            ((0..256).collect(), 256, 8),
        ] {
            let q = infer_finite_retention(obs, BTreeMap::new()).unwrap();
            check_tables(&q);
            assert_eq!((q.classes(), q.bits()), (k, bits));
        }
    }

    #[test]
    fn rejects_malformed_carriers_and_invalid_lookups() {
        assert!(infer_finite_retention(vec![], BTreeMap::new()).is_err());
        assert!(infer_finite_retention(vec![2; 257], BTreeMap::new()).is_err());
        for t in [vec![0], vec![0, 2]] {
            assert!(infer_finite_retention(vec![0, 1], BTreeMap::from([(INC, t)])).is_err());
        }
        let actions = (0..257).map(|i| (PlanNodeId(i), vec![0])).collect();
        assert!(infer_finite_retention(vec![1], actions).is_err());
        let q = infer_finite_retention(vec![1], BTreeMap::new()).unwrap();
        assert!(q.witness(0, 1).is_err());
        assert_eq!(q.encode(1), None);
        assert_eq!(q.step(0, INC), None);
        assert_eq!(q.observe(1), None);
    }

    // Independent product-graph search. Every ordered pair, all 3-state
    // machines with two total labelled actions and a binary observation.
    fn shortest(m: &FiniteTransitionModel, x: usize, y: usize) -> Option<usize> {
        use std::collections::{BTreeSet, VecDeque};
        let mut work = VecDeque::from([(x, y, 0)]);
        let mut seen = BTreeSet::new();
        while let Some((x, y, d)) = work.pop_front() {
            if !seen.insert((x, y)) {
                continue;
            }
            if m.observations[x] != m.observations[y] {
                return Some(d);
            }
            for t in m.transitions.values() {
                work.push_back((t[x], t[y], d + 1));
            }
        }
        None
    }

    #[test]
    fn exhaustive_5832_machines() {
        let table = |i: usize| vec![i % 3, (i / 3) % 3, i / 9];
        for i in 0..27 {
            for j in 0..27 {
                for mask in 0..8u64 {
                    let obs = (0..3).map(|x| (mask >> x) & 1).collect();
                    let q = infer_finite_retention(
                        obs,
                        BTreeMap::from([(SHIFT, table(i)), (INC, table(j))]),
                    )
                    .unwrap();
                    check_tables(&q);
                    let m = q.model();
                    for x in 0..3 {
                        for y in 0..3 {
                            let word = q.witness(x, y).unwrap();
                            assert_eq!(word.as_ref().map(Vec::len), shortest(m, x, y));
                            if let Some(w) = word {
                                let run = |z: usize| {
                                    m.observations[w.iter().fold(z, |s, a| m.transitions[a][s])]
                                };
                                assert_ne!(run(x), run(y));
                            }
                        }
                    }
                }
            }
        }
    }
}
