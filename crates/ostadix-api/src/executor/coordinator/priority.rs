//! Optional priority for already admissible work. The coordinator owns all
//! eligibility, reservation, failure and publication decisions.
use std::collections::HashMap;
use std::time::Instant;

use super::{OpRunState, OpState};
use crate::evidence::DispatchAdapterV1;
use crate::hgraph::schedule::ReadySchedule;
use crate::ir::{ExecutionPlan, ExecutionPlanIndex, OIr, PlanEdgeKind, PlanNodeId, PlanNodeKind};

#[derive(Clone, Copy)]
struct Config {
    gain: f64,
    cap: f64,
    alpha: f64,
}

impl Config {
    fn from_env() -> Option<Self> {
        fn number(name: &str, default: f64) -> f64 {
            std::env::var(name)
                .ok()
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|x| x.is_finite() && *x >= 0.0)
                .unwrap_or(default)
        }
        let gain = match std::env::var("O_GRAPH_SCHEDULER").ok()?.as_str() {
            "variance" => number("O_GRAPH_VARIANCE_GAIN", 4.0),
            "critical" => 0.0,
            _ => return None,
        };
        let alpha = number("O_GRAPH_COST_ALPHA", 0.25);
        Some(Self {
            gain,
            cap: number("O_GRAPH_MAX_GAIN", 16.0).min(16.0),
            alpha: if alpha > 0.0 && alpha <= 1.0 {
                alpha
            } else {
                0.25
            },
        })
    }
}

// times are milliseconds since the start of this evaluation
struct Timing {
    class: usize,
    start: Option<f64>,
    finish: Option<f64>,
}

pub(super) struct Priority {
    config: Config,
    clock: Instant,
    order: Vec<usize>,
    inputs: Vec<Vec<usize>>,
    roots: Vec<usize>,
    members: HashMap<PlanNodeId, Vec<usize>>,
    timing: Vec<Timing>,
    estimates: Vec<Option<f64>>,
}

impl Priority {
    pub(super) fn new(
        schedule: &ReadySchedule,
        plan: &ExecutionPlan,
        index: &ExecutionPlanIndex,
        flat: &[&OIr],
        ops: &[OpState],
    ) -> Option<Self> {
        let config = Config::from_env()?;
        let by_node: HashMap<_, _> = ops
            .iter()
            .enumerate()
            .map(|(i, op)| (op.plan_node, i))
            .collect();
        // A missing projection disables this optional ranking. The ordinary
        // validation and readiness loop still handle the underlying graph.
        let order = schedule
            .launch_order()
            .ok()?
            .into_iter()
            .map(|node| by_node.get(&node).copied())
            .collect::<Option<Vec<_>>>()?;
        let roots = plan
            .roots
            .iter()
            .filter_map(|id| by_node.get(id).copied())
            .collect();
        let mut members = HashMap::new();
        let mut classes = HashMap::new();
        let mut timing = Vec::with_capacity(ops.len());
        for op in ops {
            let id = op.plan_node;
            if matches!(plan.nodes[id.0].kind, PlanNodeKind::Group { .. }) {
                let endpoints = index
                    .incoming(id)
                    .iter()
                    .filter(|edge| edge.kind == PlanEdgeKind::Structural)
                    .filter_map(|edge| by_node.get(&edge.from).copied())
                    .collect();
                members.insert(id, endpoints);
            }
            let backend = match flat[id.0] {
                OIr::Exec { backend, .. } => backend.canonical.as_str(),
                _ => "",
            };
            let next = classes.len();
            let class = *classes
                .entry((std::mem::discriminant(&op.dispatch_adapter), backend))
                .or_insert(next);
            timing.push(Timing {
                class,
                start: None,
                finish: None,
            });
        }
        Some(Self {
            config,
            clock: Instant::now(),
            order,
            roots,
            members,
            timing,
            estimates: vec![None; classes.len()],
            inputs: schedule
                .ops
                .iter()
                .map(|op| op.blocked_by.clone())
                .collect(),
        })
    }

    fn now(&self) -> f64 {
        self.clock.elapsed().as_secs_f64() * 1000.0
    }

    pub(super) fn submitted(&mut self, i: usize) {
        self.timing[i].start = Some(self.now());
    }

    pub(super) fn finished(&mut self, i: usize, success: bool) {
        let end = self.now();
        let t = &mut self.timing[i];
        if t.finish.is_some() {
            return;
        }
        t.finish = Some(end);
        if !success {
            return;
        }
        if let Some(start) = t.start {
            let sample = (end - start).max(0.001);
            let avg = &mut self.estimates[t.class];
            *avg = Some(avg.map_or(sample, |old| old + self.config.alpha * (sample - old)));
        }
    }

    pub(super) fn rank(
        &self,
        ops: &[OpState],
        candidates: &mut [usize],
        group: Option<PlanNodeId>,
    ) {
        // A batch usually has one document root. Its direct member outputs
        // are the separate completion targets up to their common join.
        let roots = match group {
            Some(id) => match self.members.get(&id) {
                Some(v) => v,
                None => return,
            },
            None => &self.roots,
        };
        if roots.is_empty() {
            return;
        }
        let now = self.now();
        let costs = ops
            .iter()
            .zip(&self.timing)
            .map(|(op, t)| {
                let estimate = self.estimates[t.class].unwrap_or(match op.dispatch_adapter {
                    DispatchAdapterV1::AutonomousEphemeralShimV1 => 10.0,
                    _ => 0.1,
                });
                match op.state {
                    OpRunState::Pending => estimate,
                    OpRunState::InFlight => (estimate - (now - t.start.unwrap_or(now))).max(0.001),
                    _ => 0.0,
                }
            })
            .collect::<Vec<_>>();
        let scores = priority_scores(
            &self.order,
            &self.inputs,
            roots,
            &costs,
            |i| self.timing[i].finish.unwrap_or(now),
            now,
            self.config,
        );
        // Stable sort retains the original ordinal tie-break.
        candidates.sort_by(|&a, &b| scores[b].total_cmp(&scores[a]));
    }
}

fn feedback(finishes: &[f64], config: Config) -> (f64, f64) {
    let n = finishes.len() as f64;
    let mean = finishes.iter().sum::<f64>() / n;
    if mean <= 0.0 || config.gain == 0.0 {
        return (mean, 0.0);
    }
    let variance = finishes.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / n;
    (
        mean,
        (config.gain * (variance / mean.powi(2))).min(config.cap),
    )
}

// A forward pass predicts endpoint times. A reverse pass propagates the
// largest remaining path plus its endpoint's lag bonus. Shared work is
// credited once, even if it feeds several outputs. No path enumeration.
fn priority_scores(
    order: &[usize],
    inputs: &[Vec<usize>],
    roots: &[usize],
    costs: &[f64],
    finished: impl Fn(usize) -> f64,
    now: f64,
    config: Config,
) -> Vec<f64> {
    let mut finish = vec![0.0; costs.len()];
    for &i in order {
        finish[i] = if costs[i] == 0.0 {
            finished(i)
        } else {
            costs[i] + inputs[i].iter().map(|&j| finish[j]).fold(now, f64::max)
        };
    }
    let ends = roots.iter().map(|&r| finish[r]).collect::<Vec<_>>();
    let (mean, gain) = feedback(&ends, config);
    let mut scores = vec![0.0_f64; costs.len()];
    for &r in roots {
        if costs[r] > 0.0 {
            scores[r] = costs[r] + gain * (finish[r] - mean).max(0.0);
        }
    }
    for &i in order.iter().rev() {
        if scores[i] > 0.0 {
            for &j in &inputs[i] {
                if costs[j] > 0.0 {
                    scores[j] = scores[j].max(costs[j] + scores[i]);
                }
            }
        }
    }
    scores
}

#[cfg(test)]
mod tests {
    use super::*;

    const VARIANCE: Config = Config {
        gain: 4.,
        cap: 16.,
        alpha: 0.25,
    };

    #[test]
    fn gain_is_dimensionless_proportional_and_capped() {
        assert_eq!(feedback(&[10., 10.], VARIANCE), (10., 0.));
        assert_eq!(feedback(&[1., 3.], VARIANCE), (2., 1.));
        assert_eq!(feedback(&[100., 300.], VARIANCE), (200., 1.));
        assert_eq!(
            feedback(
                &[1., 3.],
                Config {
                    cap: 0.5,
                    ..VARIANCE
                }
            ),
            (2., 0.5)
        );
    }

    #[test]
    fn variance_can_promote_a_short_feeder_to_a_lagging_join() {
        // 0 and 1 feed 2. Operation 3 is independent. With only two
        // workers the second slot moves from 3 to 1 under feedback.
        let inputs = [vec![], vec![], vec![0, 1], vec![]];
        let run = |gain| {
            priority_scores(
                &[0, 1, 2, 3],
                &inputs,
                &[2, 3],
                &[9., 1., 1., 3.],
                |_| unreachable!(),
                0.,
                Config { gain, ..VARIANCE },
            )
        };
        let critical = run(0.);
        let boosted = run(4.);
        assert_eq!(critical, [10., 2., 1., 3.]);
        assert!(boosted[0] > boosted[1] && boosted[1] > boosted[3]);
    }

    #[test]
    fn actual_finish_of_early_root_still_contributes() {
        let inputs = [vec![], vec![]];
        let run = |actual| {
            priority_scores(
                &[0, 1],
                &inputs,
                &[0, 1],
                &[0., 1.],
                |_| actual,
                9.,
                VARIANCE,
            )
        };
        let early = run(1.);
        assert_eq!(early[0], 0.);
        assert!(early[1] > run(9.)[1]);
    }

    #[test]
    fn shared_producer_uses_maximum_path_and_respects_dependency_order() {
        let inputs = [vec![2], vec![2], vec![]];
        assert_eq!(
            priority_scores(
                &[2, 0, 1],
                &inputs,
                &[0, 1],
                &[2., 2., 1.],
                |_| unreachable!(),
                0.,
                VARIANCE
            ),
            [2., 2., 3.]
        );
    }
}
