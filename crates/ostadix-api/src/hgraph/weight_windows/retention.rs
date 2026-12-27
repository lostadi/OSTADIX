//! Infer a reuse target for repeated, fenced weight traces. The economic
//! model is an estimate. It never changes reader lifetimes or their fences.
use super::{HGraph, WeightRelease, WeightTrace};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Observations, all from the same execution profile. The deadline is a
/// service objective in nanoseconds. There is no menu of cache budgets.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReuseProfile {
    pub layout_sha256: String,
    pub deadline_ns: u64,
    pub cold_read_ns: u64,
    pub hot_probe_ns: u64,
    pub hot_probe_bytes: u64,
    pub nonread_ns: u64,
    pub release_ns: u64,
    pub ram_bytes: u64,
    pub non_model_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct RetentionDecision {
    pub layout_sha256: String,
    pub has_successor: bool,
    pub covered_bytes: u64,
    pub keep_bytes: u64,
    pub eligible_bytes: u64,
    pub largest_window_bytes: u64,
    pub cold_pass_ns: u64,
    pub hot_pass_ns: u64,
    pub deadline_ns: u64,
    pub predicted_next_ns: Option<u64>,
    pub one_page_less_ns: Option<u64>,
}

fn mul_div_up(a: u64, b: u64, c: u64) -> Result<u64> {
    ensure!(c != 0, "zero denominator");
    Ok(u64::try_from(
        (u128::from(a) * u128::from(b)).div_ceil(u128::from(c)),
    )?)
}

/// Exact inverse of the affine model in integer pages. At k pages the
/// predicted pass time is cold - floor((cold-hot)*k/pages).
fn invert(pages: u64, cold: u64, hot: u64, deadline: u64) -> Result<u64> {
    ensure!(pages > 0 && deadline > 0, "missing workload or target");
    if cold <= deadline {
        return Ok(0);
    }
    ensure!(
        hot <= deadline,
        "deadline infeasible even at the estimated hot limit"
    );
    mul_div_up(cold - deadline, pages, cold - hot)
}

impl HGraph {
    /// Bind calibration to all reader rows, shard lengths and fences, excluding
    /// any legacy budget. The runner also binds the model, device and medium.
    pub fn staging_layout_digest(trace: &WeightTrace) -> Result<String> {
        let input = (
            &trace.shard_bytes,
            trace.page_bytes,
            trace.group_bytes,
            trace.fenced_reads,
            trace.immutable_mapping,
            trace.complete_reads,
            &trace.reads,
        );
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(&input)?)))
    }

    /// Return the smallest retained suffix under a uniform page-cost model.
    /// Inputs describe the next pass over the same graph. A one-shot pass has
    /// no successor demand. Unreleasable partial final pages are excluded.
    pub fn infer_weight_retention(
        trace: &WeightTrace,
        p: &ReuseProfile,
        has_successor: bool,
    ) -> Result<(RetentionDecision, Vec<(WeightRelease, u64)>)> {
        ensure!(
            trace.keep_bytes == 0,
            "explicit retention conflicts with inference"
        );
        let ranges = Self::optimize_weight_residency(trace)?;
        let layout = Self::staging_layout_digest(trace)?;
        ensure!(layout == p.layout_sha256, "different reader graph");
        ensure!(
            p.hot_probe_ns > 0 && p.hot_probe_bytes > 0 && p.cold_read_ns > 0 && p.deadline_ns > 0,
            "missing service observations"
        );
        let mut total = 0u64;
        let mut largest = 0;
        let mut group = 0;
        let mut at = None;
        for r in &ranges {
            if at != Some(r.after) {
                at = Some(r.after);
                group = 0;
            }
            total = total.checked_add(r.bytes).context("size overflow")?;
            group += r.bytes;
            largest = largest.max(group);
        }
        ensure!(total > 0, "no complete pages");
        let pages = total / trace.page_bytes;
        let fixed = p
            .nonread_ns
            .checked_add(p.release_ns)
            .context("time overflow")?;
        let cold = fixed.checked_add(p.cold_read_ns).context("time overflow")?;
        let hot = fixed
            .checked_add(mul_div_up(total, p.hot_probe_ns, p.hot_probe_bytes)?)
            .context("time overflow")?;
        let k = if has_successor {
            invert(pages, cold, hot, p.deadline_ns)?
        } else {
            0
        };
        let keep = k * trace.page_bytes;
        // This is a feasibility screen, not a cache cap. Allow a live group
        // to overlap retained pages, conservatively up to one full sweep.
        let room = p
            .ram_bytes
            .checked_sub(p.non_model_bytes)
            .context("no RAM headroom")?;
        ensure!(
            keep.saturating_add(largest).min(total) <= room,
            "target exceeds modeled headroom"
        );
        let cost = |q: u64| {
            cold - ((u128::from(cold.saturating_sub(hot)) * u128::from(q)) / u128::from(pages))
                as u64
        };
        let d = RetentionDecision {
            layout_sha256: layout,
            has_successor,
            covered_bytes: total,
            keep_bytes: keep,
            eligible_bytes: total - keep,
            largest_window_bytes: largest,
            cold_pass_ns: cold,
            hot_pass_ns: hot,
            deadline_ns: p.deadline_ns,
            predicted_next_ns: has_successor.then(|| cost(k)),
            one_page_less_ns: (k > 0).then(|| cost(k - 1)),
        };
        let mut left = total - keep;
        let out = ranges
            .into_iter()
            .map(|r| {
                let n = left.min(r.bytes);
                left -= n;
                (r, n)
            })
            .collect();
        Ok((d, out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_small_instances_against_independent_oracle() {
        for n in 1..=17 {
            for cold in 1..=17 {
                for hot in 1..=17 {
                    for deadline in 1..=18 {
                        let expect = (0..=n).find(|k| cold * (n - k) + hot * k <= deadline * n);
                        assert_eq!(invert(n, cold, hot, deadline).ok(), expect);
                    }
                }
            }
        }
        assert_eq!(invert(u64::MAX, u64::MAX, 1, 1).unwrap(), u64::MAX);
        assert!(mul_div_up(u64::MAX, u64::MAX, 1).is_err());
    }
    fn setup() -> (WeightTrace, ReuseProfile) {
        let t = WeightTrace {
            shard_bytes: vec![40961],
            page_bytes: 4096,
            group_bytes: 8192,
            keep_bytes: 0,
            fenced_reads: true,
            immutable_mapping: true,
            complete_reads: true,
            reads: vec![vec![[0, 0, 8192]], vec![[0, 8192, 32769]], vec![[0, 0, 1]]],
        };
        let p = ReuseProfile {
            layout_sha256: HGraph::staging_layout_digest(&t).unwrap(),
            deadline_ns: 70,
            cold_read_ns: 100,
            hot_probe_ns: 2,
            hot_probe_bytes: 4096,
            nonread_ns: 9,
            release_ns: 1,
            ram_bytes: 100000,
            non_model_bytes: 1000,
        };
        (t, p)
    }
    #[test]
    fn derivation_last_use_and_horizon() {
        let (t, p) = setup();
        let (d, a) = HGraph::infer_weight_retention(&t, &p, true).unwrap();
        assert_eq!(d.keep_bytes, 5 * 4096);
        assert_eq!(
            (d.predicted_next_ns, d.one_page_less_ns),
            (Some(70), Some(78))
        );
        let mut explicit = t.clone();
        explicit.keep_bytes = d.keep_bytes;
        assert_eq!(a, HGraph::weight_staging_windows(explicit).unwrap());
        let (d, b) = HGraph::infer_weight_retention(&t, &p, false).unwrap();
        assert_eq!((d.keep_bytes, d.predicted_next_ns), (0, None));
        assert_eq!(b.iter().map(|x| x.1).sum::<u64>(), 40960);
        assert!(b.iter().any(|(r, _)| r.offset == 0 && r.after == 2));
    }
    #[test]
    fn reject_unsafe_or_unattainable_profiles() {
        for i in 0..9 {
            let (mut t, mut p) = setup();
            match i {
                0 => p.cold_read_ns = 0,
                1 => p.hot_probe_bytes = 0,
                2 => p.nonread_ns = u64::MAX,
                3 => p.deadline_ns = 15,
                4 => p.ram_bytes = 60,
                5 => t.keep_bytes = 4096,
                6 => t.fenced_reads = false,
                7 => t.reads.pop().map(|_| ()).unwrap(),
                _ => t.immutable_mapping = false,
            }
            assert!(HGraph::infer_weight_retention(&t, &p, true).is_err());
        }
    }
}
