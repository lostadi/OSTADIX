//! Derive advisory page-release ranges from a synchronous, ordered reader graph.
//! This is a transient refinement of one inference evaluation. It gives no
//! authority to free tensors, retire addresses, or change execution order.
use super::{HEdge, HGraph, HNode, NodeId, OpKind, Port, PortRole};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Offsets, sizes and the grouping threshold are bytes. Each input row
/// corresponds to one operation, in submitted execution order. Each triple
/// denotes (shard index, file offset, size). Empty rows preserve operation IDs.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct WeightTrace {
    pub shard_bytes: Vec<u64>,
    pub page_bytes: u64,
    pub group_bytes: u64,
    /// Leave the latest-used pages eligible for reuse, without pinning them.
    pub keep_bytes: u64,
    /// The backend waits for CPU/GPU readers to finish at each cut.
    pub fenced_reads: bool,
    pub immutable_mapping: bool,
    pub complete_reads: bool,
    pub reads: Vec<Vec<[u64; 3]>>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct WeightRelease {
    /// Execute only after this zero-based operation completes.
    pub after: usize,
    pub shard: usize,
    pub offset: u64,
    pub bytes: u64,
}

impl HGraph {
    /// Import a backend region, then solve the last reader for each interval
    /// from the graph's incidence relation. Rebuild at each evaluation.
    /// Aliases within a shard are resolved by page, even across tensor views.
    /// Distinct shards must be distinct files, checked by the adapter.
    pub fn optimize_weight_residency(trace: &WeightTrace) -> Result<Vec<WeightRelease>> {
        let p = trace.page_bytes;
        ensure!(
            trace.fenced_reads && trace.immutable_mapping && trace.complete_reads,
            "only complete, ordered, immutable fenced traces are supported"
        );
        ensure!(
            (4096..=65536).contains(&p) && p.is_power_of_two(),
            "unsupported page"
        );
        ensure!(
            trace.group_bytes >= p
                && trace.group_bytes.is_multiple_of(p)
                && trace.keep_bytes.is_multiple_of(p),
            "unaligned policy"
        );
        ensure!(
            (1..=256).contains(&trace.shard_bytes.len())
                && trace
                    .shard_bytes
                    .iter()
                    .all(|&n| n > 0 && n <= i64::MAX as u64),
            "invalid shards"
        );
        ensure!(
            (1..=131072).contains(&trace.reads.len()),
            "invalid graph length"
        );
        let mut g = HGraph::default();
        let mut spans = BTreeMap::<[u64; 3], NodeId>::new();
        let mut order = BTreeMap::new();
        let mut prior = g.add_node(HNode::fresh());
        let mut count = 0;
        for (i, uses) in trace.reads.iter().enumerate() {
            ensure!(uses.len() <= 128, "too many sources");
            count += uses.len();
            ensure!(count <= 262144, "trace too large");
            let mut ports = vec![Port {
                node: prior,
                role: PortRole::Input,
            }];
            for &[s, off, n] in uses {
                let size = *trace
                    .shard_bytes
                    .get(usize::try_from(s)?)
                    .context("unknown shard")?;
                ensure!(
                    n > 0 && off < size && n <= size - off,
                    "read outside mapped file"
                );
                let node = *spans
                    .entry([s, off, n])
                    .or_insert_with(|| g.add_node(HNode::fresh()));
                ports.push(Port {
                    node,
                    role: PortRole::Input,
                });
            }
            prior = g.add_node(HNode::fresh());
            ports.push(Port {
                node: prior,
                role: PortRole::Output,
            });
            let edge = g.add_edge(HEdge::constraint(OpKind::StructuralBarrier, ports));
            order.insert(edge, i);
        }
        // Endpoints partition the file into disjoint page intervals. Use the
        // maximum consumer index among all overlapping views, not tensor order.
        let mut events = Vec::with_capacity(2 * spans.len());
        for ([s, off, n], node) in spans {
            let last = g
                .node(node)
                .context("missing weight")?
                .incident
                .iter()
                .map(|e| order[e])
                .max()
                .context("missing reader")?;
            let s = usize::try_from(s)?;
            let start = off / p;
            let end = (off + n).div_ceil(p).min(trace.shard_bytes[s] / p);
            if start < end {
                events.push((s, start, true, last, node));
                events.push((s, end, false, last, node));
            }
        }
        events.sort_unstable();
        let mut active = BTreeSet::<(usize, NodeId)>::new();
        let mut previous = (0, 0);
        let mut intervals = Vec::new();
        let mut total = 0u64;
        for (s, x, enter, last, id) in events {
            if let Some(&(reader, _)) = active.last() {
                ensure!(previous.0 == s, "unclosed shard");
                if x > previous.1 {
                    let n = (x - previous.1) * p;
                    intervals.push((reader, s, previous.1 * p, n));
                    total = total.checked_add(n).context("total size overflow")?;
                }
            }
            if enter {
                active.insert((last, id));
            } else {
                active.remove(&(last, id));
            }
            previous = (s, x);
        }
        ensure!(active.is_empty(), "unclosed span");
        intervals.sort_unstable();
        let mut remaining = total.saturating_sub(trace.keep_bytes);
        let mut pending = Vec::new();
        let mut size = 0;
        let mut out = Vec::<WeightRelease>::new();
        for (after, s, off, n) in intervals {
            if remaining == 0 {
                break;
            }
            let n = n.min(remaining);
            remaining -= n;
            size += n;
            pending.push((s, off, n));
            if size < trace.group_bytes && remaining > 0 {
                continue;
            }
            pending.sort_unstable();
            for (shard, offset, bytes) in pending.drain(..) {
                if let Some(r) = out.last_mut() {
                    if r.after == after && r.shard == shard && r.offset + r.bytes == offset {
                        r.bytes += bytes;
                        continue;
                    }
                }
                out.push(WeightRelease {
                    after,
                    shard,
                    offset,
                    bytes,
                });
            }
            size = 0;
        }
        Ok(out)
    }
}

/// Matched staging schedule. Every row is a synchronization boundary for
/// the corresponding span. The second tuple member is the prefix of the
/// span eligible for invalidation. A zero retains the whole span. Partition
/// by fence, shard and offset so allocation and execution are independent
/// of the chosen retention policy. The retained suffix is never pinned.
impl HGraph {
    pub fn weight_staging_windows(mut trace: WeightTrace) -> Result<Vec<(WeightRelease, u64)>> {
        let keep = trace.keep_bytes;
        ensure!(
            trace.page_bytes != 0 && keep.is_multiple_of(trace.page_bytes),
            "unaligned retention"
        );
        trace.keep_bytes = 0;
        let ranges = Self::optimize_weight_residency(&trace)?;
        // The optimizer checked the sum while constructing the intervals.
        let mut available = ranges
            .iter()
            .map(|r| r.bytes)
            .sum::<u64>()
            .saturating_sub(keep);
        Ok(ranges
            .into_iter()
            .map(|row| {
                let n = available.min(row.bytes);
                available -= n;
                (row, n)
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn example() -> WeightTrace {
        WeightTrace {
            shard_bytes: vec![1 << 37, 65537],
            page_bytes: 16384,
            group_bytes: 16384,
            keep_bytes: 0,
            fenced_reads: true,
            immutable_mapping: true,
            complete_reads: true,
            reads: vec![
                vec![[0, 1 << 35, 32768], [1, 0, 1]],
                vec![[0, (1 << 35) + 2, 3]],
                vec![[1, 0, 1], [1, 65536, 1]],
            ],
        }
    }
    #[test]
    fn aliases_shards_and_partial_eof() {
        let mut t = example();
        let p = HGraph::optimize_weight_residency(&t).unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!((p[0].offset, p[0].after), ((1 << 35) + 16384, 0));
        assert_eq!((p[1].offset, p[1].after), (1 << 35, 1));
        assert_eq!((p[2].shard, p[2].offset, p[2].after), (1, 0, 2));
        t.keep_bytes = 16384;
        t.group_bytes = 1 << 29;
        assert_eq!(
            HGraph::optimize_weight_residency(&t).unwrap(),
            vec![WeightRelease {
                shard: 0,
                offset: 1 << 35,
                after: 1,
                bytes: 32768
            }]
        );
        t.keep_bytes = 1 << 37;
        assert!(HGraph::optimize_weight_residency(&t).unwrap().is_empty());
    }
    #[test]
    fn staging_boundaries_do_not_move() {
        let mut t = example();
        let all = HGraph::optimize_weight_residency(&t).unwrap();
        for keep in 0..5 {
            t.keep_bytes = keep * t.page_bytes;
            let plan = HGraph::weight_staging_windows(t.clone()).unwrap();
            assert_eq!(
                plan.iter().map(|r| r.1).sum::<u64>(),
                (3 * t.page_bytes).saturating_sub(t.keep_bytes)
            );
            assert!(plan
                .iter()
                .all(|(r, n)| *n <= r.bytes && n % t.page_bytes == 0));
            assert_eq!(plan.into_iter().map(|r| r.0).collect::<Vec<_>>(), all);
        }
    }
    #[test]
    fn refusals() {
        for i in 0..9 {
            let mut t = example();
            match i {
                0 => t.fenced_reads = false,
                1 => t.immutable_mapping = false,
                2 => t.complete_reads = false,
                3 => t.page_bytes = 0,
                4 => t.group_bytes = 1,
                5 => t.keep_bytes = 1,
                6 => t.reads[0][0] = [1, 65536, u64::MAX],
                7 => t.reads[0][0] = [0, 1, 0],
                _ => t.reads[0][0] = [2, 0, 1],
            }
            assert!(HGraph::optimize_weight_residency(&t).is_err());
        }
    }
    #[test]
    fn agrees_with_page_oracle() {
        let mut seed = 33u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed >> 32
        };
        for _ in 0..256 {
            let mut t = example();
            let p = 4096 << (next() % 5);
            t.page_bytes = p;
            t.shard_bytes = vec![64 * p + 33, 64 * p + 33];
            t.group_bytes = p * (1 + next() % 35);
            t.keep_bytes = p * (next() % 50);
            let mut oracle = BTreeMap::new();
            t.reads.clear();
            for op in 0..40 {
                let mut row = vec![];
                for _ in 0..next() % 6 {
                    let s = next() % 2;
                    let off = next() % (64 * p);
                    let n = (1 + next() % (6 * p)).min(64 * p + 33 - off);
                    for page in off / p..(off + n).div_ceil(p).min(64) {
                        oracle.insert((s as usize, page), op);
                    }
                    row.push([s, off, n]);
                }
                t.reads.push(row);
            }
            let expected = (oracle.len() as u64).min(t.keep_bytes / p);
            for r in HGraph::optimize_weight_residency(&t).unwrap() {
                assert!(
                    r.offset % p == 0 && r.bytes % p == 0 && r.bytes > 0 && r.after < t.reads.len()
                );
                for page in r.offset / p..(r.offset + r.bytes) / p {
                    assert!(oracle.remove(&(r.shard, page)).unwrap() <= r.after);
                }
            }
            assert_eq!(oracle.len() as u64, expected);
        }
    }
}

pub mod retention;
