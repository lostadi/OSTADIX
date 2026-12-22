//! Finite integer HGraphs for compiler and standalone use. An
//! execution graph or an opaque hosted function cannot be cast to this type.
//! The graph owns input ports, topology and observable roots. The private
//! instruction map gives each structural edge a checked scalar meaning.
//! The additive observation is the only algebra needed by the factorizer.
use super::{EdgeId, HEdge, HGraph, HNode, NodeId, OpKind, Port, PortRole};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type Res<T> = Result<T, String>;
const MAX_BITS: u32 = 16;
const MAX_CELLS: usize = 3_000_000;
const WORK: u128 = 200_000_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    inputs: usize,
    nodes: Vec<Instruction>,
    outputs: Vec<usize>,
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Instruction {
    Affine {
        args: Vec<usize>,
        weights: Vec<i64>,
        bias: i64,
    },
    Max {
        args: [usize; 2],
    },
    Mul {
        args: [usize; 2],
    },
}
enum Scalar {
    Bit(usize),
    Affine(Vec<i64>, i64),
    Max,
    Mul,
}
#[derive(Clone, Copy)]
struct Bounds(i64, i64);
fn i(x: i128) -> Res<i64> {
    i64::try_from(x).map_err(|_| "i64 range unproved".into())
}
fn mul(a: i64, b: i64) -> Res<i64> {
    i(i128::from(a) * i128::from(b))
}
fn add(a: i64, b: i64) -> Res<i64> {
    i(i128::from(a) + i128::from(b))
}
impl Bounds {
    fn plus(self, b: Self) -> Res<Self> {
        Ok(Self(add(self.0, b.0)?, add(self.1, b.1)?))
    }
    fn times(self, b: Self) -> Res<Self> {
        let t = [
            mul(self.0, b.0)?,
            mul(self.0, b.1)?,
            mul(self.1, b.0)?,
            mul(self.1, b.1)?,
        ];
        Ok(Self(*t.iter().min().unwrap(), *t.iter().max().unwrap()))
    }
}
// A new primitive only needs total integer semantics and a conservative
// range transfer. Neither function below knows anything about lookup tables.
impl Scalar {
    fn range(&self, p: &[Port], r: &[Bounds]) -> Res<Bounds> {
        let arg = |k: usize| r[p[k].node.0 as usize];
        match self {
            Self::Bit(_) => Ok(Bounds(0, 1)),
            Self::Affine(w, b) => w.iter().enumerate().try_fold(Bounds(*b, *b), |s, (j, &v)| {
                s.plus(arg(j).times(Bounds(v, v))?)
            }),
            Self::Max => Ok(Bounds(arg(0).0.max(arg(1).0), arg(0).1.max(arg(1).1))),
            Self::Mul => arg(0).times(arg(1)),
        }
    }
    // Every product and source-order prefix was bounded by range() at import.
    fn eval(&self, p: &[Port], v: &[i64], x: u64) -> i64 {
        let arg = |k: usize| v[p[k].node.0 as usize];
        match self {
            Self::Bit(k) => ((x >> k) & 1) as i64,
            Self::Affine(w, b) => w.iter().enumerate().fold(*b, |s, (k, c)| s + c * arg(k)),
            Self::Max => arg(0).max(arg(1)),
            Self::Mul => arg(0) * arg(1),
        }
    }
}
/// A private-by-construction HGraph whose only input values are bits.
/// All operations are deterministic, total and effect-free. No external
/// annotations of purity or independence are accepted.
pub struct FiniteRegion {
    graph: HGraph,
    edges: Vec<EdgeId>,
    ops: Vec<Scalar>,
    support: Vec<u64>,
    source_sha256: String,
    inputs: usize,
}
#[derive(Serialize, Clone, Debug)]
pub struct Block {
    pub mask: u64,
    pub base: usize,
    pub end: bool,
}
#[derive(Serialize, Clone, Debug)]
pub struct Plan {
    pub name: String,
    pub bits: u32,
    pub blocks: Vec<Block>,
    pub table: Vec<u32>,
    pub bounds: Vec<u64>,
}
#[derive(Serialize, Debug)]
pub struct Portfolio {
    pub source_sha256: String,
    pub inputs: usize,
    pub nodes: usize,
    pub components: Vec<u64>,
    pub assignments: usize,
    pub bias: Vec<i64>,
    pub max_shifted_sum: u64,
    pub plans: Vec<Plan>,
}
struct Part {
    mask: u64,
    data: Vec<u32>,
    maxima: Vec<u64>,
}
type Term = (usize, usize, i64);
fn scatter(mut j: usize, mut mask: u64) -> u64 {
    let mut x = 0;
    while mask != 0 {
        if j & 1 != 0 {
            x |= mask & mask.wrapping_neg();
        }
        mask &= mask - 1;
        j >>= 1;
    }
    x
}
fn gather(x: u64, mut mask: u64) -> usize {
    let (mut j, mut k) = (0, 1);
    while mask != 0 {
        if x & (mask & mask.wrapping_neg()) != 0 {
            j |= k;
        }
        mask &= mask - 1;
        k *= 2;
    }
    j
}
impl FiniteRegion {
    fn ports(&self, n: usize) -> &[Port] {
        let ports = &self.graph.edge(self.edges[n]).unwrap().ports;
        &ports[..ports.len() - 1]
    }
    pub fn graph(&self) -> &HGraph {
        &self.graph
    }
    pub fn from_json(source: &[u8]) -> Res<Self> {
        if source.len() > 32 * 1024 * 1024 {
            return Err("source budget".into());
        }
        let src: Source = serde_json::from_slice(source).map_err(|e| e.to_string())?;
        Self::build(src, source)
    }
    fn build(src: Source, source: &[u8]) -> Res<Self> {
        if !(1..=64).contains(&src.inputs)
            || !(1..=64).contains(&src.outputs.len())
            || src.nodes.len() > 100_000
        {
            return Err("finite region size".into());
        }
        let mut s = Self {
            graph: HGraph::default(),
            edges: vec![],
            ops: vec![],
            support: vec![],
            source_sha256: hex::encode(Sha256::digest(source)),
            inputs: src.inputs,
        };
        let mut ranges = Vec::new();
        let mut links = 0;
        let inputs = (0..src.inputs).map(|j| (Scalar::Bit(j), vec![]));
        let nodes = src.nodes.into_iter().map(|op| match op {
            Instruction::Affine {
                args,
                weights,
                bias,
            } => (Scalar::Affine(weights, bias), args),
            Instruction::Max { args } => (Scalar::Max, args.to_vec()),
            Instruction::Mul { args } => (Scalar::Mul, args.to_vec()),
        });
        for (op, args) in inputs.chain(nodes) {
            links += args.len();
            if links > 1_000_000 || args.iter().any(|&n| n >= s.ops.len()) {
                return Err("bad input reference or edge budget".into());
            }
            if let Scalar::Affine(w, _) = &op {
                if args.len() != w.len() {
                    return Err("arity".into());
                }
            }
            let id = s.graph.add_node(HNode::fresh());
            let mut p: Vec<_> = args
                .into_iter()
                .map(|n| Port {
                    node: NodeId(n as u64),
                    role: PortRole::Input,
                })
                .collect();
            p.push(Port {
                node: id,
                role: PortRole::Output,
            });
            // Keep typed refinements off the executable graph and the type solver.
            s.edges.push(
                s.graph
                    .add_edge(HEdge::constraint(OpKind::StructuralBarrier, p)),
            );
            let ports = s.ports(s.ops.len());
            let range = op.range(ports, &ranges)?;
            let mask = match &op {
                Scalar::Bit(k) => 1u64 << k,
                _ => ports.iter().enumerate().fold(0, |m, (k, p)| {
                    if matches!(&op,Scalar::Affine(w,_) if w[k]==0) {
                        m
                    } else {
                        m | s.support[p.node.0 as usize]
                    }
                }),
            };
            ranges.push(range);
            s.support.push(mask);
            s.ops.push(op);
        }
        for r in src.outputs {
            if r >= s.ops.len() {
                return Err("bad output".into());
            }
            s.graph.push_root(NodeId(r as u64));
        }
        Ok(s)
    }
    /// Unoptimized source interpreter for independent runtime controls.
    pub fn eval(&self, x: u64) -> Vec<i64> {
        let mut v = Vec::with_capacity(self.ops.len());
        for (k, op) in self.ops.iter().enumerate() {
            v.push(op.eval(self.ports(k), &v, x));
        }
        self.graph
            .root_nodes()
            .iter()
            .map(|n| v[n.0 as usize])
            .collect()
    }
    fn factors(&self) -> Res<(Vec<Part>, Vec<i64>)> {
        let width = self.graph.root_nodes().len();
        let mut bias = vec![0i64; width];
        let mut terms: Vec<Term> = vec![];
        // Treat outputs as linear observations of arbitrary nonlinear nodes.
        // Nonlinear roots are unit-weight observations of themselves.
        for (c, id) in self.graph.root_nodes().iter().enumerate() {
            let j = id.0 as usize;
            if let Scalar::Affine(w, b) = &self.ops[j] {
                bias[c] = *b;
                for (p, &a) in self.ports(j).iter().zip(w) {
                    if a != 0 {
                        terms.push((c, p.node.0 as usize, a));
                    }
                }
            } else {
                terms.push((c, j, 1));
            }
            if terms.len() > 1_000_000 {
                return Err("term budget".into());
            }
        }
        // Connected components of the bit-support hypergraph. Zero-weight
        // operands are safe to ignore only after validating the whole DAG.
        let mut masks = Vec::<u64>::new();
        for &(_, n, _) in &terms {
            let mut m = self.support[n];
            if m == 0 {
                continue;
            }
            masks.retain(|&old| {
                if old & m == 0 {
                    true
                } else {
                    m |= old;
                    false
                }
            });
            if m.count_ones() > MAX_BITS {
                return Err("joint support exceeds exhaustive limit".into());
            }
            masks.push(m);
        }
        masks.sort_by_key(|m| m.trailing_zeros());
        if masks.is_empty() {
            return Err("constant observation".into());
        }
        let cells: usize = masks
            .iter()
            .map(|m| (1usize << m.count_ones()) * width)
            .sum();
        if cells > MAX_CELLS {
            return Err("table budget".into());
        }
        let mut vals = vec![0i64; self.ops.len()];
        for (n, op) in self.ops.iter().enumerate() {
            vals[n] = op.eval(self.ports(n), &vals, 0);
        }
        for &(c, n, w) in &terms {
            if self.support[n] == 0 {
                bias[c] = add(bias[c], mul(w, vals[n])?)?;
            }
        }
        let mut budget = WORK;
        let mut parts = vec![];
        for mask in masks {
            let sub: Vec<_> = terms
                .iter()
                .copied()
                .filter(|&(_, n, _)| self.support[n] & mask != 0)
                .collect();
            let mut live = vec![false; self.ops.len()];
            for &(_, n, _) in &sub {
                live[n] = true;
            }
            let mut cost = sub.len();
            for j in (0..live.len()).rev() {
                if !live[j] {
                    continue;
                }
                cost += 1 + self.ports(j).len();
                for (k, p) in self.ports(j).iter().enumerate() {
                    if !matches!(&self.ops[j],Scalar::Affine(w,_) if w[k]==0) {
                        live[p.node.0 as usize] = true;
                    }
                }
            }
            let steps: Vec<_> = (0..live.len())
                .filter(|&i| live[i])
                .map(|n| (n, self.ports(n)))
                .collect();
            let count = 1usize << mask.count_ones();
            budget = budget
                .checked_sub(cost as u128 * count as u128)
                .ok_or("enumeration work budget")?;
            let mut raw = vec![0i64; count * width];
            let mut lo = vec![i64::MAX; width];
            for (j, out) in raw.chunks_exact_mut(width).enumerate() {
                let x = scatter(j, mask);
                for &(n, ports) in &steps {
                    vals[n] = self.ops[n].eval(ports, &vals, x);
                }
                for &(c, n, w) in &sub {
                    out[c] = add(out[c], mul(w, vals[n])?)?;
                }
                for k in 0..width {
                    lo[k] = lo[k].min(out[k]);
                }
            }
            for k in 0..width {
                bias[k] = add(bias[k], lo[k])?;
            }
            let mut maxima = vec![0u64; width];
            let mut data = Vec::with_capacity(raw.len());
            for (j, v) in raw.into_iter().enumerate() {
                let k = j % width;
                let shifted = u32::try_from(v as i128 - lo[k] as i128)
                    .map_err(|_| "offset range exceeds u32")?;
                maxima[k] = maxima[k].max(u64::from(shifted));
                data.push(shifted);
            }
            parts.push(Part { mask, data, maxima });
        }
        Ok((parts, bias))
    }
    /// Build only representations with a checked lane width, flush schedule
    /// and exact reconstruction. The CPU tuner receives this set, never an
    /// unchecked candidate. A refusal means keep the original computation.
    pub fn discover(&self) -> Res<Portfolio> {
        let (parts, bias) = self.factors()?;
        let width = bias.len();
        let mut total = vec![0u64; width];
        for p in &parts {
            for (v, &d) in total.iter_mut().zip(&p.maxima) {
                *v += d;
            }
        }
        for (&b, &d) in bias.iter().zip(&total) {
            add(b, i64::try_from(d).map_err(|_| "wide sum")?)?;
        }
        let mut plans = vec![];
        for arity in [1usize, 2] {
            if arity > parts.len() {
                continue;
            }
            let groups: Vec<_> = parts.chunks(arity).collect();
            if groups.iter().any(|g| mask_of(g).count_ones() > MAX_BITS) {
                continue;
            }
            let size: usize = groups
                .iter()
                .map(|g| (1usize << mask_of(g).count_ones()) * width)
                .sum();
            if size > MAX_CELLS {
                continue;
            }
            let peaks: Vec<Vec<u64>> = groups
                .iter()
                .map(|g| {
                    (0..width)
                        .map(|k| g.iter().map(|p| p.maxima[k]).sum())
                        .collect()
                })
                .collect();
            for bits in [16, 32] {
                let mut ends = vec![false; groups.len()];
                if !split(&peaks, &mut ends, (1u64 << bits) - 1) {
                    continue;
                }
                let mut table = Vec::with_capacity(size);
                let mut blocks = vec![];
                for (group, end) in groups.iter().zip(ends) {
                    let mask = mask_of(group);
                    blocks.push(Block {
                        mask,
                        base: table.len(),
                        end,
                    });
                    for j in 0..(1usize << mask.count_ones()) {
                        let key = scatter(j, mask);
                        let base = table.len();
                        table.resize(base + width, 0u32);
                        for p in *group {
                            let off = gather(key, p.mask) * width;
                            for k in 0..width {
                                table[base + k] = table[base + k]
                                    .checked_add(p.data[off + k])
                                    .ok_or("packing overflow")?;
                            }
                        }
                    }
                }
                let mut plan = Plan {
                    name: format!("merge{arity}_u{bits}"),
                    bits,
                    blocks,
                    table,
                    bounds: vec![],
                };
                plan.bounds = verify(&plan, &parts, &bias)?;
                plans.push(plan);
            }
        }
        if plans.is_empty() {
            return Err("no admissible plan".into());
        }
        Ok(Portfolio {
            source_sha256: self.source_sha256.clone(),
            inputs: self.inputs,
            nodes: self.graph.node_count(),
            components: parts.iter().map(|p| p.mask).collect(),
            assignments: parts.iter().map(|p| p.data.len() / width).sum(),
            max_shifted_sum: *total.iter().max().unwrap(),
            bias,
            plans,
        })
    }
}
fn mask_of(g: &[Part]) -> u64 {
    g.iter().fold(0, |m, p| m | p.mask)
}
// All shifted terms are nonnegative. Every prefix is bounded by its group.
// Balanced splitting is one legal scheduling heuristic, not an optimality claim.
fn split(peaks: &[Vec<u64>], ends: &mut [bool], limit: u64) -> bool {
    if (0..peaks[0].len()).all(|k| peaks.iter().map(|x| x[k]).sum::<u64>() <= limit) {
        ends[peaks.len() - 1] = true;
        return true;
    }
    if peaks.len() == 1 {
        return false;
    }
    let m = peaks.len() / 2;
    split(&peaks[..m], &mut ends[..m], limit) && split(&peaks[m..], &mut ends[m..], limit)
}
// Replay by extracting block-local bit positions, without using the emitter's
// scatter/gather functions or its split decisions. Check every packed entry,
// coverage, every narrow prefix and the biased wide accumulator.
fn verify(plan: &Plan, parts: &[Part], bias: &[i64]) -> Res<Vec<u64>> {
    if !matches!(plan.bits, 16 | 32) {
        return Err("lane width".into());
    }
    let lim = (1u64 << plan.bits) - 1;
    let width = bias.len();
    let mut prefix = vec![0u64; width];
    let mut wide = bias.to_vec();
    let mut seen = 0;
    let mut base = 0;
    let mut result = vec![];
    for b in &plan.blocks {
        if b.mask == 0 || seen & b.mask != 0 || b.mask.count_ones() > MAX_BITS || base != b.base {
            return Err("invalid block".into());
        }
        seen |= b.mask;
        let mut local = vec![];
        let mut covered = 0;
        for part in parts.iter().filter(|p| p.mask & b.mask != 0) {
            if part.mask & !b.mask != 0 || covered & part.mask != 0 {
                return Err("partial or repeated component".into());
            }
            covered |= part.mask;
            let positions: Vec<_> = (0..64)
                .filter(|k| part.mask & (1u64 << k) != 0)
                .map(|k| (b.mask & ((1u64 << k) - 1)).count_ones())
                .collect();
            local.push((part, positions));
        }
        if covered != b.mask {
            return Err("extraneous bits".into());
        }
        let mut peak = vec![0u64; width];
        let mut expected = vec![0u64; width];
        for j in 0..(1usize << b.mask.count_ones()) {
            expected.fill(0);
            for (part, pos) in &local {
                let key = pos
                    .iter()
                    .rev()
                    .fold(0usize, |v, &k| 2 * v + ((j >> k) & 1));
                for (k, s) in expected.iter_mut().enumerate() {
                    *s += u64::from(part.data[key * width + k]);
                }
            }
            for k in 0..width {
                if plan.table.get(base).map(|&x| u64::from(x)) != Some(expected[k]) {
                    return Err("value mismatch".into());
                }
                base += 1;
                peak[k] = peak[k].max(expected[k]);
            }
        }
        for k in 0..width {
            prefix[k] += peak[k];
            if prefix[k] > lim {
                return Err("unsafe accumulator".into());
            }
            if b.end {
                wide[k] = add(wide[k], prefix[k] as i64)?;
            }
        }
        if b.end {
            result.push(*prefix.iter().max().unwrap());
            prefix.fill(0);
        }
    }
    if seen != mask_of(parts)
        || base != plan.table.len()
        || !plan.blocks.last().is_some_and(|b| b.end)
    {
        return Err("incomplete plan".into());
    }
    Ok(result)
}

/// Reconstruct an integer polynomial on a Boolean cube from a complete
/// byte-function trace. Integer finite differences produce one coefficient
/// per subset. This operation uses no opcode names or source patterns.
/// Recheck the selected layout against the trace independently before use.
pub fn plan_byte(truth: &[u8; 256]) -> Option<[u8; 256]> {
    let mut coeff = truth.map(i64::from);
    for bit in 0..8 {
        for mask in 0..256 {
            if mask & (1 << bit) != 0 {
                coeff[mask] -= coeff[mask ^ (1 << bit)];
            }
        }
    }
    let mut nodes = Vec::new();
    let mut monomial = [0; 256];
    let mut args = Vec::new();
    let mut weights = Vec::new();
    for mask in 1usize..256 {
        let bit = mask.trailing_zeros() as usize;
        let rest = mask & (mask - 1);
        monomial[mask] = if rest == 0 {
            bit
        } else {
            let id = 8 + nodes.len();
            nodes.push(Instruction::Mul {
                args: [bit, monomial[rest]],
            });
            id
        };
        if coeff[mask] != 0 {
            args.push(monomial[mask]);
            weights.push(coeff[mask]);
        }
    }
    let root = 8 + nodes.len();
    nodes.push(Instruction::Affine {
        args,
        weights,
        bias: coeff[0],
    });
    let source = Source {
        inputs: 8,
        nodes,
        outputs: vec![root],
    };
    let program = FiniteRegion::build(source, truth).ok()?;
    let portfolio = program.discover().ok()?;
    // Prefer the smallest proven representation. The O-core ABI currently
    // consumes a single dense byte-indexed object, so repack its components.
    let chosen = portfolio
        .plans
        .iter()
        .min_by_key(|p| p.table.len() * p.bits as usize)?;
    let mut packed = [0u8; 256];
    for (x, out) in packed.iter_mut().enumerate() {
        let mut value = portfolio.bias[0];
        for b in &chosen.blocks {
            value = value.checked_add(i64::from(
                *chosen.table.get(b.base + gather(x as u64, b.mask))?,
            ))?;
        }
        *out = u8::try_from(value).ok()?;
    }
    (packed == *truth).then_some(packed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn byte_plans_reconstruct_complete_domains() {
        for truth in [
            std::array::from_fn(|i| (i as u8).rotate_left(3)),
            std::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5)),
            std::array::from_fn(|i| if i == 255 { 0 } else { 255 }),
        ] {
            assert_eq!(plan_byte(&truth), Some(truth));
        }
    }
    #[test]
    fn nonadjacent_bits_and_tamper() {
        let region = FiniteRegion::from_json(
            br#"{"inputs":4,"nodes":[{"op":"mul","args":[0,3]},
            {"op":"affine","args":[4,1],"weights":[-4,6],"bias":7}],"outputs":[5]}"#,
        )
        .unwrap();
        let mut port = region.discover().unwrap();
        assert_eq!(port.components, vec![9, 2]);
        assert_eq!(region.eval(9), vec![3]);
        let (parts, bias) = region.factors().unwrap();
        let p = &mut port.plans[0];
        p.table[0] += 1;
        assert!(verify(p, &parts, &bias).is_err());
        p.table[0] -= 1;
        p.blocks[1].mask = 9;
        assert!(verify(p, &parts, &bias).is_err());
    }
    #[test]
    fn flush_mandatory() {
        let r=FiniteRegion::from_json(br#"{"inputs":2,"nodes":[{"op":"affine","args":[0,1],"weights":[65535,1],"bias":-1}],"outputs":[2]}"#).unwrap();
        let port = r.discover().unwrap();
        let mut p = port.plans[0].clone();
        assert_eq!(p.bounds, vec![65535, 1]);
        assert!(!port.plans.iter().any(|v| v.name == "merge2_u16"));
        p.blocks[0].end = false;
        let (parts, bias) = r.factors().unwrap();
        assert!(verify(&p, &parts, &bias).is_err());
    }
    #[test]
    fn opaque_or_overflow_refused() {
        for source in [
            r#"{"inputs":1,"nodes":[{"op":"call","args":[0]}],"outputs":[1]}"#,
            r#"{"inputs":1,"nodes":[{"op":"affine","args":[0],"weights":[1],"bias":9223372036854775807}],"outputs":[1]}"#,
        ] {
            assert!(FiniteRegion::from_json(source.as_bytes()).is_err());
        }
    }
}
