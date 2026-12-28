//! A bounded interpreter for the integer subset of freshly lowered OCOREC
//! MIR. Never executes emitted instructions and never accepts raw MIR input.
use super::Result;
use ostadix_api::ocore::{
    ast::{BinaryOp as Op, UnaryOp},
    hir::{HirProgram, Type},
    mir::{Instruction as I, MirProgram, Place, PlaceBase, Terminator as T},
    mir_file,
};

const STEPS: usize = 250_000;
const DEPTH: usize = 32;
const SUBSET: &str = "Run MIR accepts only local scalar integer and bool operations, control flow and calls to defined functions.";

fn local(p: &Place) -> Result<usize> {
    match p.base {
        PlaceBase::Local(id) if p.projections.is_empty() => Ok(id),
        _ => Err(SUBSET.into()),
    }
}

fn signed(t: &Type) -> bool {
    matches!(t, Type::Int { signed: true, .. } | Type::Isize)
}

// Keep the sign/zero extension and 64-bit shift counts used by OCOREC's
// AArch64 listing, with the value normalized at every destination.
fn normalize(x: u64, t: &Type) -> u64 {
    match t {
        Type::Bool => u64::from(x != 0),
        Type::Int { bits, signed } if *bits < 64 => {
            let n = 64 - *bits;
            if *signed {
                (((x << n) as i64) >> n) as u64
            } else {
                (x << n) >> n
            }
        }
        _ => x,
    }
}
fn binary(op: Op, a: u64, b: u64, s: bool) -> Result<u64> {
    let (x, y) = (a as i64, b as i64);
    let order = if s { x.cmp(&y) } else { a.cmp(&b) };
    Ok(match op {
        Op::Add => a.wrapping_add(b),
        Op::Sub => a.wrapping_sub(b),
        Op::Mul => a.wrapping_mul(b),
        Op::Div | Op::Rem if b == 0 => return Err("Division by zero.".into()),
        Op::Div | Op::Rem if s && x == i64::MIN && y == -1 => {
            return Err("Signed division overflow.".into())
        }
        Op::Div if s => (x / y) as u64,
        Op::Div => a / b,
        Op::Rem if s => (x % y) as u64,
        Op::Rem => a % b,
        Op::BitAnd => a & b,
        Op::BitOr => a | b,
        Op::BitXor => a ^ b,
        Op::ShiftLeft => a.wrapping_shl(b as u32),
        Op::ShiftRight if s => x.wrapping_shr(b as u32) as u64,
        Op::ShiftRight => a.wrapping_shr(b as u32),
        Op::Eq => order.is_eq() as u64,
        Op::NotEq => order.is_ne() as u64,
        Op::Less => order.is_lt() as u64,
        Op::LessEq => order.is_le() as u64,
        Op::Greater => order.is_gt() as u64,
        Op::GreaterEq => order.is_ge() as u64,
        Op::LogicalAnd | Op::LogicalOr => return Err(SUBSET.into()),
    })
}

pub(super) fn execute(h: &HirProgram, m: &MirProgram) -> Result<String> {
    mir_file::verify(h, m)?;
    if !m.statics.is_empty() || h.functions.len() != m.functions.len() {
        return Err("External declarations and statics are disabled.".into());
    }
    // Audit even cold branches and uncalled functions before interpretation.
    for (id, f) in m.functions.iter().enumerate() {
        if f.source != id || h.functions[id].unsafe_ {
            return Err(SUBSET.into());
        }
        // OCOREC represents a discarded assignment result by a void zero
        // constant. It is never a legal function result or mutable local.
        let mut discarded = vec![false; f.values.len()];
        for inst in f.blocks.iter().flat_map(|b| &b.instructions) {
            if let I::Const { dst, value: 0 } = inst {
                discarded[*dst] = true;
            }
        }
        for (n, &ty) in f
            .values
            .iter()
            .chain(&f.local_types)
            .chain([&h.functions[id].result])
            .enumerate()
        {
            if discarded.get(n) == Some(&true) && h.types.types[ty] == Type::Void {
                continue;
            }
            if !matches!(
                h.types.types[ty],
                Type::Bool
                    | Type::Int {
                        bits: 8 | 16 | 32 | 64,
                        ..
                    }
                    | Type::Isize
                    | Type::Usize
            ) {
                return Err(SUBSET.into());
            }
        }
        for op in f.blocks.iter().flat_map(|b| &b.instructions) {
            match op {
                I::Const { .. }
                | I::Cast { .. }
                | I::Phi { .. }
                | I::Binary { .. }
                | I::Unary {
                    op: UnaryOp::Neg | UnaryOp::BitNot | UnaryOp::Not,
                    ..
                } => (),
                I::Load {
                    place,
                    volatile: false,
                    ..
                }
                | I::Store {
                    place,
                    volatile: false,
                    ..
                } => {
                    local(place)?;
                }
                I::Call {
                    dst: Some(_),
                    function,
                    ..
                } if *function < m.functions.len() => (),
                _ => return Err(SUBSET.into()),
            }
        }
    }
    let id = h
        .functions
        .iter()
        .position(|f| f.qualified_name.ends_with("::main"))
        .ok_or("Define fn main() -> u64 (or another integer or bool).")?;
    if !h.functions[id].params.is_empty() {
        return Err("main must have no parameters.".into());
    }
    let mut fuel = STEPS;
    let r = call(h, m, id, &[], 0, &mut fuel)?;
    let ty = &h.types.types[h.functions[id].result];
    Ok(if matches!(ty, Type::Bool) {
        (r != 0).to_string()
    } else if signed(ty) {
        (r as i64).to_string()
    } else {
        r.to_string()
    })
}

fn spend(fuel: &mut usize, n: usize) -> Result<()> {
    *fuel = fuel
        .checked_sub(n)
        .ok_or("MIR execution stopped at the 250,000-step limit.")?;
    Ok(())
}

fn call(
    h: &HirProgram,
    m: &MirProgram,
    id: usize,
    args: &[u64],
    depth: usize,
    fuel: &mut usize,
) -> Result<u64> {
    if depth >= DEPTH {
        return Err("MIR call depth exceeded 32.".into());
    }
    let f = &m.functions[id];
    let params = &h.functions[id].params;
    if args.len() != params.len() {
        return Err(SUBSET.into());
    }
    spend(fuel, 1 + f.local_types.len() + f.values.len())?;
    let mut locals = vec![None; f.local_types.len()];
    for (&p, &arg) in params.iter().zip(args) {
        locals[p] = Some(arg);
    }
    let mut v = vec![0u64; f.values.len()];
    let ty = |i: usize| &h.types.types[f.values[i]];
    let mut at = f.entry;
    let mut prev = None;
    let mut phis = Vec::new();
    loop {
        let block = &f.blocks[at];
        spend(fuel, 1 + block.instructions.len())?;
        // Phi inputs are read in parallel from the predecessor's values.
        for inst in &block.instructions {
            if let I::Phi { dst, incoming } = inst {
                let (_, src) = incoming
                    .iter()
                    .find(|(b, _)| Some(*b) == prev)
                    .ok_or("Missing predecessor.")?;
                phis.push((*dst, v[*src]));
            }
        }
        for (dst, x) in phis.drain(..) {
            v[dst] = x;
        }
        for inst in &block.instructions {
            let (dst, x) = match inst {
                I::Phi { .. } => continue,
                I::Const { dst, value } => (*dst, *value),
                I::Load { dst, place, .. } => (
                    *dst,
                    locals[local(place)?].ok_or("Read of uninitialized local.")?,
                ),
                I::Store { place, value, .. } => {
                    locals[local(place)?] = Some(v[*value]);
                    continue;
                }
                I::Unary { dst, op, operand } => {
                    let x = v[*operand];
                    (
                        *dst,
                        match op {
                            UnaryOp::Neg => x.wrapping_neg(),
                            UnaryOp::BitNot => !x,
                            UnaryOp::Not => u64::from(x == 0),
                            _ => return Err(SUBSET.into()),
                        },
                    )
                }
                I::Binary { dst, op, lhs, rhs } => {
                    (*dst, binary(*op, v[*lhs], v[*rhs], signed(ty(*lhs)))?)
                }
                I::Cast { dst, value, .. } => (*dst, v[*value]),
                I::Call {
                    dst: Some(dst),
                    function,
                    args,
                } => {
                    let values: Vec<_> = args.iter().map(|&i| v[i]).collect();
                    (*dst, call(h, m, *function, &values, depth + 1, fuel)?)
                }
                _ => return Err(SUBSET.into()),
            };
            v[dst] = normalize(x, ty(dst));
        }
        prev = Some(at);
        at = match block.terminator {
            T::Return(Some(i)) => return Ok(v[i]),
            T::Jump(dest) => dest,
            T::Branch {
                condition,
                then_block,
                else_block,
            } => {
                if v[condition] != 0 {
                    then_block
                } else {
                    else_block
                }
            }
            _ => return Err("Execution reached a non-returning path.".into()),
        };
    }
}
