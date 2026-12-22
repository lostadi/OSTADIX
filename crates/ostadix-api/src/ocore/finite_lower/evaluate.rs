//! Exhaustive evaluation of a closed, typed subset of verified O-core MIR.
//!
//! Called after mir_file::verify, which establishes SSA dominance, unique
//! definitions, predecessor-complete phis and declaration identities. No
//! source function or foreign code runs here. Unsupported code, effects,
//! budget exhaustion and any missing or trapping outcome all decline lowering.

use super::super::{
    ast::{Abi, BinaryOp, UnaryOp},
    hir::{HirProgram, Type, TypeId},
    mir::{Instruction, MirFunction, Place, PlaceBase, Terminator},
};

/// Width in bits. Use 1 for canonical booleans. No signed, pointer, floating
/// point, platform-sized, nominal or aggregate values enter this evaluator.
fn width(hir: &HirProgram, ty: TypeId) -> Option<u32> {
    match hir.types.types.get(ty)? {
        Type::Bool => Some(1),
        Type::Int {
            signed: false,
            bits: bits @ (8 | 16 | 32 | 64),
        } => Some(u32::from(*bits)),
        _ => None,
    }
}

fn normalize(x: u64, bits: u32) -> u64 {
    // Native backends normalize every scalar result. Cast-to-bool tests
    // nonzero, whereas narrowing an integer discards the high bits.
    if bits == 1 {
        u64::from(x != 0)
    } else {
        x & (u64::MAX >> (64 - bits))
    }
}

fn local(f: &MirFunction, place: &Place) -> Option<usize> {
    let PlaceBase::Local(id) = place.base else {
        return None;
    };
    (place.projections.is_empty() && *f.local_types.get(id)? == place.ty).then_some(id)
}

/// Type-check the whole supported subset, including untaken paths. The
/// ordinary MIR structural verifier alone does not check every operand type.
fn eligible(hir: &HirProgram, f: &MirFunction) -> Option<usize> {
    let decl = hir.functions.get(f.source)?;
    let [arg] = decl.params.as_slice() else {
        return None;
    };
    let byte = hir.types.primitive("u8")?;
    if decl.attrs.interrupt
        || decl.attrs.naked
        || decl.attrs.link_section.is_some()
        || decl.abi == Abi::Interrupt
        || decl.unsafe_
        || *f.local_types.get(*arg)? != byte
        || !decl
            .locals
            .get(*arg)
            .is_some_and(|l| l.parameter && l.ty == byte)
        || (decl.result != byte && decl.result != hir.types.primitive("u64")?)
        || f.blocks.len() > 256
        || f.local_types.len() > 256
        || f.values.len() > 2048
    {
        return None;
    }
    for &t in f.local_types.iter().chain(&f.values) {
        width(hir, t)?;
    }
    let ty = |v: usize| f.values.get(v).copied();
    let boolean = hir.types.primitive("bool")?;
    let mut budget = 4096_usize;
    for block in &f.blocks {
        budget = budget.checked_sub(block.instructions.len())?;
        for i in &block.instructions {
            use BinaryOp::*;
            use Instruction::*;
            let ok = match i {
                Const { dst, value } => normalize(*value, width(hir, ty(*dst)?)?) == *value,
                Load {
                    dst,
                    place,
                    volatile: false,
                } => {
                    local(f, place)?;
                    ty(*dst)? == place.ty
                }
                Store {
                    value,
                    place,
                    volatile: false,
                } => {
                    local(f, place)?;
                    ty(*value)? == place.ty
                }
                Cast {
                    dst,
                    value,
                    from,
                    to,
                } => ty(*value)? == *from && ty(*dst)? == *to,
                Unary { dst, operand, op } => {
                    let t = ty(*operand)?;
                    ty(*dst)? == t
                        && match op {
                            UnaryOp::Not => t == boolean,
                            UnaryOp::Neg | UnaryOp::BitNot => t != boolean,
                            _ => false,
                        }
                }
                Binary { dst, op, lhs, rhs } => {
                    let (a, b, out) = (ty(*lhs)?, ty(*rhs)?, ty(*dst)?);
                    match op {
                        Eq | NotEq | Less | LessEq | Greater | GreaterEq => {
                            a == b && out == boolean
                        }
                        Add | Sub | Mul | Div | Rem | BitAnd | BitOr | BitXor => {
                            a != boolean && a == b && out == a
                        }
                        ShiftLeft | ShiftRight => a != boolean && b != boolean && out == a,
                        _ => false,
                    }
                }
                Phi { dst, incoming } => {
                    budget = budget.checked_sub(incoming.len())?;
                    let t = ty(*dst)?;
                    incoming.iter().all(|(_, v)| ty(*v) == Some(t))
                }
                // No volatile accesses, memory aliases, calls, intrinsics or asm.
                _ => false,
            };
            if !ok {
                return None;
            }
        }
        match block.terminator {
            Terminator::Branch { condition, .. } if ty(condition)? == boolean => {}
            Terminator::Return(Some(v)) if ty(v)? == decl.result => {}
            Terminator::Jump(_) | Terminator::Unreachable => {}
            _ => return None,
        }
    }
    Some(*arg)
}

fn binary(op: BinaryOp, a: u64, b: u64, bits: u32) -> Option<u64> {
    use BinaryOp::*;
    // Machine arithmetic wraps at 64 bits before the destination is
    // normalized. Do not rely on target-specific out-of-range shift behavior.
    Some(match op {
        Add => a.wrapping_add(b),
        Sub => a.wrapping_sub(b),
        Mul => a.wrapping_mul(b),
        Div => a.checked_div(b)?,
        Rem => a.checked_rem(b)?,
        BitAnd => a & b,
        BitOr => a | b,
        BitXor => a ^ b,
        ShiftLeft if b < u64::from(bits) => a << b,
        ShiftRight if b < u64::from(bits) => a >> b,
        Eq => u64::from(a == b),
        NotEq => u64::from(a != b),
        Less => u64::from(a < b),
        LessEq => u64::from(a <= b),
        Greater => u64::from(a > b),
        GreaterEq => u64::from(a >= b),
        _ => return None,
    })
}

fn run(hir: &HirProgram, f: &MirFunction, arg: usize, x: u8) -> Option<u8> {
    let mut locals = vec![None; f.local_types.len()];
    *locals.get_mut(arg)? = Some(u64::from(x));
    let mut values: Vec<Option<u64>> = vec![None; f.values.len()];
    let mut visited = vec![false; f.blocks.len()];
    let mut pc = f.entry;
    let mut previous = None;
    loop {
        if std::mem::replace(visited.get_mut(pc)?, true) {
            return None;
        }
        let block = f.blocks.get(pc)?;
        for instruction in &block.instructions {
            use Instruction::*;
            let get = |v: usize| values.get(v).copied().flatten();
            let (dst, raw) = match instruction {
                Const { dst, value } => (*dst, *value),
                Load { dst, place, .. } => (*dst, (*locals.get(local(f, place)?)?)?),
                Store { place, value, .. } => {
                    *locals.get_mut(local(f, place)?)? = Some(get(*value)?);
                    continue;
                }
                Cast { dst, value, .. } => (*dst, get(*value)?),
                Unary { dst, operand, op } => {
                    let a = get(*operand)?;
                    let value = match op {
                        UnaryOp::Not => a ^ 1,
                        UnaryOp::Neg => a.wrapping_neg(),
                        UnaryOp::BitNot => !a,
                        _ => return None,
                    };
                    (*dst, value)
                }
                Binary { dst, op, lhs, rhs } => {
                    let bits = width(hir, *f.values.get(*lhs)?)?;
                    (*dst, binary(*op, get(*lhs)?, get(*rhs)?, bits)?)
                }
                Phi { dst, incoming } => {
                    // No repeated blocks. Verified incoming SSA values
                    // dominate the predecessor, so simultaneous phis never
                    // read a destination first defined on this visit.
                    let pred = previous?;
                    let (_, src) = incoming.iter().find(|(p, _)| *p == pred)?;
                    (*dst, get(*src)?)
                }
                _ => return None,
            };
            let value = normalize(raw, width(hir, *f.values.get(dst)?)?);
            if values.get_mut(dst)?.replace(value).is_some() {
                return None;
            }
        }
        previous = Some(pc);
        pc = match block.terminator {
            Terminator::Jump(next) => next,
            Terminator::Branch {
                condition,
                then_block,
                else_block,
            } => match (*values.get(condition)?)? {
                0 => else_block,
                1 => then_block,
                _ => return None,
            },
            Terminator::Return(Some(v)) => return u8::try_from((*values.get(v)?)?).ok(),
            _ => return None,
        };
    }
}

/// The return value includes the complete input domain or nothing. For u64
/// returns the checked conversion proves that zero-extending a byte suffices.
pub(super) fn table(hir: &HirProgram, f: &MirFunction) -> Option<[u8; 256]> {
    let arg = eligible(hir, f)?;
    let mut answers = [0u8; 256];
    for x in 0..=u8::MAX {
        answers[usize::from(x)] = run(hir, f, arg, x)?;
    }
    Some(answers)
}
