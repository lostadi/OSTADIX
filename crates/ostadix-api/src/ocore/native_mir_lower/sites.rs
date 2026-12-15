//! The static division-guard check.
//!
//! It reads only MIR, so it applies to the programs read back from the
//! published document. For every `Div` or `Rem` X in block C it requires:
//!
//! (a) C has exactly one predecessor G, which ends `Branch(e, TRAP, C)` with
//!     `e = Eq(g, z)`, `z` an entry-block `Const 0`, and TRAP an empty block
//!     ending `Unreachable`;
//! (b) X is the first `Div` or `Rem` in C;
//! (c) the divisor of X derives from g by exactly one of three shapes:
//!     unsigned, `g`; signed below 64 bits, `Cast u64->i64(Sub(BitXor(g, K),
//!     K))` with K = 2^(w-1) and the dividend `Cast u64->i64(Sub(BitXor(a,
//!     K'), K'))` with K' of the same value; signed at 64 bits, `Cast
//!     u64->i64(Add(g, Add(ov, ov)))` with `ov = BitAnd(Cast bool->u64(Eq(a,
//!     K 2^63)), Cast bool->u64(Eq(g, K 2^64-1)))` and the dividend `Cast
//!     u64->i64(a)`.
//!
//! Each shape maps a nonzero g to a nonzero divisor, so no Div or Rem that
//! passes can see 0, and the signed 64-bit shape cannot divide MIN by -1.
//! Below 64 bits both operands are sign views of one width w < 64, so the
//! i64 division cannot overflow provided a and g hold w-bit values; that
//! range invariant comes from the width masks and is not re-proved here.

use std::collections::BTreeMap;

use super::super::ast::BinaryOp;
use super::super::hir::{HirProgram, Type};
use super::super::mir::{BlockId, Instruction, MirFunction, MirProgram, Terminator, ValueId};

/// The number of guarded divisions, or the first division that fails.
pub fn check_division_guards(hir: &HirProgram, mir: &MirProgram) -> Result<usize, String> {
    let mut matched = 0;
    for function in &mir.functions {
        let name = hir
            .functions
            .get(function.source)
            .map_or("<unknown>", |source| source.qualified_name.as_str());
        matched += check_function(hir, function).map_err(|error| format!("fn {name}: {error}"))?;
    }
    Ok(matched)
}

struct Facts<'a> {
    hir: &'a HirProgram,
    function: &'a MirFunction,
    definitions: BTreeMap<ValueId, &'a Instruction>,
    entry_constants: BTreeMap<ValueId, u64>,
}

impl Facts<'_> {
    fn constant(&self, value: ValueId, expected: u64) -> bool {
        self.entry_constants.get(&value) == Some(&expected)
    }

    fn binary(&self, value: ValueId, op: BinaryOp) -> Option<(ValueId, ValueId)> {
        match self.definitions.get(&value) {
            Some(Instruction::Binary {
                op: found,
                lhs,
                rhs,
                ..
            }) if *found == op => Some((*lhs, *rhs)),
            _ => None,
        }
    }

    fn is(&self, ty: usize, expected: &Type) -> bool {
        self.hir.types.types.get(ty) == Some(expected)
    }

    /// `Cast from -> to(v)`, returning v.
    fn cast(&self, value: ValueId, from: &Type, to: &Type) -> Option<ValueId> {
        match self.definitions.get(&value) {
            Some(Instruction::Cast {
                value: source,
                from: found_from,
                to: found_to,
                ..
            }) if self.is(*found_from, from) && self.is(*found_to, to) => Some(*source),
            _ => None,
        }
    }
}

const U64: Type = Type::Int {
    signed: false,
    bits: 64,
};
const I64: Type = Type::Int {
    signed: true,
    bits: 64,
};

fn check_function(hir: &HirProgram, function: &MirFunction) -> Result<usize, String> {
    let mut definitions = BTreeMap::new();
    let mut entry_constants = BTreeMap::new();
    for (block_id, block) in function.blocks.iter().enumerate() {
        for instruction in &block.instructions {
            let dst = match instruction {
                Instruction::Const { dst, value } => {
                    if block_id == function.entry {
                        entry_constants.insert(*dst, *value);
                    }
                    Some(*dst)
                }
                Instruction::Binary { dst, .. }
                | Instruction::Cast { dst, .. }
                | Instruction::Unary { dst, .. }
                | Instruction::Load { dst, .. }
                | Instruction::Phi { dst, .. } => Some(*dst),
                Instruction::Call { dst, .. } => *dst,
                _ => None,
            };
            if let Some(dst) = dst {
                definitions.insert(dst, instruction);
            }
        }
    }
    let facts = Facts {
        hir,
        function,
        definitions,
        entry_constants,
    };
    let mut predecessors: Vec<Vec<BlockId>> = vec![Vec::new(); function.blocks.len()];
    for (block_id, block) in function.blocks.iter().enumerate() {
        let mut targets = match &block.terminator {
            Terminator::Jump(target) => vec![*target],
            Terminator::Branch {
                then_block,
                else_block,
                ..
            } => vec![*then_block, *else_block],
            _ => Vec::new(),
        };
        targets.dedup();
        for target in targets {
            if let Some(list) = predecessors.get_mut(target) {
                list.push(block_id);
            }
        }
    }
    let mut matched = 0;
    for (block_id, block) in function.blocks.iter().enumerate() {
        let mut first = true;
        for (index, instruction) in block.instructions.iter().enumerate() {
            let Instruction::Binary {
                op: BinaryOp::Div | BinaryOp::Rem,
                lhs,
                rhs,
                ..
            } = instruction
            else {
                continue;
            };
            let at = format!("bb{block_id}#{index}");
            if !first {
                return Err(format!("{at}: not the first Div or Rem in its block"));
            }
            first = false;
            let guarded = guard_of(&facts, &predecessors, block_id)
                .map_err(|error| format!("{at}: {error}"))?;
            if !divisor_derives(&facts, *lhs, *rhs, guarded) {
                return Err(format!(
                    "{at}: the divisor does not derive from the guarded value by an allowed shape"
                ));
            }
            matched += 1;
        }
    }
    Ok(matched)
}

/// The guarded value g of block `block`, from its single predecessor's
/// `Branch(Eq(g, 0), TRAP, block)`.
fn guard_of(
    facts: &Facts<'_>,
    predecessors: &[Vec<BlockId>],
    block: BlockId,
) -> Result<ValueId, String> {
    let [guard] = predecessors[block].as_slice() else {
        return Err(format!(
            "the block has {} predecessors; a guarded block has exactly one",
            predecessors[block].len()
        ));
    };
    let Terminator::Branch {
        condition,
        then_block,
        else_block,
    } = &facts.function.blocks[*guard].terminator
    else {
        return Err("the predecessor does not end with a branch".into());
    };
    if *else_block != block || *then_block == block {
        return Err("the predecessor branch does not continue here on its false edge".into());
    }
    let trap = &facts.function.blocks[*then_block];
    if !trap.instructions.is_empty() || !matches!(trap.terminator, Terminator::Unreachable) {
        return Err("the guard's true edge is not an empty Unreachable block".into());
    }
    match facts.binary(*condition, BinaryOp::Eq) {
        Some((guarded, zero)) if facts.constant(zero, 0) => Ok(guarded),
        _ => Err("the guard condition is not Eq(g, entry Const 0)".into()),
    }
}

/// The source v and the constant K of `Sub(BitXor(v, K), K)`, K one entry
/// constant read twice.
fn sign_view_of(facts: &Facts<'_>, value: ValueId) -> Option<(ValueId, u64)> {
    let (flipped, half) = facts.binary(value, BinaryOp::Sub)?;
    let (source, half_again) = facts.binary(flipped, BinaryOp::BitXor)?;
    if half != half_again {
        return None;
    }
    facts
        .entry_constants
        .get(&half)
        .map(|constant| (source, *constant))
}

fn divisor_derives(
    facts: &Facts<'_>,
    dividend: ValueId,
    divisor: ValueId,
    guarded: ValueId,
) -> bool {
    let types = &facts.function.values;
    // Unsigned: the guarded u64 value itself.
    if divisor == guarded {
        return facts.is(types[divisor], &U64);
    }
    let Some(inner) = facts.cast(divisor, &U64, &I64) else {
        return false;
    };
    // Signed below 64 bits: the sign views (g ^ K) - K of the divisor and
    // (a ^ K) - K of the dividend, with one K = 2^(w-1).
    if facts.binary(inner, BinaryOp::Sub).is_some() {
        let Some((source, half)) = sign_view_of(facts, inner) else {
            return false;
        };
        let Some(dividend_view) = facts.cast(dividend, &U64, &I64) else {
            return false;
        };
        return source == guarded
            && half.is_power_of_two()
            && half < 1 << 63
            && sign_view_of(facts, dividend_view).is_some_and(|(_, same)| same == half);
    }
    // Signed at 64 bits: g + 2 * ((a == MIN) & (g == -1)).
    let Some((source, twice)) = facts.binary(inner, BinaryOp::Add) else {
        return false;
    };
    let Some((overflow, overflow_again)) = facts.binary(twice, BinaryOp::Add) else {
        return false;
    };
    let Some((is_min, is_neg1)) = facts.binary(overflow, BinaryOp::BitAnd) else {
        return false;
    };
    let Some(min_test) = facts.cast(is_min, &Type::Bool, &U64) else {
        return false;
    };
    let Some(neg1_test) = facts.cast(is_neg1, &Type::Bool, &U64) else {
        return false;
    };
    let Some((tested_dividend, minimum)) = facts.binary(min_test, BinaryOp::Eq) else {
        return false;
    };
    let Some((tested_divisor, all_ones)) = facts.binary(neg1_test, BinaryOp::Eq) else {
        return false;
    };
    source == guarded
        && overflow == overflow_again
        && tested_divisor == guarded
        && facts.constant(minimum, 1 << 63)
        && facts.constant(all_ones, u64::MAX)
        && facts.cast(dividend, &U64, &I64) == Some(tested_dividend)
}
