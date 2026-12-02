//! One helper per ledger rule, and the instruction recipes built from them.
//!
//! Every NativeIR integer of width w is one MIR `u64` holding the w-bit
//! pattern zero-extended. Compare results stay `bool` until `b2u`; signed
//! division, remainder and arithmetic shift right use `i64` temporaries.

use std::collections::BTreeMap;

use super::super::ast::BinaryOp as MirOp;
use super::super::mir::{Instruction as MirInstruction, Terminator, ValueId};
use super::super::native_ir::{
    BinaryOp, CastOp, Instruction, IntPredicate, IntegerMinMaxKind, NativeModule, Operand,
    Operation, ValueId as NativeValueId,
};
use super::builder::FunctionBuilder;
use super::ledger;
use super::symbols::Helper;

fn low_mask(width: u16) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn sign_bit(width: u16) -> u64 {
    1u64 << (width - 1)
}

/// [width.mask] `v & (2^w - 1)`; the value itself at w = 64.
pub(super) fn width_mask(b: &mut FunctionBuilder<'_>, value: ValueId, width: u16) -> ValueId {
    if width >= 64 {
        return value;
    }
    b.rule(ledger::WIDTH_MASK);
    let mask = b.konst(low_mask(width));
    let result = b.binary(MirOp::BitAnd, value, mask);
    b.guard("width_mask", b.last_position(), Some(value));
    result
}

/// [entry.mask] A parameter keeps only its w bits.
pub(super) fn entry_mask(b: &mut FunctionBuilder<'_>, value: ValueId, width: u16) -> ValueId {
    if width >= 64 {
        return value;
    }
    b.rule(ledger::ENTRY_MASK);
    let mask = b.konst(low_mask(width));
    let result = b.binary(MirOp::BitAnd, value, mask);
    b.guard("entry_mask", b.last_position(), Some(value));
    result
}

/// [sign.view] The 64-bit two's-complement pattern of the w-bit value,
/// `(v ^ h) - h` with `h = 2^(w-1)`; the value itself at w = 64.
pub(super) fn sign_view(b: &mut FunctionBuilder<'_>, value: ValueId, width: u16) -> ValueId {
    if width >= 64 {
        return value;
    }
    b.rule(ledger::SIGN_VIEW);
    let half = b.konst(sign_bit(width));
    let flipped = b.binary(MirOp::BitXor, value, half);
    b.guard("sign_view", b.last_position(), Some(value));
    b.binary(MirOp::Sub, flipped, half)
}

/// [signed.order] `v ^ 2^(w-1)`: signed order at width w becomes unsigned.
pub(super) fn signed_order(b: &mut FunctionBuilder<'_>, value: ValueId, width: u16) -> ValueId {
    b.rule(ledger::SIGNED_ORDER);
    let half = b.konst(sign_bit(width));
    b.binary(MirOp::BitXor, value, half)
}

/// [shift.count_mask] A count below w is kept; w or more is ANDed with w-1.
pub(super) fn shift_count_mask(b: &mut FunctionBuilder<'_>, count: ValueId, width: u16) -> ValueId {
    b.rule(ledger::SHIFT_COUNT_MASK);
    let low = b.konst(u64::from(width) - 1);
    if width.is_power_of_two() {
        let result = b.binary(MirOp::BitAnd, count, low);
        b.guard("count_mask", b.last_position(), Some(count));
        return result;
    }
    let limit = b.konst(u64::from(width));
    let below = b.binary(MirOp::Less, count, limit);
    b.guard("count_mask", b.last_position(), Some(count));
    let masked = b.binary(MirOp::BitAnd, count, low);
    select_diamond(b, below, count, masked)
}

/// [div.zero_trap] End the block with `Branch(divisor == 0, TRAP, C)` and
/// continue in C. The protected Div or Rem is the next Div or Rem in C.
pub(super) fn div_zero_trap(b: &mut FunctionBuilder<'_>, divisor: ValueId) {
    b.rule(ledger::DIV_ZERO_TRAP);
    let zero = b.konst(0);
    let is_zero = b.binary(MirOp::Eq, divisor, zero);
    let position = b.last_position();
    let trap = match b.trap_block {
        Some(trap) => trap,
        None => {
            let trap = b.new_block();
            b.blocks[trap].terminator = Terminator::Unreachable;
            b.trap_block = Some(trap);
            trap
        }
    };
    let continuation = b.new_block();
    b.terminate(Terminator::Branch {
        condition: is_zero,
        then_block: trap,
        else_block: continuation,
    });
    b.cur = continuation;
    b.guard("zero_divisor", position, Some(divisor));
}

/// [div.signed_min_neg1] At w = 64: `divisor + 2 * ((a == MIN) & (d == -1))`,
/// so only MIN / -1 divides by +1 (quotient MIN, remainder 0).
pub(super) fn div_signed_min_neg1(
    b: &mut FunctionBuilder<'_>,
    dividend: ValueId,
    divisor: ValueId,
) -> ValueId {
    b.rule(ledger::DIV_SIGNED_MIN_NEG1);
    let minimum = b.konst(1u64 << 63);
    let all_ones = b.konst(u64::MAX);
    let is_min = b.binary(MirOp::Eq, dividend, minimum);
    let is_min = b.b2u(is_min);
    let is_neg1 = b.binary(MirOp::Eq, divisor, all_ones);
    let is_neg1 = b.b2u(is_neg1);
    let overflow = b.binary(MirOp::BitAnd, is_min, is_neg1);
    let twice = b.binary(MirOp::Add, overflow, overflow);
    let corrected = b.binary(MirOp::Add, divisor, twice);
    b.guard("signed_overflow", b.last_position(), Some(divisor));
    corrected
}

/// [i1.mask] Truncation to i1 keeps bit 0; it is never a cast to bool.
pub(super) fn i1_mask(b: &mut FunctionBuilder<'_>, value: ValueId) -> ValueId {
    b.rule(ledger::I1_MASK);
    let one = b.konst(1);
    let result = b.binary(MirOp::BitAnd, value, one);
    b.guard("i1_mask", b.last_position(), Some(value));
    result
}

/// [control.select_diamond] `condition ? on_true : on_false` as
/// `P: Branch c -> T, J; T: Jump J; J: Phi [(T, on_true), (P, on_false)]`.
pub(super) fn select_diamond(
    b: &mut FunctionBuilder<'_>,
    condition: ValueId,
    on_true: ValueId,
    on_false: ValueId,
) -> ValueId {
    if on_true == on_false {
        return on_true;
    }
    b.rule(ledger::SELECT_DIAMOND);
    let predecessor = b.cur;
    let taken = b.new_block();
    let join = b.new_block();
    b.terminate(Terminator::Branch {
        condition,
        then_block: taken,
        else_block: join,
    });
    b.cur = taken;
    b.terminate(Terminator::Jump(join));
    b.cur = join;
    let dst = b.new_value(b.prims.u64_);
    b.push(MirInstruction::Phi {
        dst,
        incoming: vec![(taken, on_true), (predecessor, on_false)],
    });
    dst
}

/// [abi.return_extension] Sign-extend a returned w-bit value to 64 bits when
/// the result carries `signext`; a zero-extended carrier is returned as is.
pub(super) fn return_extension(
    b: &mut FunctionBuilder<'_>,
    value: ValueId,
    width: u16,
    signext: bool,
) -> ValueId {
    b.rule(ledger::RETURN_EXTENSION);
    if !signext || width >= 64 {
        return value;
    }
    let half = b.konst(sign_bit(width));
    let flipped = b.binary(MirOp::BitXor, value, half);
    b.guard("return_extension", b.last_position(), Some(value));
    b.binary(MirOp::Sub, flipped, half)
}

fn compare(
    b: &mut FunctionBuilder<'_>,
    predicate: IntPredicate,
    lhs: ValueId,
    rhs: ValueId,
    width: u16,
) -> ValueId {
    let (op, signed) = match predicate {
        IntPredicate::Eq => (MirOp::Eq, false),
        IntPredicate::Ne => (MirOp::NotEq, false),
        IntPredicate::Ugt => (MirOp::Greater, false),
        IntPredicate::Uge => (MirOp::GreaterEq, false),
        IntPredicate::Ult => (MirOp::Less, false),
        IntPredicate::Ule => (MirOp::LessEq, false),
        IntPredicate::Sgt => (MirOp::Greater, true),
        IntPredicate::Sge => (MirOp::GreaterEq, true),
        IntPredicate::Slt => (MirOp::Less, true),
        IntPredicate::Sle => (MirOp::LessEq, true),
    };
    if signed {
        let lhs = signed_order(b, lhs, width);
        let rhs = signed_order(b, rhs, width);
        b.binary(op, lhs, rhs)
    } else {
        b.binary(op, lhs, rhs)
    }
}

/// The construct name and width a site records for an instruction.
pub(super) fn construct(
    module: &NativeModule,
    instruction: &Instruction,
    widths: &BTreeMap<NativeValueId, u16>,
) -> (&'static str, Option<u16>) {
    let width = instruction
        .result
        .and_then(|result| match module.types[result.ty] {
            super::super::native_ir::Type::Int { bits } => Some(bits),
            _ => None,
        });
    let operand_width = |operand: &Operand| match operand {
        Operand::Value { id } => widths.get(id).copied(),
        Operand::Int { ty, .. } | Operand::Undef { ty } | Operand::Poison { ty } => {
            match module.types[*ty] {
                super::super::native_ir::Type::Int { bits } => Some(bits),
                _ => None,
            }
        }
        _ => None,
    };
    let name = match &instruction.operation {
        Operation::Binary { kind, .. } => match kind {
            BinaryOp::Add => "binary.add",
            BinaryOp::Sub => "binary.sub",
            BinaryOp::Mul => "binary.mul",
            BinaryOp::UDiv => "binary.u_div",
            BinaryOp::SDiv => "binary.s_div",
            BinaryOp::URem => "binary.u_rem",
            BinaryOp::SRem => "binary.s_rem",
            BinaryOp::Shl => "binary.shl",
            BinaryOp::LShr => "binary.l_shr",
            BinaryOp::AShr => "binary.a_shr",
            BinaryOp::And => "binary.and",
            BinaryOp::Or => "binary.or",
            BinaryOp::Xor => "binary.xor",
        },
        Operation::ICmp { lhs, .. } => return ("i_cmp", operand_width(lhs)),
        Operation::Cast { kind, .. } => match kind {
            CastOp::Trunc => "cast.trunc",
            CastOp::ZExt => "cast.z_ext",
            CastOp::SExt => "cast.s_ext",
            _ => "cast.bitcast",
        },
        Operation::Select { .. } => "select",
        Operation::Freeze { .. } => "freeze",
        Operation::IntegerMinMax { .. } => "integer_min_max",
        Operation::IntegerPopulationCount { .. } => "integer_population_count",
        Operation::IntegerCountLeadingZeros { .. } => "integer_count_leading_zeros",
        Operation::IntegerAbs { .. } => "integer_abs",
        Operation::Call { .. } => "call",
        Operation::Trap {} => "trap",
        Operation::Assume { .. } => "assume",
        Operation::NoAliasScopeDecl { .. } => "no_alias_scope_decl",
        _ => "refused",
    };
    (name, width)
}

/// Lower one admitted non-phi instruction at the builder's current block.
pub(super) fn lower_instruction(b: &mut FunctionBuilder<'_>, instruction: &Instruction) {
    let width = instruction.result.map(|result| b.int_width(result.ty));
    let home = match &instruction.operation {
        Operation::Binary { kind, lhs, rhs, .. } => {
            let w = width.expect("binary results are integers");
            let a = b.operand(lhs);
            let c = b.operand(rhs);
            Some(binary(b, *kind, a, c, w))
        }
        Operation::ICmp {
            predicate,
            lhs,
            rhs,
        } => {
            let w = b.operand_width(lhs);
            let a = b.operand(lhs);
            let c = b.operand(rhs);
            let condition = compare(b, *predicate, a, c, w);
            Some(b.b2u(condition))
        }
        Operation::Cast { kind, value } => {
            let to = width.expect("cast results are integers");
            let from = b.operand_width(value);
            let a = b.operand(value);
            Some(match kind {
                CastOp::Trunc if to == 1 => i1_mask(b, a),
                CastOp::Trunc => width_mask(b, a, to),
                CastOp::SExt => {
                    let wide = sign_view(b, a, from);
                    width_mask(b, wide, to)
                }
                // A zero-extended carrier is its own zero extension, and an
                // integer bitcast copies bits: no instruction.
                CastOp::ZExt | CastOp::Bitcast => a,
                _ => unreachable!("only integer casts are admitted"),
            })
        }
        Operation::Freeze { value } => Some(b.operand(value)),
        Operation::Select {
            condition,
            on_true,
            on_false,
        } => {
            let carrier = b.operand(condition);
            let t = b.operand(on_true);
            let f = b.operand(on_false);
            let condition = b.u2b(carrier);
            Some(select_diamond(b, condition, t, f))
        }
        Operation::IntegerMinMax { kind, lhs, rhs } => {
            let w = width.expect("min/max results are integers");
            b.rule(ledger::INTRINSIC_MINMAX);
            let l = b.operand(lhs);
            let r = b.operand(rhs);
            let predicate = match kind {
                IntegerMinMaxKind::Smin => IntPredicate::Slt,
                IntegerMinMaxKind::Smax => IntPredicate::Sgt,
                IntegerMinMaxKind::Umin => IntPredicate::Ult,
                IntegerMinMaxKind::Umax => IntPredicate::Ugt,
            };
            let condition = compare(b, predicate, l, r, w);
            Some(select_diamond(b, condition, l, r))
        }
        Operation::IntegerAbs { value, .. } => {
            let w = width.expect("abs results are integers");
            b.rule(ledger::INTRINSIC_ABS);
            let a = b.operand(value);
            let half = b.konst(sign_bit(w));
            let negative = b.binary(MirOp::GreaterEq, a, half);
            let negated = b.negate(a);
            let negated = width_mask(b, negated, w);
            Some(select_diamond(b, negative, negated, a))
        }
        Operation::IntegerPopulationCount { value } => {
            b.rule(ledger::INTRINSIC_CTPOP);
            let a = b.operand(value);
            let helper = b.plan.helper(Helper::Ctpop);
            b.call(helper, vec![a], true)
        }
        Operation::IntegerCountLeadingZeros { value, .. } => {
            let w = width.expect("ctlz results are integers");
            b.rule(ledger::INTRINSIC_CTLZ);
            let a = b.operand(value);
            let helper = b.plan.helper(if w == 32 {
                Helper::Ctlz32
            } else {
                Helper::Ctlz64
            });
            b.call(helper, vec![a], true)
        }
        Operation::Call { callee, args, .. } => {
            let Operand::Symbol { name, .. } = callee else {
                unreachable!("admitted calls are direct");
            };
            let function = b.plan.by_name[name.as_str()];
            let args = args.iter().map(|arg| b.operand(arg)).collect();
            b.call(function, args, width.is_some())
                .map(|value| width_mask(b, value, width.unwrap()))
        }
        Operation::Trap {} => {
            // [trap.explicit_unreachable] The rest of the NativeIR block
            // lowers into a block with no predecessor.
            b.rule(ledger::EXPLICIT_TRAP);
            b.terminate(Terminator::Unreachable);
            b.cur = b.new_block();
            None
        }
        Operation::Assume { .. } | Operation::NoAliasScopeDecl { .. } => {
            b.rule(ledger::ERASE_NO_CODE);
            None
        }
        _ => unreachable!("the audit admits no other operation"),
    };
    if let (Some(result), Some(home)) = (instruction.result, home) {
        b.vmap.insert(result.id, home);
    }
}

fn binary(b: &mut FunctionBuilder<'_>, kind: BinaryOp, a: ValueId, c: ValueId, w: u16) -> ValueId {
    match kind {
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul => {
            let op = match kind {
                BinaryOp::Add => MirOp::Add,
                BinaryOp::Sub => MirOp::Sub,
                _ => MirOp::Mul,
            };
            let result = b.binary(op, a, c);
            width_mask(b, result, w)
        }
        BinaryOp::And => b.binary(MirOp::BitAnd, a, c),
        BinaryOp::Or => b.binary(MirOp::BitOr, a, c),
        BinaryOp::Xor => b.binary(MirOp::BitXor, a, c),
        BinaryOp::UDiv | BinaryOp::URem => {
            div_zero_trap(b, c);
            let op = if kind == BinaryOp::UDiv {
                MirOp::Div
            } else {
                MirOp::Rem
            };
            b.binary(op, a, c)
        }
        BinaryOp::SDiv | BinaryOp::SRem => {
            div_zero_trap(b, c);
            let op = if kind == BinaryOp::SDiv {
                MirOp::Div
            } else {
                MirOp::Rem
            };
            let i64_ = b.prims.i64_;
            let u64_ = b.prims.u64_;
            if w < 64 {
                let sa = sign_view(b, a, w);
                let sa = b.cast(sa, i64_);
                let sc = sign_view(b, c, w);
                let sc = b.cast(sc, i64_);
                let q = b.binary(op, sa, sc);
                let q = b.cast(q, u64_);
                width_mask(b, q, w)
            } else {
                let corrected = div_signed_min_neg1(b, a, c);
                let sa = b.cast(a, i64_);
                let sc = b.cast(corrected, i64_);
                let q = b.binary(op, sa, sc);
                b.cast(q, u64_)
            }
        }
        BinaryOp::Shl | BinaryOp::LShr | BinaryOp::AShr => {
            let count = shift_count_mask(b, c, w);
            match kind {
                BinaryOp::Shl => {
                    let shifted = b.binary(MirOp::ShiftLeft, a, count);
                    width_mask(b, shifted, w)
                }
                BinaryOp::LShr => b.binary(MirOp::ShiftRight, a, count),
                _ => {
                    let i64_ = b.prims.i64_;
                    let u64_ = b.prims.u64_;
                    let wide = sign_view(b, a, w);
                    let wide = b.cast(wide, i64_);
                    let shifted = b.binary(MirOp::ShiftRight, wide, count);
                    let shifted = b.cast(shifted, u64_);
                    width_mask(b, shifted, w)
                }
            }
        }
    }
}
