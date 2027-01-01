//! GNU/AT&T x86-64 syntax -> explicit machine-state primitives.
//!
//! No assembly text, supplied object, host execution, or invented C prototype is
//! an output of this module. This is a bounded semantic subset, not an original
//! GNU-source coverage claim. The caller owns selected source spans, block-label
//! resolution, ABI entry/exit, CFI, relocation binding, and final verification.
//! Requires the v2 Cast and InvalidateRegister primitives; v1 consumers must fail.

use super::native_machine_asm_reader as syntax;
use super::native_machine_ir::{
    Architecture, BinaryKind, CompareKind, PhysicalRegister,
    RegisterView, Scalar, WriteMode, X86Gpr,
};
use super::native_machine_lift::{BlockLifter, ExtensionKind, LiftError, LiftFlow};
use syntax::{Address, Condition, ExprAtom, Expression, Operand, X86Opcode};

const CF: u16 = 0;
const PF: u16 = 2;
const AF: u16 = 4;
const ZF: u16 = 6;
const SF: u16 = 7;
const OF: u16 = 11;

#[derive(Clone, Copy)]
enum Place { Register(RegisterView), Memory(Scalar) }

fn mask(bits: u16) -> u128 { u128::MAX >> (128 - bits) }
fn flag(bit: u16) -> RegisterView {
    RegisterView { register: PhysicalRegister::X86Flags, low_bit: bit, bits: 1 }
}
fn rsp() -> RegisterView {
    RegisterView { register: PhysicalRegister::X86Gpr { name: X86Gpr::Rsp }, low_bit: 0, bits: 64 }
}
fn reject<T>(b: &BlockLifter, why: &str) -> Result<T, LiftError> { Err(b.fail(why)) }

fn gpr(v: RegisterView, b: &BlockLifter) -> Result<(), LiftError> {
    let PhysicalRegister::X86Gpr { name } = v.register else {
        return reject(b, "x86 scalar operand is not a GPR; PC/vector/flag operands require another semantic path");
    };
    if (v.low_bit == 0 && [8, 16, 32, 64].contains(&v.bits))
        || (v.low_bit == 8 && v.bits == 8
            && matches!(name, X86Gpr::Rax | X86Gpr::Rbx | X86Gpr::Rcx | X86Gpr::Rdx)) {
        Ok(())
    } else { reject(b, "illegal x86 GPR view") }
}

fn rex_register(v: RegisterView) -> bool {
    match v.register {
        PhysicalRegister::X86Gpr { name: X86Gpr::R8 | X86Gpr::R9 | X86Gpr::R10 | X86Gpr::R11 | X86Gpr::R12 | X86Gpr::R13 | X86Gpr::R14 | X86Gpr::R15 } => true,
        PhysicalRegister::X86Gpr { name: X86Gpr::Rsp | X86Gpr::Rbp | X86Gpr::Rsi | X86Gpr::Rdi } => v.bits == 8,
        _ => false,
    }
}
fn encoding_registers(o: &Operand) -> (bool, bool) {
    match o {
        Operand::Register(v) => (v.low_bit == 8 && v.bits == 8, rex_register(*v)),
        Operand::Address(Address::X86 { base, index, .. }) => {
            let rex = base.iter().chain(index.iter()).any(|v| rex_register(*v));
            (false, rex)
        }
        Operand::Indirect(inner) => encoding_registers(inner),
        _ => (false, false),
    }
}

fn fold_integer(e: &Expression, b: &BlockLifter) -> Result<i128, LiftError> {
    let ExprAtom::Integer(mut value) = e.first else {
        return reject(b, "symbol/current-location/relocation expression requires an authenticated address binding");
    };
    for (operation, atom) in &e.rest {
        let ExprAtom::Integer(rhs) = atom else {
            return reject(b, "symbolic expression requires an authenticated address binding");
        };
        value = match operation {
            syntax::AddSub::Add => value.checked_add(*rhs),
            syntax::AddSub::Subtract => value.checked_sub(*rhs),
        }.ok_or_else(|| b.fail("integer expression overflow"))?;
    }
    Ok(value)
}

fn constant_operand(e: &Expression, bits: u16, narrow_imm64: bool, b: &mut BlockLifter) -> Result<Scalar, LiftError> {
    let n = fold_integer(e, b)?;
    if narrow_imm64 && bits == 64 && !(i32::MIN as i128..=i32::MAX as i128).contains(&n) {
        return reject(b, "64-bit arithmetic/memory immediate is not an encodable sign-extended imm32");
    }
    if n < -(1i128 << (bits - 1)) || n > mask(bits) as i128 {
        return reject(b, "immediate exceeds selected operand width");
    }
    b.constant(bits, (n as u128) & mask(bits))
}

fn effective_address(o: &Operand, b: &mut BlockLifter) -> Result<Scalar, LiftError> {
    let (displacement, base, index, scale) = match o {
        Operand::Address(Address::X86 { segment: None, displacement, base, index, scale }) => (displacement, *base, *index, *scale),
        Operand::Address(Address::X86 { segment: Some(_), .. }) => return reject(b, "FS/GS address requires selected thread/TLS base semantics"),
        Operand::Expression(displacement) => (displacement, None, None, 1),
        _ => return reject(b, "expected x86 memory address"),
    };
    if ![1, 2, 4, 8].contains(&scale) || (index.is_none() && scale != 1) {
        return reject(b, "invalid x86 address scale");
    }
    let d = fold_integer(displacement, b)?;
    // Deliberately do not guess the encoding-specific moffs/addr32 exceptions.
    if !(i32::MIN as i128..=i32::MAX as i128).contains(&d) {
        return reject(b, "address displacement requires unsupported moffs/addr32 encoding semantics");
    }
    let mut address = b.constant(64, d as u128 & mask(64))?;
    if let Some(v) = base {
        if v.register == PhysicalRegister::X86Pc {
            return reject(b, "RIP-relative address requires selected instruction-location/symbol binding");
        }
        gpr(v, b)?;
        if v.bits != 64 || v.low_bit != 0 { return reject(b, "address base is not a 64-bit GPR"); }
        let x = b.read_register(v)?;
        address = b.binary(BinaryKind::WrappingAdd, address, x)?;
    }
    if let Some(v) = index {
        gpr(v, b)?;
        if v.bits != 64 || v.low_bit != 0 || v.register == rsp().register {
            return reject(b, "address index is not an encodable 64-bit GPR");
        }
        let mut x = b.read_register(v)?;
        for _ in 0..scale.trailing_zeros() { x = b.binary(BinaryKind::WrappingAdd, x, x)?; }
        address = b.binary(BinaryKind::WrappingAdd, address, x)?;
    }
    Ok(address)
}

fn place(o: &Operand, bits: u16, b: &mut BlockLifter) -> Result<Place, LiftError> {
    match o {
        Operand::Register(v) => {
            gpr(*v, b)?;
            if v.bits != bits { return reject(b, "register width differs from opcode width"); }
            Ok(Place::Register(*v))
        }
        Operand::Address(_) | Operand::Expression(_) => Ok(Place::Memory(effective_address(o, b)?)),
        _ => reject(b, "destination is not an encodable register or memory operand"),
    }
}
fn read_place(p: Place, bits: u16, b: &mut BlockLifter) -> Result<Scalar, LiftError> {
    match p { Place::Register(v) => b.read_register(v), Place::Memory(a) => b.load(a, bits, 1) }
}
fn write_place(p: Place, value: Scalar, b: &mut BlockLifter) -> Result<(), LiftError> {
    match p {
        Place::Memory(a) => b.store(a, value, 1),
        Place::Register(v) => {
            let mode = match v.bits { 64 => WriteMode::WholeStorage, 32 => WriteMode::ZeroExtendStorage, _ => WriteMode::PreserveOtherBits };
            b.write_register(v, value, mode)
        }
    }
}
fn source(o: &Operand, bits: u16, imm32: bool, b: &mut BlockLifter) -> Result<Scalar, LiftError> {
    match o {
        Operand::Immediate(e) => constant_operand(e, bits, imm32, b),
        _ => { let p = place(o, bits, b)?; read_place(p, bits, b) }
    }
}
fn memory_operand(o: &Operand) -> bool { matches!(o, Operand::Address(_) | Operand::Expression(_)) }

fn width(selected: Option<u16>, operands: &[Operand], b: &BlockLifter) -> Result<u16, LiftError> {
    let inferred = operands.iter().filter_map(|o| if let Operand::Register(v) = o { Some(v.bits) } else { None }).next();
    let n = selected.or(inferred).ok_or_else(|| b.fail("unsuffixed memory/immediate instruction has no unique operand width"))?;
    if ![8, 16, 32, 64].contains(&n) { return reject(b, "unsupported x86 scalar width"); }
    for o in operands { if let Operand::Register(v) = o { gpr(*v, b)?; if v.bits != n { return reject(b, "mixed register widths"); } } }
    Ok(n)
}

fn bit(value: Scalar, index: u16, b: &mut BlockLifter) -> Result<Scalar, LiftError> {
    let count = b.constant(value.bits, index as u128)?;
    let rotated = b.binary(BinaryKind::RotateRightModuloWidth, value, count)?;
    b.cast(rotated, 1, ExtensionKind::Truncate)
}
fn invert(value: Scalar, b: &mut BlockLifter) -> Result<Scalar, LiftError> {
    let ones = b.constant(value.bits, mask(value.bits))?;
    b.binary(BinaryKind::Xor, value, ones)
}
fn set_flag(position: u16, value: Scalar, b: &mut BlockLifter) -> Result<(), LiftError> {
    b.write_register(flag(position), value, WriteMode::PreserveOtherBits)
}
fn szp(value: Scalar, b: &mut BlockLifter) -> Result<(), LiftError> {
    let sign = bit(value, value.bits - 1, b)?;
    let zero = b.constant(value.bits, 0)?;
    let is_zero = b.compare(CompareKind::Equal, value, zero)?;
    let mut parity = bit(value, 0, b)?;
    for i in 1..8 { let x = bit(value, i, b)?; parity = b.binary(BinaryKind::Xor, parity, x)?; }
    let even = invert(parity, b)?;
    set_flag(SF, sign, b)?; set_flag(ZF, is_zero, b)?; set_flag(PF, even, b)
}
fn arithmetic_flags(lhs: Scalar, rhs: Scalar, result: Scalar, subtract: bool, carry_in: Option<Scalar>, b: &mut BlockLifter) -> Result<(), LiftError> {
    let carry = if subtract { b.compare(CompareKind::UnsignedLess, lhs, rhs)? } else { b.compare(CompareKind::UnsignedLess, result, lhs)? };
    // ADC can also carry with result == lhs when rhs is all ones and
    // CF was set. OF and AF still use the original inputs and final result.
    let carry = if let Some(input) = carry_in {
        let equal = b.compare(CompareKind::Equal, result, lhs)?;
        let extra = b.binary(BinaryKind::And, input, equal)?;
        b.binary(BinaryKind::Or, carry, extra)?
    } else { carry };
    arithmetic_status(lhs, rhs, result, subtract, Some(carry), b)
}
// DEC shares SUB's AF/OF/SF/ZF/PF while preserving even undefined CF.
fn arithmetic_status(lhs: Scalar, rhs: Scalar, result: Scalar, subtract: bool, carry: Option<Scalar>, b: &mut BlockLifter) -> Result<(), LiftError> {
    let lr = b.binary(BinaryKind::Xor, lhs, rhs)?;
    let lo = b.binary(BinaryKind::Xor, lhs, result)?;
    let af_raw = b.binary(BinaryKind::Xor, lr, result)?;
    let auxiliary = bit(af_raw, 4, b)?;
    let signs = if subtract { lr } else { invert(lr, b)? };
    let overflow_raw = b.binary(BinaryKind::And, signs, lo)?;
    let overflow = bit(overflow_raw, lhs.bits - 1, b)?;
    if let Some(carry) = carry { set_flag(CF, carry, b)?; }
    set_flag(AF, auxiliary, b)?; set_flag(OF, overflow, b)?;
    szp(result, b)
}
fn logical_flags(result: Scalar, b: &mut BlockLifter) -> Result<(), LiftError> {
    let zero = b.constant(1, 0)?;
    set_flag(CF, zero, b)?; set_flag(OF, zero, b)?;
    // Intel explicitly leaves AF undefined: it is neither retained nor cleared.
    // The v2 verifier removes these bits from initialized state; a later read
    // cannot acquire a fabricated deterministic AF value.
    b.invalidate_register(flag(AF))?;
    szp(result, b)
}

// Static GPR shifts only. A variable count would need conditional validity for
// AF/CF/OF and the zero-count path. Memory RMW is a separate obligation.
fn shift(
    op: X86Opcode,
    selected: Option<u16>,
    operands: &[Operand],
    b: &mut BlockLifter,
) -> Result<(), LiftError> {
    use X86Opcode::*;
    let (imm, dst) = match operands {
        [Operand::Register(dst)] => (1, *dst),
        [Operand::Immediate(expr), Operand::Register(dst)] => {
            let value = u8::try_from(fold_integer(expr, b)?)
                .map_err(|_| b.fail("shift requires an unsigned imm8"))?;
            (u16::from(value), *dst)
        }
        [Operand::Register(_), _] => {
            return reject(b, "variable shift count requires conditional flag validity")
        }
        _ => return reject(b, "shift requires one GPR destination and an optional imm8"),
    };
    gpr(dst, b)?;
    if dst.register == rsp().register || selected.is_some_and(|n| n != dst.bits) {
        return reject(b, "invalid shift destination or width");
    }
    let n = dst.bits;
    let count = imm & if n == 64 { 63 } else { 31 };
    let value = b.read_register(dst)?;
    if count == 0 {
        // No flag changes, even to undefined flags. EAX and other 32-bit
        // destinations still zero the upper half of their physical register.
        return write_place(Place::Register(dst), value, b);
    }

    // Keep just the non-wrapped bits of the rotation. For saturated SAR,
    // extending the original sign bit gives the same result as repeated SAR.
    let result = if count >= n && op != ShiftArithmeticRight {
        b.constant(n, 0)?
    } else if op == ShiftLeft {
        let by = b.constant(n, u128::from(n - count))?;
        let rotated = b.binary(BinaryKind::RotateRightModuloWidth, value, by)?;
        let keep = b.constant(n, mask(n) & !mask(count))?;
        b.binary(BinaryKind::And, rotated, keep)?
    } else {
        let amount = count.min(n - 1);
        let by = b.constant(n, u128::from(amount))?;
        let rotated = b.binary(BinaryKind::RotateRightModuloWidth, value, by)?;
        let kept = b.cast(rotated, n - amount, ExtensionKind::Truncate)?;
        let extension = if op == ShiftArithmeticRight {
            ExtensionKind::SignExtend
        } else {
            ExtensionKind::ZeroExtend
        };
        b.cast(kept, n, extension)?
    };
    write_place(Place::Register(dst), result, b)?;

    // SHL and SHR leave CF undefined at and beyond the operand width.
    // SAR continues shifting out copies of the sign bit.
    if count >= n && op != ShiftArithmeticRight {
        b.invalidate_register(flag(CF))?;
    } else {
        let index = if op == ShiftLeft {
            n - count
        } else {
            (count - 1).min(n - 1)
        };
        let carry = bit(value, index, b)?;
        set_flag(CF, carry, b)?;
    }
    if count == 1 {
        let overflow = match op {
            ShiftLeft => {
                let change = b.binary(BinaryKind::Xor, value, result)?;
                bit(change, n - 1, b)?
            }
            ShiftRight => bit(value, n - 1, b)?,
            ShiftArithmeticRight => b.constant(1, 0)?,
            _ => return reject(b, "invalid shift operation"),
        };
        set_flag(OF, overflow, b)?;
    } else {
        b.invalidate_register(flag(OF))?;
    }
    b.invalidate_register(flag(AF))?;
    szp(result, b)
}

fn condition(c: Condition, b: &mut BlockLifter) -> Result<Scalar, LiftError> {
    use Condition::*;
    match c {
        Equal => b.read_register(flag(ZF)),
        NotEqual => { let x = b.read_register(flag(ZF))?; invert(x, b) }
        Below => b.read_register(flag(CF)),
        AboveEqual => { let x = b.read_register(flag(CF))?; invert(x, b) }
        BelowEqual | Above => {
            let carry = b.read_register(flag(CF))?; let zero = b.read_register(flag(ZF))?;
            let x = b.binary(BinaryKind::Or, carry, zero)?;
            if c == Above { invert(x, b) } else { Ok(x) }
        }
        Less | GreaterEqual | LessEqual | Greater => {
            let sign = b.read_register(flag(SF))?; let overflow = b.read_register(flag(OF))?;
            let mut x = b.binary(BinaryKind::Xor, sign, overflow)?;
            if matches!(c, LessEqual | Greater) { let zero = b.read_register(flag(ZF))?; x = b.binary(BinaryKind::Or, x, zero)?; }
            if matches!(c, GreaterEqual | Greater) { invert(x, b) } else { Ok(x) }
        }
        Overflow => b.read_register(flag(OF)),
        NoOverflow => { let x = b.read_register(flag(OF))?; invert(x, b) }
        Sign => b.read_register(flag(SF)),
        NoSign => { let x = b.read_register(flag(SF))?; invert(x, b) }
        Parity => b.read_register(flag(PF)),
        NoParity => { let x = b.read_register(flag(PF))?; invert(x, b) }
    }
}

fn direct_target(operands: &[Operand], b: &BlockLifter) -> Result<Expression, LiftError> {
    match operands {
        [Operand::Expression(e)] => Ok(e.clone()),
        _ => reject(b, "indirect branch requires selected target-set/ABI control semantics"),
    }
}

// Called only with a selected original instruction span. A direct lower_x86
// call with an opcode and invented operands cannot produce a symbolic address.
pub(super) fn lift_rip_symbol(
    text: &str,
    instruction: &syntax::Syntax,
    b: &mut BlockLifter,
) -> Result<bool, LiftError> {
    let syntax::Syntax::Instruction {
        opcode: syntax::Opcode::X86 { operation, width },
        operands,
    } = instruction
    else {
        return Ok(false);
    };
    let pc = RegisterView {
        register: PhysicalRegister::X86Pc,
        low_bit: 0,
        bits: 64,
    };
    // Reconcile in both directions, even when a typed edit removes %rip or
    // changes the operation entirely. Never use a Symbol as an absolute value.
    let rip = matches!(operands.first(), Some(Operand::Address(Address::X86 {
        base: Some(base), ..
    })) if *base == pc);
    if !rip
        && !(text.contains('(')
            && text
                .as_bytes()
                .windows(4)
                .any(|w| w.eq_ignore_ascii_case(b"%rip")))
    {
        return Ok(false);
    }
    if !syntax::matches_x86_instruction(text, instruction) {
        return reject(b, "RIP-relative syntax differs from selected instruction");
    }
    let [Operand::Address(Address::X86 {
        segment: None,
        displacement,
        base: Some(base),
        index: None,
        scale: 1,
    }), Operand::Register(dst)] = operands.as_slice()
    else {
        return Ok(false);
    };
    if *base != pc || !displacement.rest.is_empty() {
        return Ok(false);
    }
    use super::native_machine_ir::X86RipAddressKind::*;
    let (kind, symbol) = match (operation, &displacement.first) {
        (X86Opcode::Lea, ExprAtom::Symbol(name)) => (DirectPcRel32, name),
        (
            X86Opcode::Move,
            ExprAtom::Relocation {
                kind: syntax::Relocation::GotPcRel,
                symbol,
            },
        ) => (GotSlotPcRel32, symbol),
        _ => return Ok(false),
    };
    if !b.profile().matches_layout(Architecture::X86_64)
        || !matches!(width, None | Some(64))
        || dst.bits != 64
        || dst.register == rsp().register
        || symbol == "."
        || symbol == "_GLOBAL_OFFSET_TABLE_"
        || symbol.contains('$')
    {
        return reject(
            b,
            "unsupported x86 RIP-relative symbol, profile or destination",
        );
    }
    gpr(*dst, b)?;
    let address = b.x86_rip_address(kind, symbol)?;
    let value = match kind {
        DirectPcRel32 => address,
        // Preserve the architectural memory operation. Neither relaxation to
        // LEA nor bypassing the slot via a direct symbol is justified here.
        GotSlotPcRel32 => b.load(address, 64, 1)?,
    };
    write_place(Place::Register(*dst), value, b)?;
    Ok(true)
}

fn dividend_word(name: X86Gpr, bits: u16) -> RegisterView {
    RegisterView {
        register: PhysicalRegister::X86Gpr { name },
        low_bit: 0,
        bits,
    }
}

// The quotient and remainder share one checked operation. Reading every
// operand first preserves divisor aliases with RAX or RDX. The architectural
// writes and flag invalidations are reached only on its normal successor.
pub(super) fn divide(
    signed: bool,
    width: Option<u16>,
    operands: &[Operand],
    b: &mut BlockLifter,
) -> Result<LiftFlow, LiftError> {
    let [Operand::Register(divisor)] = operands else {
        return reject(b, "division requires a register divisor");
    };
    gpr(*divisor, b)?;
    let bits = divisor.bits;
    if !matches!(bits, 32 | 64) || width.is_some_and(|w| w != bits) {
        return reject(b, "division needs consistent 32 or 64-bit operands");
    }
    let (a, d) = (
        dividend_word(X86Gpr::Rax, bits),
        dividend_word(X86Gpr::Rdx, bits),
    );
    let high = b.read_register(d)?;
    let low = b.read_register(a)?;
    let divisor = b.read_register(*divisor)?;
    let packed = b.x86_divide(signed, high, low, divisor)?;
    let quotient = b.cast(packed, bits, ExtensionKind::Truncate)?;
    let count = b.constant(2 * bits, u128::from(bits))?;
    let swapped = b.binary(BinaryKind::RotateRightModuloWidth, packed, count)?;
    let remainder = b.cast(swapped, bits, ExtensionKind::Truncate)?;
    write_place(Place::Register(a), quotient, b)?;
    write_place(Place::Register(d), remainder, b)?;
    for flag_bit in [CF, PF, AF, ZF, SF, OF] {
        b.invalidate_register(flag(flag_bit))?;
    }
    Ok(LiftFlow::Continue)
}

/// Lower ONE already parsed x86 instruction. `spelling` is the original
/// mnemonic (or full line starting with that mnemonic), retained for diagnostics.
/// The surrounding driver must discard the entire failed lift transaction.
pub fn lower_x86(operation: X86Opcode, selected_width: Option<u16>, spelling: &str, operands: &[Operand], b: &mut BlockLifter) -> Result<LiftFlow, LiftError> {
    if !b.profile().matches_layout(Architecture::X86_64) {
        return reject(b, "x86-64 lowering requires the selected little-endian SysV AMD64 profile");
    }
    let mnemonic = spelling.split_whitespace().next().unwrap_or("");
    if mnemonic.is_empty() || mnemonic == "lock" || mnemonic.starts_with("rep") {
        return reject(b, "missing mnemonic or unsupported lock/repetition semantics");
    }
    if matches!(operation, X86Opcode::ShiftLeft | X86Opcode::ShiftRight |
        X86Opcode::ShiftArithmeticRight | X86Opcode::Negate | X86Opcode::Decrement)
        || ["shl", "sal", "shr", "sar", "neg", "dec"].iter().any(|stem| mnemonic.starts_with(stem))
    {
        let expected = syntax::Opcode::X86 { operation, width: selected_width };
        if !matches!(syntax::opcode(mnemonic, Architecture::X86_64), Some((op, _, _)) if op == expected) {
            return reject(b, "shift, NEG or DEC differs from selected opcode or width");
        }
    }
    if syntax::x86_cet(mnemonic).is_some() {
        return reject(b, "x86 CET requires verified branch tracking or shadow-stack state");
    }
    let division = syntax::x86_division_opcode(mnemonic);
    if (matches!(operation, X86Opcode::SignExtendAccumulator | X86Opcode::Divide { .. }) || division.is_some())
        && division != Some((operation, selected_width, operands.len()))
    {
        return reject(b, "division opcode, count or width differs from spelling");
    }
    if operation == X86Opcode::MoveIfBelow || syntax::x86_cmov_spelling(mnemonic) {
        if operation != X86Opcode::MoveIfBelow || selected_width != Some(64)
            || !matches!(mnemonic, "cmovb" | "cmovbq")
        {
            return reject(b, "CMOVB spelling differs from selected condition or width");
        }
        if spelling != mnemonic && !syntax::matches_x86_instruction(spelling, &syntax::Syntax::Instruction {
            opcode: syntax::Opcode::X86 { operation, width: selected_width },
            operands: operands.to_vec(),
        }) {
            return reject(b, "CMOVB operands differ from supplied text");
        }
    }
    if let Some(c) = syntax::x86_set_condition(mnemonic) {
        if operation != X86Opcode::SetCondition(c) || selected_width != Some(8) {
            return reject(b, "SETcc spelling differs from selected condition or width");
        }
    } else if matches!(operation, X86Opcode::SetCondition(_)) {
        return reject(b, "missing SETcc condition spelling");
    }
    if operation == X86Opcode::AddWithCarry && !matches!((mnemonic, selected_width),
        ("adc", None) | ("adcb", Some(8)) | ("adcw", Some(16)) | ("adcl", Some(32)) | ("adcq", Some(64))) {
        return reject(b, "ADC spelling differs from selected width");
    }
    if mnemonic.starts_with("imul") || operation == X86Opcode::SignedMultiply {
        let width = syntax::x86_imul_width(mnemonic, operands).map_err(|why| b.fail(why))?;
        if operation != X86Opcode::SignedMultiply || selected_width != Some(width) {
            return reject(b, "IMUL differs from selected opcode or width");
        }
    }
    // Reconcile typed and textual forms in both directions. An unsuffixed
    // alias still needs REX.W for a 64-bit destination, so use the resolved
    // width in the AH/BH/CH/DH guard below.
    if let Some(form) = syntax::x86_extension(mnemonic) {
        let (expected, bits) = form.resolve(operands).map_err(|why| b.fail(why))?;
        if operation != expected || selected_width != Some(bits) {
            return reject(b, "extending move differs from selected opcode or widths");
        }
    } else if matches!(operation, X86Opcode::MoveExtend { .. }) {
        return reject(b, "missing extending move spelling");
    }
    // Never let a typed edit substitute a different stack operand width
    // or operation. The reader supplies unsuffixed forms with width None.
    let stack_form = match mnemonic {
        "push" => Some((X86Opcode::Push, None)),
        "pushq" => Some((X86Opcode::Push, Some(64))),
        "pushw" => Some((X86Opcode::Push, Some(16))),
        "pop" => Some((X86Opcode::Pop, None)),
        "popq" => Some((X86Opcode::Pop, Some(64))),
        "popw" => Some((X86Opcode::Pop, Some(16))),
        "ret" => Some((X86Opcode::Return, None)),
        "retq" => Some((X86Opcode::Return, Some(64))),
        _ => None,
    };
    if (stack_form.is_some() || matches!(operation, X86Opcode::Push | X86Opcode::Pop | X86Opcode::Return))
        && stack_form != Some((operation, selected_width)) {
        return reject(b, "stack instruction spelling or width mismatch");
    }
    let mut high = false; let mut rex = selected_width == Some(64);
    for o in operands { let (h, r) = encoding_registers(o); high |= h; rex |= r; }
    if high && rex { return reject(b, "AH/BH/CH/DH cannot be encoded with a required REX prefix"); }
    use X86Opcode::*;
    match operation {
        Nop => { if !operands.is_empty() || selected_width.is_some() { return reject(b, "unsupported operand/suffix on NOP"); } }
        Return => {
            if !operands.is_empty() { return reject(b, "RET immediate/far/width semantics are not admitted"); }
            if b.profile().features.contains(&super::native_machine_ir::StateFeature::CetShadowStack) {
                return reject(b, "x86 RET shadow stack protocol is not represented");
            }
            let old_sp = b.read_register(rsp())?;
            let target = b.load(old_sp, 64, 1)?;
            b.adjust_x86_stack(8)?;
            return Ok(LiftFlow::ReturnTo {
                target,
                mechanism: super::native_machine_ir::ReturnMechanism::X86NearRet,
            });
        }
        Jump => return Ok(LiftFlow::Jump(direct_target(operands, b)?)),
        ConditionalJump(c) => {
            let target = direct_target(operands, b)?;
            return Ok(LiftFlow::Branch { condition: condition(c, b)?, target });
        }
        MoveIfBelow => {
            let (src, dst) = syntax::x86_cmovb_registers(operands).map_err(|why| b.fail(why))?;
            // Select the source exactly when CF is one. Both register inputs
            // precede the sole write, including when they name the same GPR.
            let carry = condition(Condition::Below, b)?;
            let take = b.cast(carry, 64, ExtensionKind::SignExtend)?;
            let source = b.read_register(src)?;
            let old = b.read_register(dst)?;
            let delta = b.binary(BinaryKind::Xor, source, old)?;
            let selected = b.binary(BinaryKind::And, delta, take)?;
            let value = b.binary(BinaryKind::Xor, old, selected)?;
            b.write_register(dst, value, WriteMode::WholeStorage)?;
        }
        SetCondition(c) => {
            let [operand] = operands else { return reject(b, "SETcc requires one destination"); };
            let dst = place(operand, 8, b)?;
            // Read exactly the same flag bits as Jcc. Do not read the old
            // destination or alter any flags. The resulting byte is 0 or 1.
            let test = condition(c, b)?;
            let byte = b.cast(test, 8, ExtensionKind::ZeroExtend)?;
            write_place(dst, byte, b)?;
        }
        Call => return reject(b, "CALL requires an authenticated callee ABI/prototype, clobbers, and return binding"),
        ShiftLeft | ShiftRight | ShiftArithmeticRight => shift(operation, selected_width, operands, b)?,
        RotateLeft | RotateRight => return reject(b, "rotate count and flag semantics are not implemented"),
        Push => {
            if operands.len() != 1 { return reject(b, "PUSH requires exactly one operand"); }
            let n = selected_width.unwrap_or(match operands[0] {
                Operand::Register(v) => v.bits,
                _ => 64,
            });
            if ![16, 64].contains(&n) { return reject(b, "PUSH only admits 16/64-bit long-mode operands"); }
            let value = source(&operands[0], n, true, b)?;
            let old_sp = b.read_register(rsp())?;
            let count = b.constant(64, (n / 8) as u128)?;
            let new_sp = b.binary(BinaryKind::WrappingSub, old_sp, count)?;
            // PUSH %rsp captures old %rsp; source address uses old %rsp too.
            // Commit SP only after the ordered store succeeds.
            b.store(new_sp, value, 1)?;
            b.adjust_x86_stack(-i64::from(n / 8))?;
        }
        Pop => {
            let [Operand::Register(dst)] = operands else {
                return reject(b, "POP requires a register destination; post-increment memory addressing unsupported");
            };
            if dst.register == rsp().register { return reject(b, "POP to SP is not a constant adjustment"); }
            let n = selected_width.unwrap_or(dst.bits);
            if ![16, 64].contains(&n) { return reject(b, "POP only admits 16/64-bit long-mode operands"); }
            let old_sp = b.read_register(rsp())?;
            let value = b.load(old_sp, n, 1)?;
            let dst = place(&operands[0], n, b)?;
            b.adjust_x86_stack(i64::from(n / 8))?;
            write_place(dst, value, b)?;
        }
        Lea => {
            if operands.len() != 2 { return reject(b, "LEA requires source address and destination register"); }
            let n = width(selected_width, &operands[1..], b)?;
            if n == 8 || !matches!(operands[1], Operand::Register(_)) { return reject(b, "LEA requires 16/32/64-bit destination GPR"); }
            let address = effective_address(&operands[0], b)?;
            let value = if n == 64 { address } else { b.cast(address, n, ExtensionKind::Truncate)? };
            let dst = place(&operands[1], n, b)?;
            write_place(dst, value, b)?;
        }
        Decrement => {
            let [Operand::Register(dst)] = operands else {
                return reject(b, "DEC requires one register destination");
            };
            let n = width(selected_width, operands, b)?;
            if dst.register == rsp().register || !matches!(n, 32 | 64) {
                return reject(b, "DEC requires a non-stack 32- or 64-bit GPR");
            }
            let value = b.read_register(*dst)?;
            let one = b.constant(n, 1)?;
            let result = b.binary(BinaryKind::WrappingSub, value, one)?;
            write_place(Place::Register(*dst), result, b)?;
            arithmetic_status(value, one, result, true, None, b)?;
        }
        MoveStringByte | RepeatPrefix | MoveStringQword =>
            return reject(b, "string moves require reconstructed DF-clear entry"),
        Negate => {
            let [Operand::Register(dst)] = operands else {
                return reject(b, "NEG requires one register destination");
            };
            let n = width(selected_width, operands, b)?;
            if dst.register == rsp().register {
                return reject(b, "NEG cannot write the stack pointer");
            }
            // NEG has SUB's six arithmetic flags for 0 - x, including
            // CF for nonzero x and OF exactly at the signed minimum.
            let original = b.read_register(*dst)?;
            let zero = b.constant(n, 0)?;
            let result = b.binary(BinaryKind::WrappingSub, zero, original)?;
            write_place(Place::Register(*dst), result, b)?;
            arithmetic_flags(zero, original, result, true, None, b)?;
        }
        Cet(_) => return reject(b, "typed CET operation differs from the instruction spelling"),
        RepeatStoreByte => return reject(b, "REP STOSB requires a reconstructed DF-clear frame"),
        Divide { .. } => return reject(b, "division requires a reconstructed frame and #DE site"),
        SignExtendAccumulator => {
            let bits = selected_width.ok_or_else(|| b.fail("missing accumulator width"))?;
            let low = b.read_register(dividend_word(X86Gpr::Rax, bits))?;
            let sign = bit(low, bits - 1, b)?;
            let high = b.cast(sign, bits, ExtensionKind::SignExtend)?;
            write_place(Place::Register(dividend_word(X86Gpr::Rdx, bits)), high, b)?;
        }
        SignedMultiply => {
            let (lhs, rhs, dst) = match operands {
                [a, c @ Operand::Register(dst)] | [a, c, Operand::Register(dst)] => (a, c, dst),
                _ => return reject(b, "IMUL requires a GPR destination"),
            };
            if dst.register == rsp().register {
                return reject(b, "SP writes require separate state realization");
            }
            // Read both inputs before writing even when dst is the address base.
            // The exact signed product fits 2N bits. CF and OF both indicate
            // that truncation to N and sign extension changed that product.
            let n = dst.bits;
            let a = source(lhs, n, true, b)?;
            let c = source(rhs, n, true, b)?;
            let x = b.cast(a, 2 * n, ExtensionKind::SignExtend)?;
            let y = b.cast(c, 2 * n, ExtensionKind::SignExtend)?;
            let product = b.binary(BinaryKind::WrappingMul, x, y)?;
            let low = b.cast(product, n, ExtensionKind::Truncate)?;
            let restored = b.cast(low, 2 * n, ExtensionKind::SignExtend)?;
            let fits = b.compare(CompareKind::Equal, product, restored)?;
            let overflow = invert(fits, b)?;
            write_place(Place::Register(*dst), low, b)?;
            set_flag(CF, overflow, b)?;
            set_flag(OF, overflow, b)?;
            for bit in [PF, AF, ZF, SF] { b.invalidate_register(flag(bit))?; }
        }
        MoveExtend { kind, source_bits } => {
            let [src, Operand::Register(dst)] = operands else {
                return reject(b, "extending move requires a GPR destination");
            };
            gpr(*dst, b)?;
            if dst.register == rsp().register {
                return reject(b, "SP writes require separate state realization");
            }
            // Read the source at its own width before touching any overlapping
            // register, including the base of a memory operand. No flags change.
            let input = place(src, source_bits, b)?;
            let value = read_place(input, source_bits, b)?;
            let extended = b.cast(value, dst.bits, kind)?;
            write_place(Place::Register(*dst), extended, b)?;
        }
        Move | Add | AddWithCarry | Subtract | Xor | And | Or | Compare | Test => {
            if operands.len() != 2 { return reject(b, "binary x86 instruction requires exactly two operands"); }
            if memory_operand(&operands[0]) && memory_operand(&operands[1]) { return reject(b, "x86 instruction cannot have two memory operands"); }
            let n = width(selected_width, operands, b)?;
            let dst = place(&operands[1], n, b)?;
            let immediate_is_32 = operation != Move || matches!(dst, Place::Memory(_));
            let rhs = source(&operands[0], n, immediate_is_32, b)?;
            if operation == Move { write_place(dst, rhs, b)?; }
            else {
                let lhs = read_place(dst, n, b)?;
                let kind = match operation { Add | AddWithCarry => BinaryKind::WrappingAdd, Subtract | Compare => BinaryKind::WrappingSub, Xor => BinaryKind::Xor, And | Test => BinaryKind::And, Or => BinaryKind::Or, _ => unreachable!() };
                let sum = b.binary(kind, lhs, rhs)?;
                let (result, carry_in) = if operation == AddWithCarry {
                    let input = b.read_register(flag(CF))?;
                    let delta = b.cast(input, n, ExtensionKind::ZeroExtend)?;
                    (b.binary(BinaryKind::WrappingAdd, sum, delta)?, Some(input))
                } else { (sum, None) };
                if matches!(dst, Place::Register(v) if v == rsp()) && matches!(operation, Add | Subtract) {
                    let Operand::Immediate(imm) = &operands[0] else {
                        return reject(b, "dynamic stack adjustment unsupported");
                    };
                    if !matches!((operation, mnemonic, selected_width),
                        (Add, "add", None) | (Add, "addq", Some(64)) |
                        (Subtract, "sub", None) | (Subtract, "subq", Some(64))) {
                        return reject(b, "stack arithmetic spelling differs from selected operation");
                    }
                    // constant_operand already required an encodable signed imm32.
                    let amount = i64::try_from(fold_integer(imm, b)?).map_err(|_| b.fail("stack immediate overflow"))?;
                    b.adjust_x86_stack(if operation == Add { amount } else { -amount })?;
                } else if !matches!(operation, Compare | Test) { write_place(dst, result, b)?; }
                if matches!(operation, Add | AddWithCarry | Subtract | Compare) {
                    arithmetic_flags(lhs, rhs, result, matches!(operation, Subtract | Compare), carry_in, b)?;
                }
                else { logical_flags(result, b)?; }
            }
        }
    }
    Ok(LiftFlow::Continue)
}

#[cfg(test)]
#[path = "native_machine_lift_x86_64_tests.rs"]
mod tests;
