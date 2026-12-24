//! AArch64 instruction encoder for `--emit exe`.
//!
//! Encodes the instructions that codegen_aarch64 emits for user-mode code,
//! atomics and barriers included. Any other instruction, register class or
//! operand form is an explicit error: nothing falls back to an external
//! assembler, and a value that does not fit its field is refused rather than
//! truncated.
//!
//! Register number 31 is the zero register in most instructions and the stack
//! pointer in a few. Operands keep the two apart, so every form below states
//! which one it takes.

use super::native_exe_common::{
    is_symbol, parse_decimal, parse_int, split_mnemonic, Fixup, FixupKind,
};

const LSL: u32 = 0;
const ROR: u32 = 3;
/// The register number of both the zero register and the stack pointer.
const R31: u32 = 31;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operand<'a> {
    /// A general register: 1 for `x` or 0 for `w`, then its number. The zero
    /// register is 31; the stack pointer is not one of these.
    R(u32, u32),
    Sp,
    Imm(i128),
    /// `lsl #3` and the other shift kinds.
    Shift(u32, i128),
    /// `[base]`, `[base, #offset]`, or with writeback `[base, #offset]!`.
    Mem {
        base: u32,
        offset: i128,
        writeback: bool,
    },
    /// `:lo12:symbol`
    Low12(&'a str),
    /// A symbol, a condition or a barrier domain.
    Name(&'a str),
}
use Operand::{Imm, Low12, Mem, Name, Shift, Sp, R};

fn parse_register(text: &str) -> Option<Operand<'_>> {
    if text == "sp" {
        return Some(Sp);
    }
    let (wide, number) = match (text.strip_prefix('x'), text.strip_prefix('w')) {
        (Some(number), _) => (1, number),
        (_, Some(number)) => (0, number),
        _ => return None,
    };
    if number == "zr" {
        return Some(R(wide, R31));
    }
    let code = parse_decimal(number).filter(|code| *code < R31)?;
    Some(R(wide, code))
}

fn parse_operand(text: &str) -> Option<Operand<'_>> {
    let immediate = |text: &str| parse_int(text.trim().strip_prefix('#')?);
    if let Some(memory) = text.strip_prefix('[') {
        let (inside, writeback) = match memory.strip_suffix('!') {
            Some(inside) => (inside, true),
            None => (memory, false),
        };
        let inside = inside.strip_suffix(']')?;
        let (base, offset) = match inside.split_once(',') {
            Some((base, offset)) => (base, immediate(offset)?),
            None => (inside, 0),
        };
        let base = match parse_register(base.trim())? {
            Sp => R31,
            R(1, code) if code != R31 => code,
            _ => return None,
        };
        return Some(Mem {
            base,
            offset,
            writeback,
        });
    }
    if text.starts_with('#') {
        return immediate(text).map(Imm);
    }
    if let Some(symbol) = text.strip_prefix(":lo12:") {
        return is_symbol(symbol).then_some(Low12(symbol));
    }
    let (word, rest) = split_mnemonic(text);
    let kinds = ["lsl", "lsr", "asr", "ror"];
    if let Some(kind) = kinds.iter().position(|kind| *kind == word) {
        return Some(Shift(kind as u32, immediate(rest)?));
    }
    parse_register(text).or(is_symbol(text).then_some(Name(text)))
}

/// Split operands on the commas outside brackets.
fn parse_operands(mut text: &str) -> Option<Vec<Operand<'_>>> {
    let mut operands = Vec::new();
    if text.is_empty() {
        return Some(operands);
    }
    loop {
        let closed = if text.starts_with('[') {
            text.find(']')?
        } else {
            0
        };
        let Some(comma) = text[closed..].find(',') else {
            operands.push(parse_operand(text)?);
            return Some(operands);
        };
        operands.push(parse_operand(text[..closed + comma].trim())?);
        text = text[closed + comma + 1..].trim_start();
    }
}

fn condition(name: &str) -> Option<u32> {
    Some(match name {
        "eq" => 0,
        "ne" => 1,
        "hs" | "cs" => 2,
        "lo" | "cc" => 3,
        "mi" => 4,
        "pl" => 5,
        "vs" => 6,
        "vc" => 7,
        "hi" => 8,
        "ls" => 9,
        "ge" => 10,
        "lt" => 11,
        "gt" => 12,
        "le" => 13,
        _ => return None,
    })
}

/// The numbers of `N` registers that all have one width, after that width.
fn registers<const N: usize>(operands: &[Operand]) -> Option<(u32, [u32; N])> {
    let operands: &[Operand; N] = operands.try_into().ok()?;
    let Some(R(wide, _)) = operands.first() else {
        return None;
    };
    let mut codes = [0; N];
    for (code, operand) in codes.iter_mut().zip(operands) {
        match operand {
            R(width, number) if width == wide => *code = *number,
            _ => return None,
        }
    }
    Some((*wide, codes))
}

/// A register where number 31 means the stack pointer, so `xzr` has no
/// encoding.
fn register_or_sp(operand: Operand) -> Option<(u32, u32)> {
    match operand {
        Sp => Some((1, R31)),
        R(wide, code) if code != R31 => Some((wide, code)),
        _ => None,
    }
}

/// A register where number 31 means the zero register, so `sp` has none.
fn register_or_zero(operand: Operand) -> Option<(u32, u32)> {
    match operand {
        R(wide, code) => Some((wide, code)),
        _ => None,
    }
}

/// `value` as an unsigned field of `bits` bits.
fn unsigned(value: i128, bits: u32) -> Option<u32> {
    (0..1i128 << bits).contains(&value).then_some(value as u32)
}

/// `value` as a two's-complement field of `bits` bits.
fn signed(value: i128, bits: u32) -> Option<u32> {
    let limit = 1i128 << (bits - 1);
    let mask = (1u32 << bits) - 1;
    (-limit..limit)
        .contains(&value)
        .then_some(value as u32 & mask)
}

/// `value` divided by the access size `1 << size`, when it is a multiple.
fn scaled(value: i128, size: u32) -> Option<i128> {
    (value % (1 << size) == 0).then_some(value >> size)
}

/// The bit pattern of `value` in a register of the given width.
fn pattern(value: i128, wide: u32) -> Option<u64> {
    let bits = 32 << wide;
    (-(1i128 << (bits - 1))..1i128 << bits)
        .contains(&value)
        .then_some(value as u64 & (u64::MAX >> (64 - bits)))
}

/// The N, immr and imms fields of a logical immediate: a run of ones, rotated,
/// and repeated in elements of 2, 4, 8, 16, 32 or 64 bits.
fn bitmask(value: i128, wide: u32) -> Option<u32> {
    let mut value = pattern(value, wide)?;
    if wide == 0 {
        value |= value << 32;
    }
    if value == 0 || value == u64::MAX {
        return None;
    }
    let repeats = |size: u32| value == value.rotate_right(size);
    let size = [2, 4, 8, 16, 32, 64].into_iter().find(|s| repeats(*s))?;
    let element = u64::MAX >> (64 - size);
    let ones = (value & element).count_ones();
    let run = (u64::MAX >> (64 - ones)) * (u64::MAX / element);
    let rotation = (0..size).find(|by| run.rotate_right(*by) == value)?;
    let marker = !(2 * size - 1) & 0x3F;
    Some((size / 64) << 12 | rotation << 6 | marker | (ones - 1))
}

/// `add` and `sub`, optionally setting flags. The destination and first source
/// can be the stack pointer with an immediate or an unshifted `x` register.
fn add_sub(subtract: u32, flags: u32, operands: &[Operand]) -> Option<u32> {
    let [destination, source, rest @ ..] = operands else {
        return None;
    };
    let operation = subtract << 30 | flags << 29;
    let with_sp = || {
        let (wide, d) = if flags == 1 {
            register_or_zero(*destination)?
        } else {
            register_or_sp(*destination)?
        };
        let (width, n) = register_or_sp(*source)?;
        (wide == width).then_some(wide << 31 | operation | n << 5 | d)
    };
    match rest {
        [Imm(value)] => Some(0x1100_0000 | with_sp()? | unsigned(*value, 12)? << 10),
        [Imm(value), Shift(LSL, 12)] => {
            Some(0x1140_0000 | with_sp()? | unsigned(*value, 12)? << 10)
        }
        // The extended form with an unscaled 64-bit register.
        [R(1, m)] if *destination == Sp || *source == Sp => {
            Some(0x0B20_6000 | with_sp()? | m << 16)
        }
        _ => {
            let (wide, [d, n, m], shift) = shifted(operands)?;
            // There is no rotated form of an addition.
            (shift >> 22 != ROR)
                .then_some(0x0B00_0000 | wide << 31 | operation | shift | m << 16 | n << 5 | d)
        }
    }
}

/// Three registers and an optional shift of the last one, whose kind and
/// amount are returned in place.
fn shifted(operands: &[Operand]) -> Option<(u32, [u32; 3], u32)> {
    let (kind, amount) = match operands.get(3) {
        Some(Shift(kind, amount)) => (*kind, *amount),
        None => (LSL, 0),
        _ => return None,
    };
    if operands.len() > 4 {
        return None;
    }
    let (wide, codes) = registers(operands.get(..3)?)?;
    Some((wide, codes, kind << 22 | unsigned(amount, 5 + wide)? << 10))
}

/// `and`, `orr`, `eor` and `ands`, and with `invert` their complemented forms.
fn logical(operation: u32, invert: u32, operands: &[Operand]) -> Option<u32> {
    if let [destination, R(wide, n), Imm(value)] = operands {
        // Only the flag-setting form can discard its result.
        let (width, d) = if operation == 3 {
            register_or_zero(*destination)?
        } else {
            register_or_sp(*destination)?
        };
        let fields = wide << 31 | operation << 29 | bitmask(*value, *wide)? << 10;
        return (width == *wide && invert == 0).then_some(0x1200_0000 | fields | n << 5 | d);
    }
    let (wide, [d, n, m], shift) = shifted(operands)?;
    let fields = wide << 31 | operation << 29 | invert << 21 | shift;
    Some(0x0A00_0000 | fields | m << 16 | n << 5 | d)
}

/// `ubfm` (operation 2) and `sbfm` (operation 0), which every constant shift
/// and extension is made of.
fn bitfield(operation: u32, wide: u32, first: u32, last: u32, n: u32, d: u32) -> u32 {
    let fields = wide << 31 | operation << 29 | wide << 22 | first << 16 | last << 10;
    0x1300_0000 | fields | n << 5 | d
}

fn shift(kind: u32, operands: &[Operand]) -> Option<u32> {
    let [register @ .., Imm(amount)] = operands else {
        let (wide, [d, n, m]) = registers(operands)?;
        return Some(0x1AC0_2000 | wide << 31 | m << 16 | kind << 10 | n << 5 | d);
    };
    let (wide, [d, n]) = registers(register)?;
    let amount = unsigned(*amount, 5 + wide)?;
    let top = (32 << wide) - 1;
    Some(match kind {
        LSL => bitfield(2, wide, (top + 1 - amount) & top, top - amount, n, d),
        kind => bitfield(4 - 2 * kind, wide, amount, top, n, d),
    })
}

/// `mov` of a constant that one `movz` or `movn` can build.
fn move_constant(wide: u32, d: u32, value: i128) -> Option<u32> {
    let value = pattern(value, wide)?;
    let inverted = !value & (u64::MAX >> (32 - 32 * wide));
    for (operation, value) in [(0x5280_0000, value), (0x1280_0000, inverted)] {
        for part in 0..2 << wide {
            let chunk = value >> (16 * part) & 0xFFFF;
            if chunk << (16 * part) == value {
                let fields = wide << 31 | part << 21 | (chunk as u32) << 5;
                return Some(operation | fields | d);
            }
        }
    }
    None
}

/// `movz`, `movn` or `movk`: sixteen bits at a multiple of sixteen.
fn move_wide(operation: u32, operands: &[Operand]) -> Option<u32> {
    let (register, value, position) = match operands {
        [register, Imm(value)] => (register, value, 0),
        [register, Imm(value), Shift(LSL, position)] => (register, value, *position),
        _ => return None,
    };
    let (wide, d) = register_or_zero(*register)?;
    let part = unsigned(scaled(position, 4)?, 1 + wide)?;
    let fields = wide << 31 | operation << 29 | part << 21 | unsigned(*value, 16)? << 5;
    Some(0x1280_0000 | fields | d)
}

/// Resolve `[base, #offset]`, `[base, #offset]!` and `[base], #offset` into the
/// base, the offset and an addressing mode: 1 after, 2 plain, 3 before.
fn address(operands: &[Operand]) -> Option<(u32, i128, u32)> {
    match *operands {
        [Mem {
            base,
            offset,
            writeback,
        }] => Some((base, offset, 2 + u32::from(writeback))),
        [Mem {
            base,
            offset: 0,
            writeback: false,
        }, Imm(step)] => Some((base, step, 1)),
        _ => None,
    }
}

fn load_store(mnemonic: &str, operands: &[Operand]) -> Option<u32> {
    let [R(wide, t), location @ ..] = operands else {
        return None;
    };
    let (size, operation) = match (mnemonic, wide) {
        ("str", _) => (2 + wide, 0),
        ("ldr", _) => (2 + wide, 1),
        ("strb", 0) => (0, 0),
        ("ldrb", 0) => (0, 1),
        ("ldrsb", _) => (0, 3 - wide),
        ("strh", 0) => (1, 0),
        ("ldrh", 0) => (1, 1),
        ("ldrsh", _) => (1, 3 - wide),
        ("ldrsw", 1) => (2, 2),
        _ => return None,
    };
    let (base, offset, mode) = address(location)?;
    let position = if mode == 2 {
        1 << 24 | unsigned(scaled(offset, size)?, 12)? << 10
    } else {
        signed(offset, 9)? << 12 | mode << 10
    };
    Some(0x3800_0000 | size << 30 | operation << 22 | position | base << 5 | t)
}

fn load_store_pair(load: u32, operands: &[Operand]) -> Option<u32> {
    let (wide, [t, u]) = registers(operands.get(..2)?)?;
    let (base, offset, mode) = address(&operands[2..])?;
    let offset = signed(scaled(offset, 2 + wide)?, 7)?;
    let fields = wide << 31 | mode << 23 | load << 22 | offset << 15 | u << 10;
    Some(0x2800_0000 | fields | base << 5 | t)
}

/// Exclusive and acquire/release accesses, whose only address is `[base]`.
fn ordered_access(mnemonic: &str, operands: &[Operand]) -> Option<u32> {
    let (name, narrow) = match (mnemonic.strip_suffix('b'), mnemonic.strip_suffix('h')) {
        (Some(name), _) => (name, Some(0)),
        (_, Some(name)) => (name, Some(1)),
        _ => (mnemonic, None),
    };
    const LOAD: u32 = 1 << 22;
    const ORDERED: u32 = 1 << 15;
    const NOT_EXCLUSIVE: u32 = 1 << 23;
    let operation = match name {
        "ldxr" => LOAD,
        "ldaxr" => LOAD | ORDERED,
        "stxr" => 0,
        "stlxr" => ORDERED,
        "ldar" => NOT_EXCLUSIVE | LOAD | ORDERED,
        "stlr" => NOT_EXCLUSIVE | ORDERED,
        _ => return None,
    };
    let (status, operands) = match operands {
        // Only an exclusive store reports whether it happened.
        [R(0, status), rest @ ..] if matches!(name, "stxr" | "stlxr") => (*status, rest),
        _ if matches!(name, "stxr" | "stlxr") => return None,
        _ => (R31, operands),
    };
    let [R(wide, t), location] = operands else {
        return None;
    };
    let (base, 0, 2) = address(&[*location])? else {
        return None;
    };
    let size = match narrow {
        Some(size) if *wide == 0 => size,
        None => 2 + wide,
        _ => return None,
    };
    let fields = size << 30 | operation | status << 16 | R31 << 10;
    Some(0x0800_0000 | fields | base << 5 | t)
}

/// `operands` with a zero register of the same width inserted at `at`, for the
/// aliases that leave it out.
fn with_zero<'a>(operands: &[Operand<'a>], at: usize) -> Vec<Operand<'a>> {
    let wide = match operands.first() {
        Some(R(wide, _)) => *wide,
        _ => 1,
    };
    let mut all = operands.to_vec();
    all.insert(at.min(operands.len()), R(wide, R31));
    all
}

/// Instructions that refer to a symbol, whose address is filled in later.
fn symbolic(mnemonic: &str, operands: &[Operand]) -> Option<(u32, FixupKind)> {
    let name = |symbol: &str| symbol.to_string();
    Some(match (mnemonic, operands) {
        ("b", [Name(target)]) => (0x1400_0000, FixupKind::A64B26(name(target))),
        ("bl", [Name(target)]) => (0x9400_0000, FixupKind::A64B26(name(target))),
        ("cbz", [R(wide, t), Name(target)]) => (
            0x3400_0000 | wide << 31 | t,
            FixupKind::A64B19(name(target)),
        ),
        ("cbnz", [R(wide, t), Name(target)]) => (
            0x3500_0000 | wide << 31 | t,
            FixupKind::A64B19(name(target)),
        ),
        ("tbz" | "tbnz", [R(wide, t), Imm(bit), Name(target)]) => {
            let bit = unsigned(*bit, 5 + wide)?;
            let when_set = u32::from(mnemonic == "tbnz");
            let fields = (bit >> 5) << 31 | when_set << 24 | (bit & 31) << 19;
            (0x3600_0000 | fields | t, FixupKind::A64TB14(name(target)))
        }
        ("adrp", [R(1, d), Name(symbol)]) => (0x9000_0000 | d, FixupKind::A64Adrp(name(symbol))),
        ("adr", [R(1, d), Name(symbol)]) => (0x1000_0000 | d, FixupKind::A64Adr(name(symbol))),
        ("add", [R(1, d), R(1, n), Low12(symbol)]) if *d != R31 && *n != R31 => (
            0x9100_0000 | n << 5 | d,
            FixupKind::A64Lo12Abs(name(symbol)),
        ),
        (_, [Name(target)]) => (
            0x5400_0000 | condition(mnemonic.strip_prefix("b.")?)?,
            FixupKind::A64B19(name(target)),
        ),
        _ => return None,
    })
}

fn encode(mnemonic: &str, operands: &[Operand]) -> Option<u32> {
    match (mnemonic, operands) {
        ("nop", []) => Some(0xD503_201F),
        ("clrex", []) => Some(0xD503_3F5F),
        ("dmb", [Name("ish")]) => Some(0xD503_3BBF),
        ("svc", [Imm(value)]) => Some(0xD400_0001 | unsigned(*value, 16)? << 5),
        ("brk", [Imm(value)]) => Some(0xD420_0000 | unsigned(*value, 16)? << 5),
        ("ret", []) => Some(0xD65F_03C0),
        ("ret", [R(1, n)]) => Some(0xD65F_0000 | n << 5),
        ("br", [R(1, n)]) => Some(0xD61F_0000 | n << 5),
        ("blr", [R(1, n)]) => Some(0xD63F_0000 | n << 5),
        ("add", _) => add_sub(0, 0, operands),
        ("adds", _) => add_sub(0, 1, operands),
        ("sub", _) => add_sub(1, 0, operands),
        ("subs", _) => add_sub(1, 1, operands),
        ("cmn", _) => add_sub(0, 1, &with_zero(operands, 0)),
        ("cmp", _) => add_sub(1, 1, &with_zero(operands, 0)),
        ("neg", _) => add_sub(1, 0, &with_zero(operands, 1)),
        ("and", _) => logical(0, 0, operands),
        ("bic", _) => logical(0, 1, operands),
        ("orr", _) => logical(1, 0, operands),
        ("eor", _) => logical(2, 0, operands),
        ("ands", _) => logical(3, 0, operands),
        ("tst", _) => logical(3, 0, &with_zero(operands, 0)),
        ("mvn", _) => logical(1, 1, &with_zero(operands, 1)),
        ("mov", [R(wide, d), Imm(value)]) => move_constant(*wide, *d, *value),
        ("mov", [Sp, _] | [_, Sp]) => add_sub(0, 0, &[operands[0], operands[1], Imm(0)]),
        ("mov", [_, R(..)]) => logical(1, 0, &with_zero(operands, 1)),
        ("movn", _) => move_wide(0, operands),
        ("movz", _) => move_wide(2, operands),
        ("movk", _) => move_wide(3, operands),
        ("lsl", _) => shift(LSL, operands),
        ("lsr", _) => shift(1, operands),
        ("asr", _) => shift(2, operands),
        ("sxtb", [R(wide, d), R(0, n)]) => Some(bitfield(0, *wide, 0, 7, *n, *d)),
        ("sxth", [R(wide, d), R(0, n)]) => Some(bitfield(0, *wide, 0, 15, *n, *d)),
        ("sxtw", [R(1, d), R(0, n)]) => Some(bitfield(0, 1, 0, 31, *n, *d)),
        ("uxtb", [R(0, d), R(0, n)]) => Some(bitfield(2, 0, 0, 7, *n, *d)),
        ("uxth", [R(0, d), R(0, n)]) => Some(bitfield(2, 0, 0, 15, *n, *d)),
        ("mul" | "udiv" | "sdiv" | "umulh", _) => {
            let (wide, [d, n, m]) = registers(operands)?;
            let operation = match mnemonic {
                "mul" => 0x1B00_7C00,
                "udiv" => 0x1AC0_0800,
                "sdiv" => 0x1AC0_0C00,
                _ if wide == 1 => 0x1BC0_7C00,
                _ => return None,
            };
            Some(operation | wide << 31 | m << 16 | n << 5 | d)
        }
        ("madd" | "msub", _) => {
            let (wide, [d, n, m, a]) = registers(operands)?;
            let subtract = u32::from(mnemonic == "msub") << 15;
            Some(0x1B00_0000 | wide << 31 | subtract | m << 16 | a << 10 | n << 5 | d)
        }
        ("cset", [R(wide, d), Name(name)]) => {
            Some(0x1A9F_07E0 | wide << 31 | (condition(name)? ^ 1) << 12 | d)
        }
        ("ldp", _) => load_store_pair(1, operands),
        ("stp", _) => load_store_pair(0, operands),
        _ => load_store(mnemonic, operands).or_else(|| ordered_access(mnemonic, operands)),
    }
}

/// Encode one instruction and record the symbol it refers to, if any.
pub fn encode_instruction(
    text: &str,
    bytes: &mut Vec<u8>,
    fixups: &mut Vec<Fixup>,
) -> Result<(), String> {
    let (mnemonic, rest) = split_mnemonic(text);
    let encoded = parse_operands(rest).and_then(|operands| {
        if let Some((word, kind)) = symbolic(mnemonic, &operands) {
            let at = bytes.len();
            fixups.push(Fixup { at, kind });
            return Some(word);
        }
        encode(mnemonic, &operands)
    });
    let word = encoded.ok_or_else(|| {
        format!("unsupported AArch64 instruction for native exe emission: {text}")
    })?;
    bytes.extend_from_slice(&word.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(text: &str) -> Result<(u32, Vec<Fixup>), String> {
        let (mut bytes, mut fixups) = (Vec::new(), Vec::new());
        encode_instruction(text, &mut bytes, &mut fixups)?;
        let word = bytes.try_into().expect("one word per instruction");
        Ok((u32::from_le_bytes(word), fixups))
    }

    /// Expected words come from GNU as 2.42, not from this encoder.
    #[test]
    fn matches_gnu_as() {
        for (text, expected) in [
            ("add x9, x9, #1", 0x9100_0529),
            ("add x0, x0, #1, lsl #12", 0x9140_0400),
            ("sub x9, x9, #4095", 0xD13F_FD29),
            ("adds x9, x9, #1", 0xB100_0529),
            ("subs x12, x12, #1", 0xF100_058C),
            ("add x9, x9, x10", 0x8B0A_0129),
            ("sub w9, w9, w10", 0x4B0A_0129),
            ("adds x0, x0, x1", 0xAB01_0000),
            ("add x9, x9, x10, lsl #3", 0x8B0A_0D29),
            ("sub x9, x9, x10, asr #63", 0xCB8A_FD29),
            ("cmp x9, #0", 0xF100_013F),
            ("cmp x9, x10", 0xEB0A_013F),
            ("cmp w9, w10", 0x6B0A_013F),
            ("cmn x10, #1", 0xB100_055F),
            ("neg x9, x9", 0xCB09_03E9),
            ("mov x29, sp", 0x9100_03FD),
            ("mov sp, x17", 0x9100_023F),
            ("sub sp, x29, #16", 0xD100_43BF),
            ("sub sp, sp, #1, lsl #12", 0xD140_07FF),
            ("sub sp, sp, x16", 0xCB30_63FF),
            ("add sp, sp, x16", 0x8B30_63FF),
            ("add x9, sp, x10", 0x8B2A_63E9),
            ("cmp sp, x9", 0xEB29_63FF),
            ("cmp sp, #16", 0xF100_43FF),
            ("and x9, x9, x10", 0x8A0A_0129),
            ("bic x17, x17, x16", 0x8A30_0231),
            ("orr x9, x9, x14, lsl #56", 0xAA0E_E129),
            ("orr x9, x9, x10, ror #5", 0xAACA_1529),
            ("eor x9, x9, x10", 0xCA0A_0129),
            ("ands x9, x9, x10", 0xEA0A_0129),
            ("mvn x9, x9", 0xAA29_03E9),
            ("tst x9, x10", 0xEA0A_013F),
            ("mov x9, x11", 0xAA0B_03E9),
            ("mov w9, w9", 0x2A09_03E9),
            ("and x9, x9, #0xff", 0x9240_1D29),
            ("and sp, x9, #-64", 0x927A_E53F),
            ("orr x9, x9, #0xf0f0f0f0f0f0f0f0", 0xB204_CD29),
            ("eor x9, x9, #1", 0xD240_0129),
            ("ands x9, x9, #0x5555555555555555", 0xF200_F129),
            ("tst x10, #7", 0xF240_095F),
            ("tst x9, #0x8000000000000000", 0xF241_013F),
            ("tst x9, #0xffffffffffffff00", 0xF278_DD3F),
            ("tst w9, #0xff", 0x7200_1D3F),
            ("tst w9, #0x80000001", 0x7201_053F),
            ("mov x9, #0", 0xD280_0009),
            ("mov x9, #-1", 0x9280_0009),
            ("mov x9, #-2", 0x9280_0029),
            ("mov w9, #-1", 0x1280_0009),
            ("mov x9, #0x12340000", 0xD2A2_4689),
            ("movz x9, #0xffff", 0xD29F_FFE9),
            ("movz x9, #1, lsl #48", 0xD2E0_0029),
            ("movk x9, #0x10, lsl #16", 0xF2A0_0209),
            ("movn w9, #5, lsl #16", 0x12A0_00A9),
            ("lsl x9, x9, #3", 0xD37D_F129),
            ("lsl w9, w9, #0", 0x5300_7D29),
            ("lsr x14, x9, #56", 0xD378_FD2E),
            ("asr x9, x9, #63", 0x937F_FD29),
            ("lsl w9, w9, #31", 0x5301_0129),
            ("lsl x9, x9, x10", 0x9ACA_2129),
            ("lsl w16, w16, w0", 0x1AC0_2210),
            ("lsr x0, x2, x9", 0x9AC9_2440),
            ("asr w0, w1, w30", 0x1ADE_2820),
            ("sxtb x9, w9", 0x9340_1D29),
            ("sxth w9, w9", 0x1300_3D29),
            ("sxtw x9, w10", 0x9340_7D49),
            ("uxtb w0, w0", 0x5300_1C00),
            ("uxth w9, w9", 0x5300_3D29),
            ("mul x9, x9, x10", 0x9B0A_7D29),
            ("umulh x4, x1, x3", 0x9BC3_7C24),
            ("udiv x11, x9, x10", 0x9ACA_092B),
            ("sdiv w11, w9, w10", 0x1ACA_0D2B),
            ("madd x9, x10, x11, x12", 0x9B0B_3149),
            ("msub x9, x11, x10, x9", 0x9B0A_A569),
            ("cset x9, eq", 0x9A9F_17E9),
            ("cset w9, hs", 0x1A9F_37E9),
            ("cset x9, le", 0x9A9F_C7E9),
            ("ldr x9, [x15]", 0xF940_01E9),
            ("ldr w9, [x10, #4]", 0xB940_0549),
            ("ldr x9, [sp, #32760]", 0xF97F_FFE9),
            ("str x9, [x15]", 0xF900_01E9),
            ("ldrb w14, [x0, #7]", 0x3940_1C0E),
            ("strb w13, [x10], #1", 0x3800_154D),
            ("ldrb w13, [x11, #-1]!", 0x385F_FD6D),
            ("ldrh w14, [x0, #8190]", 0x797F_FC0E),
            ("strh w14, [x0]", 0x7900_000E),
            ("ldrsb x9, [x10]", 0x3980_0149),
            ("ldrsb w9, [x10]", 0x39C0_0149),
            ("ldrsh x9, [x10]", 0x7980_0149),
            ("ldrsw x9, [x10]", 0xB980_0149),
            ("stp x29, x30, [sp, #-16]!", 0xA9BF_7BFD),
            ("stp x28, xzr, [sp, #-16]!", 0xA9BF_7FFC),
            ("ldp x29, x30, [sp], #16", 0xA8C1_7BFD),
            ("ldp x28, x29, [sp, #504]", 0xA95F_F7FC),
            ("stp x28, x29, [sp, #-512]", 0xA920_77FC),
            ("stp w1, w2, [x3, #-256]", 0x2920_0861),
            ("ldarb w9, [x10]", 0x08DF_FD49),
            ("ldarh w9, [x10]", 0x48DF_FD49),
            ("ldar w9, [x10]", 0x88DF_FD49),
            ("ldar x9, [x10]", 0xC8DF_FD49),
            ("stlrb w12, [x10]", 0x089F_FD4C),
            ("stlr x12, [x10]", 0xC89F_FD4C),
            ("ldxr w9, [x10]", 0x885F_7D49),
            ("ldaxrb w9, [x10]", 0x085F_FD49),
            ("ldaxrh w9, [x10]", 0x485F_FD49),
            ("ldaxr x9, [x10]", 0xC85F_FD49),
            ("stxr w13, x12, [x10]", 0xC80D_7D4C),
            ("stlxrb w13, w12, [x10]", 0x080D_FD4C),
            ("stlxrh w13, w12, [x10]", 0x480D_FD4C),
            ("stlxr w13, w12, [x10]", 0x880D_FD4C),
            ("stlxr w13, x12, [x10]", 0xC80D_FD4C),
            ("clrex", 0xD503_3F5F),
            ("dmb ish", 0xD503_3BBF),
            ("nop", 0xD503_201F),
            ("ret", 0xD65F_03C0),
            ("ret x1", 0xD65F_0020),
            ("br x17", 0xD61F_0220),
            ("blr x9", 0xD63F_0120),
            ("svc #0", 0xD400_0001),
            ("brk #1", 0xD420_0020),
        ] {
            let (word, fixups) = encoded(text).unwrap();
            assert_eq!(word, expected, "{text}: got {word:#010x}");
            assert!(fixups.is_empty(), "{text}");
        }
    }

    #[test]
    fn records_what_an_instruction_refers_to() {
        let at = |kind: fn(String) -> FixupKind| kind("S".to_string());
        for (text, expected, kind) in [
            ("b S", 0x1400_0000, at(FixupKind::A64B26)),
            ("bl S", 0x9400_0000, at(FixupKind::A64B26)),
            ("b.eq S", 0x5400_0000, at(FixupKind::A64B19)),
            ("b.hs S", 0x5400_0002, at(FixupKind::A64B19)),
            ("cbz w9, S", 0x3400_0009, at(FixupKind::A64B19)),
            ("cbnz x10, S", 0xB500_000A, at(FixupKind::A64B19)),
            ("tbz x1, #63, S", 0xB6F8_0001, at(FixupKind::A64TB14)),
            ("tbnz w9, #3, S", 0x3718_0009, at(FixupKind::A64TB14)),
            ("adrp x9, S", 0x9000_0009, at(FixupKind::A64Adrp)),
            ("adr x9, S", 0x1000_0009, at(FixupKind::A64Adr)),
            (
                "add x9, x9, :lo12:S",
                0x9100_0129,
                at(FixupKind::A64Lo12Abs),
            ),
        ] {
            let (word, fixups) = encoded(text).unwrap();
            assert_eq!(word, expected, "{text}: got {word:#010x}");
            assert_eq!(fixups.len(), 1, "{text}");
            assert_eq!((fixups[0].at, &fixups[0].kind), (0, &kind), "{text}");
        }
    }

    #[test]
    fn refuses_what_it_cannot_encode() {
        for text in [
            // GNU as knows none of these spellings.
            "add x015, x1, #1",
            "add x+5, x1, #1",
            "movz x1, #5,",
            "add x0,, x1",
            ", ret",
            // Register 31 would silently be the other one of xzr and sp.
            "add xzr, x1, #1",
            "adds sp, x1, #1",
            "add xzr, sp, x1",
            "and xzr, x1, #1",
            "orr x0, sp, x1",
            "mul x0, x1, sp",
            "add x0, x1, sp",
            "mov sp, xzr",
            "ldr x0, [xzr]",
            // Mixed or impossible widths.
            "add x0, x1, w2",
            "ldr x0, [w1]",
            "ldp x0, w1, [sp]",
            "umulh w0, w1, w2",
            "sxtw x0, x1",
            "strb x0, [x1]",
            "ldarb x9, [x10]",
            "stxr x13, x12, [x10]",
            // Values outside their field.
            "add x9, x9, #4096",
            "add x9, x9, #-1",
            "add x9, x9, #1, lsl #13",
            "add x0, x1, x2, ror #3",
            "add x0, x1, x2, lsl #64",
            "orr w0, w1, w2, lsl #32",
            "lsl w0, w1, #32",
            "lsr x0, x1, #64",
            "tbz w0, #32, S",
            "and x0, x0, #0",
            "and x0, x0, #0xffffffffffffffff",
            "and x0, x0, #0x1234",
            "bic x0, x0, #1",
            "and w0, w0, #0x1ffffffff",
            "mov x9, #0x123456789",
            "movz x0, #65536",
            "movz w0, #1, lsl #32",
            "movk x0, #1, lsl #8",
            "svc #65536",
            "ldr x9, [x10, #3]",
            "ldr x9, [x10, #-8]",
            "ldr x9, [x10, #32768]",
            "str x9, [x10, #256]!",
            "ldr x9, [x10], #-257",
            "ldp x0, x1, [sp, #512]",
            "ldp x0, x1, [sp, #4]",
            "ldar x9, [x10, #8]",
            // Leading zeros mean octal to an assembler.
            "add x0, x0, #010",
            // Privileged, floating-point and unknown instructions.
            "msr daifset, #2",
            "mrs x0, nzcv",
            "wfi",
            "isb",
            "fadd s0, s1, s2",
            "ldr q0, [x10]",
            "fmov x0, d0",
            "cset x9, al",
            "add x0, x0",
            "nop x0",
            "bl x1",
            "bogus x9",
            ".inst 0xd503201f",
        ] {
            assert!(encoded(text).is_err(), "accepted: {text}");
        }
    }
}
