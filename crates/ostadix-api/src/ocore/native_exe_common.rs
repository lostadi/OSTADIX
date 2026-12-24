//! What the `--emit exe` linker and its instruction encoders share: fixups and
//! the lexical rules of codegen assembly.

use std::ops::RangeInclusive;

/// A field whose value depends on final addresses. `Fixup::at` is the offset
/// of the field itself on x86-64 and of the instruction word elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixupKind {
    /// x86-64 short jump: 8 bits from the end of the field.
    Rel8(String),
    /// x86-64 call/jmp/jcc: 32 bits from the end of the field.
    Rel32(String),
    /// x86-64 [rip+symbol]: 32 bits from the end of the field.
    RipRel32(String),
    /// A 64-bit address in data.
    Abs64(String),
    /// AArch64 b/bl.
    A64B26(String),
    /// AArch64 b.cond/cbz/cbnz.
    A64B19(String),
    /// AArch64 tbz/tbnz.
    A64TB14(String),
    /// AArch64 adrp: the distance in 4 KiB pages.
    A64Adrp(String),
    /// AArch64 adr: the distance in bytes.
    A64Adr(String),
    /// AArch64 add: the low 12 bits of the address.
    A64Lo12Abs(String),
    /// RISC-V jal.
    RvJal(String),
    /// A RISC-V jal that also has a form with a longer reach.
    RvJump(String),
    /// RISC-V conditional branch.
    RvBranch(String),
    /// The auipc of a RISC-V pc-relative pair.
    RvAuipcPcRel(String),
    /// The low half of a pair whose auipc is at the given section offset.
    RvLo12PcRel(String, usize),
}

impl FixupKind {
    pub(super) fn symbol(&self) -> &str {
        match self {
            Self::Rel8(symbol)
            | Self::Rel32(symbol)
            | Self::RipRel32(symbol)
            | Self::Abs64(symbol)
            | Self::A64B26(symbol)
            | Self::A64B19(symbol)
            | Self::A64TB14(symbol)
            | Self::A64Adrp(symbol)
            | Self::A64Adr(symbol)
            | Self::A64Lo12Abs(symbol)
            | Self::RvJal(symbol)
            | Self::RvJump(symbol)
            | Self::RvBranch(symbol)
            | Self::RvAuipcPcRel(symbol)
            | Self::RvLo12PcRel(symbol, _) => symbol,
        }
    }

    /// For a branch that also has a longer form: the distances from
    /// `Fixup::at` its compact form covers.
    pub(super) fn compact_reach(&self) -> Option<RangeInclusive<i64>> {
        match self {
            Self::Rel8(_) => Some(-127..=128),
            Self::RvBranch(_) => Some(-4096..=4094),
            Self::RvJump(_) => Some(-0x10_0000..=0xF_FFFE),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Fixup {
    pub at: usize,
    pub kind: FixupKind,
}

/// A decimal or 0x-hexadecimal literal in `i64::MIN..=u64::MAX`, kept at full
/// precision so that each use can check it against its own field.
pub(super) fn parse_int(text: &str) -> Option<i128> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if !digits.bytes().all(|digit| digit.is_ascii_alphanumeric()) {
        return None;
    }
    let magnitude = match digits.strip_prefix("0x") {
        // An assembler reads a leading zero as octal.
        None if digits.len() > 1 && digits.starts_with('0') => return None,
        Some(hex) => u64::from_str_radix(hex, 16),
        None => digits.parse::<u64>(),
    };
    let magnitude = i128::from(magnitude.ok()?);
    let value = if negative { -magnitude } else { magnitude };
    (value >= i128::from(i64::MIN)).then_some(value)
}

/// A decimal number written the one usual way: no sign and no leading zero.
pub(super) fn parse_decimal(text: &str) -> Option<u32> {
    let digits = text.bytes().all(|digit| digit.is_ascii_digit());
    let plain = digits && (text == "0" || !text.starts_with('0'));
    text.parse().ok().filter(|_| plain)
}

pub(super) fn is_symbol(text: &str) -> bool {
    let named = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$');
    text.chars().all(named) && text.starts_with(|c: char| !c.is_ascii_digit())
}

/// Split an instruction or directive from its operands.
pub(super) fn split_mnemonic(text: &str) -> (&str, &str) {
    match text.split_once(char::is_whitespace) {
        Some((mnemonic, rest)) => (mnemonic, rest.trim_start()),
        None => (text, ""),
    }
}
