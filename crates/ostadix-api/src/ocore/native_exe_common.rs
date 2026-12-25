//! What the `--emit exe` linker and its instruction encoders share.

use std::ops::RangeInclusive;

use super::assembly::{Instruction, Isa};

/// What `_start` leaves to the code that called it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Returned {
    /// It does not return.
    Never,
    Nothing,
    /// The exit status of the process.
    Status,
}

/// What an executable needs from an instruction set.
pub(super) trait Machine: Isa {
    const ELF_MACHINE: u16;
    /// Segments with different permissions never share a page of this size.
    const PAGE: u64;
    /// The instruction that fills a gap between others.
    const NOP: &'static [u8];

    /// The code between the kernel and `_start`, which can take a pointer to
    /// the initial process stack.
    fn process_entry(takes_stack: bool, returned: Returned) -> Vec<Instruction<Self>>;

    /// Append the machine code of `instruction` to `bytes`, and to `fixups`
    /// what depends on final addresses, at offsets in `bytes`. `long` asks a
    /// branch for its far form. An instruction outside the supported subset is
    /// an error, and leaves nothing behind.
    fn encode(
        instruction: &Instruction<Self>,
        long: bool,
        bytes: &mut Vec<u8>,
        fixups: &mut Vec<Fixup>,
    ) -> Result<(), String>;
}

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
