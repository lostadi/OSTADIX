// Static result provenance over the lifted SSA. Split the ABI argument into
// zero and a symbolic *arbitrary* nonzero value; never sample concrete inputs.
// Unknown facts cannot establish an expected result. Flags are tracked through
// their actual SSA producers and intervening architectural writes.
use super::super::native_machine_ir::*;
use super::{Step, TransferRole};
use anyhow::{ensure, Result};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fact {
    Unknown,
    InitialResult,
    Known(u64),
    // Original nonzero value XOR a known mask. AArch64 CSINC selects
    // its result with two XORs and a sign-extended predicate mask.
    ArgumentXor(u64),
    // Only the AArch64 Z bit needs to survive packing with unknown N/C/V.
    Nzcv { known: u64, ones: u64 },
}
use Fact::*;

fn nzcv(value: Fact) -> (u64, u64) {
    match value {
        Known(n) => (15, n),
        Nzcv { known, ones } => (known, ones),
        _ => (0, 0),
    }
}

fn binary(kind: BinaryKind, x: Fact, y: Fact, width: u16) -> Fact {
    use BinaryKind::*;
    let mask = u64::MAX >> (64 - width);
    match (kind, x, y) {
        (Xor, InitialResult, InitialResult) => Known(0),
        (Xor, ArgumentXor(m), Known(n)) | (Xor, Known(n), ArgumentXor(m)) => ArgumentXor(m ^ n),
        (Xor, Known(a), Known(b)) => Known(a ^ b),
        (WrappingAdd, Known(a), Known(b)) => Known(a.wrapping_add(b) & mask),
        (WrappingAdd | WrappingSub, a, Known(0)) | (WrappingAdd, Known(0), a) => a,
        (And, _, Known(0)) => Known(0),
        (And, a, Known(n)) if n == mask => a,
        (And, Known(a), Known(b)) => Known(a & b),
        (Or, Known(a), Known(b)) => Known(a | b),
        (RotateRightModuloWidth, a, Known(n)) if width == 4 => {
            let (known, ones) = nzcv(a);
            let rotate = |v: u64| ((v | v << 4) >> (n % 4)) & 15;
            Nzcv {
                known: rotate(known),
                ones: rotate(ones),
            }
        }
        (Or, a, b) if width == 4 => {
            let (ak, av) = nzcv(a);
            let (bk, bv) = nzcv(b);
            Nzcv {
                known: av | bv | (ak & bk),
                ones: av | bv,
            }
        }
        (And, Nzcv { known, ones }, Known(n)) if n & !known == 0 => Known(ones & n),
        _ => Unknown,
    }
}

fn compare(kind: CompareKind, x: Fact, y: Fact) -> Fact {
    use CompareKind::*;
    match (kind, x, y) {
        (Equal, Known(a), Known(b)) => Known(u64::from(a == b)),
        (UnsignedLess, Known(a), Known(b)) => Known(u64::from(a < b)),
        (Equal, ArgumentXor(0), Known(0)) | (UnsignedLess, ArgumentXor(0), Known(1)) => Known(0),
        _ => Unknown,
    }
}

pub(super) fn check(abi: MachineAbi, role: TransferRole, steps: &[Step]) -> Result<()> {
    use MachineOperation::*;
    use PhysicalRegister as Reg;
    let (argument, result, width, flag_width) = match abi {
        MachineAbi::SysvAmd64 => (
            Reg::X86Gpr { name: X86Gpr::Rsi },
            Reg::X86Gpr { name: X86Gpr::Rax },
            32,
            1,
        ),
        MachineAbi::Aapcs64 => (
            Reg::Aarch64Gpr { index: 1 },
            Reg::Aarch64Gpr { index: 0 },
            32,
            4,
        ),
        // LP64D requires sign-extended i32 arguments and return values.
        // Retain the whole incoming word, including its high bits.
        MachineAbi::RiscvLp64d => (
            Reg::RiscvGpr { index: 11 },
            Reg::RiscvGpr { index: 10 },
            64,
            0,
        ),
        MachineAbi::RiscvLp64 => anyhow::bail!("no LP64 soft-float transfer result"),
    };
    let cases: &[(Fact, Fact)] = match role {
        TransferRole::Save => &[(Unknown, Known(0))],
        TransferRole::Restore => &[(Known(0), Known(1)), (ArgumentXor(0), ArgumentXor(0))],
    };
    for &(input, expected) in cases {
        let mut values = Vec::<Fact>::new();
        let mut widths = Vec::new();
        let mut flags = Unknown;
        let mut output = InitialResult;
        for step in steps {
            let Step::Primitive(inst) = step else {
                continue;
            };
            let bits = inst.result.map_or(0, |s| s.bits);
            ensure!(
                inst.result.is_none() || (1..=64).contains(&bits),
                "unsupported transfer scalar"
            );
            let fact = match &inst.operation {
                Constant { little_endian } => {
                    let mut bytes = [0; 8];
                    bytes[..little_endian.len()].copy_from_slice(little_endian);
                    Known(u64::from_le_bytes(bytes))
                }
                ReadRegister { view } if view.low_bit == 0 && view.bits == width => {
                    if view.register == result {
                        // A prior whole-register constant may have nonzero high
                        // bits. CMP on W0/EAX observes only the low 32 bits.
                        match output {
                            Known(n) if width == 32 => Known(n & u64::from(u32::MAX)),
                            fact => fact,
                        }
                    } else if view.register == argument {
                        input
                    } else {
                        Unknown
                    }
                }
                WriteRegister { view, value, mode } if view.register == result => {
                    let canonical = view.low_bit == 0
                        && ((view.bits == width && *mode == WriteMode::ZeroExtendStorage)
                            || (view.bits == 64 && *mode == WriteMode::WholeStorage));
                    ensure!(canonical, "partial transfer result write");
                    output = match values[*value] {
                        known @ Known(_) => known,
                        fact if view.bits == width => fact,
                        _ => Unknown,
                    };
                    Unknown
                }
                WriteRegister { view, .. } if view.register == argument => {
                    anyhow::bail!("overwritten transfer argument")
                }
                ReadFlags { view } if view.low_bit == 0 && view.bits == flag_width => flags,
                WriteFlags { view, value } if view.low_bit < flag_width => {
                    flags = if view.low_bit == 0 && view.bits == flag_width {
                        values[*value]
                    } else {
                        Unknown
                    };
                    Unknown
                }
                InvalidateRegister { view } if view.low_bit < flag_width => {
                    flags = Unknown;
                    Unknown
                }
                Binary { kind, lhs, rhs } => binary(*kind, values[*lhs], values[*rhs], bits),
                Compare { kind, lhs, rhs } => compare(*kind, values[*lhs], values[*rhs]),
                Cast { kind, value } => match (kind, values[*value]) {
                    (ExtensionKind::ZeroExtend, Known(n)) => Known(n),
                    // The only four-bit scalar producers are NZCV packing.
                    (ExtensionKind::ZeroExtend, _) if bits == 4 && widths[*value] == 1 => {
                        Nzcv { known: 14, ones: 0 }
                    }
                    (ExtensionKind::SignExtend, Known(0)) => Known(0),
                    (ExtensionKind::SignExtend, Known(1)) if widths[*value] == 1 => {
                        Known(u64::MAX >> (64 - bits))
                    }
                    _ => Unknown,
                },
                _ => Unknown,
            };
            if inst.result.is_some() {
                widths.push(bits);
                values.push(fact);
            }
        }
        ensure!(output == expected, "wrong transfer return-value provenance");
    }
    Ok(())
}
