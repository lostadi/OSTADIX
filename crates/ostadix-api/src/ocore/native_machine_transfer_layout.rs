// Check the provenance of continuation words in lifted SSA. This is a
// bounded static origin analysis, not an evaluator of arbitrary machine code.
// All offsets describe one selected register-only layout, not ABI mandates.
use super::super::native_machine_ir::*;
use super::{Effect, Step, TransferRole};
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeMap;

type Reg = PhysicalRegister;

pub(super) struct Layout {
    buffer: Reg,
    stack: Reg,
    link: Reg,
    slots: BTreeMap<u64, Reg>,
    scratch: Vec<Reg>,
}

impl Layout {
    pub(super) fn selected(abi: MachineAbi) -> Result<Self> {
        use X86Gpr::*;
        let x86 = |name| Reg::X86Gpr { name };
        let arm = |index| Reg::Aarch64Gpr { index };
        let rv = |index| Reg::RiscvGpr { index };
        let mut slots = BTreeMap::new();
        let mut words = |start, registers: Vec<Reg>| {
            slots.extend((start..).step_by(8).zip(registers));
        };
        let (buffer, stack, link, scratch) = match abi {
            MachineAbi::SysvAmd64 => {
                words(
                    0,
                    vec![
                        x86(Rbx),
                        x86(Rbp),
                        x86(R12),
                        x86(R13),
                        x86(R14),
                        x86(R15),
                        x86(Rsp),
                        Reg::X86Pc,
                    ],
                );
                (x86(Rdi), x86(Rsp), Reg::X86Pc, vec![x86(Rax), x86(Rdx)])
            }
            MachineAbi::Aapcs64 => {
                words(0, (19..=30).map(arm).collect());
                words(104, vec![Reg::Aarch64Sp]);
                words(
                    112,
                    (8..=15).map(|index| Reg::Aarch64Vector { index }).collect(),
                );
                (arm(0), Reg::Aarch64Sp, arm(30), vec![arm(0), arm(2)])
            }
            MachineAbi::RiscvLp64d => {
                let preserved = (8..=9).chain(18..=27);
                words(0, preserved.clone().map(rv).collect());
                words(96, vec![rv(2), rv(1)]);
                words(
                    112,
                    preserved.map(|index| Reg::RiscvFpr { index }).collect(),
                );
                (rv(10), rv(2), rv(1), vec![rv(10)])
            }
            MachineAbi::RiscvLp64 => bail!("no LP64 soft-float transfer layout"),
        };
        Ok(Self {
            buffer,
            stack,
            link,
            slots,
            scratch,
        })
    }

    fn entry(&self, register: Reg) -> Origin {
        // x86 RET consumes the caller's saved PC. The resumed SP must
        // therefore be the entry stack plus one word, not the entry stack.
        let popped = self.link == Reg::X86Pc && register == self.stack;
        Origin::Entry(register, if popped { 8 } else { 0 })
    }

    pub(super) fn check(&self, role: TransferRole, steps: &[Step]) -> Result<()> {
        use MachineOperation::*;
        use Origin::*;
        let save = role == TransferRole::Save;
        let mut remaining = self.slots.clone();
        let mut regs = BTreeMap::new();
        let mut values = Vec::new();
        let mut pc = Unknown;
        for step in steps {
            let inst = match step {
                Step::Primitive(inst) => inst,
                Step::Control {
                    operation: Effect::SetStackPointer { view, value },
                    ..
                } => {
                    ensure!(view.register == self.stack, "wrong SP register");
                    regs.insert(self.stack, values[*value]);
                    continue;
                }
                Step::Control {
                    operation: Effect::TransferPc { value, .. },
                    ..
                } => {
                    pc = values[*value];
                    continue;
                }
            };
            let origin = match &inst.operation {
                Aarch64WriteStack { .. } | Aarch64Nop | Aarch64GotPage { .. } | Aarch64GotOffset { .. } =>
                    bail!("AArch64 transfer needs a source-reconstructed unit"),
                X86RipAddress { .. } => bail!("symbolic address outside register transfer profile"),
                X86RepeatMoveQword { .. } | X86RepeatStoreByte { .. } => bail!("unsupported restartable store in nonlocal transfer"),
                X86Divide { .. } => bail!("unsupported divide fault in nonlocal transfer"),
                AdjustStack { .. } | RestoreX86Frame { .. } | RestoreRv64Stack { .. } => bail!("unsupported stack effect in nonlocal transfer"),
                Constant { little_endian } if little_endian.len() == 8 => {
                    Number(u64::from_le_bytes(little_endian.as_slice().try_into()?))
                }
                ReadRegister { view } if view.low_bit == 0 => regs
                    .get(&view.register)
                    .copied()
                    .unwrap_or(Entry(view.register, 0)),
                WriteRegister { view, value, .. } => {
                    ensure!(
                        self.scratch.contains(&view.register)
                            || (!save && self.slots.values().any(|reg| *reg == view.register)),
                        "unmodeled register write at {}",
                        inst.source_item
                    );
                    let whole = view.low_bit == 0 && view.bits == 64;
                    regs.insert(view.register, if whole { values[*value] } else { Unknown });
                    Unknown
                }
                InvalidateRegister { view } => {
                    ensure!(
                        matches!(view.register, Reg::X86Flags | Reg::Aarch64Nzcv),
                        "unmodeled register invalidation"
                    );
                    Unknown
                }
                Binary { kind: BinaryKind::WrappingMul, .. } => {
                    bail!("multiply outside register transfer profile")
                }
                Binary {
                    kind: BinaryKind::WrappingAdd,
                    lhs,
                    rhs,
                } => match (values[*lhs], values[*rhs]) {
                    (origin, Number(0)) | (Number(0), origin) => origin,
                    (Entry(reg, off), Number(n)) | (Number(n), Entry(reg, off)) => Entry(
                        reg,
                        off.checked_add(n)
                            .context("transfer displacement overflow")?,
                    ),
                    _ => Unknown,
                },
                Binary {
                    kind: BinaryKind::And,
                    lhs,
                    rhs,
                } if values[*rhs] == Number(!1) => {
                    // The RV64 JALR target is the link with bit zero cleared.
                    match values[*lhs] {
                        Entry(reg, 0) if reg == self.link => MaskedLink,
                        Loaded(off) if self.slots.get(&off) == Some(&self.link) => MaskedSlot,
                        _ => Unknown,
                    }
                }
                Load { address, .. } => {
                    ensure!(
                        inst.result.is_some_and(|r| r.bits == 64),
                        "partial transfer load"
                    );
                    match values[*address] {
                        Entry(base, 0) if save && self.link == Reg::X86Pc && base == self.stack => {
                            Entry(Reg::X86Pc, 0)
                        }
                        Entry(base, off) if !save && base == self.buffer => {
                            remaining
                                .remove(&off)
                                .context("unexpected or duplicate restore slot")?;
                            Loaded(off)
                        }
                        _ => bail!("unmodeled load at {}", inst.source_item),
                    }
                }
                Store { address, value, .. } => {
                    let Entry(base, off) = values[*address] else {
                        bail!("unmodeled store address")
                    };
                    ensure!(
                        save && base == self.buffer,
                        "unmodeled store at {}",
                        inst.source_item
                    );
                    let reg = remaining
                        .remove(&off)
                        .context("unexpected or duplicate save slot")?;
                    ensure!(
                        values[*value] == self.entry(reg),
                        "wrong origin for saved slot {off}"
                    );
                    Unknown
                }
                // Flags and arithmetic not used by the transfer addresses or
                // continuation words still have to re-lift exactly in plan().
                Constant { .. }
                | ReadRegister { .. }
                | ReadFlags { .. }
                | WriteFlags { .. }
                | Cast { .. }
                | Binary { .. }
                | Compare { .. } => Unknown,
            };
            if let Some(result) = inst.result {
                values.push(if result.bits == 64 { origin } else { Unknown });
            }
        }
        ensure!(
            remaining.is_empty(),
            "incomplete transfer slots: {remaining:?}"
        );
        for (&off, &reg) in &self.slots {
            let expected = if save { self.entry(reg) } else { Loaded(off) };
            if reg != Reg::X86Pc {
                let final_word = regs.get(&reg).copied().unwrap_or(Entry(reg, 0));
                ensure!(
                    final_word == expected,
                    "wrong final register for transfer slot {off}"
                );
            }
            if reg == self.link {
                let expected_pc = match (reg, save) {
                    (Reg::RiscvGpr { .. }, true) => MaskedLink,
                    (Reg::RiscvGpr { .. }, false) => MaskedSlot,
                    _ => expected,
                };
                ensure!(pc == expected_pc, "wrong terminal PC provenance");
            }
        }
        Ok(())
    }
}

// Only 64-bit origins are propagated. Unknown arithmetic or a partial write
// cannot subsequently be used as a continuation word or a memory address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    Entry(Reg, u64),
    Number(u64),
    Loaded(u64),
    MaskedLink,
    MaskedSlot,
    Unknown,
}
