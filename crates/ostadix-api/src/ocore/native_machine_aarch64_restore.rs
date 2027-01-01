// Structural evidence for the guarded AAPCS64 continuation layout. This
// assumes normal return with x0, x1, SP and the saved frame intact. Neither
// that external contract nor the GOT contents are established by this check.
use super::super::native_ir::ValueId;
use super::super::native_machine_ir::*;
use super::{fail, require, Result};
use MachineOperation::*;

fn word(register: PhysicalRegister) -> RegisterView {
    RegisterView {
        register,
        low_bit: 0,
        bits: 64,
    }
}
fn x(index: u8) -> RegisterView {
    word(PhysicalRegister::Aarch64Gpr { index })
}
fn d(index: u8) -> RegisterView {
    word(PhysicalRegister::Aarch64Vector { index })
}
fn sp() -> RegisterView {
    word(PhysicalRegister::Aarch64Sp)
}
fn check_interface(body: &MachineBodyContract) -> Result<()> {
    let entry = &body.interface.entry;
    let exit = &body.interface.exits[0];
    let pc = word(PhysicalRegister::Aarch64Pc);
    let inputs = [x(0), x(1), x(29), x(30), sp(), pc];
    let outputs = [x(0), sp(), pc]
        .into_iter()
        .chain((19..=30).map(x))
        .chain((8..=15).map(|i| RegisterView { bits: 128, ..d(i) }));
    require(
        entry.policy == EntryPolicy::NoImplicitFrameOrScratch
            && entry.initialized.len() == inputs.len()
            && inputs.iter().all(|v| entry.initialized.contains(v))
            && exit.kind == ExitKind::RestoredContinuation
            && exit.preserved.is_empty()
            && exit.outputs.len() == 23
            && outputs.into_iter().all(|v| exit.outputs.contains(&v)),
        "AArch64 restore needs buffer, value, frame and full continuation outputs",
    )
}

// Offset changes apply to the declared x0 CFA even while SP changes.
// The relative save directives are not evidence of a usable unwinder.
fn check_directives(
    body: &MachineBodyContract,
    inventory: &SelectedInstructionInventory,
) -> Result<()> {
    use MachineDirective::*;
    let mut expected = vec![
        (0, CfiStart),
        (
            1,
            CfiDefCfa {
                register: x(0),
                offset: 0,
            },
        ),
    ];
    let saved = (19..=30).map(x).chain((8..=15).map(d));
    for (i, register) in saved.clone().enumerate() {
        let offset = (i as i64 + if i >= 12 { 2 } else { 0 }) * 8;
        expected.push((1, CfiSaved { register, offset }));
    }
    expected.extend([
        (2, CfiAdjustCfaOffset { delta: 16 }),
        (
            2,
            CfiRelativeOffset {
                register: x(29),
                offset: 0,
            },
        ),
        (
            2,
            CfiRelativeOffset {
                register: x(30),
                offset: 8,
            },
        ),
        (5, CfiAdjustCfaOffset { delta: -16 }),
        (5, CfiRestore { register: x(29) }),
        (5, CfiRestore { register: x(30) }),
    ]);
    expected.extend(saved.map(|register| (19, CfiSameValue { register })));
    expected.push((29, CfiEnd));
    let mut pc = 0;
    let mut actual = body.directives.iter();
    let mut rules = expected.into_iter();
    for item in &inventory.items {
        match item.kind {
            SourceItemKind::Instruction => pc += 1,
            SourceItemKind::Label if pc == 0 => {}
            SourceItemKind::CfiDirective => {
                let r = actual
                    .next()
                    .ok_or_else(|| fail("missing AArch64 restore CFI"))?;
                require(
                    item.id == r.source_item && rules.next() == Some((pc, r.directive.clone())),
                    "AArch64 restore CFI disagrees with the frame or saved slots",
                )?;
            }
            _ => return Err(fail("unexpected record in AArch64 restore")),
        }
    }
    require(
        pc == 29 && rules.next().is_none() && actual.next().is_none(),
        "incomplete AArch64 restore",
    )
}

// Check scalar provenance independently of register definedness and the
// unit's source replay. A matching set of initialized outputs alone would
// also allow a branch through the incoming LR or a different stack slot.
struct Trace<'a>(&'a [MachineInstruction]);
impl Trace<'_> {
    fn take(&mut self, op: MachineOperation) -> Result<Option<Scalar>> {
        let (i, rest) = self
            .0
            .split_first()
            .ok_or_else(|| fail("truncated AArch64 restore"))?;
        require(
            i.operation == op,
            &format!(
                "unexpected AArch64 restore operation at record {}",
                i.source_item
            ),
        )?;
        self.0 = rest;
        Ok(i.result)
    }
    fn value(&mut self, op: MachineOperation) -> Result<ValueId> {
        self.take(op)?
            .filter(|v| v.bits == 64)
            .map(|v| v.id)
            .ok_or_else(|| fail("AArch64 restore needs full words"))
    }
    fn effect(&mut self, op: MachineOperation) -> Result<()> {
        require(
            self.take(op)?.is_none(),
            "unexpected AArch64 restore result",
        )
    }
    fn read(&mut self, view: RegisterView) -> Result<ValueId> {
        self.value(ReadRegister { view })
    }
    fn write(&mut self, view: RegisterView, value: ValueId) -> Result<()> {
        let mode = if matches!(view.register, PhysicalRegister::Aarch64Vector { .. }) {
            WriteMode::ZeroExtendStorage
        } else {
            WriteMode::WholeStorage
        };
        self.effect(WriteRegister { view, value, mode })
    }
    fn add(&mut self, lhs: ValueId, offset: i64) -> Result<ValueId> {
        let rhs = self.value(Constant {
            little_endian: offset.to_le_bytes().to_vec(),
        })?;
        self.value(Binary {
            kind: BinaryKind::WrappingAdd,
            lhs,
            rhs,
        })
    }
    fn load(&mut self, address: ValueId) -> Result<ValueId> {
        self.value(Load {
            address,
            alignment: 1,
        })
    }
    fn pair(&mut self, base: ValueId, offset: i64, a: RegisterView, b: RegisterView) -> Result<()> {
        let slot = self.add(base, offset)?;
        let first = self.load(slot)?;
        let next = self.add(slot, 8)?;
        let second = self.load(next)?;
        self.write(a, first)?;
        self.write(b, second)
    }
    fn frame(&mut self) -> Result<()> {
        self.effect(Aarch64Nop)?;
        let base = self.read(sp())?;
        let slot = self.add(base, -16)?;
        let fp = self.read(x(29))?;
        self.effect(Store {
            address: slot,
            value: fp,
            alignment: 1,
        })?;
        let next = self.add(slot, 8)?;
        let lr = self.read(x(30))?;
        self.effect(Store {
            address: next,
            value: lr,
            alignment: 1,
        })?;
        self.effect(Aarch64WriteStack {
            value: slot,
            kind: Aarch64StackWrite::PreIndexed,
        })?;
        let base = self.read(sp())?;
        self.write(x(29), base)?;
        require(
            self.0.is_empty(),
            "unexpected operation before AArch64 restore helper",
        )
    }
    fn demangle(&mut self, dst: RegisterView, guard: &str) -> Result<()> {
        let page = self.value(Aarch64GotPage {
            symbol: guard.into(),
        })?;
        self.write(x(2), page)?;
        let lhs = self.read(x(2))?;
        let rhs = self.value(Aarch64GotOffset {
            symbol: guard.into(),
        })?;
        let address = self.value(Binary {
            kind: BinaryKind::WrappingAdd,
            lhs,
            rhs,
        })?;
        let pointer = self.load(address)?;
        self.write(x(2), pointer)?;
        let base = self.read(x(2))?;
        let address = self.add(base, 0)?;
        let value = self.load(address)?;
        self.write(x(3), value)?;
        let lhs = self.read(x(4))?;
        let rhs = self.read(x(3))?;
        let value = self.value(Binary {
            kind: BinaryKind::Xor,
            lhs,
            rhs,
        })?;
        self.write(dst, value)
    }

    // The original CMP and CSEL NE opcodes are checked before lifting.
    // Arithmetic expansion is owned by the ordinary AArch64 lifter. Only
    // pure arithmetic may intervene between these reads and writes.
    fn arithmetic(&mut self) {
        while let Some((i, rest)) = self.0.split_first() {
            if !matches!(
                i.operation,
                Constant { .. } | Binary { .. } | Cast { .. } | Compare { .. }
            ) {
                break;
            }
            self.0 = rest;
        }
    }

    fn value_selection(&mut self) -> Result<()> {
        let flags = RegisterView {
            register: PhysicalRegister::Aarch64Nzcv,
            low_bit: 0,
            bits: 4,
        };
        let lhs = self.read(x(1))?;
        let rhs = self.value(Constant {
            little_endian: vec![0; 8],
        })?;
        self.value(Binary {
            kind: BinaryKind::WrappingSub,
            lhs,
            rhs,
        })?;
        self.arithmetic();
        let Some((i, rest)) = self.0.split_first() else {
            return Err(fail("missing CMP flags"));
        };
        require(
            matches!(i.operation,WriteFlags{view,..} if view==flags),
            "restore must compare x1 with zero",
        )?;
        self.0 = rest;
        let one = self.value(Constant {
            little_endian: 1_u64.to_le_bytes().to_vec(),
        })?;
        self.write(x(0), one)?;
        self.read(x(1))?;
        self.read(x(0))?;
        self.take(ReadFlags { view: flags })?;
        self.arithmetic();
        let Some((i, rest)) = self.0.split_first() else {
            return Err(fail("missing CSEL result"));
        };
        require(
            matches!(i.operation,WriteRegister{view,mode:WriteMode::WholeStorage,..} if view==x(0)),
            "restore must set x0 from the full-width selection",
        )?;
        self.0 = rest;
        Ok(())
    }
}

pub(super) fn verify(
    body: &MachineBodyContract,
    inventory: &SelectedInstructionInventory,
) -> Result<()> {
    require(
        body.profile.features
            == [
                StateFeature::UserRegisterBits,
                StateFeature::ScalableMatrixZa,
            ],
        "AArch64 restore must retain the outstanding ZA feature",
    )?;
    check_interface(body)?;
    check_directives(body, inventory)?;
    let [first, second] = body.blocks.as_slice() else {
        return Err(fail("missing restore block"));
    };
    Trace(&first.instructions).frame()?;
    let mut trace = Trace(&second.instructions);
    let base = trace.read(sp())?;
    trace.pair(base, 0, x(29), x(30))?;
    let value = trace.add(base, 16)?;
    trace.effect(Aarch64WriteStack {
        value,
        kind: Aarch64StackWrite::PostIndexed,
    })?;
    for n in (19..=29).step_by(2) {
        let base = trace.read(x(0))?;
        trace.pair(
            base,
            i64::from(n - 19) * 8,
            x(n),
            if n == 29 { x(4) } else { x(n + 1) },
        )?;
    }
    let Some(MachineInstruction {
        operation: Aarch64GotPage { symbol: guard },
        ..
    }) = trace.0.first()
    else {
        return Err(fail("return address requires a GOT-based guard"));
    };
    trace.demangle(x(30), guard)?;
    for n in (8..=14).step_by(2) {
        let base = trace.read(x(0))?;
        trace.pair(base, 112 + i64::from(n - 8) * 8, d(n), d(n + 1))?;
    }
    let base = trace.read(x(0))?;
    let slot = trace.add(base, 104)?;
    let saved = trace.load(slot)?;
    trace.write(x(4), saved)?;
    trace.demangle(x(5), guard)?;
    let value = trace.read(x(5))?;
    trace.effect(Aarch64WriteStack {
        value,
        kind: Aarch64StackWrite::Restore,
    })?;
    trace.value_selection()?;
    let stack_pointer = trace.read(sp())?;
    let program_counter = trace.read(x(30))?;
    require(
        trace.0.is_empty()
            && second.terminator.control
                == MachineControl::Aarch64Resume {
                    stack_pointer,
                    program_counter,
                },
        "AArch64 restore must resume with the installed SP and LR",
    )
}
