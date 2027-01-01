// Leaf candidates for the selected register-only jump profiles.
// No original instruction syntax, bytes, host callback or opaque operation
// reaches instruction selection. The only retained names are typed aliases.
// The resulting plan must still pass an independent semantic and object check.
use super::super::native_machine_ir::*;
use super::{
    identity, lower, reader, Binding as Input, Effect, Mechanism, Step, Syntax, TransferPlan,
};
use anyhow::{bail, ensure, Context, Result};

// Derive candidates from ordered effects. Each candidate must re-lift to
// the entire typed sequence before any assembly leaves the private selector.
fn reg_name(view: RegisterView) -> Result<String> {
    ensure!(view.low_bit == 0, "partial register");
    let n = match view.register {
        PhysicalRegister::X86Gpr { name } => {
            let raw = serde_json::to_value(name)?;
            let raw = raw.as_str().context("invalid register name")?;
            match view.bits {
                64 => format!("%{raw}"),
                32 if raw.as_bytes()[1].is_ascii_digit() => format!("%{raw}d"),
                32 => format!("%e{}", &raw[1..]),
                _ => bail!("no x86 register view"),
            }
        }
        PhysicalRegister::Aarch64Gpr { index } if view.bits == 64 => format!("x{index}"),
        PhysicalRegister::Aarch64Gpr { index } if view.bits == 32 => format!("w{index}"),
        PhysicalRegister::Aarch64Vector { index } if view.bits == 64 => format!("d{index}"),
        PhysicalRegister::Aarch64Sp if view.bits == 64 => "sp".into(),
        PhysicalRegister::RiscvGpr { index } if view.bits == 64 => format!("x{index}"),
        PhysicalRegister::RiscvFpr { index } if view.bits == 64 => format!("f{index}"),
        _ => bail!("unsupported register"),
    };
    Ok(n)
}

fn site(step: &Step) -> SourceItemId {
    match step {
        Step::Primitive(i) => i.source_item,
        Step::Control { source_item, .. } => *source_item,
    }
}

// Shape-based candidate proposals are not the verification gate.
fn candidate(arch: Architecture, steps: &[Step]) -> Result<String> {
    use Architecture::*;
    use MachineOperation::*;
    let (mut regs, mut writes) = (Vec::new(), Vec::new());
    let (mut loads, mut stores, mut flag_use, mut flag_def) = (0, 0, false, false);
    let mut imm = Vec::new();
    let mut pc = None;
    for step in steps {
        match step {
            Step::Primitive(i) => match &i.operation {
                Aarch64WriteStack { .. } | Aarch64Nop | Aarch64GotPage { .. } | Aarch64GotOffset { .. } =>
                    bail!("AArch64 transfer needs a source-reconstructed unit"),
                X86RipAddress { .. } => bail!("symbolic address outside register transfer profile"),
                X86RepeatMoveQword { .. } | X86RepeatStoreByte { .. } => bail!("unsupported restartable store in nonlocal transfer"),
                X86Divide { .. } => bail!("unsupported divide fault in nonlocal transfer"),
                AdjustStack { .. } | RestoreX86Frame { .. } | RestoreRv64Stack { .. } => bail!("unsupported stack effect in nonlocal transfer"),
                ReadRegister { view } => regs.push(reg_name(*view)?),
                WriteRegister { view, .. } => writes.push(reg_name(*view)?),
                Load { .. } => loads += 1,
                Store { .. } => stores += 1,
                ReadFlags { .. } => flag_use = true,
                WriteFlags { .. } => flag_def = true,
                Constant { little_endian } => {
                    ensure!(little_endian.len() <= 8, "wide immediate");
                    let mut bytes = [0; 8];
                    bytes[..little_endian.len()].copy_from_slice(little_endian);
                    imm.push(i64::from_le_bytes(bytes));
                }
                Binary { kind: BinaryKind::WrappingMul, .. } => {
                    bail!("multiply outside register transfer profile")
                }
                InvalidateRegister { .. } | Binary { .. } | Compare { .. } | Cast { .. } => {}
            },
            Step::Control {
                operation: Effect::SetStackPointer { view, .. },
                ..
            } => writes.push(reg_name(*view)?),
            Step::Control {
                operation: Effect::TransferPc { mechanism, .. },
                ..
            } => pc = Some(mechanism),
        }
    }
    let offset = || imm.first().copied().context("missing displacement");
    Ok(
        match (arch, pc, loads, stores, regs.as_slice(), writes.as_slice()) {
            (X86_64, Some(Mechanism::X86RetAfterPop), 1, 0, [base], [sp]) if base == sp => {
                "ret".into()
            }
            (X86_64, Some(Mechanism::X86JmpMemory), 1, 0, [base], []) => {
                format!("jmp *{}({base})", offset()?)
            }
            (Aarch64, Some(Mechanism::A64Br), 0, 0, [r], []) => format!("br {r}"),
            (Aarch64, Some(Mechanism::A64Ret), 0, 0, [r], []) => format!("ret {r}"),
            (Rv64, Some(Mechanism::RvJalr), 0, 0, [r], []) => {
                format!("jalr x0, {r}, {}", offset()?)
            }
            (X86_64, None, 1, 0, [base], [dst]) => format!("mov {}({base}), {dst}", offset()?),
            (X86_64, None, 0, 1, [base, val], []) => format!("mov {val}, {}({base})", offset()?),
            (X86_64, None, 0, 0, [base], [dst]) => format!("leaq {}({base}), {dst}", offset()?),
            (X86_64, None, 0, 0, [src, dst], [out]) if flag_def && dst == out => {
                let mnemonic = if flag_use { "adc" } else { "xor" };
                format!("{mnemonic} {src}, {dst}")
            }
            (X86_64, None, 0, 0, [src], []) if flag_def => format!("cmp ${}, {src}", offset()?),
            (Aarch64, None, 1, 0, [base], [dst]) => format!("ldr {dst}, [{base}, #{}]", offset()?),
            (Aarch64, None, 2, 0, [base], [a, b]) => {
                format!("ldp {a}, {b}, [{base}, #{}]", offset()?)
            }
            (Aarch64, None, 0, 1, [base, val], []) => {
                format!("str {val}, [{base}, #{}]", offset()?)
            }
            (Aarch64, None, 0, 2, [base, a, b], []) => {
                format!("stp {a}, {b}, [{base}, #{}]", offset()?)
            }
            (Aarch64, None, 0, 0, [src], [dst]) if flag_use && dst.starts_with('w') => {
                format!("csinc {dst}, {src}, wzr, ne")
            }
            (Aarch64, None, 0, 0, [src], [dst]) => format!("mov {dst}, {src}"),
            (Aarch64, None, 0, 0, [src], []) if flag_def => format!("cmp {src}, #{}", offset()?),
            (Aarch64, None, 0, 0, [], [dst]) => format!("mov {dst}, #{}", offset()?),
            (Rv64, None, 1, 0, [base], [dst]) => {
                let m = if dst.starts_with('f') { "fld" } else { "ld" };
                format!("{m} {dst}, {}({base})", offset()?)
            }
            (Rv64, None, 0, 1, [base, src], []) => {
                let m = if src.starts_with('f') { "fsd" } else { "sd" };
                format!("{m} {src}, {}({base})", offset()?)
            }
            (Rv64, None, 0, 0, [], [dst]) => format!("li {dst}, {}", offset()?),
            (Rv64, None, 0, 0, [lhs, rhs], [dst]) => format!("add {dst}, {lhs}, {rhs}"),
            (Rv64, None, 0, 0, [src], [dst]) => format!("seqz {dst}, {src}"),
            _ => bail!("no complete candidate for source item {}", site(&steps[0])),
        },
    )
}

pub(super) fn declarations(records: &[reader::ParsedRecord]) -> Result<Vec<String>> {
    use reader::{Binding, Directive, Label, SymbolType};
    let (mut globals, mut typed, mut labels) = (Vec::new(), Vec::new(), Vec::new());
    for row in records {
        let (name, kind) = match &row.syntax {
            Syntax::Directive(Directive::Binding {
                kind: Binding::Global,
                names,
            }) if names.len() == 1 => (&names[0], 0),
            Syntax::Directive(Directive::SymbolType {
                name,
                kind: SymbolType::Function,
            }) => (name, 1),
            Syntax::Label(Label::Named(name)) => (name, 2),
            _ => bail!("unmodeled metadata"),
        };
        ensure!(
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "invalid alias"
        );
        match kind {
            0 => {
                ensure!(
                    typed.is_empty() && !globals.contains(&name),
                    "out of order or duplicate global"
                );
                globals.push(name);
            }
            1 => {
                ensure!(
                    labels.is_empty() && globals.get(typed.len()) == Some(&name),
                    "out of order function type"
                );
                typed.push(name);
            }
            _ => {
                ensure!(
                    typed == globals && typed.get(labels.len()) == Some(&name),
                    "out of order alias label"
                );
                labels.push(name);
            }
        };
    }
    ensure!(
        !globals.is_empty() && globals == typed && typed == labels,
        "alias membership"
    );
    Ok(globals.into_iter().cloned().collect())
}

fn same_lift(candidate_text: &str, input: &Input, ops: &[Step]) -> Result<()> {
    let profile = &input.selection.profile;
    let target = input.target;
    let data = candidate_text.as_bytes();
    let witness = SourceWitness {
        format: SOURCE_FORMAT.into(),
        input_form: MachineInputForm::ConfiguredAssemblyText,
        unit_id: "diagnostic/candidate.s".into(),
        files: vec![SourceFile {
            id: 1,
            logical_path: "candidate.s".into(),
            identity: identity(data),
        }],
        decoded_assembly: identity(data),
        build_configuration: identity(&serde_json::to_vec(profile)?),
        frontend_event: identity(&serde_json::to_vec(ops)?),
    };
    let floor =
        reader::inventory::select_identity_mapped_source(data, data, 1, &witness, profile, target)?;
    let lifted = lower(
        data,
        floor.selection(),
        floor.inventory_json(),
        target,
        input.role,
    )?;
    ensure!(
        lifted.steps() == ops && lifted.aliases() == input.aliases,
        "candidate does not re-lift exactly"
    );
    Ok(())
}

pub(super) fn plan(input: &Input, ops: &[Step]) -> Result<TransferPlan> {
    use std::fmt::Write;
    let mut text = String::new();
    for name in &input.aliases {
        writeln!(text, ".global {name}")?;
    }
    for name in &input.aliases {
        writeln!(text, ".type {name}, %function")?;
    }
    for name in &input.aliases {
        writeln!(text, "{name}:")?;
    }
    let first = input.aliases.len() * 3;
    let mut count = 0;
    for group in ops.chunk_by(|x, y| site(x) == site(y)) {
        ensure!(
            site(&group[0]) == u64::try_from(first + count)?,
            "missing source operation"
        );
        writeln!(
            text,
            "  {}",
            candidate(input.selection.profile.architecture, group)?
        )?;
        count += 1;
    }
    same_lift(&text, input, ops)?;
    Ok(TransferPlan {
        binding: input.clone(),
        instructions: count,
        identity: identity(text.as_bytes()),
        assembly: text,
    })
}
