//! Leaf candidates for the selected register-only jump profiles.
//! No original instruction syntax, bytes, host callback or opaque operation
//! reaches instruction selection. The only retained names are typed aliases.
//! The resulting plan must still pass an independent semantic and object check.
use super::{identity, lower, reader, Effect, Mechanism, Step, Syntax, Target};
use anyhow::{bail, ensure, Context, Result};
use ostadix_api::ocore::native_machine_ir::*;
use serde_json::{json, Value};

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

fn declarations(records: &[reader::ParsedRecord]) -> Result<(String, Vec<&str>)> {
    use reader::{Binding, Directive, Label, SymbolType};
    let mut output = String::new();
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
        output += &match kind {
            0 => {
                ensure!(
                    typed.is_empty() && !globals.contains(&name),
                    "out of order or duplicate global"
                );
                globals.push(name);
                format!(".global {name}\n")
            }
            1 => {
                ensure!(
                    labels.is_empty() && globals.get(typed.len()) == Some(&name),
                    "out of order function type"
                );
                typed.push(name);
                format!(".type {name}, %function\n")
            }
            _ => {
                ensure!(
                    typed == globals && typed.get(labels.len()) == Some(&name),
                    "out of order alias label"
                );
                labels.push(name);
                format!("{name}:\n")
            }
        };
    }
    ensure!(
        !globals.is_empty() && globals == typed && typed == labels,
        "alias membership"
    );
    Ok((output, globals.into_iter().map(String::as_str).collect()))
}

fn same_lift(
    candidate_text: &str,
    profile: &MachineProfile,
    target: Target,
    restore: bool,
    ops: &[Step],
) -> Result<()> {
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
    let lifted = lower(&floor.read(target)?, restore)?;
    ensure!(
        serde_json::to_vec(&lifted)? == serde_json::to_vec(ops)?,
        "candidate does not re-lift exactly"
    );
    Ok(())
}

pub(super) fn plan(
    target: Target,
    lane: &str,
    stem: &str,
    profile: &MachineProfile,
    metadata: &[reader::ParsedRecord],
    ops: &[Step],
) -> Result<Value> {
    let (mut text, aliases) = declarations(metadata)?;
    let mut count = 0;
    for group in ops.chunk_by(|x, y| site(x) == site(y)) {
        ensure!(
            site(&group[0]) == u64::try_from(metadata.len() + count)?,
            "missing source operation"
        );
        text.push_str("  ");
        text.push_str(&candidate(profile.architecture, group)?);
        text.push('\n');
        count += 1;
    }
    same_lift(&text, profile, target, stem == "longjmp", ops)?;
    Ok(
        json!({"lane":lane,"stem":stem,"target":target.id(),"aliases":aliases,"instructions":count,
        "assembly":text,"identity":identity(text.as_bytes()),"relifted":true}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Result<(reader::ParsedAssembly, Vec<Step>)> {
        let target = Target::Riscv64UnknownNone;
        let profile = MachineProfile {
            architecture: Architecture::Rv64,
            abi: MachineAbi::RiscvLp64d,
            address_bits: 64,
            byte_order: ByteOrder::Little,
            entry_stack_alignment: 16,
            entry_stack_remainder: 0,
            features: vec![StateFeature::UserRegisterBits],
            cfi: CfiPolicy::NoCfiDeclared,
        };
        let source = b".global leaf\n.type leaf, %function\nleaf:\nadd x10,x10,x11\nret\n";
        let claim = SourceWitness {
            format: SOURCE_FORMAT.into(),
            input_form: MachineInputForm::ConfiguredAssemblyText,
            unit_id: "leaf".into(),
            files: vec![SourceFile {
                id: 1,
                logical_path: "leaf.s".into(),
                identity: identity(source),
            }],
            decoded_assembly: identity(source),
            build_configuration: identity(b"test"),
            frontend_event: identity(b"test"),
        };
        let parsed = reader::inventory::select_identity_mapped_source(
            source, source, 1, &claim, &profile, target,
        )?
        .read(target)?;
        let ops = lower(&parsed, false)?;
        Ok((parsed, ops))
    }

    #[test]
    fn candidate_shape_is_insufficient() -> Result<()> {
        let (parsed, mut ops) = sample()?;
        let select = |ops: &[Step]| {
            plan(
                Target::Riscv64UnknownNone,
                "fixture",
                "leaf",
                &parsed.profile,
                &parsed.records[..3],
                ops,
            )
        };
        select(&ops)?;
        let primitive = |steps: &mut [Step], dependency: bool| -> Result<()> {
            let Some(Step::Primitive(add)) = steps.get_mut(2) else {
                bail!("missing arithmetic")
            };
            let MachineOperation::Binary { kind, .. } = &mut add.operation else {
                bail!("expected binary")
            };
            if dependency {
                *kind = BinaryKind::WrappingAdd;
                add.state_in = 0;
            } else {
                *kind = BinaryKind::WrappingSub;
            }
            Ok(())
        };
        for dependency in [false, true] {
            primitive(&mut ops, dependency)?;
            ensure!(
                select(&ops)
                    .unwrap_err()
                    .to_string()
                    .contains("re-lift exactly"),
                "unchecked candidate shape"
            );
        }
        Ok(())
    }

    #[test]
    fn gaps_and_reordered_declarations_are_refused() -> Result<()> {
        let (parsed, mut ops) = sample()?;
        let mut decls = parsed.records[..3].to_vec();
        decls.swap(0, 1);
        ensure!(
            declarations(&decls).is_err(),
            "reordered declarations accepted"
        );
        let Step::Primitive(first) = &mut ops[0] else {
            bail!("missing first instruction")
        };
        first.source_item += 1;
        let error = plan(
            Target::Riscv64UnknownNone,
            "fixture",
            "leaf",
            &parsed.profile,
            &parsed.records[..3],
            &ops,
        )
        .unwrap_err();
        ensure!(
            error.to_string().contains("missing source operation"),
            "gap was not recognized"
        );
        Ok(())
    }
}
