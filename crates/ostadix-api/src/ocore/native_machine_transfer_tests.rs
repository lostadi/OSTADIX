use super::*;
use reader::inventory::{select_identity_mapped_source, SelectedSyntaxFloor};
use std::fmt::Write;
use Target::*;
use TransferRole::*;

fn profile(target: Target) -> MachineProfile {
    MachineProfile {
        architecture: Architecture::for_target(target),
        abi: match target {
            X86_64UnknownNone => MachineAbi::SysvAmd64,
            Aarch64UnknownNone => MachineAbi::Aapcs64,
            Riscv64UnknownNone => MachineAbi::RiscvLp64d,
        },
        address_bits: 64,
        byte_order: ByteOrder::Little,
        entry_stack_alignment: 16,
        entry_stack_remainder: if target == X86_64UnknownNone { 8 } else { 0 },
        features: vec![StateFeature::UserRegisterBits],
        cfi: CfiPolicy::NoCfiDeclared,
    }
}

// Synthetic slot-transport fixtures. Different names, instruction order and
// register spellings from the externally checked original-source workloads.
fn fixture(target: Target, role: TransferRole) -> String {
    let mut text = ".global leaf\n.type leaf, %function\nleaf:\n".to_owned();
    match target {
        X86_64UnknownNone => {
            for (n, r) in ["rbx", "rbp", "r12", "r13", "r14", "r15"]
                .iter()
                .enumerate()
                .rev()
            {
                let slot = format!("{}(%rdi)", n * 8);
                if role == Save {
                    writeln!(text, "mov %{r}, {slot}").unwrap();
                } else {
                    writeln!(text, "mov {slot}, %{r}").unwrap();
                }
            }
            text.push_str(if role == Save {
                "mov (%rsp), %rdx\nmov %rdx, 56(%rdi)\nlea 8(%rsp), %rdx\nmov %rdx, 48(%rdi)\nxor %eax, %eax\nret\n"
            } else {
                "xor %eax, %eax\ncmp $1, %esi\nadc %esi, %eax\nmov 48(%rdi), %rsp\njmp *56(%rdi)\n"
            });
        }
        Aarch64UnknownNone => {
            let op = if role == Save { "stp" } else { "ldp" };
            for n in (0..6).rev() {
                writeln!(
                    text,
                    "{op} x{}, x{}, [x0, #{}]",
                    19 + n * 2,
                    20 + n * 2,
                    n * 16
                )
                .unwrap();
            }
            text.push_str(if role == Save {
                "mov x2, sp\nstr x2, [x0, #104]\n"
            } else {
                "ldr x2, [x0, #104]\nmov sp, x2\n"
            });
            for n in (0..4).rev() {
                writeln!(
                    text,
                    "{op} d{}, d{}, [x0, #{}]",
                    8 + n * 2,
                    9 + n * 2,
                    112 + n * 16
                )
                .unwrap();
            }
            text.push_str(if role == Save {
                "mov x0, #0\nret\n"
            } else {
                "cmp w1, #0\ncsinc w0, w1, wzr, ne\nbr x30\n"
            });
        }
        Riscv64UnknownNone => {
            let op = if role == Save { "sd" } else { "ld" };
            for n in (0..12).rev() {
                writeln!(text, "{op} s{n}, {}(a0)", n * 8).unwrap();
            }
            writeln!(text, "{op} sp, 96(a0)\n{op} ra, 104(a0)").unwrap();
            for n in (0..12).rev() {
                writeln!(text, "f{op} fs{n}, {}(a0)", 112 + n * 8).unwrap();
            }
            text.push_str(if role == Save {
                "li x10, 0\nret\n"
            } else {
                "seqz x10, x11\nadd x10, x10, x11\nret\n"
            });
        }
    }
    text
}

fn floor(target: Target, profile: &MachineProfile, source: &[u8]) -> Result<SelectedSyntaxFloor> {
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
    Ok(select_identity_mapped_source(
        source, source, 1, &claim, profile, target,
    )?)
}

fn input(target: Target, role: TransferRole, source: &str) -> Result<TransferBody> {
    let f = floor(target, &profile(target), source.as_bytes())?;
    lower(
        source.as_bytes(),
        f.selection(),
        f.inventory_json(),
        target,
        role,
    )
}

#[test]
fn selected_plans_keep_exact_input_and_ordered_effects() -> Result<()> {
    for &target in Target::ALL {
        for role in [Save, Restore] {
            let text = fixture(target, role);
            let body = input(target, role, &text)?;
            assert_eq!(body.target(), target);
            assert_eq!(body.role(), role);
            assert_eq!(body.aliases(), ["leaf"]);
            let plan = body.plan()?;
            assert_eq!(plan.target(), target);
            assert_eq!(plan.role(), role);
            assert_eq!(plan.selection(), body.selection());
            assert_eq!(
                plan.selection().source.decoded_assembly,
                identity(text.as_bytes())
            );
            assert_eq!(plan.identity(), &identity(plan.assembly().as_bytes()));
            assert_eq!(plan.aliases(), body.aliases());
            assert_eq!(plan.instructions(), text.lines().count() - 3);
            assert!(!plan.provider_qualified());
            for (s, step) in body.steps().iter().enumerate() {
                let (before, after) = match step {
                    Step::Primitive(inst) => (inst.state_in, inst.state_out),
                    Step::Control {
                        state_in,
                        state_out,
                        ..
                    } => (*state_in, *state_out),
                };
                assert_eq!((before, after), (s, s + 1));
            }
            assert!(matches!(
                body.steps().last(),
                Some(Step::Control {
                    operation: Effect::TransferPc { .. },
                    ..
                })
            ));
            if role == Restore {
                let sp = body
                    .steps()
                    .iter()
                    .position(|s| {
                        matches!(
                            s,
                            Step::Control {
                                operation: Effect::SetStackPointer { .. },
                                ..
                            }
                        )
                    })
                    .unwrap();
                assert!(body.steps()[sp + 1..].iter().any(|s| matches!(
                    s,
                    Step::Primitive(MachineInstruction {
                        operation: MachineOperation::Load { .. },
                        ..
                    })
                )));
            }
            let wrong = if role == Save { Restore } else { Save };
            assert!(input(target, wrong, &text).is_err());
        }
    }
    Ok(())
}

#[test]
fn inputs_are_re_read_and_unsupported_profiles_refused() -> Result<()> {
    let target = Riscv64UnknownNone;
    let text = fixture(target, Save);
    let source = text.as_bytes();
    let p = profile(target);
    let f = floor(target, &p, source)?;
    assert!(lower(b"ret", f.selection(), f.inventory_json(), target, Save).is_err());
    assert!(lower(source, f.selection(), b"{}", target, Save).is_err());
    assert!(lower(
        source,
        f.selection(),
        f.inventory_json(),
        Aarch64UnknownNone,
        Save
    )
    .is_err());
    for bad in [
        MachineProfile {
            cfi: CfiPolicy::Required,
            ..p.clone()
        },
        MachineProfile {
            entry_stack_remainder: 8,
            ..p.clone()
        },
        MachineProfile {
            abi: MachineAbi::RiscvLp64,
            ..p.clone()
        },
        MachineProfile {
            features: vec![
                StateFeature::UserRegisterBits,
                StateFeature::FloatingEnvironment,
            ],
            ..p
        },
    ] {
        let floor = floor(target, &bad, source)?;
        assert!(lower(
            source,
            floor.selection(),
            floor.inventory_json(),
            target,
            Save
        )
        .is_err());
    }
    Ok(())
}

#[test]
fn incomplete_or_redirected_transfers_are_rejected() {
    for (target, role, from, to) in [
        (X86_64UnknownNone, Save, "lea 8", "addq $0, %rsp\nlea 8"),
        (X86_64UnknownNone, Save, "lea 8", "push %rax\npop %rax\nlea 8"),
        (X86_64UnknownNone, Save, "lea 8", "lea 16"),
        (X86_64UnknownNone, Save, "mov %rdx, 56", "mov %rbp, 56"),
        (X86_64UnknownNone, Restore, "jmp *56", "jmp *48"),
        (X86_64UnknownNone, Restore, "mov 48", "mov 40"),
        (Aarch64UnknownNone, Restore, "br x30", "mov x30, x1\nbr x30"),
        (
            Aarch64UnknownNone,
            Restore,
            "mov sp, x2",
            "mov x2, x1\nmov sp, x2",
        ),
        (Aarch64UnknownNone, Restore, "d14, d15", "d15, d14"),
        (Aarch64UnknownNone, Save, "stp d14, d15, [x0, #160]\n", ""),
        (Riscv64UnknownNone, Restore, "ld ra, 104", "ld ra, 96"),
        (Riscv64UnknownNone, Restore, "ld sp, 96", "ld sp, 104"),
        (Riscv64UnknownNone, Restore, "ret", "li ra, 2\nret"),
        (Riscv64UnknownNone, Restore, "ret", "ld sp, 96(a0)\nret"),
        (Riscv64UnknownNone, Save, "ret", "ret\nret"),
        (Riscv64UnknownNone, Save, "sd s0, 0(a0)", "sd s1, 0(a0)"),
        (Riscv64UnknownNone, Save, "sd s0, 0(a0)", "sd s0, 0(a1)"),
        (Riscv64UnknownNone, Save, "ret", "j leaf"),
        (Riscv64UnknownNone, Save, "ret", "li gp, 1\nret"),
        (Riscv64UnknownNone, Save, "ret", ".word 1\nret"),
    ] {
        let text = fixture(target, role);
        assert!(text.contains(from));
        assert!(
            input(target, role, &text.replace(from, to)).is_err(),
            "{target:?} {from} -> {to}"
        );
    }
    assert!(input(
        Riscv64UnknownNone,
        Save,
        ".global leaf\n.type leaf, %function\nleaf:\nret\n"
    )
    .is_err());
}

#[test]
fn result_requires_the_actual_abi_value_and_flag_dependencies() {
    for (target, role, from, to) in [
        (X86_64UnknownNone, Save, "xor %eax, %eax", ""),
        (X86_64UnknownNone, Restore, "xor %eax, %eax", ""),
        (X86_64UnknownNone, Restore, "cmp $1, %esi", ""),
        (X86_64UnknownNone, Restore, "cmp $1, %esi", "cmp $1, %rsi"),
        (X86_64UnknownNone, Restore, "cmp $1, %esi", "cmp $0, %esi"),
        (X86_64UnknownNone, Restore, "adc %esi, %eax", ""),
        (X86_64UnknownNone, Restore, "adc %esi", "adc %eax"),
        (
            X86_64UnknownNone,
            Restore,
            "adc %esi",
            "xor %edx, %edx\nadc %esi",
        ),
        (Aarch64UnknownNone, Save, "mov x0, #0", "mov x0, #1"),
        (
            Aarch64UnknownNone,
            Save,
            "mov x0, #0",
            "mov x0, #4294967296\ncmp w0, 0\nmov w0, #0\ncsinc w0, w0, wzr, ne",
        ),
        (Aarch64UnknownNone, Save, "mov x0, #0", ""),
        (Aarch64UnknownNone, Restore, "cmp w1, #0", ""),
        (Aarch64UnknownNone, Restore, "cmp w1", "cmp x1"),
        (Aarch64UnknownNone, Restore, "cmp w1", "cmp w2"),
        (Aarch64UnknownNone, Restore, "csinc w0, w1, wzr, ne", ""),
        (Aarch64UnknownNone, Restore, "csinc w0, w1", "csinc w0, w2"),
        (
            Aarch64UnknownNone,
            Restore,
            "csinc w0",
            "cmp w2, #0\ncsinc w0",
        ),
        (Riscv64UnknownNone, Save, "li x10, 0", "li x10, 1"),
        (Riscv64UnknownNone, Save, "li x10, 0", ""),
        (Riscv64UnknownNone, Restore, "seqz x10, x11", ""),
        (
            Riscv64UnknownNone,
            Restore,
            "seqz x10, x11",
            "seqz x10, x10",
        ),
        (Riscv64UnknownNone, Restore, "add x10, x10, x11", ""),
        (
            Riscv64UnknownNone,
            Restore,
            "add x10, x10, x11",
            "add x10, x10, x10",
        ),
    ] {
        let text = fixture(target, role);
        assert!(text.contains(from));
        let error = input(target, role, &text.replace(from, to)).unwrap_err();
        assert!(
            error.to_string().contains("return-value provenance"),
            "{target:?} {from} -> {to}: {error}"
        );
    }
}

#[test]
fn nonlocal_transfers_do_not_admit_symbolic_addresses() {
    for text in ["lea point(%rip), %rax", "mov point@GOTPCREL(%rip), %rax"] {
        let source = fixture(X86_64UnknownNone, Save).replace("xor %eax", &format!("{text}\nxor %eax"));
        let error = input(X86_64UnknownNone, Save, &source).unwrap_err();
        assert!(format!("{error:#}").contains("symbolic address outside register transfer profile"));
    }
}

#[test]
fn dead_negation_is_outside_the_transfer_profile() {
    let source = fixture(X86_64UnknownNone, Save).replace("xor %eax", "neg %rax\nxor %eax");
    let error = input(X86_64UnknownNone, Save, &source).unwrap_err();
    assert!(format!("{error:#}").contains("NEG outside register transfer profile"));
}

#[test]
fn dead_shifts_are_outside_the_transfer_profile() {
    for op in ["shl $0, %rax", "sar $2, %rax", "shr %rax"] {
        let source = fixture(X86_64UnknownNone, Save).replace("xor %eax", &format!("{op}\nxor %eax"));
        let error = input(X86_64UnknownNone, Save, &source).unwrap_err();
        assert!(format!("{error:#}").contains("shift outside register transfer profile"));
    }
}

#[test]
fn dead_imul_is_outside_the_transfer_profile() {
    let source = fixture(X86_64UnknownNone, Save).replace("xor %eax", "imul %eax, %eax\nxor %eax");
    let error = input(X86_64UnknownNone, Save, &source).unwrap_err();
    assert!(format!("{error:#}").contains("multiply outside register transfer profile"));
}

#[test]
fn candidate_shape_is_insufficient() -> Result<()> {
    let target = Riscv64UnknownNone;
    let body = input(target, Restore, &fixture(target, Restore))?;
    body.plan()?;
    let add_site = fixture(target, Restore)
        .lines()
        .position(|line| line.starts_with("add "))
        .unwrap();
    for mutation in 0..3 {
        let mut ops = body.steps.clone();
        let add = ops
            .iter_mut()
            .rev()
            .find_map(|step| match step {
                Step::Primitive(inst)
                    if matches!(
                        inst.operation,
                        MachineOperation::Binary {
                            kind: BinaryKind::WrappingAdd,
                            ..
                        }
                    ) && inst.source_item == add_site as u64 =>
                {
                    Some(inst)
                }
                _ => None,
            })
            .context("missing arithmetic")?;
        let MachineOperation::Binary { kind, .. } = &mut add.operation else {
            unreachable!()
        };
        let expected = match mutation {
            0 => {
                add.state_in = 0;
                "re-lift exactly"
            }
            1 => {
                *kind = BinaryKind::WrappingSub;
                "re-lift exactly"
            }
            _ => {
                *kind = BinaryKind::WrappingMul;
                "multiply outside register transfer profile"
            }
        };
        let error = selection::plan(&body.binding, &ops).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }
    Ok(())
}

#[test]
fn gaps_and_reordered_declarations_are_refused() -> Result<()> {
    let target = Riscv64UnknownNone;
    let text = fixture(target, Save);
    let body = input(target, Save, &text)?;
    let mut ops = body.steps.clone();
    let Step::Primitive(first) = &mut ops[0] else {
        bail!("missing first instruction")
    };
    first.source_item += 1;
    let error = selection::plan(&body.binding, &ops).unwrap_err();
    assert!(error.to_string().contains("missing source operation"));
    for replacement in [
        ".type leaf, %function\n.global leaf",
        ".weak leaf\n.type leaf, %function",
        ".global leaf\n.type other, %function",
        ".global leaf\n.type leaf, %function\n.zero 4",
    ] {
        let changed = text.replace(".global leaf\n.type leaf, %function", replacement);
        assert!(input(target, Save, &changed).is_err());
    }
    Ok(())
}
