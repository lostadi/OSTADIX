//! Authored source/body controls, not an upstream libc capture or ISA execution.
use super::*;
pub(crate) struct Fixture {
    pub raw: Vec<u8>,
    pub syntax_raw: Vec<u8>,
    pub unit_raw: Vec<u8>,
    pub body_raw: Vec<u8>,
    pub syntax: asm::ReadSelection,
    pub whole: unit::UnitSelection,
}
fn rv(index: u8) -> RegisterView {
    RegisterView {
        register: PhysicalRegister::RiscvGpr { index },
        low_bit: 0,
        bits: 64,
    }
}
pub(crate) fn fixture(body_lines: &[&str]) -> Fixture {
    fixture_for(body_lines, Target::Riscv64UnknownNone)
}
pub(crate) fn fixture_for(body_lines: &[&str], target: Target) -> Fixture {
    let x86 = target == Target::X86_64UnknownNone;
    let mut lines = vec![".text", ".globl f", ".type f,@function", "f:"];
    lines.extend_from_slice(body_lines);
    lines.push(".size f,.-f");
    let raw = (lines.join("\n") + "\n").into_bytes();
    let profile = MachineProfile {
        architecture: Architecture::for_target(target),
        abi: match target {
            Target::X86_64UnknownNone => MachineAbi::SysvAmd64,
            Target::Aarch64UnknownNone => MachineAbi::Aapcs64,
            Target::Riscv64UnknownNone => MachineAbi::RiscvLp64d,
        },
        address_bits: 64,
        byte_order: ByteOrder::Little,
        entry_stack_alignment: 16,
        entry_stack_remainder: if x86 { 8 } else { 0 },
        features: vec![StateFeature::UserRegisterBits],
        cfi: CfiPolicy::NoCfiDeclared,
    };
    let source = SourceWitness {
        format: SOURCE_FORMAT.into(),
        input_form: MachineInputForm::ConfiguredAssemblyText,
        unit_id: "synthetic-constructor-source-control".into(),
        files: vec![SourceFile {
            id: 0,
            logical_path: "authored.S".into(),
            identity: artifact(&raw),
        }],
        decoded_assembly: artifact(&raw),
        build_configuration: artifact(match target {
            Target::X86_64UnknownNone => b"authored-x86-64",
            Target::Aarch64UnknownNone => b"authored-aapcs64",
            Target::Riscv64UnknownNone => b"authored-rv64-lp64d",
        }),
        frontend_event: artifact(b"authored-no-frontend-dispatch"),
    };
    let mut offset = 0u64;
    let records: Vec<_> = lines
        .iter()
        .enumerate()
        .map(|(i, line)| {
            let span = SourceSpan {
                start: offset,
                end: offset + line.len() as u64,
            };
            offset = span.end + 1;
            let kind = if i == 0 {
                asm::SyntaxKind::Section
            } else if i == 1 || i == 2 || i == lines.len() - 1 {
                asm::SyntaxKind::Symbol
            } else if line.ends_with(':') {
                asm::SyntaxKind::Label
            } else if line.starts_with('.') {
                asm::SyntaxKind::Data
            } else {
                asm::SyntaxKind::Instruction
            };
            asm::RequiredRecord {
                id: i as u64,
                kind,
                span,
                origins: vec![OriginalSpan { file: 0, span }],
            }
        })
        .collect();
    let syntax_floor = asm::SyntaxInventory {
        format: asm::SYNTAX_INVENTORY_FORMAT.into(),
        source: source.clone(),
        profile: profile.clone(),
        records: records.clone(),
    };
    let syntax_raw = serde_json::to_vec(&syntax_floor).unwrap();
    let items = records[3..records.len() - 1]
        .iter()
        .map(|v| SourceItem {
            id: v.id,
            kind: item_kind(v.kind).unwrap(),
            decoded_span: v.span,
            origins: v.origins.clone(),
        })
        .collect();
    let legacy = artifact(b"authored-noncircular-body-claim");
    let mut body = SelectedInstructionInventory {
        format: INVENTORY_FORMAT.into(),
        identity: legacy.clone(),
        source: source.clone(),
        symbol: "f".into(),
        profile: profile.clone(),
        interface: MachineInterface {
            entry: EntryInterface {
                policy: EntryPolicy::NoImplicitFrameOrScratch,
                initialized: vec![
                    rv(10),
                    rv(1),
                    rv(2),
                    RegisterView {
                        register: PhysicalRegister::RiscvPc,
                        low_bit: 0,
                        bits: 64,
                    },
                ],
                memory: MemoryInterface::None,
            },
            exits: vec![ExitInterface {
                id: 0,
                kind: ExitKind::OrdinaryReturn,
                outputs: vec![rv(10)],
                preserved: vec![],
            }],
        },
        items,
    };
    if x86 {
        let word = |register| RegisterView { register, low_bit: 0, bits: 64 };
        let gpr = |name| word(PhysicalRegister::X86Gpr { name });
        let sp = gpr(X86Gpr::Rsp);
        body.interface.entry.initialized = vec![sp, word(PhysicalRegister::X86Pc), gpr(X86Gpr::Rdi)];
        body.interface.entry.memory = MemoryInterface::OrderedProcessData;
        body.interface.exits[0].outputs = vec![sp, gpr(X86Gpr::Rax)];
    } else if target == Target::Aarch64UnknownNone {
        let word = |register| RegisterView { register, low_bit: 0, bits: 64 };
        let x = |index| word(PhysicalRegister::Aarch64Gpr { index });
        body.interface.entry.initialized = vec![
            x(0), x(1), x(30), word(PhysicalRegister::Aarch64Sp), word(PhysicalRegister::Aarch64Pc),
        ];
        body.interface.exits[0].outputs = vec![x(0)];
    }
    let body_raw = serde_json::to_vec(&body).unwrap();
    let size = unit::SymbolSize::Difference {
        end: unit::SizeAnchor::CurrentLocation {
            record: (lines.len() - 1) as u64,
            section: 0,
        },
        start: unit::SizeAnchor::Symbol { symbol: 0 },
        addend: 0,
    };
    let required_records = records
        .iter()
        .map(|v| {
            let effects = match v.id {
                0 => vec![unit::RecordEffect::SelectSection { section: 0 }],
                1 => vec![unit::RecordEffect::Binding {
                    symbol: 0,
                    binding: unit::SymbolBinding::Global,
                }],
                2 => vec![unit::RecordEffect::SymbolType {
                    symbol: 0,
                    kind: unit::SymbolKind::Function,
                }],
                3 => vec![
                    unit::RecordEffect::DefineSymbol { symbol: 0 },
                    unit::RecordEffect::BodyItem { body: 0 },
                ],
                id if id == (lines.len() - 1) as u64 => {
                    vec![unit::RecordEffect::SymbolSize { symbol: 0, size }]
                }
                _ => vec![unit::RecordEffect::BodyItem { body: 0 }],
            };
            unit::UnitRecord {
                id: v.id,
                kind: unit_kind(v.kind).unwrap(),
                span: v.span,
                origins: v.origins.clone(),
                effects,
            }
        })
        .collect();
    let floor = unit::SelectedUnitInventory {
        format: unit::UNIT_INVENTORY_FORMAT.into(),
        source: source.clone(),
        profile: profile.clone(),
        required: unit::UnitDeclarations {
            sections: vec![unit::UnitSection {
                id: 0,
                name: ".text".into(),
                kind: unit::SectionKind::ProgramBits,
                flags: b"ax".to_vec(),
                alignment: 1,
                byte_size: None,
            }],
            symbols: vec![unit::UnitSymbol {
                id: 0,
                name: unit::SymbolName::Named { value: "f".into() },
                binding: unit::SymbolBinding::Global,
                visibility: unit::SymbolVisibility::Default,
                kind: unit::SymbolKind::Function,
                size,
                definition: unit::SymbolDefinition::Body {
                    section: 0,
                    body: 0,
                },
            }],
            initializers: vec![],
            relocations: vec![],
            alignments: vec![],
            records: required_records,
            external_obligations: vec![],
        },
        bodies: vec![unit::RequiredBody {
            id: 0,
            symbol: 0,
            inventory: artifact(&body_raw),
            machine_inventory_claim: legacy,
            record_ids: records[3..records.len() - 1].iter().map(|r| r.id).collect(),
        }],
    };
    let unit_raw = serde_json::to_vec(&floor).unwrap();
    Fixture {
        syntax: asm::ReadSelection {
            source: source.clone(),
            profile: profile.clone(),
            inventory: artifact(&syntax_raw),
        },
        whole: unit::UnitSelection {
            source,
            profile,
            inventory: artifact(&unit_raw),
        },
        raw,
        syntax_raw,
        unit_raw,
        body_raw,
    }
}
impl Fixture {
    pub(crate) fn construct(&self) -> Result<ConstructedUnit, Box<ConstructionFailure>> {
        self.with(&[BodyFloor {
            body: 0,
            inventory_json: &self.body_raw,
        }])
    }
    fn with(&self, floors: &[BodyFloor<'_>]) -> Result<ConstructedUnit, Box<ConstructionFailure>> {
        construct_configured_unit(ConstructInput {
            configured_assembly: &self.raw,
            syntax_selection: &self.syntax,
            syntax_inventory_json: &self.syntax_raw,
            unit_selection: &self.whole,
            unit_inventory_json: &self.unit_raw,
            body_floors: floors,
            target: self.syntax.profile.abi.target(),
        })
    }
}
#[test]
fn configured_source_constructs_real_register_state_ssa_without_admission() {
    let f = fixture(&["addi a0,a0,1", "ret"]);
    let built = f.construct().unwrap();
    assert_eq!(built.records.len(), 7);
    assert_eq!(built.report.checked_records, 7);
    assert!(built.records.iter().all(|r| r.represented));
    assert_eq!(built.bodies.len(), 1);
    assert!(built.bodies[0].constructed);
    assert!(built.unit.bodies[0]
        .contract
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .any(|i| matches!(
            i.operation,
            MachineOperation::Binary {
                kind: BinaryKind::WrappingAdd,
                ..
            }
        )));
    let report = serde_json::to_value(&built.report).unwrap();
    for name in [
        "source_custody_verified",
        "inventory_authority_verified",
        "original_unit_completeness_verified",
        "native_realization_verified",
        "provider_qualified",
        "runtime_qualified",
        "isa_equivalence_qualified",
        "ordinary_native_admission",
    ] {
        assert_eq!(
            report.get(name),
            Some(&serde_json::Value::Bool(false)),
            "{name}"
        );
    }
}
#[test]
fn configured_source_changed_instruction_refuses_original_selected_bytes() {
    let mut f = fixture(&["addi a0,a0,1", "ret"]);
    let i = f
        .raw
        .windows(12)
        .position(|v| v == b"addi a0,a0,1")
        .unwrap()
        + 11;
    f.raw[i] = b'2';
    assert_eq!(f.raw[i], b'2');
    let failure = f.construct().unwrap_err();
    assert!(
        failure
            .issues
            .iter()
            .any(|e| e.stage == "reader" && e.reason.contains("configured")),
        "{:?}",
        failure.issues
    );
}
#[test]
fn configured_source_missing_required_body_retains_all_records() {
    let f = fixture(&["addi a0,a0,1", "ret"]);
    let e = f.with(&[]).unwrap_err();
    assert_eq!(e.records.len(), 7);
    assert_eq!(e.bodies[0].id, 0);
    assert!(!e.bodies[0].constructed);
    assert!(e
        .issues
        .iter()
        .any(|i| i.body == Some(0) && i.reason == "missing required body floor"));
}
#[test]
fn configured_source_duplicate_floor_is_not_another_body_owner() {
    let f = fixture(&["addi a0,a0,1", "ret"]);
    let e = f
        .with(&[
            BodyFloor {
                body: 0,
                inventory_json: &f.body_raw,
            },
            BodyFloor {
                body: 0,
                inventory_json: &f.body_raw,
            },
        ])
        .unwrap_err();
    assert_eq!(e.records.len(), 7);
    assert!(e
        .issues
        .iter()
        .any(|i| i.body == Some(0) && i.reason == "duplicate supplied body floor"));
}
#[test]
fn configured_section_names_do_not_supply_missing_types_or_admit_inline_storage() {
    let f = fixture(&[
        r#".pushsection ".note.gnu.property","a""#,
        ".long (0x1 | 0x2)",
        ".popsection",
        r#".section ".tdata","a",@progbits"#,
        r#".section ".text","a",@progbits"#,
        "ret",
    ]);
    let target = Target::Riscv64UnknownNone;
    let syntax = asm::inventory::select_identity_mapped_source(
        &f.raw, &f.raw, 0, &f.syntax.source, &f.syntax.profile, target,
    ).unwrap().read(target).unwrap();
    assert!(syntax.syntax_supported, "{:?}", syntax.problems);
    let mut selected: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
    selected.required.sections.push(unit::UnitSection {
        id: 1,
        name: ".note.gnu.property".into(),
        kind: unit::SectionKind::Note,
        flags: b"a".to_vec(),
        alignment: 8,
        byte_size: Some(4),
    });
    let mut declarations = Declarations::new(&selected).unwrap();
    for i in [4, 7] {
        assert!(declarations.record(&syntax.records[i], None, &[]).unwrap_err()
            .contains("requires verified effective attributes"));
    }
    assert!(declarations.record(&syntax.records[8], None, &[]).unwrap_err()
        .contains("incompatible built-in section attributes"));
    assert!(declarations.sections.is_empty() && declarations.stack.is_empty());
    assert!(declarations.select(".text", None, Some(asm::SectionType::Nobits)).is_err());
    assert!(declarations.select(".text", Some(&b"ax".to_vec()), Some(asm::SectionType::Progbits)).is_ok());
    let asm::Syntax::Directive(asm::Directive::Section {
        name: Some(name), flags, section_type, ..
    }) = &syntax.records[4].syntax else {
        panic!("expected a section selector");
    };
    assert!(declarations.select(name, flags.as_ref(), *section_type).unwrap_err()
        .contains("requires explicit flags and section type"));
    let field = &syntax.records[5];
    let asm::Syntax::Directive(asm::Directive::Integers { element_bytes, values }) = &field.syntax else {
        panic!("expected a data field");
    };
    assert_eq!(*element_bytes, 4);
    assert!(matches!(declarations.decode_storage(&values[0], *element_bytes).unwrap(),
        Storage::Value(unit::InitializerValue::Bytes { value }) if value == [3, 0, 0, 0]));
    assert!(cfi(field).unwrap_err().contains("inline body data"));
}

#[test]
fn configured_source_inline_data_retains_the_unsupported_record() {
    let f = fixture(&[".word 1", "ret"]);
    let e = f.construct().unwrap_err();
    assert_eq!(e.records.len(), 7);
    assert_eq!(e.records[4].kind, asm::SyntaxKind::Data);
    assert!(!e.records[4].represented);
    assert!(
        e.issues.iter().any(|i| i.record == Some(4)
            && i.reason == "inline body data has no implemented machine directive semantics"),
        "{:?}",
        e.issues
    );
}
#[test]
fn configured_source_floor_only_external_cannot_invent_source_declaration() {
    let mut f = fixture(&["addi a0,a0,1", "ret"]);
    let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
    floor.required.symbols.push(unit::UnitSymbol {
        id: 1,
        name: unit::SymbolName::Named {
            value: "not_in_source".into(),
        },
        binding: unit::SymbolBinding::Global,
        visibility: unit::SymbolVisibility::Default,
        kind: unit::SymbolKind::NoType,
        size: unit::SymbolSize::Unspecified,
        definition: unit::SymbolDefinition::Undefined,
    });
    floor
        .required
        .external_obligations
        .push(unit::ExternalObligation {
            symbol: 1,
            uses: vec![unit::ExternalUse::Declaration],
        });
    f.unit_raw = serde_json::to_vec(&floor).unwrap();
    f.whole.inventory = artifact(&f.unit_raw);
    assert!(!f.raw.windows(13).any(|v| v == b"not_in_source"));
    let e = f.construct().unwrap_err();
    assert_eq!(e.records.len(), 7);
    assert!(
        e.issues.iter().any(|i| i.stage == "declarations"
            && i.reason == "selected symbol has no decoded source mention"),
        "{:?}",
        e.issues
    );
}
#[test]
fn configured_source_trailing_zero_op_cannot_borrow_fallthrough_coverage() {
    let f = fixture(&["nop", "1:", "ret"]);
    let e = f.construct().unwrap_err();
    assert_eq!(e.records.len(), 8);
    let parsed = e.parsed.as_ref().unwrap();
    let p = &parsed.records[4];
    assert_eq!(
        &f.raw[p.required.span.start as usize..p.required.span.end as usize],
        b"nop"
    );
    assert!(e.issues.iter().any(|i|i.stage=="body"&&i.record==Some(4)&&i.reason=="zero-operation instruction needs an explicit inventory-preserving machine operation"),"{:?}",e.issues);
}

#[test]
fn configured_source_reachable_zero_op_cannot_hide_in_lifted_operations() {
    let f = fixture(&["nop", "addi a0,a0,1", "ret"]);
    let e = f.construct().unwrap_err();
    assert_eq!(e.records.len(), 8);
    assert_eq!(e.bodies.len(), 1);
    assert!(!e.bodies[0].constructed);
    let parsed = e.parsed.as_ref().unwrap();
    let p = &parsed.records[4];
    assert_eq!(
        &f.raw[p.required.span.start as usize..p.required.span.end as usize],
        b"nop"
    );
    assert!(!e.records[4].represented);
    assert!(
        e.issues.iter().any(|i| i.stage == "body"
            && i.record == Some(4)
            && i.reason == "zero-operation instruction needs an explicit inventory-preserving machine operation"),
        "{:?}",
        e.issues
    );
}

#[test]
fn x86_near_return_binds_the_restored_stack_word_in_a_whole_unit() {
    use super::super::native_machine_verify::verify;
    let target = Target::X86_64UnknownNone;
    let fixture = fixture_for(&["push %rdi", "pop %rax", "retq"], target);
    let built = fixture.construct().unwrap();
    let floor: SelectedInstructionInventory = serde_json::from_slice(&fixture.body_raw).unwrap();
    let body = &built.unit.bodies[0].contract;
    assert_eq!(body.format, STACK_CONTROL_FORMAT);
    let report = verify(body, &floor, target).unwrap();
    assert!(!report.ordinary_native_admission && !report.native_realization_verified);
    assert!(!report.instruction_semantics_verified && !report.memory_access_validity_verified);
    assert!(!built.report.ordinary_native_admission);
    let reject = |changed: &MachineBodyContract, why: &str| {
        let error = verify(changed, &floor, target).unwrap_err();
        assert!(error.message.contains(why), "{}", error.message);
    };
    let mut old = body.clone();
    old.format = COMPUTED_CONTROL_FORMAT.into();
    reject(&old, "V5");
    let mut redirected = body.clone();
    let block = &mut redirected.blocks[0];
    let MachineControl::ReturnTo { target: address, .. } = &mut block.terminator.control else {
        panic!("missing computed target")
    };
    *address = block.instructions[0].result.unwrap().id;
    reject(&redirected, "ordered word");
    let mut wrong_pop = body.clone();
    wrong_pop.blocks[0].instructions.last_mut().unwrap().operation = MachineOperation::AdjustStack { bytes: 16 };
    reject(&wrong_pop, "eight-byte pop");
    let mut wrong_read = body.clone();
    let code = &mut wrong_read.blocks[0].instructions;
    let index = code.len() - 3;
    code[index].operation = code[0].operation.clone();
    reject(&wrong_read, "ordered word");
    let mut wrong_source = body.clone();
    wrong_source.blocks[0].instructions.last_mut().unwrap().source_item -= 1;
    reject(&wrong_source, "exactly its final stack sequence");
    let mut readonly = body.clone();
    let sp = readonly.interface.exits[0].outputs[0];
    readonly.interface.exits[0].preserved.push(sp);
    let mut edited_floor = floor.clone();
    edited_floor.interface = readonly.interface.clone();
    assert!(verify(&readonly, &edited_floor, target).unwrap_err().message.contains("readonly"));
    let mut hidden = body.clone();
    hidden.interface.exits[0].outputs.remove(0);
    edited_floor.interface = hidden.interface.clone();
    assert!(verify(&hidden, &edited_floor, target).unwrap_err().message.contains("expose final RSP"));
}

#[test]
fn x86_stack_depth_agrees_on_every_edge_and_return() {
    let target = Target::X86_64UnknownNone;
    for lines in [
        &["pushq %rdi", "popq %rax", "ret"][..],
        &["subq $24,%rsp", "mov %rdi,%rax", "add $24,%rsp", "ret"],
        &["mov %rdi,%rax", "1:", "push %rax", "pop %rax", "test %rax,%rax", "jne 1b", "ret"],
        &["mov %rdi,%rax", "test %rax,%rax", "je 1f", "sub $8,%rsp", "add $8,%rsp", "1:", "ret"],
    ] {
        let built = fixture_for(lines, target).construct().unwrap();
        assert_eq!(built.unit.bodies[0].contract.format, STACK_CONTROL_FORMAT);
    }
    for (lines, reason) in [
        (&["mov %rdi,%rax", "push %rdi", "ret"][..], "unbalanced"),
        (&["pop %rax", "push %rax", "ret"], "above entry"),
        (&["mov %rdi,%rax", "1:", "push %rax", "test %rax,%rax", "jne 1b", "pop %rax", "ret"], "join or loop"),
        (&["mov %rdi,%rax", "test %rax,%rax", "je 1f", "push %rdi", "1:", "ret"], "join or loop"),
        (&["mov %rdi,%rax", "ret", "mov %rdi,%rax", "ret"], "unreachable"),
        (&["push %rdi", "pop %rsp", "mov %rdi,%rax", "ret"], "POP to SP"),
        (&["mov %rdi,%rsp", "mov %rdi,%rax", "ret"], "SP/PC/zero"),
    ] {
        let Err(error) = fixture_for(lines, target).construct() else { panic!("must reject {lines:?}") };
        assert!(error.issues.iter().any(|issue| issue.reason.contains(reason)), "{lines:?} {:?}", error.issues);
    }
}

/// Independently authored source, symbols and occurrences. The same object is
/// addressed directly and through a GOT slot at distinct original sites.
pub(crate) fn rip_fixture() -> Fixture {
    let mut f = fixture_for(
        &[
            "leaq f(%rip), %rdi",
            "lea obj(%rip), %r8",
            "movq obj@GOTPCREL(%rip), %r9",
            "mov api@GOTPCREL(%rip), %rax",
            "retq",
        ],
        Target::X86_64UnknownNone,
    );
    let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
    floor.format = unit::UNIT_INVENTORY_FORMAT_V2.into();
    for (id, name, sites) in [(3, "api", vec![7]), (17, "obj", vec![5, 6])] {
        floor.required.symbols.push(unit::UnitSymbol {
            id,
            name: unit::SymbolName::Named { value: name.into() },
            binding: unit::SymbolBinding::Global,
            visibility: unit::SymbolVisibility::Default,
            kind: unit::SymbolKind::NoType,
            size: unit::SymbolSize::Unspecified,
            definition: unit::SymbolDefinition::Undefined,
        });
        let mut uses = vec![unit::ExternalUse::Declaration];
        uses.extend(
            sites
                .into_iter()
                .map(|record| unit::ExternalUse::Instruction {
                    record,
                    operand: 0,
                    atom: 0,
                }),
        );
        floor
            .required
            .external_obligations
            .push(unit::ExternalObligation { symbol: id, uses });
    }
    for (id, symbol) in [(4, 0), (5, 17), (6, 17), (7, 3)] {
        floor.required.records[id].effects.insert(
            0,
            unit::RecordEffect::InstructionReference {
                symbol,
                operand: 0,
                atom: 0,
            },
        );
    }
    f.unit_raw = serde_json::to_vec(&floor).unwrap();
    f.whole.inventory = artifact(&f.unit_raw);
    f
}

#[test]
fn x86_rip_bindings_are_whole_unit_obligations_only() {
    use super::super::native_machine_verify::{verify, verify_with_tail_targets};
    use X86RipAddressKind::{DirectPcRel32, GotSlotPcRel32};
    let f = rip_fixture();
    let target = Target::X86_64UnknownNone;
    let built = f.construct().unwrap();
    let report = &built.report;
    assert_eq!(report.unresolved_external_symbols, 2);
    assert_eq!(report.checked_relocations, 0);
    assert!(!report.provider_qualified && !report.target_relocation_realization_verified);
    assert!(!report.native_realization_verified && !report.ordinary_native_admission);
    assert!(!report.source_custody_verified && !report.inventory_authority_verified);
    assert!(!report.instruction_semantics_verified && !report.runtime_qualified);
    assert_eq!(report.unresolved_x86_rip_references.len(), 4);
    for (row, (record, symbol, name, kind, dest)) in
        report.unresolved_x86_rip_references.iter().zip([
            (4, 0, "f", DirectPcRel32, X86Gpr::Rdi),
            (5, 17, "obj", DirectPcRel32, X86Gpr::R8),
            (6, 17, "obj", GotSlotPcRel32, X86Gpr::R9),
            (7, 3, "api", GotSlotPcRel32, X86Gpr::Rax),
        ])
    {
        assert_eq!(
            (row.body, row.operand, row.atom, row.record),
            (0, 0, 0, record)
        );
        assert_eq!(
            (row.symbol, row.name.as_str(), row.kind),
            (symbol, name, kind)
        );
        assert_eq!(
            row.span,
            built.parsed.records[record as usize].required.span
        );
        assert_eq!(
            row.destination,
            RegisterView {
                register: PhysicalRegister::X86Gpr { name: dest },
                low_bit: 0,
                bits: 64,
            }
        );
    }
    let body = &built.unit.bodies[0].contract;
    let inventory: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
    assert_eq!(body.format, RIP_CONTROL_FORMAT);
    assert!(verify(body, &inventory, target).is_err());
    assert!(verify_with_tail_targets(body, &inventory, target, &[]).is_err());
    let legacy = fixture_for(&["mov %rdi,%rax", "ret"], target)
        .construct()
        .unwrap();
    assert!(serde_json::to_value(legacy.report)
        .unwrap()
        .get("unresolved_x86_rip_references")
        .is_none());
}

#[test]
fn x86_rip_reconstruction_rejects_forged_lifts_and_downgrades() {
    let f = rip_fixture();
    let good = f.construct().unwrap().unit;
    let check = |candidate: &unit::MachineUnit| {
        unit::verify_unit(
            candidate,
            &f.whole,
            &f.unit_raw,
            &f.raw,
            Target::X86_64UnknownNone,
        )
    };
    let reject = |edit: fn(&mut Vec<MachineInstruction>)| {
        let mut bad = good.clone();
        edit(&mut bad.bodies[0].contract.blocks[0].instructions);
        assert!(check(&bad).is_err());
    };
    reject(|code| code[0].operation = code[2].operation.clone());
    reject(|code| code[2].operation = code[4].operation.clone());
    reject(|code| code[2].source_item = 6);
    reject(|code| code[2].result.as_mut().unwrap().bits = 32);
    reject(|code| {
        code[5].operation = MachineOperation::Constant {
            little_endian: vec![0; 8],
        }
    });
    reject(|code| {
        code[5].operation = MachineOperation::Load {
            address: code[2].result.unwrap().id,
            alignment: 1,
        }
    });
    reject(|code| code[6].operation = code[3].operation.clone());
    reject(|code| code[6].state_in = code[4].state_in);
    reject(|code| code.swap(0, 2));
    reject(|code| {
        code.remove(4);
    });
    let mut old = good.clone();
    old.bodies[0].contract.format = STACK_CONTROL_FORMAT.into();
    for i in &mut old.bodies[0].contract.blocks[0].instructions {
        if matches!(i.operation, MachineOperation::X86RipAddress { .. }) {
            i.operation = MachineOperation::Constant {
                little_endian: vec![0; 8],
            };
        }
    }
    // The legacy verifier has no source bytes. Whole-unit checking also
    // verifies that no selected source reference was hidden by the downgrade.
    let inv = serde_json::from_slice(&f.body_raw).unwrap();
    super::super::native_machine_verify::verify(
        &old.bodies[0].contract,
        &inv,
        Target::X86_64UnknownNone,
    )
    .unwrap();
    assert!(check(&old)
        .unwrap_err()
        .0
        .contains("differs from configured lift"));
}

#[test]
fn x86_rip_rejects_rebased_instruction_or_symbol_selectors() {
    let f = rip_fixture();
    let good = f.construct().unwrap().unit;
    let reject = |edit: fn(&mut unit::UnitDeclarations)| {
        let mut bad = good.clone();
        edit(&mut bad.declarations);
        let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
        floor.required = bad.declarations.clone();
        let raw = serde_json::to_vec(&floor).unwrap();
        let mut selection = f.whole.clone();
        selection.inventory = artifact(&raw);
        bad.selected_inventory = selection.inventory.clone();
        assert!(
            unit::verify_unit(&bad, &selection, &raw, &f.raw, Target::X86_64UnknownNone).is_err()
        );
    };
    reject(|d| {
        d.symbols[1].name = unit::SymbolName::Named {
            value: "other".into(),
        }
    });
    reject(|d| {
        d.records[4].effects.remove(0);
    });
    reject(|d| {
        d.records[4].effects[0] = unit::RecordEffect::InstructionReference {
            symbol: 0,
            operand: 1,
            atom: 0,
        }
    });
    reject(|d| {
        d.records[4].effects[0] = unit::RecordEffect::InstructionReference {
            symbol: 0,
            operand: 0,
            atom: 1,
        }
    });
    reject(|d| d.records[4].effects[1] = unit::RecordEffect::BodyItem { body: 1 });
    reject(|d| {
        d.external_obligations[1].uses.pop();
    });
    reject(|d| d.records[4].span.end -= 1);
}

#[test]
fn x86_rip_local_storage_stays_unresolved_and_tls_or_aliases_are_refused() {
    // Observe all declarations for each *new* source before selecting the
    // same caller body. The checks above use a separate hand-authored floor.
    let with_storage = |suffix: &str| {
        let mut f = rip_fixture();
        f.raw.extend_from_slice(suffix.as_bytes());
        let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
        let mut inv: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
        let source = &mut floor.source;
        source.files[0].identity = artifact(&f.raw);
        source.decoded_assembly = artifact(&f.raw);
        let target = Target::X86_64UnknownNone;
        let held = asm::inventory::select_identity_mapped_source(
            &f.raw,
            &f.raw,
            0,
            source,
            &floor.profile,
            target,
        )
        .unwrap();
        let parsed = held.read(target).unwrap();
        let observed = observe_source_declarations(
            &parsed,
            &[SourceBodySelection {
                id: 0,
                symbol: "f".into(),
                record_ids: floor.bodies[0].record_ids.clone(),
            }],
        );
        assert!(observed.issues.is_empty(), "{:?}", observed.issues);
        floor.required = observed.declarations.unwrap();
        inv.source = source.clone();
        f.syntax = held.selection().clone();
        f.syntax_raw = held.inventory_json().to_vec();
        f.whole.source = source.clone();
        f.body_raw = serde_json::to_vec(&inv).unwrap();
        floor.bodies[0].inventory = artifact(&f.body_raw);
        f.unit_raw = serde_json::to_vec(&floor).unwrap();
        f.whole.inventory = artifact(&f.unit_raw);
        f.construct()
    };
    let local = with_storage(".data\nobj:\n.quad 0\n").unwrap();
    assert_eq!(local.report.checked_initializers, 1);
    assert_eq!(local.report.unresolved_external_symbols, 1);
    assert_eq!(local.report.unresolved_x86_rip_references.len(), 4);
    assert!(!local.report.target_relocation_realization_verified);
    for suffix in [
        ".type obj,@tls_object\n",
        ".section .tdata,\"awT\",@progbits\nobj:\n.quad 0\n",
        ".globl obj\n.set obj,f\n",
    ] {
        let errors = with_storage(suffix).unwrap_err();
        assert!(
            errors
                .issues
                .iter()
                .any(|e| e.reason.contains("alias or TLS")),
            "{:?}",
            errors.issues
        );
    }
}

pub(crate) fn frame_fixture(lines: &[&str]) -> Fixture {
    let mut fixture = fixture_for(lines, Target::X86_64UnknownNone);
    let mut inv: SelectedInstructionInventory = serde_json::from_slice(&fixture.body_raw).unwrap();
    let bp = RegisterView {
        register: PhysicalRegister::X86Gpr { name: X86Gpr::Rbp },
        low_bit: 0,
        bits: 64,
    };
    inv.interface.entry.initialized.push(bp);
    // An exposed value, not a readonly preservation claim.
    inv.interface.exits[0].outputs.push(bp);
    fixture.body_raw = serde_json::to_vec(&inv).unwrap();
    let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&fixture.unit_raw).unwrap();
    floor.bodies[0].inventory = artifact(&fixture.body_raw);
    fixture.unit_raw = serde_json::to_vec(&floor).unwrap();
    fixture.whole.inventory = artifact(&fixture.unit_raw);
    fixture
}

fn fixed_frame(extra: &[&str]) -> Fixture {
    let mut lines = vec![
        "push %rbp",
        "mov %rsp,%rbp",
        "sub $16,%rsp",
        "mov %rdi,%rax",
    ];
    lines.extend_from_slice(extra);
    lines.extend(["mov %rbp,%rsp", "pop %rbp", "ret"]);
    frame_fixture(&lines)
}

#[test]
fn x86_fixed_frame_uses_a_checked_saved_base_at_every_return() {
    for extra in [
        &["mov %rdi,-8(%rbp)", "mov %rdi,(%rsp)", "mov -8(%rbp),%rax"][..],
        &["push %rax", "push %rsp", "pop %rax", "pop %rax"],
        &[
            "1:",
            "sub $8,%rsp",
            "add $8,%rsp",
            "test %rax,%rax",
            "jne 1b",
        ],
        &["test %rdi,%rdi", "je 1f", "push %rdi", "pop %rax", "1:"],
        &[
            "test %rdi,%rdi",
            "je 1f",
            "movq %rbp,%rsp",
            "popq %rbp",
            "retq",
            "1:",
        ],
    ] {
        let f = fixed_frame(extra);
        let built = f
            .construct()
            .unwrap_or_else(|e| panic!("{:?}: {:?}", extra, e.issues));
        let body = &built.unit.bodies[0].contract;
        assert_eq!(body.format, FRAME_CONTROL_FORMAT);
        let count = body
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .filter(|i| matches!(i.operation, MachineOperation::RestoreX86Frame { .. }))
            .count();
        assert_eq!(
            count,
            body.blocks
                .iter()
                .filter(|b| matches!(b.terminator.control, MachineControl::ReturnTo { .. }))
                .count()
        );
        assert!(!built.report.ordinary_native_admission && !built.report.provider_qualified);
        assert!(
            !built.report.native_realization_verified
                && !built.report.instruction_semantics_verified
        );
    }
    frame_fixture(&[
        "pushq %rbp",
        "movq %rsp,%rbp",
        "subq $0,%rsp",
        "mov %rdi,%rax",
        "movq %rbp,%rsp",
        "popq %rbp",
        "retq",
    ])
    .construct()
    .unwrap();
}

#[test]
fn x86_fixed_frame_rejects_clobbers_aliases_lost_alignment_and_unresolved_stores() {
    for instruction in [
        "mov %rdi,%rbp",
        "mov %rsp,%rbp",
        "mov %edi,%ebp",
        "mov %di,%bp",
        "mov %dil,%bpl",
        "lea -8(%rbp),%rbp",
        "neg %ebp",
        "sete %bpl",
        "pop %rbp",
        "mov %edi,%esp",
        "mov %di,%sp",
        "mov %dil,%spl",
        "mov %rdi,%rsp",
        "mov %rbp,%rsp",
        "sub %rdi,%rsp",
        "and $-16,%rsp",
        "add $8,%rsp",
        "sub $1,%rsp",
        "push %rax",
        "mov %rdi,-7(%rbp)",
        "mov %rdi,-24(%rbp)",
        "mov %rdi,(%rbp)",
        "mov %rdi,8(%rbp)",
        "mov %rdi,9(%rsp)",
        "mov %rdi,-1(%rsp)",
        "mov %di,-1(%rbp)",
        "mov %dil,(%rbp)",
        "mov %dil,8(%rbp)",
        "mov %rdi,(%rax)",
        "mov %rdi,-8(%rbp,%rax)",
        "mov %rdi,0xfffffff8(%rbp)",
        "mov %rsp,%rsp",
        "movl %ebp,%ebp",
        "mov %rdi,8(%rsp,%rbp,8)",
    ] {
        assert!(
            fixed_frame(&[instruction]).construct().is_err(),
            "{instruction}"
        );
    }
    let good = [
        "push %rbp",
        "mov %rsp,%rbp",
        "sub $16,%rsp",
        "mov %rdi,%rax",
        "mov %rbp,%rsp",
        "pop %rbp",
        "ret",
    ];
    for (index, instruction) in [
        (0, "push %rdi"),
        (0, "pushw %bp"),
        (1, "mov %rdi,%rbp"),
        (1, "mov %esp,%ebp"),
        (2, "sub $8,%rsp"),
        (2, "sub $-16,%rsp"),
        (2, "sub $2147483648,%rsp"),
        (2, "sub $-9223372036854775808,%rsp"),
        (2, "sub $9223372036854775808,%rsp"),
        (2, "add $-16,%rsp"),
        (4, "mov %ebp,%esp"),
        (4, "mov %rbp,%sp"),
        (4, "mov\u{a0}%rbp,%rsp"),
        (5, "pop %rdi"),
        (6, "ret $8"),
    ] {
        let mut changed = good;
        changed[index] = instruction;
        assert!(
            frame_fixture(&changed).construct().is_err(),
            "{instruction}"
        );
    }
    // A full RBP entry is required for the original push.
    assert!(fixture_for(&good, Target::X86_64UnknownNone)
        .construct()
        .is_err());
    for extra in [
        &["test %rdi,%rdi", "je 1f", "push %rdi", "1:"][..],
        &["1:", "push %rdi", "test %rax,%rax", "jne 1b", "pop %rdi"],
        &["test %rdi,%rdi", "je f"],
        &["test %rdi,%rdi", "je 1f", "mov %di,%bp", "1:"],
        &[
            "test %rdi,%rdi",
            "je 1f",
            "add $16,%rsp",
            "pop %rbp",
            "ret",
            "1:",
        ],
        &["push %rax", "pop %rbp"],
        &["mov %rbp,%rsp", "1:"],
    ] {
        assert!(fixed_frame(extra).construct().is_err(), "{extra:?}");
    }
}

#[test]
fn x86_fixed_frame_source_replay_rejects_downgrade_and_redirection() {
    use super::super::native_machine_verify::verify;
    // Mixed-case register spelling is accepted by the AT&T reader.
    let f = frame_fixture(&[
        "push %RBP",
        "mov %RSP,%RBP",
        "sub $16,%rsp",
        "mov %rdi,%rax",
        "movq %RBP,%RSP",
        "pop %RBP",
        "ret",
    ]);
    let target = Target::X86_64UnknownNone;
    let candidate = f.construct().unwrap().unit;
    let inv = serde_json::from_slice(&f.body_raw).unwrap();
    assert!(verify(&candidate.bodies[0].contract, &inv, target).is_err());
    let check =
        |unit: &unit::MachineUnit| unit::verify_unit(unit, &f.whole, &f.unit_raw, &f.raw, target);
    let mut changed = candidate.clone();
    let body = &mut changed.bodies[0].contract;
    let code = &mut body.blocks[0].instructions;
    let at = code
        .iter()
        .position(|i| matches!(i.operation, MachineOperation::RestoreX86Frame { .. }))
        .unwrap();
    code[at].operation = MachineOperation::RestoreX86Frame {
        value: code[0].result.unwrap().id,
    };
    assert!(check(&changed).is_err());
    let body = &mut changed.bodies[0].contract;
    body.blocks[0].instructions[at].operation = MachineOperation::AdjustStack { bytes: 16 };
    body.format = STACK_CONTROL_FORMAT.into();
    // Balanced adjustment is valid V5 in isolation; the original frame
    // instruction must still be present at the selected whole-unit boundary.
    verify(body, &inv, target).unwrap();
    assert!(check(&changed)
        .unwrap_err()
        .0
        .contains("differs from configured lift"));
}

#[test]
fn x86_fixed_frame_retains_rip_binding_obligations() {
    let mut f = fixed_frame(&["leaq f(%rip),%rax"]);
    let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
    floor.format = unit::UNIT_INVENTORY_FORMAT_V2.into();
    floor.required.records[8].effects.insert(
        0,
        unit::RecordEffect::InstructionReference {
            symbol: 0,
            operand: 0,
            atom: 0,
        },
    );
    f.unit_raw = serde_json::to_vec(&floor).unwrap();
    f.whole.inventory = artifact(&f.unit_raw);
    let built = f.construct().unwrap();
    assert_eq!(built.unit.bodies[0].contract.format, FRAME_CONTROL_FORMAT);
    assert_eq!(built.report.unresolved_x86_rip_references[0].record, 8);
    assert!(!built.report.target_relocation_realization_verified);
}

fn with_debug_record(f: Fixture, index: usize, effect: unit::RecordEffect) -> Fixture {
    with_unit_record(f, index, asm::SyntaxKind::Debug, effect)
}

fn with_unit_record(
    mut f: Fixture, index: usize, kind: asm::SyntaxKind, effect: unit::RecordEffect,
) -> Fixture {
    let mut syntax: asm::SyntaxInventory = serde_json::from_slice(&f.syntax_raw).unwrap();
    syntax.records[index].kind = kind;
    f.syntax_raw = serde_json::to_vec(&syntax).unwrap();
    f.syntax.inventory = artifact(&f.syntax_raw);
    let mut inv: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
    inv.items.retain(|i| i.id != index as u64);
    f.body_raw = serde_json::to_vec(&inv).unwrap();
    let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
    floor.required.records[index].kind = unit_kind(kind).unwrap();
    floor.required.records[index].effects = vec![effect];
    floor.bodies[0].inventory = artifact(&f.body_raw);
    floor.bodies[0].record_ids.retain(|&id| id != index as u64);
    f.unit_raw = serde_json::to_vec(&floor).unwrap();
    f.whole.inventory = artifact(&f.unit_raw);
    f
}

#[test]
fn x86_isolated_jump_keeps_the_exact_label_and_no_state() {
    let f = fixed_frame(&[
        "test %rdi,%rdi",
        "je .L.else",
        "jmp .L.ret",
        "jmp .L.end",
        ".L.else:",
        ".L.end:",
        "mov %rdi,%rax",
        ".L.ret:",
    ]);
    let built = f.construct().unwrap();
    let body = &built.unit.bodies[0].contract;
    assert_eq!(body.format, FRAME_CONTROL_FORMAT);
    assert_eq!(body.blocks.len(), 5);
    let isolated = &body.blocks[2];
    assert_eq!(isolated.source_label, None);
    assert!(isolated.instructions.is_empty() && isolated.parameters.is_empty());
    assert_eq!(isolated.terminator.state, isolated.state_parameter);
    assert_eq!(isolated.terminator.source_item, 11);
    assert!(matches!(&isolated.terminator.control,
        MachineControl::X86IsolatedJump { edge, target_label: 13 }
        if edge.target == 3 && edge.arguments.is_empty()));
    assert_eq!(body.blocks[3].source_label, Some(12));
    for id in [10, 11, 12, 13] {
        let row = &built.records[id];
        assert!(row.represented && row.body == Some(0));
        assert_eq!(row.origins, [OriginalSpan { file: 0, span: row.span }]);
    }
    assert!(!built.report.ordinary_native_admission && !built.report.native_realization_verified);
    let encoded = serde_json::to_vec(body).unwrap();
    assert_eq!(&serde_json::from_slice::<MachineBodyContract>(&encoded).unwrap(), body);
    let target = Target::X86_64UnknownNone;
    let inv = serde_json::from_slice(&f.body_raw).unwrap();
    use super::super::native_machine_verify as verify;
    assert!(verify::verify(body, &inv, target).is_err());

    // The primary label would lead to the same block, so only the exact
    // configured re-lift can distinguish mutation 0. The other changes
    // must also fail the structural guard without the source bytes.
    for mutation in 0..9 {
        let mut changed = built.unit.clone();
        let body = &mut changed.bodies[0].contract;
        let jump = |target| MachineControl::Jump {
            edge: Edge { target, arguments: vec![] },
        };
        match mutation {
            0 | 1 => {
                let MachineControl::X86IsolatedJump { target_label, .. } =
                    &mut body.blocks[2].terminator.control else { unreachable!() };
                *target_label = if mutation == 0 { 12 } else { 15 };
            }
            2 => body.blocks[2].terminator.control = jump(3),
            3 => body.blocks[1].terminator.control = jump(2),
            4 => body.blocks[2].terminator.source_item = 10,
            5 => body.blocks[2].source_label = Some(13),
            6 => body.format = STACK_CONTROL_FORMAT.into(),
            7 => body.blocks[2].terminator.state = 0,
            _ => body.blocks[0].terminator.control = jump(1),
        }
        if mutation != 0 {
            assert!(verify::check_fresh_lift(body, &inv, target, &[]).is_err(), "{mutation}");
        }
        assert!(unit::verify_unit(&changed, &f.whole, &f.unit_raw, &f.raw, target).is_err(), "{mutation}");
    }
}

#[test]
fn x86_isolated_jumps_accept_separate_alias_groups_and_retain_loc_gaps() {
    let f = fixed_frame(&[
        "test %rdi,%rdi", "je .L.case", "jmp .L.ret", "jmp .L.end",
        ".loc 1 13", ".L.case:", "test %rax,%rax", "jne .L.next",
        "jmp .L.ret", "jmp .L.more", ".L.next:", ".L.more:",
        "mov %rdi,%rax", ".L.end:", ".L.ret:",
    ]);
    let loc = unit::RecordEffect::Location { file: 1, line: 13, column: None };
    let built = with_debug_record(f, 12, loc.clone()).construct().unwrap();
    assert_eq!(built.unit.declarations.records[12].effects, [loc]);
    let sites: Vec<_> = built.unit.bodies[0].contract.blocks.iter().filter_map(|b| {
        match b.terminator.control {
            MachineControl::X86IsolatedJump { target_label, .. } =>
                Some((b.terminator.source_item, target_label)),
            _ => None,
        }
    }).collect();
    assert_eq!(sites, [(11, 21), (17, 19)]);
}

#[test]
fn x86_isolated_jump_rejects_dead_effects_other_boundaries_and_ambiguous_targets() {
    for extra in [
        &["jmp .L.a", "mov $5,%rax", "jmp .L.b", ".L.a:", ".L.b:"][..],
        &["jmp .L.a", "push %rdi", "jmp .L.b", ".L.a:", ".L.b:"],
        &["jmp .L.a", "mov %rax,-8(%rbp)", "jmp .L.b", ".L.a:", ".L.b:"],
        &["jmp .L.a", ".L.dead:", "jmp .L.b", ".L.a:", ".L.b:"],
        &["jmp .L.a", "jmp .L.b", "jmp .L.a", ".L.a:", ".L.b:"],
        &["jmp .L.a", "jmp .L.b", ".L.dead:", "mov %rdi,%rax", ".L.a:", ".L.b:"],
        &["jmp .L.a", "jmp .L.b", ".L.a:", ".L.b:", ".L.b:"],
        &["jmp .L.a", "jmp f", ".L.a:", ".L.b:"],
        &["jmp .L.a", "jmp .L.b+1", ".L.a:", ".L.b:"],
        &["jmp .L.a", "jmpw .L.b", ".L.a:", ".L.b:"],
        &["jmp .L.a", "jmp\u{a0}.L.b", ".L.a:", ".L.b:"],
        &["jmp .L.a", "jmp *.L.b", ".L.a:", ".L.b:"],
        &["jmp .L.a", "jmp .L.missing", ".L.a:", ".L.b:"],
        &["jmp .L.a", "jmp .L.b", ".L.a:", ".L.c:", "mov %rdi,%rax", ".L.b:"],
        &["jmp .L.a", "jmp 1f", ".L.a:", ".L.b:", "mov %rdi,%rax", "1:"],
        &["jmp .L.a", "jmp .L.b", ".L.a:", ".L.b:", "cqto", "idivq %rdi"],
    ] {
        assert!(fixed_frame(extra).construct().is_err(), "{extra:?}");
    }
}

#[test]
fn x86_isolated_jump_rejects_a_second_entry_even_without_instruction_references() {
    for isolated in [false, true] {
        let mut lines = vec!["push %rbp", "mov %rsp,%rbp", "sub $16,%rsp", "mov %rdi,%rax", "jmp .L.a"];
        if isolated {
            lines.push("jmp .L.b");
        }
        // An offset alias can expose a byte inside the function even when
        // the jumps have only private .L targets. No layout is assumed.
        lines.extend([".L.a:", ".L.b:", "mov %rbp,%rsp", "pop %rbp", "ret", ".globl alternate", ".set alternate,f+13"]);
        let binding = with_unit_record(
            frame_fixture(&lines), 2 + lines.len(), asm::SyntaxKind::Symbol,
            unit::RecordEffect::Binding { symbol: 1, binding: unit::SymbolBinding::Global },
        );
        let mut f = with_unit_record(
            binding, 3 + lines.len(), asm::SyntaxKind::Symbol,
            unit::RecordEffect::Alias { symbol: 1, target: 0, addend: 13, equ: false },
        );
        let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
        floor.required.symbols.push(unit::UnitSymbol {
            id: 1,
            name: unit::SymbolName::Named { value: "alternate".into() },
            binding: unit::SymbolBinding::Global,
            visibility: unit::SymbolVisibility::Default,
            kind: unit::SymbolKind::NoType,
            size: unit::SymbolSize::Unspecified,
            definition: unit::SymbolDefinition::Alias { target: 0, addend: 13 },
        });
        f.unit_raw = serde_json::to_vec(&floor).unwrap();
        f.whole.inventory = artifact(&f.unit_raw);
        if isolated {
            let Err(error) = f.construct() else { panic!("isolated jump with an alternate entry") };
            assert!(error.issues.iter().any(|i| i.reason.contains("unreachable V5 stack effects")));
        } else {
            f.construct().unwrap();
        }
    }
}

#[test]
fn x86_isolated_jump_requires_a_single_symbol_without_address_exposure() {
    for external in [false, true] {
        let address = if external { "leaq obj(%rip),%rax" } else { "leaq f(%rip),%rax" };
        for isolated in [false, true] {
            let mut lines = vec![address, "jmp .L.a"];
            if isolated {
                lines.push("jmp .L.b");
            }
            lines.extend([".L.a:", ".L.b:"]);
            let mut f = fixed_frame(&lines);
            let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
            floor.format = unit::UNIT_INVENTORY_FORMAT_V2.into();
            let symbol = if external { 17 } else { 0 };
            if external {
                let source: unit::SelectedUnitInventory = serde_json::from_slice(&rip_fixture().unit_raw).unwrap();
                floor.required.symbols.push(source.required.symbols.into_iter().find(|s| s.id == symbol).unwrap());
                floor.required.external_obligations.push(unit::ExternalObligation {
                    symbol,
                    uses: vec![unit::ExternalUse::Declaration,
                        unit::ExternalUse::Instruction { record: 8, operand: 0, atom: 0 }],
                });
            }
            floor.required.records[8].effects.insert(0,
                unit::RecordEffect::InstructionReference { symbol, operand: 0, atom: 0 });
            f.unit_raw = serde_json::to_vec(&floor).unwrap();
            f.whole.inventory = artifact(&f.unit_raw);
            let result = f.construct();
            if isolated {
                let Err(error) = result else { panic!("isolated jump with address exposure") };
                assert!(error.issues.iter().any(|i| i.reason.contains("unreachable V5 stack effects")));
            } else {
                result.unwrap();
            }
        }
    }
}

#[test]
fn x86_local_frame_aliases_share_branch_targets_and_retain_each_record() {
    let f = fixed_frame(&[
        "test %rdi,%rdi",
        "je .L.else",
        "jmp .L.end",
        ".L.else:",
        ".L.end:",
        ".L.third:",
    ]);
    let target = Target::X86_64UnknownNone;
    let built = f.construct().unwrap();
    let body = &built.unit.bodies[0].contract;
    assert_eq!(body.format, FRAME_CONTROL_FORMAT);
    assert_eq!(body.blocks.len(), 3);
    assert!(matches!(&body.blocks[0].terminator.control,
        MachineControl::Branch { on_true, on_false, .. } if on_true.target == 2 && on_false.target == 1));
    assert!(matches!(&body.blocks[1].terminator.control,
        MachineControl::Jump { edge } if edge.target == 2));
    assert_eq!(body.blocks[2].source_label, Some(11));
    assert_eq!(body.directives.len(), 2);
    for (alias, (id, name)) in body
        .directives
        .iter()
        .zip([(12, ".L.end"), (13, ".L.third")])
    {
        assert_eq!(alias.source_item, id);
        assert_eq!(
            alias.directive,
            MachineDirective::X86LocalLabelAlias {
                block: 2,
                name: name.into()
            }
        );
        let record = &built.records[id as usize];
        assert!(record.represented && record.body == Some(0));
        assert_eq!(
            record.origins,
            [OriginalSpan {
                file: 0,
                span: record.span
            }]
        );
    }
    assert!(!built.report.ordinary_native_admission && !built.report.native_realization_verified);
    let inv = serde_json::from_slice(&f.body_raw).unwrap();
    assert!(super::super::native_machine_verify::verify(body, &inv, target).is_err());
    let encoded = serde_json::to_vec(body).unwrap();
    assert_eq!(
        &serde_json::from_slice::<MachineBodyContract>(&encoded).unwrap(),
        body
    );

    for mutation in 0..7 {
        let mut changed = built.unit.clone();
        let body = &mut changed.bodies[0].contract;
        match mutation {
            0 => body.directives.clear(),
            1 => body.directives.swap(0, 1),
            2 => body.directives[0].source_item = 11,
            3 => body.blocks[2].source_label = Some(12),
            4 => {
                body.directives[0].directive = MachineDirective::X86LocalLabelAlias {
                    block: 1,
                    name: ".L.end".into(),
                }
            }
            5 => {
                body.blocks[1].terminator.control = MachineControl::Jump {
                    edge: Edge {
                        target: 0,
                        arguments: vec![],
                    },
                }
            }
            _ => body.format = STACK_CONTROL_FORMAT.into(),
        }
        assert!(
            unit::verify_unit(&changed, &f.whole, &f.unit_raw, &f.raw, target).is_err(),
            "alias mutation {mutation}"
        );
    }
}

#[test]
fn x86_local_frame_aliases_reject_gaps_bad_boundaries_and_unreachable_code() {
    let with_gap = |line: &str, effect| {
        let f = fixed_frame(&["jmp .L.b", ".L.a:", line, ".L.b:"]);
        with_debug_record(f, 10, effect)
    };
    let loc = unit::RecordEffect::Location {
        file: 1,
        line: 13,
        column: None,
    };
    let built = with_gap(".loc 1 13", loc.clone()).construct().unwrap();
    assert_eq!(
        built.unit.declarations.records[10].effects,
        std::slice::from_ref(&loc)
    );
    assert_eq!(built.unit.bodies[0].contract.directives[0].source_item, 11);
    assert!(with_gap(".loc 1 17", loc).construct().is_err());
    let file = unit::RecordEffect::File {
        number: Some(2),
        path: b"another.s".to_vec(),
    };
    assert!(with_gap(".file 2 \"another.s\"", file).construct().is_err());

    // A backedge to an alias re-enters the same block. No instruction,
    // including an unreachable one, may disappear into a label group.
    fixed_frame(&[".L.a:", ".L.b:", "test %rax,%rax", "jne .L.b"])
        .construct()
        .unwrap();
    for extra in [
        &[".L.a:", ".L.a:"][..],
        &[".L.a:", "mov %rdi,%rax", ".L.b:", ".L.a:"],
        &[".L.a:", "other:"],
        &["other:", ".L.a:"],
        &["1:", ".L.b:"],
        &[".L.a:", "1:"],
        &["jmp .L.a\u{a0}", ".L.a:"],
        &["jmp .L.a", ".L.a\u{a0}:"],
        &["jmp .L.a", "jmp .L.b", ".L.a:", ".L.b\u{a0}:"],
        &[".L.a\u{a0}:", ".L.b:"],
        &[".L.a:", "\u{a0}.L.b:"],
        &[".L.a:", ".L.b\u{a0}:"],
        &["test %rdi,%rdi", "je .L.a\u{a0}", ".L.a:", ".L.b:"],
        &["test %rdi,%rdi", "je \u{a0}.L.b", ".L.a:", ".L.b:"],
        &["jmpw .L.b", ".L.a:", ".L.b:"],
        &["jmp .L.b+1", ".L.a:", ".L.b:"],
        &["jmp .L.missing", ".L.a:", ".L.b:"],
        &["jmp .L.b", "mov %rdi,%rax", ".L.a:", ".L.b:"],
        &["test %rax,%rax", "je .L.b", "push %rax", ".L.a:", ".L.b:"],
        &[".L.a:", ".L.b:", "jmp .L.a"],
    ] {
        assert!(fixed_frame(extra).construct().is_err(), "{extra:?}");
    }
    assert!(frame_fixture(&[
        ".L.entry:",
        "push %rbp",
        "mov %rsp,%rbp",
        "sub $16,%rsp",
        "mov %rdi,%rax",
        "mov %rbp,%rsp",
        "pop %rbp",
        "ret"
    ])
    .construct()
    .is_err());
    assert!(frame_fixture(&[
        "push %rbp",
        "mov %rsp,%rbp",
        "sub $16,%rsp",
        "mov %rdi,%rax",
        "mov %rbp,%rsp",
        "pop %rbp",
        "ret",
        ".L.a:",
        ".L.b:"
    ])
    .construct()
    .is_err());
    assert!(frame_fixture(&["mov %rdi,%rax", ".L.a:", ".L.b:", "ret"])
        .construct()
        .is_err());
    assert!(fixture(&[".L.a:", ".L.b:", "ret"]).construct().is_err());
}

#[test]
fn x86_local_frame_aliases_keep_divide_and_repeat_obligations() {
    let div = fixed_frame(&[".L.a:", ".L.b:", "cqo", "idiv %rdi"])
        .construct()
        .unwrap();
    assert_eq!(div.unit.bodies[0].contract.format, DIVIDE_CONTROL_FORMAT);
    assert_eq!(div.report.unresolved_x86_divide_faults[0].record, 11);
    let mut body = REPEAT_SETUP.to_vec();
    body.extend([".L.a:", ".L.b:"]);
    let rep = private_frame(&body).construct().unwrap();
    assert_eq!(rep.unit.bodies[0].contract.format, REPEAT_CONTROL_FORMAT);
    assert_eq!(rep.report.unresolved_x86_repeat_stores[0].record, 11);
}

#[test]
fn x86_fixed_frame_preserves_unit_locations_and_rejects_gaps() {
    let location = unit::RecordEffect::Location {
        file: 1,
        line: 13,
        column: None,
    };
    let with_directive = |text: &str, effect: unit::RecordEffect| {
        let f = frame_fixture(&[
            "push %rbp",
            "mov %rsp,%rbp",
            "sub $16,%rsp",
            text,
            "mov %rdi,%rax",
            "jmp .L.end",
            ".L.end:",
            "mov %rbp,%rsp",
            "pop %rbp",
            "ret",
        ]);
        with_debug_record(f, 7, effect)
    };
    let mut f = with_directive(".loc 1 13", location.clone());
    let built = f.construct().unwrap();
    assert_eq!(
        built.unit.declarations.records[7].effects,
        vec![location.clone()]
    );
    assert!(built.records[7].represented && built.records[7].body.is_none());
    for other in [
        ".loc 1 14",
        ".loc 1 13 0",
        ".loc 1 13 is_stmt 1",
        ".loc 1 13 +1",
    ] {
        assert!(
            with_directive(other, location.clone()).construct().is_err(),
            "{other}"
        );
    }
    let file = unit::RecordEffect::File {
        number: Some(2),
        path: b"another.s".to_vec(),
    };
    let error = with_directive(".file 2 \"another.s\"", file)
        .construct()
        .unwrap_err();
    assert!(error.issues.iter().any(|e| e.reason.contains("contiguous")));
    let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
    floor.bodies[0].record_ids.swap(0, 2);
    f.unit_raw = serde_json::to_vec(&floor).unwrap();
    f.whole.inventory = artifact(&f.unit_raw);
    assert!(f.construct().is_err());
    assert!(fixed_frame(&[".L.a:", "mov %rdi,%rax", ".L.a:"])
        .construct()
        .is_err());
}

#[test]
fn x86_division_keeps_fault_obligations_and_rejects_changed_ownership() {
    let f = fixed_frame(&["cdq", "idiv %edi", "mov $0,%rdx", "divq %rdi"]);
    let target = Target::X86_64UnknownNone;
    let built = f.construct().unwrap();
    let body = &built.unit.bodies[0].contract;
    assert_eq!(body.format, DIVIDE_CONTROL_FORMAT);
    assert_eq!(built.report.unresolved_x86_divide_faults.len(), 2);
    for (site, (record, bits, signed)) in built
        .report
        .unresolved_x86_divide_faults
        .iter()
        .zip([(9, 32, true), (11, 64, false)])
    {
        assert_eq!(
            (site.record, site.body, site.bits, site.signed),
            (record, 0, bits, signed)
        );
        assert_eq!(
            site.span,
            built.parsed.records[record as usize].required.span
        );
    }
    assert!(!built.report.provider_qualified && !built.report.ordinary_native_admission);
    assert!(
        !built.report.instruction_semantics_verified && !built.report.native_realization_verified
    );
    let inventory = serde_json::from_slice(&f.body_raw).unwrap();
    assert!(super::super::native_machine_verify::verify(body, &inventory, target).is_err());
    for case in 0..5 {
        let mut candidate = built.unit.clone();
        let body = &mut candidate.bodies[0].contract;
        let code = &mut body.blocks[0].instructions;
        let i = code
            .iter_mut()
            .find(|i| matches!(i.operation, MachineOperation::X86Divide { .. }))
            .unwrap();
        let MachineOperation::X86Divide {
            signed, high, low, ..
        } = &mut i.operation
        else {
            unreachable!()
        };
        match case {
            0 => *signed = false,
            1 => std::mem::swap(high, low),
            2 => i.source_item += 1,
            3 => i.result.as_mut().unwrap().bits = 32,
            _ => body.format = FRAME_CONTROL_FORMAT.into(),
        }
        assert!(unit::verify_unit(&candidate, &f.whole, &f.unit_raw, &f.raw, target).is_err());
    }
}

#[test]
fn x86_division_requires_defined_inputs_and_invalidates_all_six_flags() {
    // EDX writes clear the upper half, so RDX is fully defined.
    fixed_frame(&["cdq", "idiv %rdi"]).construct().unwrap();
    for bad in [
        &["idiv %rdi"][..],
        &["mov %di,%dx", "idiv %rdi"],
        &["cdq", "div %ecx"],
        &["cqo", "idivq (%rsp)"],
        &["cdq", "divw %di"],
        &["cqo", "divl %rdi"],
        &["cdq", "idivq %edi"],
        &["cqo", "idiv $1"],
    ] {
        assert!(fixed_frame(bad).construct().is_err(), "{bad:?}");
    }
    for use_flag in [
        "seto %al",
        "sets %al",
        "sete %al",
        "setp %al",
        "setb %al",
        "adc %rdi,%rax",
    ] {
        let err = fixed_frame(&["cqo", "idiv %rdi", use_flag])
            .construct()
            .unwrap_err();
        assert!(err
            .issues
            .iter()
            .any(|i| i.reason.contains("undefined/uninitialized")));
    }
    fixed_frame(&["cqo", "idiv %rdi", "test %rax,%rax", "sete %al"])
        .construct()
        .unwrap();
    let f = fixture_for(
        &["mov %rdi,%rax", "cqo", "idiv %rdi", "ret"],
        Target::X86_64UnknownNone,
    );
    assert!(f
        .construct()
        .unwrap_err()
        .issues
        .iter()
        .any(|i| i.reason.contains("requires a reconstructed fixed frame")));
}

#[test]
fn legacy_unit_cannot_hide_a_divide_error() {
    let target = Target::X86_64UnknownNone;
    for text in [
        "idiv %rdi",
        "IDIVQ %RDI",
        "idivw %di",
        "divb %dil",
        "rex.W idiv %edi",
        "addr32 divl %edi",
        "rex.W/idiv %edi",
        "{rex}idiv %edi",
        "{rex2}IDIVQ %rax",
        "{nooptimize}{rex}idiv %edi",
        "{disp8}idiv %edi",
        "idiv.d8 %edi",
        "idivq.d32 %rdi",
        "div.s %edi",
        "{rex}IDIV.D8 %edi",
    ] {
        let f = fixture_for(&["mov %rdi,%rax", "cqo", text, "ret"], target);
        let replacement = format!("negq{}%rax", " ".repeat(text.len() - 8));
        let other = fixture_for(&["mov %rdi,%rax", "cqo", &replacement, "ret"], target);
        assert!(f.construct().is_err());
        let mut candidate = other.construct().unwrap().unit;
        candidate.source = f.whole.source.clone();
        candidate.selected_inventory = f.whole.inventory.clone();
        candidate.bodies[0].contract.source = f.whole.source.clone();
        candidate.bodies[0].selected_inventory_json = f.body_raw.clone();
        let error =
            unit::verify_unit(&candidate, &f.whole, &f.unit_raw, &f.raw, target).unwrap_err();
        assert!(
            error.0.contains("requires a reconstructed fixed frame")
                || error.0.contains("unsupported syntax in x86 unit"),
            "{text}: {error}"
        );
    }
    assert!(mentions_x86_divide("1:2:idiv %edi"));
    for text in [
        "call div",
        "jmp idiv",
        "call div.s",
        "jmp .L.idiv",
        "leaq div(%rip), %rax",
    ] {
        assert!(!mentions_x86_divide(text));
    }
}

const REPEAT_SETUP: &[&str] = &[
    "mov $8,%rcx",
    "lea -8(%rbp),%rdi",
    "mov $165,%al",
    "rep stosb",
];

fn private_frame(extra: &[&str]) -> Fixture {
    let mut f = fixed_frame(extra);
    let mut inv: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
    inv.interface.entry.policy = EntryPolicy::SysvDfClearPrivateFrame;
    f.body_raw = serde_json::to_vec(&inv).unwrap();
    let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
    floor.bodies[0].inventory = artifact(&f.body_raw);
    f.unit_raw = serde_json::to_vec(&floor).unwrap();
    f.whole.inventory = artifact(&f.unit_raw);
    f
}

#[test]
fn repeat_store_requires_df_clear_and_replays_every_source_site() {
    let target = Target::X86_64UnknownNone;
    assert!(fixed_frame(REPEAT_SETUP)
        .construct()
        .unwrap_err()
        .issues
        .iter()
        .any(|e| e.reason.contains("DF=0")));
    assert!(private_frame(&[]).construct().is_err());
    let mut code = REPEAT_SETUP.to_vec();
    code.extend([
        "mov $1,%rcx",
        "lea -16(%rbp),%rdi",
        "mov $0,%al",
        "rep\tstosb",
        "cqo",
        "idiv %rdi",
    ]);
    let f = private_frame(&code);
    let built = f.construct().unwrap();
    let body = &built.unit.bodies[0].contract;
    assert_eq!(body.format, REPEAT_CONTROL_FORMAT);
    assert_eq!(built.report.unresolved_x86_divide_faults.len(), 1);
    let sites = &built.report.unresolved_x86_repeat_stores;
    assert_eq!(sites.len(), 2);
    for (site, (record, count, rbp_offset, byte)) in
        sites.iter().zip([(11, 8, -8, 165), (15, 1, -16, 0)])
    {
        assert_eq!(site.body, 0);
        assert_eq!(site.record, record);
        assert_eq!(
            site.span,
            built.parsed.records[record as usize].required.span
        );
        assert_eq!(
            site.setup,
            X86RepeatSetup {
                count,
                rbp_offset,
                byte
            }
        );
    }
    assert!(!built.report.native_realization_verified && !built.report.ordinary_native_admission);
    assert!(!built.report.instruction_semantics_verified && !built.report.provider_qualified);
    let inv = serde_json::from_slice(&f.body_raw).unwrap();
    assert!(super::super::native_machine_verify::verify(body, &inv, target).is_err());
    for case in 0..7 {
        let mut candidate = built.unit.clone();
        let body = &mut candidate.bodies[0].contract;
        let code = &mut body.blocks[0].instructions;
        let i = code
            .iter()
            .position(|i| matches!(i.operation, MachineOperation::X86RepeatStoreByte { .. }))
            .unwrap();
        let MachineOperation::X86RepeatStoreByte { count, address, .. } = &mut code[i].operation
        else {
            unreachable!()
        };
        match case {
            0 => std::mem::swap(count, address),
            1 => code[i].source_item += 1,
            2 => code[i].state_in += 1,
            3 => {
                code.remove(i + 4);
            }
            4 => body.interface.entry.policy = EntryPolicy::NoImplicitFrameOrScratch,
            5 => body.format = DIVIDE_CONTROL_FORMAT.into(),
            _ => body.format = FRAME_CONTROL_FORMAT.into(),
        }
        assert!(unit::verify_unit(&candidate, &f.whole, &f.unit_raw, &f.raw, target).is_err());
    }
}

#[test]
fn repeat_stores_refuse_unbounded_or_redirected_writes() {
    for (at, replacement) in [
        (0, "mov $0,%rcx"),
        (0, "mov $9,%rcx"),
        (0, "mov $-1,%rcx"),
        (0, "mov $4294967297,%rcx"),
        (0, "mov $8,%ecx"),
        (0, "mov %rdi,%rcx"),
        (1, "lea -17(%rbp),%rdi"),
        (1, "lea -7(%rbp),%rdi"),
        (1, "lea 0(%rbp),%rdi"),
        (1, "lea -8(%rsp),%rdi"),
        (1, "lea -8(%rbp,%rax),%rdi"),
        (1, "mov %rax,%rdi"),
        (2, "mov $0,%ah"),
        (2, "mov %dil,%al"),
        (2, "mov $0,%eax"),
        (3, "rep stosq"),
        (3, "rep stosb %al,(%rdi)"),
        (3, "addr32 rep stosb"),
        (3, "repe stosb"),
        (3, "rep/stosb"),
        (3, "rep\u{a0}stosb"),
    ] {
        let mut code = REPEAT_SETUP.to_vec();
        code[at] = replacement;
        assert!(private_frame(&code).construct().is_err(), "{code:?}");
    }
    for instruction in [
        "mov $1,%cl",
        "mov %eax,%edi",
        "mov $0,%ah",
        "std",
        "popfq",
        "1:",
    ] {
        let mut code = REPEAT_SETUP.to_vec();
        code.insert(3, instruction);
        assert!(private_frame(&code).construct().is_err(), "{code:?}");
    }
    for (n, offset) in [(1, -1), (2, -16), (16, -16)] {
        let mut code = REPEAT_SETUP.to_vec();
        let length = format!("mov ${n},%rcx");
        let addr = format!("lea {offset}(%rbp),%rdi");
        code[0] = &length;
        code[1] = &addr;
        private_frame(&code).construct().unwrap();
    }
}

#[test]
fn repeat_private_frame_remembers_only_one_unmodified_temporary_word() {
    let make = |extra: &[&str]| private_frame(&[REPEAT_SETUP, extra].concat()).construct();
    make(&[
        "lea -12(%rbp),%rax",
        "add $4,%rax",
        "push %rax",
        "mov $7,%eax",
        "pop %rdi",
        "mov %rax,(%rdi)",
    ])
    .unwrap();
    make(&["lea -16(%rbp),%rax", "mov %rax,%rdi", "mov %edi,12(%rdi)"]).unwrap();
    for extra in [
        &["mov %rax,(%rdi)"][..],
        &[
            "lea -7(%rbp),%rax",
            "push %rax",
            "pop %rdi",
            "mov %rax,(%rdi)",
        ],
        &[
            "lea -8(%rbp),%rax",
            "push %rax",
            "mov %al,7(%rsp)",
            "pop %rdi",
            "mov %rax,(%rdi)",
        ],
        &[
            "lea -8(%rbp),%rax",
            "push %rax",
            "add $8,%rsp",
            "sub $8,%rsp",
            "pop %rdi",
            "mov %rax,(%rdi)",
        ],
        &[
            "lea -8(%rbp),%rax",
            "push %rax",
            "push %rax",
            "pop %rdi",
            "pop %rdi",
            "mov %rax,(%rdi)",
        ],
        &[
            "lea -8(%rbp),%rax",
            "push %rax",
            "1:",
            "pop %rdi",
            "mov %rax,(%rdi)",
        ],
        &["lea -8(%rbp),%rax", "1:", "mov %rax,(%rax)"],
        &[
            "lea -8(%rbp),%rax",
            "mov %rax,-16(%rbp)",
            "mov -16(%rbp),%rdi",
            "mov %rax,(%rdi)",
        ],
        &["lea -8(%rbp),%rax", "add $1,%rax", "mov %rax,(%rax)"],
        &["lea -8(%rbp),%rax", "mov %dil,%ah", "mov %rax,(%rax)"],
        &["lea -8(%rbp),%rax", "mov %eax,%eax", "mov %rax,(%rax)"],
        &[
            "lea -8(%rbp),%rax",
            "mov %rax,%rdi",
            "mov %al,%dil",
            "mov %rax,(%rdi)",
        ],
    ] {
        assert!(make(extra).is_err(), "{extra:?}");
    }
}

#[test]
fn legacy_source_cannot_hide_rep_stosb() {
    let target = Target::X86_64UnknownNone;
    for text in [
        "rep stosb",
        "REP STOSB",
        "addr32 rep stosb",
        "rep/stosb",
        "rep stosb.d8",
        "rep stosb.d32",
        "rep stosb.s",
        "rep stosw",
        "{rex}rep stosb",
    ] {
        let f = fixture_for(&["mov %rdi,%rax", text, "ret"], target);
        let replacement = format!("negq{}%rax", " ".repeat(text.len() - 8));
        let other = fixture_for(&["mov %rdi,%rax", &replacement, "ret"], target);
        let mut candidate = other.construct().unwrap().unit;
        candidate.source = f.whole.source.clone();
        candidate.selected_inventory = f.whole.inventory.clone();
        candidate.bodies[0].contract.source = f.whole.source.clone();
        candidate.bodies[0].selected_inventory_json = f.body_raw.clone();
        assert!(
            unit::verify_unit(&candidate, &f.whole, &f.unit_raw, &f.raw, target).is_err(),
            "{text}"
        );
    }
}

#[test]
fn rv_ordered_branch_edges_survive_configured_unit_construction_and_selection() {
    use super::super::native_machine_emit_rv64::select_body;
    for (source, expected) in [
        ("blt a0,ra,.L33", "blt x10, x1"),
        ("bge a0,ra,.L33", "bge x10, x1"),
        ("bgt a0,ra,.L33", "blt x1, x10"),
        ("ble a0,ra,.L33", "bge x1, x10"),
        ("bltu a0,ra,.L33", "bltu x10, x1"),
        ("bgeu a0,ra,.L33", "bgeu x10, x1"),
        ("bgtu a0,ra,.L33", "bltu x1, x10"),
        ("bleu a0,ra,.L33", "bgeu x1, x10"),
        ("bltz a0,.L33", "blt x10, x0"),
        ("bgez a0,.L33", "bge x10, x0"),
        ("bgtz a0,.L33", "blt x0, x10"),
        ("blez a0,.L33", "bge x0, x10"),
    ] {
        let f = fixture(&[source, "addi a0,a0,1", ".L33:", "ret"]);
        let built = f.construct().unwrap();
        let blocks = &built.unit.bodies[0].contract.blocks;
        assert_eq!(blocks.len(), 3);
        let MachineControl::Branch { on_true, on_false, .. } = &blocks[0].terminator.control
            else { panic!("{source}") };
        assert_eq!((on_true.target, on_false.target), (blocks[2].id, blocks[1].id));
        // Select the constructed body under an explicit LP64D leaf interface.
        // The authored unit fixture makes no section-layout or admission claim.
        let mut body = built.unit.bodies[0].contract.clone();
        let mut floor: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
        let mut saved: Vec<_> = [1, 2, 3, 4, 8, 9].into_iter().chain(18..=27).map(rv).collect();
        saved.extend([8, 9].into_iter().chain(18..=27).map(|index| RegisterView {
            register: PhysicalRegister::RiscvFpr { index }, low_bit: 0, bits: 64,
        }));
        body.interface.entry.initialized.extend_from_slice(&saved[2..]);
        body.interface.exits[0].preserved = saved;
        floor.interface = body.interface.clone();
        let plan = select_body(&body, &floor, Target::Riscv64UnknownNone, ".Ltest").unwrap();
        let assembly = plan.assembly();
        let lines: Vec<_> = assembly.lines().map(str::trim).collect();
        let taken = format!("{expected}, .Ltest_{} # machine-source-item {}", on_true.target, blocks[0].terminator.source_item);
        let fallthrough = format!("jal x0, .Ltest_{} # machine-source-item {}", on_false.target, blocks[0].terminator.source_item);
        assert!(lines.windows(2).any(|pair| pair == [taken.as_str(), fallthrough.as_str()]),
            "{source}: {assembly}");

        if source.starts_with("bgt ") {
            let ops = &mut body.blocks[0].instructions;
            let mask = ops.iter_mut().find_map(|i| match &mut i.operation {
                MachineOperation::Constant { little_endian } if *little_endian == (1u64 << 63).to_le_bytes() =>
                    Some(little_endian),
                _ => None,
            }).unwrap();
            *mask = (1u64 << 62).to_le_bytes().to_vec();
            assert!(select_body(&body, &floor, Target::Riscv64UnknownNone, ".Ltest").is_err());
        }
    }
    for source in ["bgt a0,ra,missing", "bgt a0,ra,.L33+4", "bgt a0,a1,.L33"] {
        assert!(fixture(&[source, "addi a0,a0,1", ".L33:", "ret"]).construct().is_err(), "{source}");
    }
}

#[test]
fn configured_cfi_offsets_keep_byte_units_and_new_state_rules_stay_blocked() {
    let f = fixture(&[".cfi_offset s0,-2*4", ".cfi_register ra,s1", ".cfi_same_value s0", "ret"]);
    let target = Target::Riscv64UnknownNone;
    let mut profile = f.syntax.profile;
    profile.cfi = CfiPolicy::Required;
    let floor = asm::inventory::select_identity_mapped_source(
        &f.raw, &f.raw, 0, &f.syntax.source, &profile, target,
    ).unwrap();
    let parsed = floor.read(target).unwrap();
    assert!(parsed.syntax_supported, "{:?}", parsed.problems);
    let saved = cfi(&parsed.records[4]).unwrap().unwrap();
    assert_eq!(saved.source_item, parsed.records[4].required.id);
    assert_eq!(saved.directive, MachineDirective::CfiSaved { register: rv(8), offset: -8 });
    for row in &parsed.records[5..7] {
        assert!(cfi(row).unwrap_err().contains("unimplemented exact stateful representation"));
    }
}

// Omit the .text directive without moving any of the remaining source spans.
// The independent body, unit and syntax floors are regenerated from the
// altered configured source, keeping the original IDs of the held records.
fn initial_text_fixture(target: Target) -> Fixture {
    let mov = match target {
        Target::X86_64UnknownNone => "movq %rdi,%rax",
        Target::Aarch64UnknownNone => "mov x0,x1",
        Target::Riscv64UnknownNone => "addi a0,a0,0",
    };
    let mut f = fixture_for(&[mov, "ret"], target);
    assert_eq!(&f.raw[..5], b".text");
    f.raw[..5].fill(b' ');
    let mut source = f.syntax.source.clone();
    source.decoded_assembly = artifact(&f.raw);
    source.files[0].identity = artifact(&f.raw);
    let mut syntax: asm::SyntaxInventory = serde_json::from_slice(&f.syntax_raw).unwrap();
    let mut body: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
    let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
    assert_eq!(syntax.records.remove(0).kind, asm::SyntaxKind::Section);
    floor.required.records.remove(0);
    body.source = source.clone();
    syntax.source = source.clone();
    floor.source = source.clone();
    floor.format = unit::GNU_ELF_INVENTORY_FORMAT.into();
    f.body_raw = serde_json::to_vec(&body).unwrap();
    floor.bodies[0].inventory = artifact(&f.body_raw);
    f.syntax_raw = serde_json::to_vec(&syntax).unwrap();
    f.syntax.source = source.clone();
    f.syntax.inventory = artifact(&f.syntax_raw);
    f.unit_raw = serde_json::to_vec(&floor).unwrap();
    f.whole.source = source;
    f.whole.inventory = artifact(&f.unit_raw);
    f
}

#[test]
fn gnu_initial_text_requires_explicit_selection_and_preserves_record_membership() {
    for target in [Target::Riscv64UnknownNone, Target::X86_64UnknownNone, Target::Aarch64UnknownNone] {
        let mut f = initial_text_fixture(target);
        let built = f.construct().unwrap();
        assert_eq!(built.unit.format, unit::GNU_ELF_UNIT_FORMAT);
        assert_eq!(built.report.checked_records, 6);
        assert_eq!(built.unit.declarations.records[0].id, 1);
        assert!(built.unit.declarations.records.iter().all(|r|
            r.effects.iter().all(|e| !matches!(e, unit::RecordEffect::SelectSection { .. }))));
        let parsed = asm::read_configured_assembly(&f.raw, &f.syntax, &f.syntax_raw, target).unwrap();
        let bodies = [SourceBodySelection { id: 0, symbol: "f".into(), record_ids: vec![3, 4, 5] }];
        assert!(!observe_source_declarations(&parsed, &bodies).issues.is_empty());
        let observed = observe_gnu_elf_source_declarations(&parsed, &bodies);
        assert!(observed.issues.is_empty(), "{:?}", observed.issues);
        assert_eq!(observed.declarations.unwrap(), built.unit.declarations);

        let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
        floor.format = unit::UNIT_INVENTORY_FORMAT.into();
        f.unit_raw = serde_json::to_vec(&floor).unwrap();
        f.whole.inventory = artifact(&f.unit_raw);
        assert!(f.construct().is_err());
        let mut legacy = built.unit;
        legacy.format = unit::UNIT_FORMAT.into();
        legacy.selected_inventory = f.whole.inventory.clone();
        assert!(unit::verify_unit(&legacy, &f.whole, &f.unit_raw, &f.raw, target).is_err());
    }
}

#[test]
fn gnu_initial_text_verifier_rejects_coherently_changed_names_flags_and_types() {
    let target = Target::Riscv64UnknownNone;
    let f = initial_text_fixture(target);
    let built = f.construct().unwrap();
    for mutation in 0..4 {
        let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
        let mut candidate = built.unit.clone();
        let section = &mut floor.required.sections[0];
        match mutation {
            0 => section.name = ".custom".into(),
            1 => section.flags = b"aw".to_vec(),
            2 => section.kind = unit::SectionKind::NoBits,
            _ => floor.required.sections.clear(),
        }
        candidate.declarations = floor.required.clone();
        let raw = serde_json::to_vec(&floor).unwrap();
        let mut selection = f.whole.clone();
        selection.inventory = artifact(&raw);
        candidate.selected_inventory = selection.inventory.clone();
        assert!(unit::verify_unit(&candidate, &selection, &raw, &f.raw, target).is_err());
    }
}

fn section_program(target: Target, text: &str) -> asm::ParsedAssembly {
    let f = initial_text_fixture(target);
    let mut source = f.syntax.source;
    let raw = text.as_bytes();
    source.decoded_assembly = artifact(raw);
    source.files[0].identity = artifact(raw);
    asm::inventory::select_identity_mapped_source(raw, raw, 0, &source, &f.syntax.profile, target)
        .unwrap().read(target).unwrap()
}

#[test]
fn repeated_selection_and_pop_restore_gnu_previous_section() {
    for target in [Target::Riscv64UnknownNone, Target::X86_64UnknownNone, Target::Aarch64UnknownNone] {
        for (text, expected) in [
            (".data\n.data\n.previous\n.byte 2\n", vec![".data"]),
            (".data\n.text\n.text\n.previous\n.byte 2\n", vec![".text"]),
            (".data\n.pushsection .bss\n.popsection\n.previous\n.byte 2\n", vec![".text"]),
            (".data\n.pushsection .text\n.previous\n.byte 1\n.popsection\n.previous\n.byte 2\n", vec![".data", ".text"]),
            (".data\n.pushsection .text\n.pushsection .bss\n.popsection\n.previous\n.byte 1\n.popsection\n.previous\n.byte 2\n", vec![".data", ".text"]),
        ] {
            let parsed = section_program(target, text);
            let observed = observe_gnu_elf_source_declarations(&parsed, &[]);
            assert!(observed.issues.is_empty(), "{text} {:?}", observed.issues);
            let d = observed.declarations.unwrap();
            let sections: Vec<_> = d.initializers.iter().map(|i| {
                d.sections.iter().find(|s| s.id == i.section).unwrap().name.as_str()
            }).collect();
            assert_eq!(sections, expected);
        }
        for text in [".pushsection .data\n.popsection\n.previous\n", ".popsection\n"] {
            let parsed = section_program(target, text);
            assert!(!observe_gnu_elf_source_declarations(&parsed, &[]).issues.is_empty());
        }
    }
}

#[test]
fn gnu_text_alignment_preserves_target_boundary_without_claiming_padding() {
    for target in [Target::Riscv64UnknownNone, Target::X86_64UnknownNone, Target::Aarch64UnknownNone] {
        for (op, expected) in [
            (".align 2", if target == Target::X86_64UnknownNone { 2 } else { 4 }),
            (".p2align 2", 4),
            (".balign 8", 8),
        ] {
            let parsed = section_program(target, &format!(".text\n{op}\nf:\nret\n"));
            let bodies = [SourceBodySelection { id: 0, symbol: "f".into(), record_ids: vec![2, 3] }];
            let observed = observe_gnu_elf_source_declarations(&parsed, &bodies);
            assert!(observed.issues.is_empty(), "{op} {:?}", observed.issues);
            let d = observed.declarations.unwrap();
            assert_eq!(d.alignments.len(), 1);
            assert_eq!(d.alignments[0].boundary, expected);
            assert_eq!(d.alignments[0].layout, None);
            assert_eq!(d.sections[0].byte_size, None);
            assert_eq!(d.sections[0].alignment, expected);
            assert!(d.initializers.is_empty());
            if op == ".align 2" {
                assert!(!observe_source_declarations(&parsed, &bodies).issues.is_empty());
            }
        }
        for text in [".data\n.align 2\n", ".align 0\n", ".align 65\n", ".align 2,0\n",
            ".align 2,0,1\n", ".p2align 32\n", ".align 2\n.byte 1\n", ".align 2\nlocal:\n"] {
            let parsed = section_program(target, text);
            assert!(!observe_gnu_elf_source_declarations(&parsed, &[]).issues.is_empty(), "{text}");
        }
    }
}

#[test]
fn aarch64_vg_slot_cannot_supply_an_ordinary_register_save() {
    let target = Target::Aarch64UnknownNone;
    let f = fixture_for(&[".cfi_rel_offset 46,16", "ret"], target);
    let mut profile = f.syntax.profile;
    profile.cfi = CfiPolicy::Required;
    let parsed = asm::inventory::select_identity_mapped_source(
        &f.raw, &f.raw, 0, &f.syntax.source, &profile, target,
    ).unwrap().read(target).unwrap();
    assert!(parsed.syntax_supported && !parsed.machine_body_admitted);
    assert!(cfi(&parsed.records[4]).unwrap_err().contains("AArch64 VG"));
}
// One GNU entry with a global target supplied by another unit.
fn transfer_fixture(operation: &str, jump: &str, kind: ExitKind) -> Fixture {
    let a64 = kind == ExitKind::Aarch64PendingBranch;
    let target = if a64 {
        Target::Aarch64UnknownNone
    } else {
        Target::Riscv64UnknownNone
    };
    let mut f = fixture_for(&["ret"], target);
    let mut source = f.syntax.source;
    let mut profile = f.syntax.profile;
    profile.cfi = CfiPolicy::Required;
    f.raw = format!(".globl f\n.align 2\n.type f,@function\nf:\n.cfi_startproc\n{operation}\n# 12 \"src.S\"\n{jump}\n.cfi_endproc\n.size f,.-f\n").into_bytes();
    source.decoded_assembly = artifact(&f.raw);
    source.files[0].identity = source.decoded_assembly.clone();
    let syntax =
        asm::inventory::select_identity_mapped_source(&f.raw, &f.raw, 0, &source, &profile, target)
            .unwrap();
    let parsed = syntax.read(target).unwrap();
    // The line marker between the operations and the branch belongs to the unit.
    let marker = 5 + operation.lines().count() as u64;
    let ids: Vec<_> = (3..marker).chain([marker + 1, marker + 2]).collect();
    let observed = observe_gnu_elf_source_declarations(
        &parsed,
        &[SourceBodySelection {
            id: 0,
            symbol: "f".into(),
            record_ids: ids.clone(),
        }],
    );
    assert!(observed.issues.is_empty(), "{:?}", observed.issues);
    let body = &observed.bodies[0];
    let identity = artifact(&serde_json::to_vec(&body.items).unwrap());
    let mut inv: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
    inv.profile = profile.clone();
    inv.source = source.clone();
    inv.identity = identity.clone();
    inv.interface.entry.memory = MemoryInterface::OrderedProcessData;
    inv.interface.exits[0].kind = kind;
    if a64 {
        inv.interface.exits[0].preserved.push(RegisterView {
            register: PhysicalRegister::Aarch64Sp,
            low_bit: 0,
            bits: 64,
        });
    }
    inv.items = body.items.clone();
    f.body_raw = serde_json::to_vec(&inv).unwrap();
    f.unit_raw = serde_json::to_vec(&unit::SelectedUnitInventory {
        format: if a64 {
            unit::AARCH64_TRANSFER_INVENTORY
        } else {
            unit::GNU_TRANSFER_INVENTORY
        }
        .into(),
        source: source.clone(),
        profile: profile.clone(),
        required: observed.declarations.unwrap(),
        bodies: vec![unit::RequiredBody {
            id: 0,
            symbol: body.symbol.unwrap(),
            inventory: artifact(&f.body_raw),
            machine_inventory_claim: identity,
            record_ids: ids,
        }],
    })
    .unwrap();
    f.whole = unit::UnitSelection {
        source,
        profile,
        inventory: artifact(&f.unit_raw),
    };
    f.syntax = syntax.selection().clone();
    f.syntax_raw = syntax.inventory_json().to_vec();
    f
}

#[test]
fn replay_aarch64_got_halves_and_pending_branch_against_selected_source() {
    let f = transfer_fixture(
        "nop\nadrp x2,:got:guard\nldr x2,[x2,#:got_lo12:guard]",
        "b helper",
        ExitKind::Aarch64PendingBranch,
    );
    let built = f.construct().map_err(|e| e.issues).unwrap();
    let target = Target::Aarch64UnknownNone;
    let check = |u: &unit::MachineUnit| unit::verify_unit(u, &f.whole, &f.unit_raw, &f.raw, target);
    check(&built.unit).unwrap();
    assert_eq!(built.report.unresolved_aarch64_got.len(), 2);
    assert_eq!(built.report.unresolved_aarch64_branches.len(), 1);
    assert_eq!(built.report.unresolved_external_symbols, 2);
    let inv: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
    let body = &built.unit.bodies[0].contract;
    assert!(super::super::native_machine_verify::verify(body, &inv, target).is_err());
    let mut changed = built.unit.clone();
    for op in &mut changed.bodies[0].contract.blocks[0].instructions {
        match &mut op.operation {
            MachineOperation::Aarch64GotPage { symbol }
            | MachineOperation::Aarch64GotOffset { symbol } => {
                *symbol = "different".into();
            }
            _ => {}
        }
    }
    assert!(check(&changed).is_err());
    let mut changed = built.unit.clone();
    let MachineControl::Aarch64PendingBranch {
        target: Aarch64Branch::External { name, .. },
    } = &mut changed.bodies[0].contract.blocks[0].terminator.control
    else {
        panic!()
    };
    *name = "other".into();
    assert!(check(&changed).is_err());
    let mut changed = built.unit.clone();
    changed.bodies[0].contract.blocks[0].instructions.remove(0);
    assert!(check(&changed).is_err());
    let mut changed = built.unit.clone();
    changed.bodies[0].contract.format = COMPUTED_CONTROL_FORMAT.into();
    assert!(check(&changed).is_err());
}

#[test]
fn rv64_replays_the_full_configured_transfer_and_keeps_external_requirements() {
    let f = transfer_fixture("sd ra,0(a0)", "j __Save", ExitKind::Rv64PendingJump);
    let built = f.construct().map_err(|e| e.issues).unwrap();
    let target = Target::Riscv64UnknownNone;
    assert_eq!(built.report.checked_records, 10);
    assert_eq!(built.report.unresolved_external_symbols, 1);
    assert!(!built.report.ordinary_native_admission);
    let [site] = built.report.unresolved_rv64_transfers.as_slice() else {
        panic!()
    };
    assert_eq!((site.body, site.record), (0, 7));
    assert!(matches!(&site.target,Rv64Transfer::NamedJump{name,..} if name=="__Save"));
    let [entry] = built.report.rv64_entry_checks.as_slice() else {
        panic!()
    };
    assert_eq!((entry.caller, entry.record), (site.body, site.record));
    assert!(matches!(entry.destination, unit::Rv64Destination::Undefined));
    let check = |u: &unit::MachineUnit| unit::verify_unit(u, &f.whole, &f.unit_raw, &f.raw, target);
    check(&built.unit).unwrap();
    let mut changed = built.unit.clone();
    let inv: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
    assert!(
        super::super::native_machine_verify::verify(&changed.bodies[0].contract, &inv, target)
            .is_err()
    );
    changed.bodies[0].contract.format = COMPUTED_CONTROL_FORMAT.into();
    assert!(check(&changed).is_err());
    let mut changed = built.unit.clone();
    let exit = &mut changed.bodies[0].contract.blocks[0].terminator;
    let MachineControl::Rv64PendingTransfer {
        target: Rv64Transfer::NamedJump { name, .. },
    } = &mut exit.control
    else {
        panic!()
    };
    *name = "__save".into();
    assert!(check(&changed).is_err());
    let mut changed = built.unit.clone();
    changed.bodies[0].contract.blocks[0].instructions[0].state_out += 1;
    assert!(check(&changed).is_err());
    let mut changed = built.unit.clone();
    changed.declarations.records[7]
        .effects
        .retain(|x| !matches!(x, unit::RecordEffect::InstructionReference { .. }));
    assert!(check(&changed).is_err());
    let mut bad = f;
    let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&bad.unit_raw).unwrap();
    floor.format = unit::GNU_ELF_INVENTORY_FORMAT.into();
    bad.unit_raw = serde_json::to_vec(&floor).unwrap();
    bad.whole.inventory = artifact(&bad.unit_raw);
    assert!(bad.construct().is_err());
}

#[test]
fn rv64_pending_transfer_rejects_reselected_incompatible_interfaces_and_sources() {
    for (op, jump, kind) in [
        ("sd ra,0(a0)", "j __Save", ExitKind::OrdinaryReturn),
        ("sd ra,0(a0)", "j __Save", ExitKind::Rv64PendingFallthrough),
        ("sd ra,0(a0)", "j __Save+4", ExitKind::Rv64PendingJump),
        ("sd ra,0(a0)", "ret", ExitKind::Rv64PendingJump),
        ("li sp,0", "j __Save", ExitKind::Rv64PendingJump),
        ("sd s0,0(a0)", "j __Save", ExitKind::Rv64PendingJump),
        ("addi a0,a0,1", "j __Save", ExitKind::Rv64PendingJump),
    ] {
        assert!(
            transfer_fixture(op, jump, kind).construct().is_err(),
            "{op} {jump} {kind:?}"
        );
    }
}
