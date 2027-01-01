use super::*;
use o_lang::ocore::native_machine_asm_unit::{
    observe_gnu_elf_source_declarations, BodyFloor, SourceBodySelection,
};
use o_lang::ocore::native_machine_ir::*;
use serde_json::json;

const TARGET: Target = Target::Riscv64UnknownNone;

struct Inputs {
    syntax: asm::inventory::SelectedSyntaxFloor,
    selection: unit::UnitSelection,
    unit: Vec<u8>,
    bodies: Vec<Vec<u8>>,
}
impl Inputs {
    fn check(
        &self,
        object: &[u8],
        held: &ArtifactIdentity,
        selector: SymbolKey,
    ) -> Result<GnuRv64SaveDiagnostic> {
        let floors = self
            .bodies
            .iter()
            .enumerate()
            .map(|(i, bytes)| BodyFloor {
                body: i as u64,
                inventory_json: bytes,
            })
            .collect::<Vec<_>>();
        inspect_gnu_rv64_save(
            ConstructInput {
                configured_assembly: self.syntax.configured_assembly(),
                syntax_selection: self.syntax.selection(),
                syntax_inventory_json: self.syntax.inventory_json(),
                unit_selection: &self.selection,
                unit_inventory_json: &self.unit,
                body_floors: &floors,
                target: TARGET,
            },
            object,
            held,
            selector,
        )
    }
}

fn inputs(configured: &[u8], macros: &[u8], driver: &[u8]) -> Inputs {
    use PhysicalRegister::*;
    let view = |register| RegisterView {
        register,
        low_bit: 0,
        bits: 64,
    };
    let x = |index| view(RiscvGpr { index });
    let mut initialized = vec![view(RiscvPc), x(1), x(2), x(10), x(11)];
    let mut preserved = vec![x(1), x(2)];
    for index in [8, 9].into_iter().chain(18..=27) {
        let saved = [x(index), view(RiscvFpr { index })];
        initialized.extend(saved);
        preserved.extend(saved);
    }
    let profile = MachineProfile {
        architecture: Architecture::Rv64,
        abi: MachineAbi::RiscvLp64d,
        address_bits: 64,
        byte_order: ByteOrder::Little,
        entry_stack_alignment: 16,
        entry_stack_remainder: 0,
        features: vec![StateFeature::UserRegisterBits],
        cfi: CfiPolicy::Required,
    };
    let source = SourceWitness {
        format: SOURCE_FORMAT.into(),
        input_form: MachineInputForm::ConfiguredAssemblyText,
        unit_id: "glibc/sysdeps/riscv/setjmp".into(),
        files: vec![SourceFile {
            id: 1,
            logical_path: "setjmp.s".into(),
            identity: pin(configured),
        }],
        decoded_assembly: pin(configured),
        build_configuration: pin(macros),
        frontend_event: pin(driver),
    };
    let syntax = asm::inventory::select_identity_mapped_source(
        configured, configured, 1, &source, &profile, TARGET,
    )
    .unwrap();
    let parsed = syntax.read(TARGET).unwrap();
    assert!(parsed.syntax_supported);
    let selections = [
        (0, "_setjmp", 112..117),
        (1, "setjmp", 121..125),
        (2, "__sigsetjmp", 129..160),
    ]
    .map(|(id, name, ids)| SourceBodySelection {
        id,
        symbol: name.into(),
        record_ids: ids.filter(|n| *n != 157).collect(),
    });
    let observed = observe_gnu_elf_source_declarations(&parsed, &selections);
    assert!(observed.issues.is_empty());
    let mut bodies = Vec::new();
    let mut required = Vec::new();
    for body in observed.bodies {
        let identity = pin(&serde_json::to_vec(&body.items).unwrap());
        let kind = if body.id == 1 {
            ExitKind::Rv64PendingFallthrough
        } else {
            ExitKind::Rv64PendingJump
        };
        let raw = serde_json::to_vec(&SelectedInstructionInventory {
            format: INVENTORY_FORMAT.into(),
            identity: identity.clone(),
            source: source.clone(),
            symbol: body.source_symbol,
            profile: profile.clone(),
            interface: MachineInterface {
                entry: EntryInterface {
                    policy: EntryPolicy::NoImplicitFrameOrScratch,
                    initialized: initialized.clone(),
                    memory: MemoryInterface::OrderedProcessData,
                },
                exits: vec![ExitInterface {
                    id: 0,
                    kind,
                    outputs: vec![x(10), x(11)],
                    preserved: preserved.clone(),
                }],
            },
            items: body.items,
        })
        .unwrap();
        required.push(unit::RequiredBody {
            id: body.id,
            symbol: body.symbol.unwrap(),
            inventory: pin(&raw),
            machine_inventory_claim: identity,
            record_ids: body.record_ids,
        });
        bodies.push(raw);
    }
    let unit = serde_json::to_vec(&unit::SelectedUnitInventory {
        format: unit::GNU_TRANSFER_INVENTORY.into(),
        source: source.clone(),
        profile: profile.clone(),
        required: observed.declarations.unwrap(),
        bodies: required,
    })
    .unwrap();
    let selection = unit::UnitSelection {
        source,
        profile,
        inventory: pin(&unit),
    };
    Inputs {
        syntax,
        selection,
        unit,
        bodies,
    }
}

#[test]
#[ignore = "requires a pinned rv64_setjmp_oracle.py report and original GNU object"]
fn gnu_rv64_original_save_object() {
    use serde_json::Value;
    use std::{env, fs, path::PathBuf};
    let path = PathBuf::from(env::var_os("OCORE_RV64_SAVE_REPORT").unwrap());
    let bytes = fs::read(&path).unwrap();
    assert_eq!(
        pin(&bytes).sha256,
        env::var("OCORE_RV64_SAVE_SHA256").unwrap()
    );
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["schema"], "ostadix.rv64-setjmp-reference/v1");
    assert_eq!(report["target"], "riscv64-lp64d");
    assert_eq!(report["status"], "OBSERVED");
    assert_eq!(report["failures"], json!([]));
    for flag in [
        "machine_body_admitted",
        "provider_qualified",
        "native_execution_qualified",
        "runtime_qualified",
        "isa_equivalence_qualified",
    ] {
        assert_eq!(report[flag], false);
    }
    let read = |file: &str| {
        let data = fs::read(path.with_file_name(file)).unwrap();
        assert_eq!(report["files"][file], json!(pin(&data)));
        data
    };
    let lock: Value = serde_json::from_slice(
        &fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tools/ocore-runtime/c-compiler/glibc-jump-asm.lock.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let expected = &lock["targets"]["riscv64-lp64d"]["setjmp"];
    let object = read("original.o");
    let held = pin(&object);
    assert_eq!(held.sha256, expected["object_sha256"]);
    let macros = read("macros.txt");
    assert_eq!(pin(&macros).sha256, expected["macros_sha256"]);
    let driver = read("driver.txt");
    let source = read("source.s");
    let f = inputs(&source, &macros, &driver);
    let key = SymbolKey {
        symbol_table: 18,
        symbol_index: 64,
    };
    let result = f.check(&object, &held, key).unwrap();
    println!("GNU_RV64_SAVE={}", json!(result));
    assert_eq!(result.instructions.len(), 30);
    assert_eq!(result.structural_report.checked_records, 165);
    assert_eq!(result.structural_report.checked_bodies, 3);
    assert!(!result.structural_report.ordinary_native_admission);
    assert_eq!(result.structural_report.unresolved_external_symbols, 1);
    assert_eq!(result.structural_report.unresolved_rv64_transfers.len(), 3);
    assert_eq!(result.frames.entries.len(), 3);
    assert_eq!(result.frames.strict.functions().len(), 5);
    assert!(result
        .frames
        .strict
        .require_initial_rules_decoded()
        .is_err());
    for index in 64..70 {
        let selector = SymbolKey {
            symbol_index: index,
            ..key
        };
        assert!(result.frames.strict.selected_fde(&held, selector).is_err());
        if index != 64 {
            assert!(f.check(&object, &held, selector).is_err());
        }
    }
    let rows = json!(result.instructions);
    let rows = rows.as_array().unwrap();
    assert_eq!(
        rows.iter()
            .filter(|r| r["width"] == 2)
            .map(|r| r["record"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [114, 115, 123, 132, 133, 145, 146]
    );
    assert_eq!(
        rows.iter()
            .map(|r| r["primitives"].as_u64().unwrap())
            .sum::<u64>(),
        134
    );
    assert_eq!(
        result
            .relocations
            .iter()
            .map(|r| (r.record, r.kind, r.symbol.symbol_index))
            .collect::<Vec<_>>(),
        [
            (110, 43, 0),
            (115, 45, 65),
            (119, 43, 0),
            (127, 43, 0),
            (158, 17, 68)
        ]
    );
    // Isolate exact primitive-to-source and source-to-binary controls
    // without repeatedly constructing a complete unit for every bit.
    let floors = f
        .bodies
        .iter()
        .enumerate()
        .map(|(i, raw)| BodyFloor {
            body: i as u64,
            inventory_json: raw,
        })
        .collect::<Vec<_>>();
    let built = construct_configured_unit(ConstructInput {
        configured_assembly: &source,
        syntax_selection: f.syntax.selection(),
        syntax_inventory_json: f.syntax.inventory_json(),
        unit_selection: &f.selection,
        unit_inventory_json: &f.unit,
        body_floors: &floors,
        target: TARGET,
    })
    .unwrap();
    let entries = entries(&built).unwrap();
    let sections = checked_elf_sections(&object).unwrap().1;
    let raw = payload(&object, &sections[1]).unwrap();
    let mut bits = 0;
    let mut primitives = 0;
    for (i, (span, entry)) in result.frames.entries.iter().zip(&entries).enumerate() {
        let start = span.extent.start;
        let end = (start + span.extent.size) as usize;
        let original = &raw[start as usize..end];
        let jump = [
            Some(("__GI___sigsetjmp", 12, 2)),
            None,
            Some(("__sigjmp_save", 0, 4)),
        ][i];
        let check = |data: &[u8], block: &MachineBlock| {
            words::compare(data, start, &entry.code, block, jump)
        };
        assert!(check(original, entry.block).is_ok());
        for k in 0..original.len() * 8 {
            let mut changed = original.to_vec();
            changed[k / 8] ^= 1 << (k % 8);
            assert!(check(&changed, entry.block).is_err(), "body {i}, bit {k}");
            bits += 1;
        }
        for k in 0..original.len() {
            assert!(check(&original[..k], entry.block).is_err());
        }
        for k in 0..entry.block.instructions.len() {
            let mut changed = entry.block.clone();
            changed.instructions[k].operation = MachineOperation::Constant {
                little_endian: vec![0xff; 8],
            };
            assert!(
                check(original, &changed).is_err(),
                "body {i}, operation {k}"
            );
            primitives += 1;
        }
    }
    assert_eq!((bits, primitives), (848, 134));

    // Re-pin edited objects. A stronger input hash alone cannot make
    // wrong bindings, target words, padding or frame fixups agree.
    let mut offsets = vec![48, 64, 66, 68, 70, 72, 74, 76, 172];
    let section_offset = |i: usize| sections[i].offset as usize;
    for row in 0..5 {
        offsets.extend([0, 8, 12, 16].map(|byte| section_offset(2) + 24 * row + byte));
    }
    for row in 0..9 {
        offsets.extend([0, 8, 12, 16].map(|byte| section_offset(16) + 24 * row + byte));
    }
    for index in 64..70 {
        offsets.extend([0, 4, 5, 6, 8, 16].map(|byte| section_offset(18) + 24 * index + byte));
    }
    offsets.extend(
        [13, 17, 18, 24, 28, 32, 39, 44, 48, 52, 58, 64, 68, 72, 78]
            .map(|at| section_offset(15) + at),
    );
    for at in offsets {
        let mut changed = object.clone();
        changed[at] ^= 1;
        assert!(
            f.check(&changed, &pin(&changed), key).is_err(),
            "changed object at {at:#x}"
        );
    }
    // The actual symbol has the same extent as its strong alias. A
    // different relocation identity must still fail.
    let mut changed = object.clone();
    changed[section_offset(2) + 24 + 12] = 67;
    assert!(f.check(&changed, &pin(&changed), key).is_err());
    assert!(f.check(&changed, &held, key).is_err());
    for name in ["zero", "route", "one", "ra", "fs", "tail"] {
        let alt = read(&format!("{name}.s"));
        assert!(
            inputs(&alt, &macros, &driver)
                .check(&object, &held, key)
                .is_err(),
            "{name}"
        );
    }
}
