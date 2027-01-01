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
    body: Vec<u8>,
}
impl Inputs {
    fn input<'a>(&'a self, floors: &'a [BodyFloor<'a>]) -> ConstructInput<'a> {
        ConstructInput {
            configured_assembly: self.syntax.configured_assembly(),
            syntax_selection: self.syntax.selection(),
            syntax_inventory_json: self.syntax.inventory_json(),
            unit_selection: &self.selection,
            unit_inventory_json: &self.unit,
            body_floors: floors,
            target: TARGET,
        }
    }
    fn floors(&self) -> [BodyFloor<'_>; 1] {
        [BodyFloor {
            body: 0,
            inventory_json: &self.body,
        }]
    }
    fn check(
        &self,
        bytes: &[u8],
        held: &ArtifactIdentity,
        key: SymbolKey,
    ) -> Result<GnuRv64RestoreDiagnostic> {
        inspect_gnu_rv64_restore(self.input(&self.floors()), bytes, held, key)
    }
}

// Explicitly declare the whole-file test selection, including its interface.
// As with the V10 contract replay, this supplies no independent producer claim.
fn inputs(configured: &[u8], macros: &[u8], driver: &[u8]) -> Inputs {
    use PhysicalRegister::*;
    let view = |register| RegisterView {
        register,
        low_bit: 0,
        bits: 64,
    };
    let x = |index| view(RiscvGpr { index });
    let mut outputs = vec![x(1), x(2), x(10)];
    for i in [8, 9].into_iter().chain(18..=27) {
        outputs.extend([x(i), view(RiscvFpr { index: i })]);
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
        unit_id: "glibc/sysdeps/riscv/__longjmp".into(),
        files: vec![SourceFile {
            id: 1,
            logical_path: "__longjmp.s".into(),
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
    let name = "__longjmp";
    let start = parsed
        .records
        .iter()
        .position(|r| matches!(&r.syntax,asm::Syntax::Label(asm::Label::Named(n)) if n==name))
        .unwrap();
    let ids = parsed.records[start..parsed.records.len() - 1]
        .iter()
        .map(|r| r.required.id)
        .collect::<Vec<_>>();
    let observed = observe_gnu_elf_source_declarations(
        &parsed,
        &[SourceBodySelection {
            id: 0,
            symbol: name.into(),
            record_ids: ids.clone(),
        }],
    );
    assert!(observed.issues.is_empty());
    let record = &observed.bodies[0];
    let identity = pin(&serde_json::to_vec(&record.items).unwrap());
    let body = serde_json::to_vec(&SelectedInstructionInventory {
        format: INVENTORY_FORMAT.into(),
        identity: identity.clone(),
        source: source.clone(),
        symbol: name.into(),
        profile: profile.clone(),
        interface: MachineInterface {
            entry: EntryInterface {
                policy: EntryPolicy::NoImplicitFrameOrScratch,
                initialized: vec![view(RiscvPc), x(1), x(2), x(10), x(11)],
                memory: MemoryInterface::OrderedProcessData,
            },
            exits: vec![ExitInterface {
                id: 0,
                kind: ExitKind::RestoredContinuation,
                outputs,
                preserved: vec![x(11)],
            }],
        },
        items: record.items.clone(),
    })
    .unwrap();
    let unit = serde_json::to_vec(&unit::SelectedUnitInventory {
        format: unit::GNU_ELF_INVENTORY_FORMAT.into(),
        source: source.clone(),
        profile: profile.clone(),
        required: observed.declarations.unwrap(),
        bodies: vec![unit::RequiredBody {
            id: 0,
            symbol: record.symbol.unwrap(),
            inventory: pin(&body),
            machine_inventory_claim: identity,
            record_ids: ids,
        }],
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
        body,
    }
}

#[test]
#[ignore = "requires a pinned rv64_longjmp_oracle.py report and original GNU object"]
fn gnu_rv64_original_restore_object() {
    let (path, report, object, held, key) = super::super::gnu_rv64_cie_tests::original();
    let read = |name: &str| {
        let b = std::fs::read(path.with_file_name(name)).unwrap();
        assert_eq!(json!(pin(&b)), report["files"][name]);
        b
    };
    let source = read("source.s");
    let macros = read("macros.txt");
    let driver = read("driver.txt");
    let f = inputs(&source, &macros, &driver);
    let observed = f.check(&object, &held, key).unwrap();
    println!("GNU_RV64_RESTORE={}", json!(observed));
    let (_, extent) = observed.frame.function();
    assert_eq!((extent.start, extent.size), (2, 104));
    assert_eq!(observed.instructions.len(), 29);
    assert_eq!(observed.structural_report.checked_records, 145);
    assert!(!observed.structural_report.ordinary_native_admission);
    let rows = json!(observed.instructions);
    let rows = rows.as_array().unwrap();
    let compressed: Vec<_> = rows
        .iter()
        .filter(|r| r["width"] == 2)
        .map(|r| r["record"].as_u64().unwrap())
        .collect();
    assert_eq!(compressed, [115, 116, 128, 129, 141, 142]);
    assert_eq!(
        rows.iter()
            .map(|r| r["primitives"].as_u64().unwrap())
            .sum::<u64>(),
        144
    );
    assert_eq!(
        (rows[0]["record"].as_u64(), rows[28]["record"].as_u64()),
        (Some(114), Some(142))
    );
    let [exit] = observed
        .structural_report
        .unresolved_rv64_continuations
        .as_slice()
    else {
        panic!()
    };
    assert_eq!((exit.stack_load, exit.transfer), (127, 142));

    // Rebuild once for isolated comparisons. All single-bit body changes,
    // every shorter prefix, an extra halfword and changed primitive order
    // must fail, independently of the full object and inventory digests.
    let built = construct_configured_unit(f.input(&f.floors())).unwrap();
    let (block, records, align) = single_body(&built, b"__longjmp").unwrap();
    let (code, _) = text(&object, key, extent, align).unwrap();
    for n in 0..code.len() {
        assert!(words::compare(&code[..n], 2, records, block).is_err());
        for bit in 0..8 {
            let mut changed = code.to_vec();
            changed[n] ^= 1 << bit;
            assert!(
                words::compare(&changed, 2, records, block).is_err(),
                "byte {n} bit {bit}"
            );
        }
    }
    let mut extra = code.to_vec();
    extra.extend([1, 0]);
    assert!(words::compare(&extra, 2, records, block).is_err());
    for index in [0, 69, 70, 130, 135, 139] {
        let mut crossed = block.clone();
        crossed.instructions.swap(index, index + 1);
        assert!(words::compare(code, 2, records, &crossed).is_err());
    }
    let (_, sections) = checked_elf_sections(&object).unwrap();
    let section = sections[extent.section_index].offset as usize;
    let relocation = sections[observed.alignment.relocation_section].offset as usize;
    for at in relocation..relocation + 24 {
        let mut changed = object.clone();
        changed[at] ^= 1;
        assert!(text(&changed, key, extent, align).is_err());
    }
    // Also reject an extra section targeting .text, even for a relocation
    // format outside the REL/RELA pair understood by the frame decoder.
    let headers = u64::from_le_bytes(object[40..48].try_into().unwrap()) as usize;
    let mut extra_reloc = object.clone();
    let header = headers + 7 * 64; // formerly .rela.debug_line
    extra_reloc[header + 4..header + 8].copy_from_slice(&19u32.to_le_bytes());
    extra_reloc[header + 44..header + 48].copy_from_slice(&1u32.to_le_bytes());
    assert!(f.check(&extra_reloc, &pin(&extra_reloc), key).is_err());
    // Re-pin the edited object to exercise the join, not just custody.
    for at in [
        section,
        section + 2,
        section + 54,
        section + 104,
        section + 107,
        relocation + 8,
    ] {
        let mut changed = object.clone();
        changed[at] ^= 1;
        assert!(f.check(&changed, &held, key).is_err());
        assert!(f.check(&changed, &pin(&changed), key).is_err());
    }
    assert!(f
        .check(
            &object,
            &held,
            SymbolKey {
                symbol_index: 5,
                ..key
            }
        )
        .is_err());

    // These selections still pass V10. They use different slot, register,
    // instruction order or result-width choices from the held object.
    let original = std::str::from_utf8(&source).unwrap();
    let pair = "ld s0, 1*8(a0)\n ld s1, 2*8(a0)";
    for (old, replacement) in [
        (pair, "ld s1, 1*8(a0)\n ld s0, 2*8(a0)"),
        (pair, "ld s0, 2*8(a0)\n ld s1, 1*8(a0)"),
        (pair, "ld s1, 2*8(a0)\n ld s0, 1*8(a0)"),
        ("fld fs0, 14*8 + 0*8(a0)", "fld fs0, 14*8 + 12*8(a0)"),
        ("add a0, a0, a1", "addw a0, a0, a1"),
    ] {
        let changed = original.replace(old, replacement);
        assert_ne!(changed, original);
        let alternate = inputs(changed.as_bytes(), &macros, &driver);
        construct_configured_unit(alternate.input(&alternate.floors())).unwrap();
        assert!(
            alternate.check(&object, &held, key).is_err(),
            "{replacement}"
        );
    }
    let mut stale = f;
    stale.body.push(b' ');
    assert!(stale.check(&object, &held, key).is_err());
}
