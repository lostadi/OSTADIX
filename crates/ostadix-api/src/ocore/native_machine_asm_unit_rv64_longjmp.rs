//! Replay of a complete original RV64GC __longjmp against a bounded QEMU user
//! fixture. No instruction is dropped. The failed SP write stays a failure and
//! the remaining probes cannot supply a machine admission.
use super::*;
use crate::ocore::native_machine_verify as verify;
use serde_json::{json, Value};
use std::{env, fs, path::Path};

const SAVED: [u8; 12] = [8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];
const ARGS: [i32; 7] = [i32::MIN, -13, -1, 0, 1, 2, i32::MAX];
const SP_WRITE: &str = "SP/PC/zero writes require separate state realization";

fn word(data: &[u8], k: usize) -> u64 {
    u64::from_le_bytes(data[k * 8..k * 8 + 8].try_into().unwrap())
}

struct Trace {
    entry_sp: u64,
    entry_ra: u64,
    address: u64,
    input: Vec<u8>,
    output: Vec<u8>,
}

fn traces(raw: &Value, held: &impl Fn(&str) -> Vec<u8>) -> Vec<Trace> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/ocore-runtime/c-compiler");
    assert_eq!(
        raw["script"],
        json!(artifact(
            &fs::read(base.join("rv64_longjmp_oracle.py")).unwrap()
        ))
    );
    assert_eq!(
        held("observer.s"),
        fs::read(base.join("rv64_longjmp_observer.S")).unwrap()
    );
    for (key, file) in [
        ("helper", "probe_glibc_jump_asm.py"),
        ("segments", "check_glibc_jumps.py"),
    ] {
        assert_eq!(
            raw[key],
            json!(artifact(&fs::read(base.join(file)).unwrap()))
        );
    }
    let digest = |item: &Value| {
        assert!(item["bytes"].as_u64().unwrap() > 0);
        let hash = item["sha256"].as_str().unwrap();
        assert_eq!(hash.len(), 64);
        assert!(hash.bytes().all(|c| c.is_ascii_hexdigit()));
    };
    digest(&raw["capture"]);
    assert_eq!(raw["host"]["system"], "Linux");
    assert_eq!(raw["host"]["machine"], "x86_64");
    for key in ["kernel", "python", "cpu"] {
        assert!(!raw["host"][key].as_str().unwrap().is_empty());
    }
    assert_eq!(raw["schema"], "ostadix.rv64-longjmp-reference/v1");
    assert_eq!(raw["status"], "OBSERVED");
    assert_eq!(raw["failures"], json!([]));
    assert_eq!(raw["cases"], ARGS.len());
    assert_eq!(raw["target"], "riscv64-lp64d");
    assert_eq!(raw["execution"], "qemu-user");
    assert_eq!(raw["cpu"], "rv64");
    for gate in [
        "machine_body_admitted",
        "native_execution_qualified",
        "runtime_qualified",
    ] {
        assert_eq!(raw[gate], false);
    }
    // The original object and macros are immutable in the assembly lock.
    // Source line marker paths and the driver log vary by checkout.
    let lock: Value =
        serde_json::from_slice(&fs::read(base.join("glibc-jump-asm.lock.json")).unwrap()).unwrap();
    let locked = &lock["targets"]["riscv64-lp64d"]["__longjmp"];
    let original = held("original.o");
    assert_eq!(artifact(&original).sha256, locked["object_sha256"]);
    assert_eq!(
        artifact(&held("macros.txt")).sha256,
        locked["macros_sha256"]
    );
    assert_eq!(
        artifact(&held("vectors.inc")).sha256,
        "4c1a9eb314865582a8222b7a15c62b50c9aae0209cee30ecaadb5b58e287b111"
    );
    let mut calls = Vec::new();
    for name in ["as", "bfd", "lld", "qemu", "readelf"] {
        digest(&raw["tools"][name]);
        let flags = if name == "lld" {
            vec!["-flavor", "gnu", "--version"]
        } else {
            vec!["--version"]
        };
        calls.push((name.to_string(), name, json!(flags)));
    }
    calls.push((
        "assemble".into(),
        "as",
        json!([
            "-march=rv64gc",
            "-mabi=lp64d",
            "--noexecstack",
            "-o",
            "observer.o",
            "observer.s"
        ]),
    ));
    let mut cases = vec![];
    for linker in ["bfd", "lld"] {
        let exe = format!("{linker}.elf");
        let mut flags = if linker == "lld" {
            vec!["-flavor", "gnu"]
        } else {
            vec![]
        };
        flags.extend([
            "-m",
            "elf64lriscv",
            "-static",
            "--no-relax",
            "--build-id=none",
            "-z",
            "noexecstack",
            "-e",
            "_start",
            "-o",
            &exe,
            "observer.o",
            "original.o",
        ]);
        calls.push((format!("{linker}-link"), linker, json!(flags)));
        calls.push((format!("{linker}-symbols"), "readelf", json!(["-Ws", exe])));
        calls.push((
            format!("{linker}-run"),
            "qemu",
            json!(["-cpu", "rv64", exe]),
        ));
        let image = held(&exe);
        assert!(image.starts_with(b"\x7fELF\x02\x01\x01"));
        assert_eq!(&image[16..20], &[2, 0, 243, 0]);
        let input = held(&format!("{linker}.in"));
        let output = held(&format!("{linker}-run.stdout"));
        assert_eq!(input.len(), 216 * ARGS.len());
        assert_eq!(output.len(), 240 * ARGS.len());
        let addr = |name: &str| raw["labels"][linker][name].as_u64().unwrap();
        // Re-read only exact PT_LOAD byte windows. The original GNU object
        // lock fixes .text at 64 with two padding bytes before the symbol.
        let mapped = |addr: u64, n: usize| {
            let offset = word(&image, 4) as usize;
            let count = u16::from_le_bytes(image[56..58].try_into().unwrap()) as usize;
            assert_eq!(&image[54..56], &[56, 0]);
            let mut loads = image[offset..offset + count * 56]
                .chunks_exact(56)
                .filter_map(|h| {
                    if word(h, 0) as u32 != 1 {
                        return None;
                    }
                    let delta = addr.checked_sub(word(h, 2))?;
                    if delta.checked_add(n as u64)? > word(h, 4) {
                        return None;
                    }
                    let i = usize::try_from(word(h, 1).checked_add(delta)?).unwrap();
                    Some(&image[i..i + n])
                });
            let data = loads.next().unwrap();
            assert!(loads.next().is_none());
            data
        };
        assert_eq!(word(&image, 3), addr("_start"));
        assert_eq!(mapped(addr("__longjmp"), 104), &original[66..170]);
        assert_eq!(mapped(addr("cursor"), 8), addr("vectors").to_le_bytes());
        assert_eq!(mapped(addr("vectors"), input.len()), input);
        let payload: Vec<_> = input
            .chunks_exact(216)
            .flat_map(|v| v[8..104].iter().chain(&v[112..]))
            .copied()
            .collect();
        assert_eq!(
            artifact(&payload).sha256,
            "d1fd129c2d165a23f25b79508f4233a6ed4df57a2b50a920c4e4657da92533fb"
        );
        assert_eq!(addr("_start") + 30, addr("fell_through"));
        assert!(addr("landed") > addr("fell_through"));
        assert_eq!(addr("vectors_end") - addr("vectors"), input.len() as u64);
        assert_eq!(addr("record") + 4352, addr("restore_top"));
        assert_eq!(addr("restore_top") + 4096, addr("entry_top"));
        for (i, n) in ARGS.iter().enumerate() {
            let input = &input[216 * i..216 * (i + 1)];
            let output = &output[240 * i..240 * (i + 1)];
            let address = addr("vectors") + 216 * i as u64;
            assert_eq!(word(input, 0), addr("landed"));
            assert_eq!(word(input, 13), addr("restore_top") - 16 * i as u64);
            assert_eq!(word(input, 26), *n as u64);
            assert_eq!(&input[..208], &output[..208]);
            assert_eq!(word(output, 26), if *n == 0 { 1 } else { *n as u64 });
            assert_eq!(word(output, 27), *n as u64);
            assert_eq!(word(output, 28), addr("landed"));
            assert_eq!(word(output, 29), address);
            cases.push(Trace {
                entry_sp: addr("entry_top"),
                entry_ra: addr("fell_through"),
                address,
                input: input.into(),
                output: output.into(),
            });
        }
    }
    assert_eq!(raw["commands"].as_array().unwrap().len(), calls.len());
    for (cmd, (name, tool, argv)) in raw["commands"].as_array().unwrap().iter().zip(calls) {
        assert_eq!(
            *cmd,
            json!({"name":name,"tool":tool,"argv":argv,"status":0})
        );
        assert!(held(&format!("{name}.stderr")).is_empty());
        held(&format!("{name}.stdout"));
    }
    assert!(!held("observer.o").is_empty());
    assert_eq!(
        artifact(&held("original.S")).sha256,
        "a079ee12e4c4039bf0d2cb78efe387477b4a8fdd1604f490daaef2f52292b542"
    );
    cases
}

// Interpret only primitive operations emitted by the real lifter, including
// its partial address/load prefix on error. Never guess the missing write.
fn compare(trace: &Trace, code: &[MachineInstruction], pc: usize) -> bool {
    let mut reg = BTreeMap::from([
        (x(1), trace.entry_ra),
        (x(2), trace.entry_sp),
        (x(10), trace.address),
        (x(11), word(&trace.input, 26)),
    ]);
    let mut values = Vec::<u64>::new();
    let mut loaded = vec![];
    let mut written = BTreeSet::new();
    for (idx, ins) in code.iter().enumerate() {
        assert_eq!((ins.state_in, ins.state_out), (idx, idx + 1));
        let (v, bits) = match &ins.operation {
            MachineOperation::Constant { little_endian } => {
                assert_eq!(little_endian.len(), 8);
                (word(little_endian, 0), 64)
            }
            &MachineOperation::ReadRegister { view } => (reg[&view], 64),
            &MachineOperation::Binary {
                kind: BinaryKind::WrappingAdd,
                lhs,
                rhs,
            } => (values[lhs].wrapping_add(values[rhs]), 64),
            &MachineOperation::Binary {
                kind: BinaryKind::And,
                lhs,
                rhs,
            } => (values[lhs] & values[rhs], 64),
            &MachineOperation::Compare {
                kind: CompareKind::Equal,
                lhs,
                rhs,
            } => (u64::from(values[lhs] == values[rhs]), 1),
            &MachineOperation::Cast {
                kind: ExtensionKind::ZeroExtend,
                value,
            } => (values[value], 64),
            &MachineOperation::Load {
                address,
                alignment: 1,
            } => {
                let offset = values[address].checked_sub(trace.address).unwrap() as usize;
                assert_eq!(offset, loaded.len() * 8);
                assert!(offset < 208);
                let value = word(&trace.input, offset / 8);
                loaded.push(value);
                (value, 64)
            }
            &MachineOperation::WriteRegister {
                view,
                value,
                mode: WriteMode::WholeStorage,
            } => {
                assert!(ins.result.is_none());
                reg.insert(view, values[value]);
                written.insert(view);
                continue;
            }
            other => panic!("unexpected primitive {other:?}"),
        };
        assert_eq!(
            ins.result,
            Some(Scalar {
                id: values.len(),
                bits
            })
        );
        values.push(v);
    }
    let mut expected = BTreeSet::from([x(1), x(10)]);
    for i in SAVED {
        expected.extend([x(i), f(i)]);
    }
    assert_eq!(written, expected);
    assert_eq!(loaded.len(), 26);
    assert_eq!(reg[&x(2)], trace.entry_sp);
    let observed = |i| word(&trace.output, i);
    reg[&x(1)] == observed(0)
        && loaded[13] == observed(13)
        && trace.entry_sp != observed(13)
        && reg[&x(10)] == observed(26)
        && reg[&x(11)] == observed(27)
        && values[pc] == observed(28)
        && values[pc] != trace.entry_ra
        && SAVED
            .iter()
            .enumerate()
            .all(|(i, &n)| reg[&x(n)] == observed(i + 1) && reg[&f(n)] == observed(i + 14))
}

fn view(register: PhysicalRegister) -> RegisterView {
    RegisterView {
        register,
        low_bit: 0,
        bits: 64,
    }
}
fn x(index: u8) -> RegisterView {
    view(PhysicalRegister::RiscvGpr { index })
}
fn f(index: u8) -> RegisterView {
    view(PhysicalRegister::RiscvFpr { index })
}
fn interface(kind: ExitKind) -> MachineInterface {
    let mut outputs = vec![x(1), x(2), x(10)];
    for i in SAVED {
        outputs.extend([x(i), f(i)]);
    }
    MachineInterface {
        entry: EntryInterface {
            policy: EntryPolicy::NoImplicitFrameOrScratch,
            initialized: vec![view(PhysicalRegister::RiscvPc), x(1), x(2), x(10), x(11)],
            memory: MemoryInterface::OrderedProcessData,
        },
        exits: vec![ExitInterface {
            id: 0,
            kind,
            outputs,
            preserved: vec![x(11)],
        }],
    }
}
#[test]
#[ignore = "requires a fresh rv64_longjmp_oracle.py reference and its SHA-256"]
fn inspect_rv64_glibc_longjmp() {
    let path = env::var_os("OCORE_RV64_LONGJMP_REPORT").unwrap();
    let path = Path::new(&path);
    let bytes = fs::read(path).unwrap();
    assert_eq!(
        artifact(&bytes).sha256,
        env::var("OCORE_RV64_LONGJMP_SHA256").unwrap()
    );
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    // Resolve only fixed sibling names. No commands or paths from the report.
    let held = |name: &str| {
        let data = fs::read(path.with_file_name(name)).unwrap();
        assert_eq!(report["files"][name], json!(artifact(&data)), "{name}");
        data
    };
    let source = held("source.s");
    let driver = held("driver.txt");
    let config = held("macros.txt");
    let reference = traces(&report, &held);
    // This target selects the canonical ISA layout only. LP64D and the
    // execution environment of the original guest are separately pinned.
    let target = Target::Riscv64UnknownNone;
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
    let witness = SourceWitness {
        format: SOURCE_FORMAT.into(),
        input_form: MachineInputForm::ConfiguredAssemblyText,
        unit_id: "glibc/sysdeps/riscv/__longjmp".into(),
        files: vec![SourceFile {
            id: 1,
            logical_path: "__longjmp.s".into(),
            identity: artifact(&source),
        }],
        decoded_assembly: artifact(&source),
        build_configuration: artifact(&config),
        frontend_event: artifact(&driver),
    };
    let syntax = asm::inventory::select_identity_mapped_source(
        &source, &source, 1, &witness, &profile, target,
    )
    .unwrap();
    let p = syntax.read(target).unwrap();
    assert!(p.syntax_supported);
    assert!(
        !p.instruction_semantics_lifted
            && !p.machine_body_admitted
            && !p.provider_qualified
            && !p.original_source_authenticated
            && !p.isa_equivalence_qualified
            && !p.native_qualified
            && !p.runtime_qualified
    );
    let begin = p
        .records
        .iter()
        .position(
            |r| matches!(&r.syntax,asm::Syntax::Label(asm::Label::Named(n)) if n=="__longjmp"),
        )
        .unwrap();
    let end = p.records.len() - 1;
    let ids: Vec<_> = p.records[begin..end]
        .iter()
        .map(|r| r.required.id)
        .collect();
    assert_eq!((p.records.len(), begin, end), (145, 112, 144));
    assert_eq!(ids, (112..144).collect::<Vec<_>>());
    let selection = [SourceBodySelection {
        id: 0,
        symbol: "__longjmp".into(),
        record_ids: ids.clone(),
    }];
    let explicit = observe_source_declarations(&p, &selection);
    let gnu = observe_gnu_elf_source_declarations(&p, &selection);
    let body = &explicit.bodies[0];
    assert_eq!(body.items, gnu.bodies[0].items);
    assert_eq!(body.symbol, gnu.bodies[0].symbol);
    assert!(gnu.issues.is_empty());
    let facts = gnu.declarations.as_ref().unwrap();
    assert_eq!(facts.records.len(), 145);
    assert!(facts
        .records
        .iter()
        .zip(&p.records)
        .all(|(a, b)| a.id == b.required.id));
    let sections = &facts.sections;
    assert_eq!(sections.len(), 1);
    assert_eq!(sections[0].name, ".text");
    assert_eq!(sections[0].flags, b"ax");
    assert_eq!(sections[0].kind, unit::SectionKind::ProgramBits);
    // The original relocatable object has R_RISCV_ALIGN padding before
    // the function. Neither the section extent nor that padding is resolved
    // by the source observer, despite the first byte alignment boundary.
    assert_eq!(sections[0].alignment, 4);
    assert!(sections[0].byte_size.is_none());
    let [a] = facts.alignments.as_slice() else {
        panic!("lost .align")
    };
    assert_eq!((a.section, a.boundary), (sections[0].id, 4));
    assert!(a.layout.is_none() && a.fill.is_none() && a.maximum_skip.is_none());
    assert!(
        matches!(facts.records[110].effects.as_slice(),[unit::RecordEffect::Alignment{alignment}] if *alignment == a.id)
    );
    let positions = p
        .records
        .iter()
        .enumerate()
        .map(|(i, r)| (r.required.id, i))
        .collect::<BTreeMap<_, _>>();
    let identity = artifact(&serde_json::to_vec(&body.items).unwrap());
    assert_eq!(explicit.issues.len(), 32);
    assert_eq!(explicit.issues[0].record, Some(110));
    assert!(explicit
        .issues
        .iter()
        .all(|i| i.reason == "record has no explicit selected section"));
    let mut code = Vec::new();
    let mut alloc = LiftIds::new(0, 1);
    let mut state = 0;
    let mut control = None;
    let mut probes = vec![];
    let mut rejected = vec![];
    for (index, r) in p.records.iter().enumerate() {
        if r.required.kind != asm::SyntaxKind::Instruction {
            continue;
        }
        let id = r.required.id;
        assert_eq!(id, 114 + probes.len() as u64);
        let before = code.len();
        let mut b = BlockLifter::new(&profile, id, state, &mut alloc, &mut code);
        let outcome = lift_body_instruction(&p, index, &mut b);
        state = b.state();
        match &outcome {
            Ok(LiftFlow::Continue) => assert!(id < 142),
            Ok(
                flow @ LiftFlow::ReturnTo {
                    mechanism: ReturnMechanism::Rv64Jalr,
                    ..
                },
            ) => {
                assert_eq!(id, 142);
                control = Some(b.return_control(flow, 0).unwrap());
            }
            Err(e) => {
                assert_eq!((e.source_item, e.reason.as_str()), (127, SP_WRITE));
                rejected.push(e.source_item);
            }
            _ => panic!("unexpected outcome: {outcome:?}"),
        }
        let line = std::str::from_utf8(
            &source[r.required.span.start as usize..r.required.span.end as usize],
        )
        .unwrap();
        assert!(code.len() > before && code[before..].iter().all(|i| i.source_item == id));
        probes.push(
            json!({"id":id,"text":line,"outcome":format!("{outcome:?}"),"ops":code.len()-before}),
        );
    }
    assert_eq!(rejected, [127]);
    assert_eq!((probes.len(), code.len()), (29, 143));
    let control = control.unwrap();
    let MachineControl::ReturnTo { target: pc, .. } = control else {
        unreachable!()
    };
    let sp = code
        .iter()
        .find(|i| i.source_item == 127 && matches!(i.operation, MachineOperation::Load { .. }))
        .unwrap()
        .result
        .unwrap()
        .id;
    // Direct MIR controls. Redirect an actual load result, mark a second
    // source as zero, or clear JALR's target.
    let mut mutants = [code.clone(), code.clone(), code.clone(), code.clone()];
    for (bad, id) in mutants[..2].iter_mut().zip([115, 128]) {
        let store = bad
            .iter_mut()
            .find(|i| {
                i.source_item == id && matches!(i.operation, MachineOperation::WriteRegister { .. })
            })
            .unwrap();
        let MachineOperation::WriteRegister { value, .. } = &mut store.operation else {
            unreachable!()
        };
        *value = 3; // RA load, not the selected saved register.
    }
    {
        let (bad, id, replacement) = (&mut mutants[2], 140, 1_u64);
        let op = bad
            .iter_mut()
            .find(|i| {
                i.source_item == id && matches!(i.operation, MachineOperation::Constant { .. })
            })
            .unwrap();
        op.operation = MachineOperation::Constant {
            little_endian: replacement.to_le_bytes().to_vec(),
        };
    }
    let op = mutants[3]
        .iter_mut()
        .rev()
        .find(|i| i.source_item == 142 && matches!(i.operation, MachineOperation::Constant { .. }))
        .unwrap();
    op.operation = MachineOperation::Constant {
        little_endian: vec![0; 8],
    };
    let failures = mutants.map(|m| reference.iter().filter(|r| !compare(r, &m, pc)).count());
    assert_eq!(failures, [14, 14, 4, 14]);
    let mut differences = 0;
    for trace in reference {
        assert!(compare(&trace, &code, pc));
        // Even though the partial load sees the correct saved SP, the current SP
        // is still the entry SP. Check every observed field independently.
        let mut changed = trace;
        for lane in 0..29 {
            changed.output[8 * lane] ^= 1;
            assert!(
                !compare(&changed, &code, pc),
                "missed altered register {lane}"
            );
            changed.output[8 * lane] ^= 1;
            differences += 1;
        }
    }
    let mut diagnostics = vec![];
    // The explicit-only observer drops unsupported declarations. The join
    // reports each shifted selector as well as the original failure.
    let profiles = [
        (&explicit, unit::UNIT_INVENTORY_FORMAT_V2, 4),
        (&gnu, unit::GNU_ELF_INVENTORY_FORMAT, 0),
    ];
    let exits = [ExitKind::RestoredContinuation, ExitKind::OrdinaryReturn];
    for ((observed, format, joins), kind) in
        profiles.into_iter().flat_map(|p| exits.map(|k| (p, k)))
    {
        let declarations = observed.declarations.as_ref().unwrap();
        let inv = SelectedInstructionInventory {
            format: INVENTORY_FORMAT.into(),
            identity: identity.clone(),
            source: witness.clone(),
            symbol: "__longjmp".into(),
            profile: profile.clone(),
            interface: interface(kind),
            items: body.items.clone(),
        };
        let raw = serde_json::to_vec(&inv).unwrap();
        let required = unit::RequiredBody {
            id: 0,
            symbol: body.symbol.unwrap(),
            inventory: artifact(&raw),
            machine_inventory_claim: identity.clone(),
            record_ids: ids.clone(),
        };
        let blocked =
            build_body(&p, declarations, &required, &raw, target, &[], &positions).unwrap_err();
        let restored = kind == ExitKind::RestoredContinuation;
        assert_eq!(blocked.len(), 1);
        let (record, reason) = if restored {
            (
                None,
                "initial body profile requires exactly one selected OrdinaryReturn exit",
            )
        } else {
            (Some(127), SP_WRITE)
        };
        assert_eq!(
            (blocked[0].record, blocked[0].reason.as_str()),
            (record, reason)
        );
        let unit = unit::SelectedUnitInventory {
            format: format.into(),
            source: witness.clone(),
            profile: profile.clone(),
            required: declarations.clone(),
            bodies: vec![required],
        };
        let bytes = serde_json::to_vec(&unit).unwrap();
        let selection = unit::UnitSelection {
            source: witness.clone(),
            profile: profile.clone(),
            inventory: artifact(&bytes),
        };
        let failed = construct_configured_unit(ConstructInput {
            configured_assembly: &source,
            syntax_selection: syntax.selection(),
            syntax_inventory_json: syntax.inventory_json(),
            unit_selection: &selection,
            unit_inventory_json: &bytes,
            body_floors: &[BodyFloor {
                body: 0,
                inventory_json: &raw,
            }],
            target,
        })
        .unwrap_err();
        assert_eq!(
            (
                failed.records.len(),
                failed.bodies.len(),
                failed.issues.len()
            ),
            (145, 1, observed.issues.len() + joins + 1)
        );
        assert_eq!(failed.bodies[0].required_records, ids);
        assert!(!failed.bodies[0].constructed && failed.issues.contains(&blocked[0]));
        assert!(observed.issues.iter().all(|i| failed.issues.contains(i)));
        assert_eq!(
            failed.issues.iter().filter(|i| i.stage == "join").count(),
            joins
        );
        // Exercise the independent structural guard on explicitly incomplete
        // diagnostics only. Never hand this contract to native emission.
        let mut contract = MachineBodyContract {
            format: COMPUTED_CONTROL_FORMAT.into(),
            selected_inventory: inv.identity.clone(),
            source: witness.clone(),
            symbol: inv.symbol.clone(),
            profile: profile.clone(),
            interface: inv.interface.clone(),
            entry: 0,
            blocks: vec![MachineBlock {
                id: 0,
                source_label: Some(112),
                state_parameter: 0,
                parameters: vec![],
                instructions: code.clone(),
                terminator: MachineTerminator {
                    source_item: 142,
                    state,
                    control: control.clone(),
                },
            }],
            directives: p.records[begin..end]
                .iter()
                .filter_map(|r| cfi(r).unwrap())
                .collect(),
        };
        let mut verification = vec![];
        let mut check = |contract: &MachineBodyContract, expected: &str| {
            let error = verify::verify(contract, &inv, target).unwrap_err();
            assert_eq!(error.message, expected);
            verification.push(error.message);
        };
        if restored {
            check(
                &contract,
                "restored SP/PC exit requires unimplemented semantic/provider proof",
            );
        } else {
            contract.blocks[0].terminator.control = MachineControl::RestoreContext {
                stack_pointer: sp,
                program_counter: pc,
            };
            check(
                &contract,
                "restored SP/PC transfer is unsupported without semantic/provider proof",
            );
            // An ordinary GPR write cannot stand in for stack restoration.
            // Override the first completed write *after* the failed SP
            // load so its SSA operand is available and the guard is isolated.
            let write = contract.blocks[0]
                .instructions
                .iter_mut()
                .find(|i| {
                    i.source_item == 128
                        && matches!(i.operation, MachineOperation::WriteRegister { .. })
                })
                .unwrap();
            write.operation = MachineOperation::WriteRegister {
                view: x(2),
                value: sp,
                mode: WriteMode::WholeStorage,
            };
            contract.blocks[0].terminator.control = control.clone();
            check(
                &contract,
                "SP/PC/zero/flags register writes require an unimplemented state realization",
            );
        }
        diagnostics.push(
            json!({"format":format,"exit":kind,"body":blocked,"unit":failed.issues,"verification":verification}),
        );
    }
    println!(
        "RV64_LONGJMP {}",
        json!({"probe":"unqualified","reference":artifact(&bytes),"syntax_records":p.records.len(),
   "gnu_alignments":facts.alignments,"gnu_sections":sections,"instruction_probes":probes,"diagnostics":diagnostics,"negative_snapshots":differences,"altered_mir_differences":failures,
   "primitive_sequence":artifact(&serde_json::to_vec(&code).unwrap()),"effects_compared":ARGS.len()*2,
   "stack_write_realized":false,"native_qualified":false,"runtime_qualified":false})
    );
}
