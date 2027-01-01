//! Replay of a complete original RV64GC __longjmp against a bounded QEMU user
//! fixture. Check isolated lift failures and the reconstructed continuation
//! separately. Only the GNU object executes, under QEMU user mode.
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

#[derive(Clone)]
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
fn compare(trace: &Trace, code: &[MachineInstruction], pc: usize, stack: Option<usize>) -> bool {
    let mut reg = BTreeMap::from([
        (x(1), trace.entry_ra),
        (x(2), trace.entry_sp),
        (x(10), trace.address),
        (x(11), word(&trace.input, 26)),
    ]);
    let mut values = Vec::<u64>::new();
    let mut loaded = vec![];
    let mut written = BTreeSet::new();
    let mut installed = None;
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
                // The SP replacement must precede every floating-point load.
                if offset >= 112 {
                    assert_eq!(installed, stack);
                }
                let value = word(&trace.input, offset / 8);
                loaded.push(value);
                (value, 64)
            }
            &MachineOperation::RestoreRv64Stack { value } => {
                assert_eq!(ins.source_item, 127);
                assert!(ins.result.is_none() && installed.replace(value).is_none());
                assert_eq!(Some(value), stack);
                assert_eq!(loaded.len(), 14);
                let load = &code[idx - 1];
                assert!(matches!(load.operation, MachineOperation::Load { .. }));
                assert_eq!(load.source_item, 127);
                assert_eq!(load.result.unwrap().id, value);
                reg.insert(x(2), values[value]);
                continue;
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
    assert_eq!(installed, stack);
    assert_eq!(
        reg[&x(2)],
        if stack.is_some() {
            loaded[13]
        } else {
            trace.entry_sp
        }
    );
    let observed = |i| word(&trace.output, i);
    reg[&x(1)] == observed(0)
        && loaded[13] == observed(13)
        && (stack.is_none() || reg[&x(2)] == observed(13))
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

fn check_snapshots(
    traces: &[Trace],
    code: &[MachineInstruction],
    pc: usize,
    stack: Option<usize>,
) -> usize {
    let mut differences = 0;
    for trace in traces {
        assert!(compare(trace, code, pc, stack));
        let mut changed = trace.clone();
        for lane in 0..29 {
            changed.output[8 * lane] ^= 1;
            assert!(
                !compare(&changed, code, pc, stack),
                "missed altered register {lane}"
            );
            changed.output[8 * lane] ^= 1;
            differences += 1;
        }
    }
    differences
}

// The guest's saved return addresses are even. An odd synthetic bit pattern
// exercises JALR masking without dispatching any new guest control transfer.
fn check_jalr_mask(trace: &Trace, code: &[MachineInstruction], pc: usize, sp: usize) {
    let mut tagged = trace.clone();
    assert_eq!(tagged.input[0] & 1, 0);
    tagged.input[0] |= 1;
    tagged.output[0] |= 1;
    assert!(compare(&tagged, code, pc, Some(sp)));
    let mut bad = code.to_vec();
    let mask = bad
        .iter_mut()
        .rev()
        .find(|i| i.source_item == 142 && matches!(i.operation, MachineOperation::Constant { .. }))
        .unwrap();
    mask.operation = MachineOperation::Constant {
        little_endian: vec![0xff; 8],
    };
    assert!(!compare(&tagged, &bad, pc, Some(sp)));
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
    let failures = mutants.map(|m| {
        reference
            .iter()
            .filter(|r| !compare(r, &m, pc, None))
            .count()
    });
    assert_eq!(failures, [14, 14, 4, 14]);
    let differences = check_snapshots(&reference, &code, pc, None);
    let mut replay = None;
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
        let lifted = build_body(&p, declarations, &required, &raw, target, &[], &positions);
        let restored = kind == ExitKind::RestoredContinuation;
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
        let result = construct_configured_unit(ConstructInput {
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
        });
        if restored && format == unit::GNU_ELF_INVENTORY_FORMAT {
            let built = result.unwrap();
            assert_eq!(built.unit.bodies, [lifted.unwrap()]);
            let report = &built.report;
            assert_eq!((report.checked_records, report.checked_bodies), (145, 1));
            assert_eq!(
                report.unresolved_rv64_continuations,
                [unit::Rv64Continuation {
                    body: 0,
                    stack_load: 127,
                    transfer: 142,
                    stack_pointer: sp,
                    program_counter: pc
                }]
            );
            assert!(
                report.structural_coverage_relative_to_selected_inventory
                    && !report.source_custody_verified
                    && !report.instruction_semantics_verified
                    && !report.directive_semantics_verified
                    && !report.target_relocation_realization_verified
                    && !report.isa_equivalence_qualified
                    && !report.artifact_qualified
                    && !report.native_realization_verified
                    && !report.provider_qualified
                    && !report.runtime_qualified
                    && !report.ordinary_native_admission
            );
            let contract = &built.unit.bodies[0].contract;
            assert_eq!(contract.format, RV64_RESTORE_FORMAT);
            assert_eq!(contract.interface, inv.interface);
            let [block] = contract.blocks.as_slice() else {
                panic!("unexpected restore blocks")
            };
            assert_eq!(block.terminator.source_item, 142);
            assert_eq!(
                block.terminator.control,
                MachineControl::RestoreContext {
                    stack_pointer: sp,
                    program_counter: pc,
                }
            );
            let ops = &block.instructions;
            assert_eq!(ops.len(), code.len() + 1);
            assert_eq!(block.terminator.state, ops.len());
            // The complete lift extends the isolated probes by precisely
            // one SP effect. The evaluator checks every state-token edge.
            let payload = |i: &MachineInstruction| (i.source_item, i.result, i.operation.clone());
            assert!(ops
                .iter()
                .filter(|i| !matches!(i.operation, MachineOperation::RestoreRv64Stack { .. }))
                .map(payload)
                .eq(code.iter().map(payload)));
            let altered = check_snapshots(&reference, ops, pc, Some(sp));
            assert_eq!(altered, differences);
            check_jalr_mask(&reference[0], ops, pc, sp);
            // Keep the real selected source, profile and inventory unchanged.
            // Both SSA values are live at the exit. Width alone is insufficient.
            let mut crossed = built.unit.clone();
            crossed.bodies[0].contract.blocks[0].terminator.control =
                MachineControl::RestoreContext {
                    stack_pointer: pc,
                    program_counter: sp,
                };
            let crossed_error =
                unit::verify_unit(&crossed, &selection, &bytes, &source, target).unwrap_err();
            let standalone = verify::verify(contract, &inv, target).unwrap_err();
            let refusal = crate::ocore::native_machine_emit::plan_unit(
                &built.unit,
                &selection,
                &bytes,
                &source,
                target,
            )
            .err()
            .unwrap();
            assert!(refusal.structural_failure.is_none());
            assert!(refusal.body_refusals.contains_key(&0));
            assert!(replay.is_none());
            replay = Some(json!({
                "contract":artifact(&serde_json::to_vec(contract).unwrap()),
                "format":contract.format,"operation_count":ops.len(),
                "exit":block.terminator.control,"standalone_refusal":standalone.message,
                "emission_refusal":refusal.body_refusals[&0],
                "crossed_exit_refusal":crossed_error.to_string(),
                "unresolved":report.unresolved_rv64_continuations,
                "negative_snapshots":altered,"synthetic_jalr_mask_control":true,
                "snapshots_matched":reference.len(),
            }));
            diagnostics.push(json!({"format":format,"exit":kind,"constructed":true}));
            continue;
        }
        let blocked = lifted.unwrap_err();
        assert_eq!(blocked.len(), 1);
        let (record, reason) = if restored {
            (None, "RV64 restoration needs the selected GNU text section")
        } else {
            (Some(127), SP_WRITE)
        };
        assert_eq!(
            (blocked[0].record, blocked[0].reason.as_str()),
            (record, reason)
        );
        let failed = result.unwrap_err();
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
   "reconstructed_restore":replay.unwrap(),"stack_effect_typed":true,"native_stack_restore":false,"native_qualified":false,"runtime_qualified":false})
    );
}

// Authored structural controls run even on hosts without a held GNU object.
// A different name, slot order and result computation keep this independent
// of the separately selected original implementation and its record IDs.
fn example() -> String {
    let mut text = String::from(".globl resume\n.align 2\n.type resume,@function\nresume:\n.cfi_startproc\nld x2,0(x10)\nld ra,8(a0)\n");
    for (i, reg) in SAVED.iter().enumerate() {
        text.push_str(&format!(
            "ld x{reg},{}(a0)\nfld f{reg},{}(a0)\n",
            16 + i * 16,
            24 + i * 16
        ));
    }
    text.push_str("addi a0,a1,0\nret\n.cfi_endproc\n.size resume,.-resume\n");
    text
}

fn selected(text: &str, kind: ExitKind) -> super::tests::Fixture {
    let mut f = super::tests::fixture(&["ret"]);
    let mut source = f.syntax.source;
    let mut profile = f.syntax.profile;
    profile.abi = MachineAbi::RiscvLp64d;
    profile.cfi = CfiPolicy::Required;
    f.raw = text.as_bytes().to_vec();
    source.decoded_assembly = artifact(&f.raw);
    source.files[0].identity = source.decoded_assembly.clone();
    let target = Target::Riscv64UnknownNone;
    let syntax =
        asm::inventory::select_identity_mapped_source(&f.raw, &f.raw, 0, &source, &profile, target)
            .unwrap();
    let parsed = syntax.read(target).unwrap();
    assert!(parsed.syntax_supported, "{:?}", parsed.problems);
    let ids: Vec<_> = parsed.records[3..parsed.records.len() - 1]
        .iter()
        .map(|p| p.required.id)
        .collect();
    let observed = observe_gnu_elf_source_declarations(
        &parsed,
        &[SourceBodySelection {
            id: 0,
            symbol: "resume".into(),
            record_ids: ids.clone(),
        }],
    );
    assert!(observed.issues.is_empty(), "{:?}", observed.issues);
    let body = &observed.bodies[0];
    let identity = artifact(&serde_json::to_vec(&body.items).unwrap());
    f.body_raw = serde_json::to_vec(&SelectedInstructionInventory {
        format: INVENTORY_FORMAT.into(),
        identity: identity.clone(),
        source: source.clone(),
        symbol: "resume".into(),
        profile: profile.clone(),
        interface: interface(kind),
        items: body.items.clone(),
    })
    .unwrap();
    f.unit_raw = serde_json::to_vec(&unit::SelectedUnitInventory {
        format: unit::GNU_ELF_INVENTORY_FORMAT.into(),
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
    f.syntax = syntax.selection().clone();
    f.syntax_raw = syntax.inventory_json().to_vec();
    f.whole = unit::UnitSelection {
        source,
        profile,
        inventory: artifact(&f.unit_raw),
    };
    f
}

#[test]
fn restore_reconstruction_checks_every_slot_and_both_exit_values() {
    let target = Target::Riscv64UnknownNone;
    let f = selected(&example(), ExitKind::RestoredContinuation);
    let built = f.construct().unwrap();
    assert_eq!(built.report.unresolved_rv64_continuations.len(), 1);
    let inv: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
    let contract = &built.unit.bodies[0].contract;
    assert!(verify::verify(contract, &inv, target).is_err());
    let check = |candidate: &unit::MachineUnit| {
        unit::verify_unit(candidate, &f.whole, &f.unit_raw, &f.raw, target)
    };
    assert!(check(&built.unit).is_ok());
    let mut changed = built.unit.clone();
    for index in 0..contract.blocks[0].instructions.len() {
        let instruction = &mut changed.bodies[0].contract.blocks[0].instructions[index];
        let original = instruction.operation.clone();
        instruction.operation = MachineOperation::Constant {
            little_endian: vec![0xab; 8],
        };
        assert!(
            check(&changed).is_err(),
            "accepted changed operation {index}"
        );
        changed.bodies[0].contract.blocks[0].instructions[index].operation = original;
    }
    let ctrl = &mut changed.bodies[0].contract.blocks[0].terminator.control;
    let MachineControl::RestoreContext {
        stack_pointer,
        program_counter,
    } = ctrl
    else {
        panic!("missing context")
    };
    std::mem::swap(stack_pointer, program_counter);
    assert!(check(&changed).is_err());
    assert!(verify::check_fresh_lift(&changed.bodies[0].contract, &inv, target, &[]).is_err());
}

#[test]
fn saved_stack_cannot_enter_an_ordinary_return_or_lose_its_source() {
    let text = example();
    let f = selected(&text, ExitKind::OrdinaryReturn);
    assert!(f.construct().is_err());
    let f = selected(&text, ExitKind::RestoredContinuation);
    let built = f.construct().unwrap();
    // A caller cannot hide the stack write by downgrading the selected
    // interface, replacing the operation, and returning to the same RA.
    let mut unit = built.unit;
    let mut floor: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
    let mut inv: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
    inv.interface.exits[0].kind = ExitKind::OrdinaryReturn;
    let body = &mut unit.bodies[0];
    body.selected_inventory_json = serde_json::to_vec(&inv).unwrap();
    floor.bodies[0].inventory = artifact(&body.selected_inventory_json);
    let raw = serde_json::to_vec(&floor).unwrap();
    let mut selection = f.whole;
    selection.inventory = artifact(&raw);
    unit.selected_inventory = selection.inventory.clone();
    let contract = &mut body.contract;
    contract.format = COMPUTED_CONTROL_FORMAT.into();
    contract.interface = inv.interface.clone();
    let block = &mut contract.blocks[0];
    let MachineControl::RestoreContext {
        program_counter, ..
    } = block.terminator.control
    else {
        unreachable!()
    };
    block.terminator.control = MachineControl::ReturnTo {
        target: program_counter,
        exit: 0,
        mechanism: ReturnMechanism::Rv64Jalr,
    };
    let sp = block
        .instructions
        .iter_mut()
        .find(|i| matches!(i.operation, MachineOperation::RestoreRv64Stack { .. }))
        .unwrap();
    sp.operation = MachineOperation::ReadRegister { view: x(2) };
    sp.result = Some(Scalar {
        id: 10000,
        bits: 64,
    });
    assert!(
        unit::verify_unit(&unit, &selection, &raw, &f.raw, Target::Riscv64UnknownNone).is_err()
    );
}

#[test]
fn restored_profile_refuses_reselected_invalid_dependencies() {
    let text = example();
    for (from, to) in [
        ("ld x2,0(x10)", "ld x2,8(x10)"),
        ("ld x2,0(x10)", "ld x2,0(a1)"),
        ("ld x2,0(x10)", "ld x2,1(a0)"),
        ("ld x2,0(x10)", "ld SP,0(a0)"),
        ("ld ra,8(a0)", "ld s0,8(a0)"),
        ("fld f8,24(a0)", "fld f8,16(a0)"),
        ("fld f8,24(a0)\n", ""),
        ("addi a0,a1,0", "addi a1,a1,0"),
        ("addi a0,a1,0", "addi a0,a0,0"),
        ("ret\n", "sd a1,8(a0)\nret\n"),
        (".cfi_startproc\n", ""),
        (".cfi_endproc\n", ""),
    ] {
        let altered = text.replace(from, to);
        assert_ne!(altered, text);
        assert!(
            selected(&altered, ExitKind::RestoredContinuation)
                .construct()
                .is_err(),
            "{from} => {to}"
        );
    }
}

// Register aliases and the symbol differ from the GNU source. The selector
// must use the typed state operations and the selected declaration.
fn ordered_restore() -> String {
    let mut s = String::from(
        ".globl resume\n.align 2\n.type resume,@function\nresume:\n.cfi_startproc\nld ra,0(a0)\n",
    );
    for (i, r) in SAVED.iter().enumerate() {
        s.push_str(&format!("ld x{r},{}(a0)\n", (i + 1) * 8));
    }
    s.push_str("ld sp,104(a0)\n");
    for (i, r) in SAVED.iter().enumerate() {
        s.push_str(&format!("fld f{r},{}(a0)\n", (i + 14) * 8));
    }
    s.push_str("seqz a0,a1\nadd a0,a0,a1\nret\n.cfi_endproc\n.size resume,.-resume\n");
    s
}

#[test]
fn restore_diagnostic_covers_each_operation_without_admitting_an_ordinary_plan() {
    use crate::ocore::native_machine_emit_rv64_restore::select;
    let target = Target::Riscv64UnknownNone;
    let f = selected(&ordered_restore(), ExitKind::RestoredContinuation);
    let mut built = f.construct().unwrap();
    let text = select(&built, target).unwrap();
    assert_eq!(text.records, (5..34).collect::<Vec<_>>());
    assert!(text
        .assembly
        .contains("resume:\n.cfi_startproc\nld x1,0(x10)\n"));
    assert!(text.assembly.contains("ld x2,104(x10)\nfld f8,112(x10)\n"));
    assert!(text.assembly.contains("fld f27,200(x10)\nsltiu x10,x11,1\nadd x10,x10,x11\njalr x0,0(x1)\n.cfi_endproc\n.size resume,.-resume\n"));
    assert!(select(&built, Target::Aarch64UnknownNone).is_err());
    assert!(crate::ocore::native_machine_emit::plan_unit(
        &built.unit,
        &f.whole,
        &f.unit_raw,
        &f.raw,
        target
    )
    .is_err());
    assert!(!built.report.ordinary_native_admission);
    let original = built.unit.bodies[0].contract.blocks[0].clone();
    assert_eq!(original.instructions.len(), 144);
    for (i, op) in original.instructions.iter().enumerate() {
        built.unit.bodies[0].contract.blocks[0].instructions[i].operation =
            MachineOperation::Constant {
                little_endian: vec![0xab; 8],
            };
        assert!(
            select(&built, target).is_err(),
            "accepted changed operation {i}"
        );
        built.unit.bodies[0].contract.blocks[0].instructions[i] = op.clone();
    }
    built.report.unresolved_rv64_continuations[0].program_counter += 1;
    assert!(select(&built, target).is_err());
    built.report.unresolved_rv64_continuations.clear();
    assert!(select(&built, target).is_err());
}

#[test]
fn restore_diagnostic_rejects_other_structurally_valid_continuations() {
    use crate::ocore::native_machine_emit_rv64_restore::select;
    let input = ordered_restore();
    for text in [
        example(),
        input.replace("ld ra,0(a0)", "ld ra,208(a0)"),
        input.replace("ld x8,8(a0)\nld x9,16(a0)", "ld x9,8(a0)\nld x8,16(a0)"),
        input.replace("add a0,a0,a1", "sub a0,a0,a1"),
        input.replace("seqz a0,a1", "addi a0,a1,0"),
        input.replace("ret\n", "addi a0,a0,0\nret\n"),
    ] {
        let built = selected(&text, ExitKind::RestoredContinuation)
            .construct()
            .unwrap();
        assert!(
            select(&built, Target::Riscv64UnknownNone).is_err(),
            "accepted {text}"
        );
    }
}
