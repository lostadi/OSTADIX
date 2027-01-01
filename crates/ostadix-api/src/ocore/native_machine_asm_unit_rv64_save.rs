//! Test-only V11 replay against the configured GNU setjmp object under
//! QEMU user. Pending control edges stay unresolved in the real unit.
use super::*;
use crate::ocore::native_machine_verify as verify;
use serde_json::{json, Value};
use std::{env, fs, path::Path};
const SAVED: [u8; 12] = [8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];
const ARGS: [i32; 7] = [i32::MIN, -13, -1, 0, 1, 2, i32::MAX];
const ENTRIES: [&str; 5] = [
    "_setjmp",
    "setjmp",
    "__sigsetjmp",
    "__GI___sigsetjmp",
    "__GI__setjmp",
];
const CONTROLS: [(&str, &str, &str); 7] = [
    ("original", "", ""),
    ("zero", "li a1, 0", "li a1, 1"),
    ("route", "j __GI___sigsetjmp", "j setjmp"),
    ("one", "li a1, 1", "li a1, 0"),
    ("ra", "sd ra, 0*8(a0)", "sd sp, 0*8(a0)"),
    ("fs", "fsd fs6, 14*8 + 6*8(a0)", "fsd fs7, 14*8 + 6*8(a0)"),
    ("tail", "j __sigjmp_save", "j changed_target"),
];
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
fn interface(body: u64) -> MachineInterface {
    let mut preserved = vec![x(1), x(2)];
    let mut initialized = vec![view(PhysicalRegister::RiscvPc), x(1), x(2), x(10), x(11)];
    for i in SAVED {
        initialized.extend([x(i), f(i)]);
        preserved.extend([x(i), f(i)]);
    }
    let kind = if body == 1 {
        ExitKind::Rv64PendingFallthrough
    } else {
        ExitKind::Rv64PendingJump
    };
    MachineInterface {
        entry: EntryInterface {
            policy: EntryPolicy::NoImplicitFrameOrScratch,
            initialized,
            memory: MemoryInterface::OrderedProcessData,
        },
        exits: vec![ExitInterface {
            id: 0,
            kind,
            outputs: vec![x(10), x(11)],
            preserved,
        }],
    }
}

fn construct_save(
    config: &[u8],
    driver: &[u8],
    source: &[u8],
    control: &str,
    selections: &[SourceBodySelection],
) -> (
    ConstructedUnit,
    Vec<SelectedInstructionInventory>,
    unit::UnitSelection,
    Vec<u8>,
) {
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
        unit_id: if control == "original" {
            "glibc/sysdeps/riscv/setjmp".into()
        } else {
            format!("derived/{control}")
        },
        files: vec![SourceFile {
            id: 1,
            logical_path: "setjmp.s".into(),
            identity: artifact(source),
        }],
        decoded_assembly: artifact(source),
        build_configuration: artifact(config),
        frontend_event: artifact(driver),
    };
    let syntax = asm::inventory::select_identity_mapped_source(
        source, source, 1, &witness, &profile, target,
    )
    .unwrap();
    let p = syntax.read(target).unwrap();
    let observed = observe_gnu_elf_source_declarations(&p, selections);
    assert!(observed.issues.is_empty());
    let mut inventories = vec![];
    let mut required = vec![];
    let mut payloads = vec![];
    for body in &observed.bodies {
        let identity = artifact(&serde_json::to_vec(&body.items).unwrap());
        let inv = SelectedInstructionInventory {
            format: INVENTORY_FORMAT.into(),
            identity: identity.clone(),
            source: witness.clone(),
            symbol: body.source_symbol.clone(),
            profile: profile.clone(),
            interface: interface(body.id),
            items: body.items.clone(),
        };
        let raw = serde_json::to_vec(&inv).unwrap();
        required.push(unit::RequiredBody {
            id: body.id,
            symbol: body.symbol.unwrap(),
            inventory: artifact(&raw),
            machine_inventory_claim: identity,
            record_ids: body.record_ids.clone(),
        });
        payloads.push(raw);
        inventories.push(inv);
    }
    let selected = unit::SelectedUnitInventory {
        format: unit::GNU_TRANSFER_INVENTORY.into(),
        source: witness.clone(),
        profile: profile.clone(),
        required: observed.declarations.unwrap(),
        bodies: required,
    };
    let bytes = serde_json::to_vec(&selected).unwrap();
    let selection = unit::UnitSelection {
        source: witness,
        profile,
        inventory: artifact(&bytes),
    };
    let inputs = payloads
        .iter()
        .enumerate()
        .map(|(i, raw)| BodyFloor {
            body: i as u64,
            inventory_json: raw,
        })
        .collect::<Vec<_>>();
    let built = construct_configured_unit(ConstructInput {
        configured_assembly: source,
        syntax_selection: syntax.selection(),
        syntax_inventory_json: syntax.inventory_json(),
        unit_selection: &selection,
        unit_inventory_json: &bytes,
        body_floors: &inputs,
        target,
    })
    .unwrap_or_else(|issue| panic!("{control}: {:?}", issue.issues));
    (built, inventories, selection, bytes)
}

fn build(config: &[u8], driver: &[u8], source: &[u8], control: &str) -> ConstructedUnit {
    let target = Target::Riscv64UnknownNone;
    let selections =
        [(0, 112..117), (1, 121..125), (2, 129..160)].map(|(id, span)| SourceBodySelection {
            id,
            symbol: ENTRIES[id as usize].into(),
            record_ids: span.filter(|i| *i != 157).collect(),
        });
    let (built, inventories, selection, bytes) =
        construct_save(config, driver, source, control, &selections);
    let p = &built.parsed;
    assert_eq!(p.records.len(), 165);
    assert!(p.syntax_supported && !p.machine_body_admitted && !p.instruction_semantics_lifted);
    let r = &built.report;
    assert_eq!(
        (
            r.checked_records,
            r.checked_bodies,
            r.checked_symbols,
            r.unresolved_external_symbols
        ),
        (165, 3, 6, 1)
    );
    assert_eq!(r.unresolved_rv64_transfers.len(), 3);
    let [jump, fall, external] = r.rv64_entry_checks.as_slice() else {
        panic!("three transfers")
    };
    assert_eq!(external.record, 158);
    assert!(matches!(
        external.destination,
        unit::Rv64Destination::Undefined
    ));
    // The route control branches to setjmp instead of its usual alias.
    let rerouted = control == "route";
    assert_eq!(jump.symbol_path.len(), if rerouted { 1 } else { 2 });
    assert_eq!(fall.symbol_path.len(), 1);
    for (check, destination) in [(jump, if rerouted { 1 } else { 2 }), (fall, 2)] {
        assert!(
            matches!(&check.destination, unit::Rv64Destination::Candidate {
            body, required_non_pc: 28, missing, needs_target_pc: true,
            stack_pointer_preserved: true, needs_ordered_memory: true,
            caller_has_ordered_memory: true,
        } if *body == destination && missing.is_empty())
        );
    }
    assert!(
        r.structural_coverage_relative_to_selected_inventory
            && !r.ordinary_native_admission
            && !r.provider_qualified
            && !r.runtime_qualified
            && !r.native_realization_verified
            && !r.isa_equivalence_qualified
            && !r.instruction_semantics_verified
    );
    for (i, body) in built.unit.bodies.iter().enumerate() {
        let c = &body.contract;
        assert_eq!(body.id, i as u64);
        assert_eq!(c.format, RV64_TRANSFER_FORMAT);
        assert_eq!(c.interface, interface(body.id));
        let block = &c.blocks[0];
        assert_eq!(block.terminator.state, block.instructions.len());
        assert_eq!(block.instructions.len(), [2, 2, 130][i]);
        assert_eq!(block.terminator.source_item, [115, 123, 158][i]);
        assert!(verify::verify(c, &inventories[i], target).is_err());
    }
    let refusal = crate::ocore::native_machine_emit::plan_unit(
        &built.unit,
        &selection,
        &bytes,
        source,
        target,
    )
    .err()
    .unwrap();
    assert!(refusal.structural_failure.is_none());
    assert_eq!(refusal.body_refusals.len(), 3);
    assert_eq!(built.records.len(), 165);
    assert!(built.records[157].body.is_none() && built.records[157].represented);
    assert_eq!(r.unresolved_layout_sections, 1);
    for (i, site) in r.unresolved_rv64_transfers.iter().enumerate() {
        let term = &built.unit.bodies[i].contract.blocks[0].terminator;
        assert_eq!((site.body, site.record), (i as u64, term.source_item));
        assert_eq!(
            term.control,
            MachineControl::Rv64PendingTransfer {
                target: site.target.clone()
            }
        );
    }
    let mut altered = built.unit.clone();
    altered.bodies[2].contract.blocks[0].instructions[3].operation =
        MachineOperation::ReadRegister { view: x(8) };
    assert!(unit::verify_unit(&altered, &selection, &bytes, source, target).is_err());
    if control == "original" {
        let mut crossed = built.unit.clone();
        crossed.bodies[0].contract.blocks[0].terminator.control =
            MachineControl::Rv64PendingTransfer {
                target: Rv64Transfer::NamedJump {
                    symbol: 2,
                    name: "__sigsetjmp".into(),
                },
            };
        assert!(unit::verify_unit(&crossed, &selection, &bytes, source, target).is_err());
    }
    built
}

const ROW: usize = 640;
const N: usize = 35;
const RETURN: u64 = 0x2008c;
const ENTRY: u64 = 0x20160;
const PC: u64 = 0x2009c;
const ALT_PC: u64 = 0x20094;
const DATA: u64 = 0x40000;
const TABLE: u64 = 0x30000;
const DEST: [u64; 5] = [ENTRY, ENTRY + 4, ENTRY + 8, ENTRY + 8, ENTRY];

fn word(bytes: &[u8], index: usize) -> u64 {
    u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap())
}

// Follow only the edges corroborated by this fixed, static guest. A global
// default-visibility alias need not bind this way in a different image.
fn destination(u: &unit::MachineUnit, symbol: u64) -> usize {
    let sym = &u.declarations.symbols[symbol as usize];
    let required = match symbol {
        0..=2 => unit::SymbolDefinition::Body {
            section: 0,
            body: symbol,
        },
        3 => unit::SymbolDefinition::Alias {
            target: 2,
            addend: 0,
        },
        4 => unit::SymbolDefinition::Alias {
            target: 0,
            addend: 0,
        },
        _ => panic!("not an entry"),
    };
    assert_eq!(sym.id, symbol);
    assert_eq!(sym.definition, required);
    assert_eq!(
        sym.binding,
        if symbol == 4 {
            unit::SymbolBinding::Weak
        } else {
            unit::SymbolBinding::Global
        }
    );
    assert_eq!(sym.visibility, unit::SymbolVisibility::Default);
    assert_eq!(
        sym.name,
        unit::SymbolName::Named {
            value: ENTRIES[symbol as usize].into()
        }
    );
    match required {
        unit::SymbolDefinition::Body { body, .. } => body as usize,
        unit::SymbolDefinition::Alias { target, .. } => destination(u, target),
        _ => unreachable!(),
    }
}

fn execute(
    block: &MachineBlock,
    regs: &mut BTreeMap<RegisterView, u64>,
    memory: &mut [u8],
) -> usize {
    let mut values = Vec::<u64>::new();
    let mut count = 0;
    assert_eq!(block.state_parameter, 0);
    assert!(block.parameters.is_empty());
    for (idx, ins) in block.instructions.iter().enumerate() {
        assert_eq!((ins.state_in, ins.state_out), (idx, idx + 1));
        let v = match &ins.operation {
            MachineOperation::Constant { little_endian } => {
                assert_eq!(little_endian.len(), 8);
                word(little_endian, 0)
            }
            MachineOperation::ReadRegister { view } => regs[view],
            &MachineOperation::Binary {
                kind: BinaryKind::WrappingAdd,
                lhs,
                rhs,
            } => values[lhs].wrapping_add(values[rhs]),
            &MachineOperation::WriteRegister {
                view,
                value,
                mode: WriteMode::WholeStorage,
            } => {
                assert!(ins.result.is_none());
                assert_eq!(view, x(11));
                regs.insert(view, values[value]);
                continue;
            }
            &MachineOperation::Store {
                address,
                value,
                alignment: 1,
            } => {
                assert!(ins.result.is_none());
                let off = values[address].checked_sub(regs[&x(10)]).unwrap() as usize;
                assert_eq!(off, count * 8);
                assert!(off < 208);
                memory[16 + off..24 + off].copy_from_slice(&values[value].to_le_bytes());
                count += 1;
                continue;
            }
            op => panic!("unexpected save primitive {op:?}"),
        };
        assert_eq!(
            ins.result,
            Some(Scalar {
                id: values.len(),
                bits: 64
            })
        );
        values.push(v);
    }
    assert_eq!(block.terminator.state, block.instructions.len());
    count
}

// The test fixture, outside the actual unit, provides the vector, byte
// buffer and tail recorder. It never installs a target in the MIR.
fn replay(u: &unit::MachineUnit, variant: &str, n: usize, vector: &[u8], input: &[u8]) -> Vec<u8> {
    let route = n / 7;
    let at = |i| word(vector, i);
    assert_eq!(at(0), DEST[route]);
    assert_eq!(at(1), ARGS[n % 7] as u64);
    assert_eq!(at(2), 0x51000 - 16 * n as u64);
    assert_eq!(at(30), DATA + (ROW * n + 16) as u64);
    let mut regs = BTreeMap::from([
        (x(1), RETURN),
        (x(2), at(2)),
        (x(10), at(30)),
        (x(11), at(1)),
    ]);
    for (i, saved) in SAVED.iter().copied().enumerate() {
        regs.insert(x(saved), at(i + 6));
        regs.insert(f(saved), at(i + 18));
    }
    let mut record = input.to_vec();
    let mut id = destination(u, route as u64);
    let tail = loop {
        let block = &u.bodies[id].contract.blocks[0];
        let stores = execute(block, &mut regs, &mut record);
        assert_eq!(stores, if id == 2 { 26 } else { 0 });
        let MachineControl::Rv64PendingTransfer { target } = &block.terminator.control else {
            panic!("expected pending transfer")
        };
        match (id, target) {
            (0, Rv64Transfer::NamedJump { symbol, name }) => {
                assert_eq!(*symbol, if variant == "route" { 1 } else { 3 });
                assert_eq!(name, ENTRIES[*symbol as usize]);
                id = destination(u, *symbol);
            }
            (
                1,
                Rv64Transfer::Fallthrough {
                    symbol: 2,
                    name,
                    alignment: 127,
                    entry: 129,
                },
            ) => {
                assert_eq!(name, ENTRIES[2]);
                id = destination(u, 2);
            }
            (2, Rv64Transfer::NamedJump { symbol: 5, name }) => {
                let external = &u.declarations.symbols[5];
                assert_eq!(external.definition, unit::SymbolDefinition::Undefined);
                assert_eq!(
                    external.name,
                    unit::SymbolName::Named {
                        value: name.clone()
                    }
                );
                assert_eq!(
                    name,
                    if variant == "tail" {
                        "changed_target"
                    } else {
                        "__sigjmp_save"
                    }
                );
                break if name == "changed_target" { ALT_PC } else { PC };
            }
            _ => panic!("crossed pending transfer"),
        }
    };
    // The observer also records GP, TP and FCSR from the caller. None of
    // the lifted instructions write them. Compare them as fixture context.
    let mut snapshot = vec![
        tail,
        regs[&x(1)],
        regs[&x(2)],
        at(3),
        at(4),
        regs[&x(10)],
        regs[&x(11)],
        at(5),
    ];
    snapshot.extend(SAVED.map(|i| regs[&x(i)]));
    snapshot.extend(SAVED.map(|i| regs[&f(i)]));
    for (slot, value) in record[384..].chunks_exact_mut(8).zip(snapshot) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
    record
}

// Independent PT_LOAD lookup over the actual held images. Compare the
// actual linked bytes, preserving both relocation identities even when
// changing route and changing the immediate yield identical output.
fn linked(image: &[u8], reference: &[u8], control: &str) -> (Vec<u8>, Vec<u8>) {
    assert!(image.starts_with(b"\x7fELF\x02\x01\x01"));
    assert_eq!(&image[16..20], &[2, 0, 243, 0]);
    assert_eq!(&image[48..52], &[5, 0, 0, 0]);
    assert_eq!(word(image, 3), 0x20000);
    let off = word(image, 4) as usize;
    let count = u16::from_le_bytes(image[56..58].try_into().unwrap()) as usize;
    assert_eq!(&image[54..56], &[56, 0]);
    let headers = image[off..off + count * 56].chunks_exact(56);
    let mut end = 0;
    let mut stack = false;
    let mut notes = 0;
    for h in headers.clone() {
        let flags = word(h, 0) >> 32;
        match word(h, 0) as u32 {
            1 => {
                assert!(matches!(flags, 4..=6));
                let start = word(h, 2);
                assert!(start >= end && word(h, 4) <= word(h, 5));
                let align = word(h, 6);
                assert!(align >= 4096 && align.is_power_of_two());
                assert_eq!(start % align, word(h, 1) % align);
                end = start.checked_add(word(h, 5)).unwrap();
                assert!(word(h, 1).checked_add(word(h, 4)).unwrap() <= image.len() as u64);
                if flags == 6 && start + word(h, 4) <= 0x50000 && end >= 0x51000 {
                    stack = true
                }
                end = end.next_multiple_of(4096);
            }
            2 | 3 | 7 => panic!("unexpected dynamic or TLS segment"),
            0x6474e551 => {
                notes += 1;
                assert_eq!(flags, 6);
            }
            _ => {}
        }
    }
    assert!(stack && notes == 1);
    let mapped = |addr: u64, len: usize, flags: u64| {
        let mut candidates = headers.clone().filter_map(|h| {
            if word(h, 0) != 1 | (flags << 32) {
                return None;
            }
            let delta = addr.checked_sub(word(h, 2))?;
            if delta.checked_add(len as u64)? > word(h, 4) {
                return None;
            }
            let i = (word(h, 1) + delta) as usize;
            image.get(i..i + len)
        });
        let data = candidates.next().unwrap();
        assert!(candidates.next().is_none());
        data
    };
    assert_eq!(
        artifact(mapped(0x20000, 352, 5)).sha256,
        "569982b4158cdaa6a5fe1a7b4a46edd54b7cec78a8bc63f507c0cf1cc52d8402"
    );
    let body = mapped(ENTRY, 108, 5);
    let mut expected = reference[2..6].to_vec();
    expected.extend_from_slice(&reference[8..108]);
    expected[2] = if control == "route" { 9 } else { 25 };
    assert_eq!(&body[..104], expected);
    let tail = u32::from_le_bytes(body[104..].try_into().unwrap());
    assert_eq!(tail & 0xfff, 0x6f);
    let offset = (((tail as i32) >> 31) << 20)
        | ((tail & 0xff000) as i32)
        | (((tail >> 20 & 1) << 11) as i32)
        | (((tail >> 21 & 1023) << 1) as i32);
    assert_eq!(
        (ENTRY + 104).checked_add_signed(offset as i64).unwrap(),
        if control == "tail" { ALT_PC } else { PC }
    );
    let table = mapped(TABLE, N * 248, 4);
    let initial = mapped(DATA, N * ROW, 6);
    assert_eq!(
        artifact(table).sha256,
        "94b49d56a96b35011fdb4bde40e919565b81a43e3203cd7882444d009bc5900c"
    );
    assert_eq!(
        artifact(initial).sha256,
        "d194a12b8e2868aa6e7a57a3c4db0b937e2aa3c02a9b13e49688e8e6b7a2f696"
    );
    (table.into(), initial.into())
}

fn check_commands(report: &Value, held: &impl Fn(&str) -> Vec<u8>) {
    let mut calls = Vec::new();
    let mut command = |tool: &str, name: &str, args: &[&str]| {
        let mut argv = if tool == "lld" {
            vec!["-flavor", "gnu"]
        } else {
            vec![]
        };
        argv.extend(args);
        calls.push(json!({"tool":tool,"name":name,"argv":argv,"status":0}));
        assert!(held(&format!("{name}.stderr")).is_empty());
        held(&format!("{name}.stdout"));
    };
    for tool in ["as", "bfd", "lld", "qemu", "readelf"] {
        let id = &report["tools"][tool];
        assert!(id["bytes"].as_u64().unwrap() > 0);
        assert_eq!(id["sha256"].as_str().unwrap().len(), 64);
        command(tool, tool, &["--version"]);
    }
    for name in std::iter::once("observer").chain(CONTROLS.map(|(control, _, _)| control)) {
        let obj = format!("{name}.o");
        if name != "original" {
            command(
                "as",
                &format!("{name}-assemble"),
                &[
                    "-march=rv64gc",
                    "-mabi=lp64d",
                    "--noexecstack",
                    "-o",
                    &obj,
                    &format!("{name}.s"),
                ],
            );
        }
        if name == "observer" {
            continue;
        }
        command(
            "readelf",
            &format!("{name}-object"),
            &["-W", "-s", "-r", "--debug-dump=frames", &obj],
        );
        for ld in ["bfd", "lld"] {
            let stem = format!("{ld}-{name}");
            let image = format!("{stem}.elf");
            command(
                ld,
                &format!("{stem}-link"),
                &[
                    "-m",
                    "elf64lriscv",
                    "-static",
                    "--no-relax",
                    "--build-id=none",
                    "-z",
                    "noexecstack",
                    "-Ttext=0x20000",
                    "--section-start=.rodata=0x30000",
                    "-Tdata=0x40000",
                    "--section-start=.bss=0x50000",
                    "-e",
                    "_start",
                    "-o",
                    &image,
                    "observer.o",
                    &obj,
                ],
            );
            command(
                "readelf",
                &format!("{stem}-symbols"),
                &["-Ws", "--debug-dump=frames", &image],
            );
            command("qemu", &format!("{stem}-run"), &["-cpu", "rv64", &image]);
        }
    }
    assert_eq!(report["commands"], Value::Array(calls));
}

// Reproduce the capture's portable marker identity independently. Only
// the three variable root prefixes may differ in this input. Keep every
// byte of actual assembly and trailing marker flags, and never open paths.
fn marker_digest(data: &[u8]) -> String {
    assert!(!data.contains(&0));
    let mut roots = BTreeMap::new();
    let mut portable = String::new();
    for line in std::str::from_utf8(data).unwrap().split_inclusive('\n') {
        if !line.starts_with("# ") || !line.contains(" \"/") {
            portable.push_str(line);
            continue;
        }
        let (prefix, tail) = line.split_once('"').unwrap();
        let (path, flags) = tail.split_once('"').unwrap();
        let (root, label) = if let Some(r) = path.strip_suffix("setjmp//") {
            (r, "$source")
        } else if let Some((r, _)) = path.rsplit_once("/usr/riscv64-linux-gnu/include/") {
            (&path[..r.len() + 1], "$sysroot")
        } else {
            (
                path.rsplit_once('/')
                    .map(|(r, _)| &path[..r.len() + 1])
                    .unwrap(),
                "$build",
            )
        };
        assert!(root.starts_with('/') && root.ends_with('/'));
        assert_eq!(*roots.entry(label).or_insert(root), root);
        portable.push_str(&format!(
            "{prefix}\"\0{label}/\0{}\"{flags}",
            &path[root.len()..]
        ));
    }
    assert_eq!(roots.len(), 3);
    artifact(portable.as_bytes()).sha256
}

fn held_payloads(report: &Value, held: &impl Fn(&str) -> Vec<u8>) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/ocore-runtime/c-compiler");
    for file in [
        "rv64_setjmp_oracle.py",
        "rv64_longjmp_oracle.py",
        "rv64_setjmp_observer.S",
        "probe_glibc_jump_asm.py",
        "check_glibc_jumps.py",
    ] {
        assert_eq!(
            report["scripts"][file],
            json!(artifact(&fs::read(base.join(file)).unwrap()))
        );
    }
    assert_eq!(
        held("observer.s"),
        fs::read(base.join("rv64_setjmp_observer.S")).unwrap()
    );
    let manifest: Value =
        serde_json::from_slice(&fs::read(base.join("glibc-jump-asm.lock.json")).unwrap()).unwrap();
    let lock = &manifest["targets"]["riscv64-lp64d"]["setjmp"];
    assert_eq!(artifact(&held("macros.txt")).sha256, lock["macros_sha256"]);
    assert_eq!(artifact(&held("original.o")).sha256, lock["object_sha256"]);
    assert_eq!(
        marker_digest(&held("source.s")),
        lock["assembly_markers_sha256"]
    );
    let driver = String::from_utf8(held("driver.txt")).unwrap();
    assert!(
        driver.contains("Target: riscv64-linux-gnu\n")
            && driver.contains(" -E -lang-asm ")
            && driver.contains("../sysdeps/riscv/setjmp.S")
            && driver.contains("--noexecstack")
    );
    assert_eq!(report["capture"]["sha256"].as_str().unwrap().len(), 64);
    assert!(report["capture"]["bytes"].as_u64().unwrap() > 0);
    assert_eq!(
        artifact(&held("original.S")).sha256,
        "ac7109ff7bb2c30f096ca17b5f4d269b66d399e2b9a4a5514f69fe50e1bfe2a2"
    );
    assert_eq!(
        artifact(&held("vectors.inc")).sha256,
        "26d10940c3498fb1de1580c83ec0172cb1b41bc96c0bf50391fdf81e2a0b82f0"
    );
    assert_eq!(
        artifact(&held("observer.o")).sha256,
        "6b4f4859c09a6000d8f1796afacf8413494a3d3b5664c1104c81c12b56e4d685"
    );
    assert_eq!(report["schema"], "ostadix.rv64-setjmp-reference/v1");
    assert_eq!(report["status"], "OBSERVED");
    assert_eq!(report["target"], "riscv64-lp64d");
    assert_eq!(report["execution"], "qemu-user");
    assert_eq!(report["cpu"], "rv64");
    assert_eq!(report["host"]["system"], "Linux");
    assert_eq!(report["host"]["machine"], "x86_64");
    for f in ["kernel", "python", "cpu"] {
        assert!(!report["host"][f].as_str().unwrap().is_empty());
    }
    assert_eq!(report["unresolved_tail"], "__sigjmp_save");
    assert_eq!(report["entries"], json!(ENTRIES));
    assert_eq!(report["input_masks"], json!(ARGS));
    assert_eq!(report["cases"], N);
    assert_eq!(report["row_bytes"], ROW);
    assert_eq!(report["failures"], json!([]));
    assert_eq!(report["observations"].as_object().unwrap().len(), 7);
    assert_eq!(report["files"].as_object().unwrap().len(), 156);
    for gate in [
        "machine_body_admitted",
        "provider_qualified",
        "native_execution_qualified",
        "runtime_qualified",
        "isa_equivalence_qualified",
    ] {
        assert_eq!(report[gate], false);
    }
    check_commands(report, held);
}

// The original control uses only locked bytes. Each separate control must
// contain exactly one intended source change, keeping the address layout.
fn object(row: &Value, original: &[u8], payload: &[u8], name: &str) -> Vec<u8> {
    let mut expected = original[64..176].to_vec();
    match name {
        "zero" => expected[2] = 0x85,
        "one" => expected[8] = 0x81,
        "route" => expected[4] = 0x11,
        "ra" => expected[14] = 0x25,
        "fs" => expected[86] = 0x75,
        "tail" | "original" => {}
        _ => unreachable!(),
    }
    assert_eq!(&payload[..7], b"\x7fELF\x02\x01\x01");
    assert_eq!(&payload[16..20], &[1, 0, 243, 0]);
    assert_eq!(&payload[64..176], expected);
    assert_eq!(row["text_sha256"], artifact(&expected).sha256);
    assert_eq!(row["fde_ranges"], json!([[2, 6], [8, 10], [12, 112]]));
    let target = if name == "tail" {
        "changed_target"
    } else {
        "__sigjmp_save"
    };
    let branch = if name == "route" {
        "setjmp"
    } else {
        "__GI___sigsetjmp"
    };
    assert_eq!(row["undefined"], json!([target]));
    for (i, (offset, size)) in [(2, 4), (8, 2), (12, 100), (12, 100), (2, 4)]
        .into_iter()
        .enumerate()
    {
        let binding = if i == 4 { "WEAK" } else { "GLOBAL" };
        assert_eq!(
            row["definitions"][ENTRIES[i]],
            json!({"binding":binding,"offset":offset,"bytes":size})
        );
    }
    assert_eq!(row["definitions"].as_object().unwrap().len(), 5);
    let fde_indices = if name == "original" {
        [5, 8, 5, 9, 11, 9, 12, 40, 12]
    } else {
        [5, 6, 5, 7, 8, 7, 9, 10, 9]
    };
    let mut fde = vec![];
    for (i, index) in fde_indices.iter().enumerate() {
        let offset = 28 + 20 * (i / 3) + [0, 4, 4][i % 3];
        let kind = [57, 35, 39][i % 3];
        fde.push(json!({"offset":offset,"kind":kind,"symbol":".L0 ","addend":0,"index":index}));
    }
    assert_eq!(row["relocations"][".eh_frame"], Value::Array(fde));
    let mut relocations = vec![];
    for (n, k, s, a) in [
        (0, 43, "", 2),
        (4, 45, branch, 0),
        (6, 43, "", 2),
        (10, 43, "", 2),
        (108, 17, target, 0),
    ] {
        let index = match (n, name) {
            (4, "original") => 65,
            (108, "original") => 68,
            (4, _) => 15,
            (108, "route") => 17,
            (108, _) => 18,
            _ => 0,
        };
        relocations.push(json!({"offset":n,"kind":k,"symbol":s,"index":index,"addend":a}));
    }
    assert_eq!(row["relocations"][".text"], Value::Array(relocations));
    expected
}

#[test]
#[ignore = "requires a fresh rv64_setjmp_oracle.py reference and its SHA-256"]
fn inspect_rv64_glibc_setjmp() {
    let path = env::var_os("OCORE_RV64_SAVE_REPORT").unwrap();
    let path = Path::new(&path);
    let bytes = fs::read(path).unwrap();
    assert_eq!(
        artifact(&bytes).sha256,
        env::var("OCORE_RV64_SAVE_SHA256").unwrap()
    );
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    // Fixed names only. Never follow a path or execute a command from the receipt.
    let held = |name: &str| {
        let b = fs::read(path.with_file_name(name)).unwrap();
        assert_eq!(report["files"][name], json!(artifact(&b)), "{name}");
        b
    };
    held_payloads(&report, &held);
    let driver = held("driver.txt");
    let config = held("macros.txt");
    let original = held("original.o");
    let configured = String::from_utf8(held("source.s")).unwrap();
    let mut results = vec![];
    let mut baseline = vec![];
    for (ctl, from, to) in CONTROLS {
        let source = if ctl == "original" {
            configured.as_bytes().to_vec()
        } else {
            let changed = held(&format!("{ctl}.s"));
            assert_eq!(configured.matches(from).count(), 1);
            assert_eq!(changed, configured.replace(from, to).as_bytes());
            changed
        };
        let built = build(&config, &driver, &source, ctl);
        let selected =
            crate::ocore::native_machine_emit_rv64_save::select(&built, Target::Riscv64UnknownNone);
        // The tail substitution is a different unresolved external obligation,
        // not an instruction-selection error. Preserve it by its own name.
        match ctl {
            "original" | "tail" => {
                let target = if ctl == "original" {
                    "__sigjmp_save"
                } else {
                    "changed_target"
                };
                let diagnostic = selected.unwrap();
                assert!(diagnostic.assembly.contains(&format!("j {target}\n")));
                assert_eq!(diagnostic.records.len(), 30);
                assert!(!diagnostic.records.contains(&157));
            }
            _ => assert!(selected.is_err(), "accepted changed {ctl}"),
        }
        let row = &report["observations"][ctl];
        let object = object(&row["object"], &original, &held(&format!("{ctl}.o")), ctl);
        assert_eq!(row["runs"].as_object().unwrap().len(), 2);
        let mut previous = None;
        let mut runs = vec![];
        for linker in ["bfd", "lld"] {
            let run = &row["runs"][linker];
            let image = held(&format!("{linker}-{ctl}.elf"));
            let raw = held(&format!("{linker}-{ctl}-run.stdout"));
            assert_eq!(run["image"], json!(artifact(&image)));
            assert_eq!(run["output"], json!(artifact(&raw)));
            assert_eq!(
                run["labels"],
                json!({"_start":0x20000,"changed_target":ALT_PC,"__sigjmp_save":PC,"_setjmp":ENTRY,
                "setjmp":ENTRY+4,"__sigsetjmp":ENTRY+8,"__GI___sigsetjmp":ENTRY+8,"__GI__setjmp":ENTRY,
                "unexpected_return":RETURN,"vectors":TABLE,"vectors_end":TABLE+248*N as u64,"buffers":DATA,
                "buffers_end":DATA+(ROW*N) as u64,"stack_bottom":0x50000,"stack_top":0x51000})
            );
            let (inputs, initial) = linked(&image, &object, ctl);
            if let Some(other) = previous.replace(artifact(&raw)) {
                assert_eq!(other, artifact(&raw));
            }
            assert_eq!(raw.len(), N * ROW);
            if baseline.is_empty() {
                baseline = raw.clone();
            }
            let mut changes = vec![];
            for n in 0..N {
                let data = n * ROW..(n + 1) * ROW;
                let result = replay(
                    &built.unit,
                    ctl,
                    n,
                    &inputs[n * 248..(n + 1) * 248],
                    &initial[data.clone()],
                );
                assert_eq!(result, raw[data.clone()], "{ctl} {linker} row {n}");
                if result != baseline[data] {
                    changes.push(n);
                }
            }
            let changed = match ctl {
                "original" => 0,
                "zero" | "route" => 14,
                "one" => 7,
                _ => 35,
            };
            assert_eq!(changes.len(), changed);
            assert_eq!(run["changed_rows"], json!(changes));
            runs.push(
                json!({"linker":linker,"output":artifact(&raw),"matched":N,"different":changed}),
            );
        }
        results.push(json!({"control":ctl,"configured":artifact(&source),"contract":artifact(&serde_json::to_vec(&built.unit).unwrap()),
        "pending":built.report.unresolved_rv64_transfers,"runs":runs}));
    }
    let summary = json!({"reference":artifact(&bytes),"primitive_replays":490,"results":results,
        "ordinary_native_admission":false,"provider_qualified":false,"runtime_qualified":false});
    println!("{summary}");
}

// Authored controls exercise the same LP64D contract with different names
// and no pinned preprocessor records. The held GNU test stays independent.
fn save_example() -> String {
    let mut s = String::new();
    for (name, mask) in [("plain", Some(0)), ("masked", Some(1)), ("both", None)] {
        s.push_str(&format!(
            ".globl {name}\n.align 2\n.type {name},@function\n{name}:\n.cfi_startproc\n"
        ));
        if let Some(n) = mask {
            s.push_str(&format!("li x11,{n}\n"));
            if n == 0 {
                s.push_str("j shared_entry\n");
            }
        } else {
            s.push_str("sd x1,0(x10)\n");
            for (i, reg) in SAVED.iter().enumerate() {
                s.push_str(&format!("sd x{reg},{}(x10)\n", 8 * (i + 1)));
            }
            s.push_str("sd x2,104(x10)\n");
            for (i, reg) in SAVED.iter().enumerate() {
                s.push_str(&format!("fsd f{reg},{}(x10)\n", 8 * (i + 14)));
            }
            s.push_str("j provider\n");
        }
        s.push_str(&format!(".cfi_endproc\n.size {name},.-{name}\n"));
    }
    s.push_str(".globl shared_entry\n.set shared_entry,both\n.weak alt\n.set alt,plain\n");
    s
}

fn authored(input: &str) -> ConstructedUnit {
    let selected = [
        (0, "plain", 3..8),
        (1, "masked", 12..16),
        (2, "both", 20..50),
    ]
    .map(|(id, name, span)| SourceBodySelection {
        id,
        symbol: name.into(),
        record_ids: span.collect(),
    });
    construct_save(
        b"test settings",
        b"test event",
        input.as_bytes(),
        "authored",
        &selected,
    )
    .0
}

#[test]
fn save_diagnostic_consumes_every_operation_and_keeps_all_transfers_pending() {
    use crate::ocore::native_machine_emit_rv64_save::select;
    let target = Target::Riscv64UnknownNone;
    let example = save_example();
    let mut built = authored(&example);
    let diagnostic = select(&built, target).unwrap();
    assert_eq!(
        diagnostic.records,
        [vec![5, 6, 14], (22..49).collect()].concat()
    );
    assert!(diagnostic.assembly.contains(&example));
    assert_eq!(built.report.unresolved_rv64_transfers.len(), 3);
    assert!(!built.report.ordinary_native_admission && !built.report.provider_qualified);
    assert!(select(&built, Target::Aarch64UnknownNone).is_err());
    for b in 0..3 {
        let block = built.unit.bodies[b].contract.blocks[0].clone();
        for (i, original) in block.instructions.iter().enumerate() {
            built.unit.bodies[b].contract.blocks[0].instructions[i].operation =
                MachineOperation::Constant {
                    little_endian: vec![0xee; 8],
                };
            assert!(
                select(&built, target).is_err(),
                "changed instruction {b}:{i}"
            );
            built.unit.bodies[b].contract.blocks[0].instructions[i] = original.clone();
        }
        built.unit.bodies[b].contract.blocks[0].terminator.state += 1;
        assert!(select(&built, target).is_err());
        built.unit.bodies[b].contract.blocks[0] = block;
        built.report.rv64_entry_checks[b].symbol_path.push(2);
        assert!(select(&built, target).is_err());
        built.report.rv64_entry_checks[b].symbol_path.pop();
    }
    built.report.unresolved_rv64_transfers.pop();
    assert!(select(&built, target).is_err());
}

#[test]
fn save_diagnostic_rejects_different_verified_layouts() {
    use crate::ocore::native_machine_emit_rv64_save::select;
    let example = save_example();
    for (from, to) in [
        ("li x11,0", "li x11,1"),
        ("li x11,1", "li x11,0"),
        ("j shared_entry", "j masked"),
        ("sd x1,0(x10)", "sd x2,0(x10)"),
        ("sd x2,104(x10)", "sd x2,112(x10)"),
        ("fsd f27,200(x10)", "fsd f26,200(x10)"),
        (".set alt,plain", ".set alt,masked"),
    ] {
        let changed = authored(&example.replace(from, to));
        assert!(
            select(&changed, Target::Riscv64UnknownNone).is_err(),
            "accepted {to}"
        );
    }
}
