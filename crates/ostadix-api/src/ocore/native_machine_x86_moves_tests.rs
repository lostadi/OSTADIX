//! Independent controls for the configured-source lift. Only the existing
//! test-only primitive model runs. Nothing in a report is dispatched.
use super::{
    expected_arithmetic, instruction_stream, mask, negate_inputs, profile, syntax, Model, CF, FLAGS,
};
use crate::ocore::{
    common::Target,
    native_machine_asm_unit::{
        self as construction, tests::Fixture, BodyFloor, ConstructInput, SourceBodySelection,
    },
    native_machine_asm_unit_artifact as package, native_machine_emit_x86_64,
    native_machine_ir::*,
    native_machine_unit as unit, native_machine_verify,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, fs};

const TARGET: Target = Target::X86_64UnknownNone;
const SAMPLE: &str = ".global step\n.global other\n.hidden other\n.type step,@function\nstep:\nother:\nmov %rdi,%rax\nmov %rdx,%rcx\nrep\nmovsq\nmovsb\nret\n";

fn digest(data: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        bytes: data.len() as u64,
        sha256: hex::encode(Sha256::digest(data)),
    }
}
fn word(name: X86Gpr) -> RegisterView {
    RegisterView {
        register: PhysicalRegister::X86Gpr { name },
        low_bit: 0,
        bits: 64,
    }
}
fn interface() -> MachineInterface {
    use X86Gpr::*;
    let mut initialized = [Rsp, Rdi, Rsi, Rdx].map(word).to_vec();
    let preserved = [Rbp, Rbx, R12, R13, R14, R15].map(word).to_vec();
    initialized.extend_from_slice(&preserved);
    initialized.push(RegisterView {
        register: PhysicalRegister::X86Pc,
        low_bit: 0,
        bits: 64,
    });
    MachineInterface {
        entry: EntryInterface {
            policy: EntryPolicy::SysvDfClearStringMoves,
            initialized,
            memory: MemoryInterface::OrderedProcessData,
        },
        exits: vec![ExitInterface {
            id: 0,
            kind: ExitKind::OrdinaryReturn,
            outputs: [Rax, Rsp, Rsi, Rdi, Rdx, Rcx].map(word).to_vec(),
            preserved,
        }],
    }
}
fn selected(
    text: &str,
    path: &str,
    entry: &str,
    config: &[u8],
    event: &[u8],
    interface: MachineInterface,
) -> Fixture {
    let raw = text.as_bytes().to_vec();
    let source = SourceWitness {
        format: SOURCE_FORMAT.into(),
        input_form: MachineInputForm::ConfiguredAssemblyText,
        unit_id: path.into(),
        files: vec![SourceFile {
            id: 0,
            logical_path: path.into(),
            identity: digest(&raw),
        }],
        decoded_assembly: digest(&raw),
        build_configuration: digest(config),
        frontend_event: digest(event),
    };
    let profile = profile();
    let held =
        syntax::inventory::select_identity_mapped_source(&raw, &raw, 0, &source, &profile, TARGET)
            .unwrap();
    let parsed = held.read(TARGET).unwrap();
    assert!(parsed.syntax_supported, "{:?}", parsed.problems);
    // Header, entry and unit-owned secondary name are selected before lifting.
    let ids = parsed
        .records
        .iter()
        .enumerate()
        .filter(|(i, _)| *i == 4 || *i >= 6)
        .map(|(_, r)| r.required.id)
        .collect::<Vec<_>>();
    let observed = construction::observe_gnu_elf_source_declarations(
        &parsed,
        &[SourceBodySelection {
            id: 0,
            symbol: entry.into(),
            record_ids: ids.clone(),
        }],
    );
    assert!(observed.issues.is_empty(), "{:?}", observed.issues);
    let body = &observed.bodies[0];
    let identity = digest(&serde_json::to_vec(&body.items).unwrap());
    let body_raw = serde_json::to_vec(&SelectedInstructionInventory {
        format: INVENTORY_FORMAT.into(),
        identity: identity.clone(),
        source: source.clone(),
        symbol: entry.into(),
        profile: profile.clone(),
        interface,
        items: body.items.clone(),
    })
    .unwrap();
    let unit_raw = serde_json::to_vec(&unit::SelectedUnitInventory {
        format: unit::GNU_ELF_INVENTORY_FORMAT.into(),
        source: source.clone(),
        profile: profile.clone(),
        required: observed.declarations.unwrap(),
        bodies: vec![unit::RequiredBody {
            id: 0,
            symbol: body.symbol.unwrap(),
            inventory: digest(&body_raw),
            machine_inventory_claim: identity,
            record_ids: ids,
        }],
    })
    .unwrap();
    Fixture {
        raw,
        syntax_raw: held.inventory_json().to_vec(),
        syntax: held.selection().clone(),
        whole: unit::UnitSelection {
            source,
            profile,
            inventory: digest(&unit_raw),
        },
        body_raw,
        unit_raw,
    }
}
fn sample(text: &str, i: MachineInterface) -> Fixture {
    selected(text, "authored.s", "step", b"authored", b"no dispatch", i)
}
fn replay(f: &Fixture) -> construction::ConstructedUnit {
    let floors = [BodyFloor {
        body: 0,
        inventory_json: &f.body_raw,
    }];
    let encoded = package::encode_configured_unit(ConstructInput {
        configured_assembly: &f.raw,
        syntax_selection: &f.syntax,
        syntax_inventory_json: &f.syntax_raw,
        unit_selection: &f.whole,
        unit_inventory_json: &f.unit_raw,
        body_floors: &floors,
        target: TARGET,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let built = package::readmit_configured_unit(
        &encoded,
        package::RequiredFloors {
            syntax_selection: &f.syntax,
            syntax_inventory_json: &f.syntax_raw,
            unit_selection: &f.whole,
            unit_inventory_json: &f.unit_raw,
            body_floors: &floors,
        },
        TARGET,
    )
    .unwrap();
    assert!(built.records.iter().all(|r| r.represented));
    assert_eq!(built.unit.bodies[0].contract.format, STRING_MOVE_FORMAT);
    assert!(native_machine_verify::verify(
        &built.unit.bodies[0].contract,
        &serde_json::from_slice(&f.body_raw).unwrap(),
        TARGET
    )
    .is_err());
    assert!(native_machine_emit_x86_64::plan_leaf(
        &built.unit,
        &f.whole,
        &f.unit_raw,
        &f.raw,
        TARGET
    )
    .is_err());
    let report = &built.report;
    assert!(
        !report.instruction_semantics_verified
            && !report.source_custody_verified
            && !report.inventory_authority_verified
            && !report.native_realization_verified
            && !report.ordinary_native_admission
            && !report.runtime_qualified
            && !report.provider_qualified
            && !report.original_unit_completeness_verified
            && !report.artifact_qualified
            && !report.isa_equivalence_qualified
    );
    built
}

#[test]
fn string_move_replays_both_spans_and_hidden_entry() {
    let built = replay(&sample(SAMPLE, interface()));
    let sites = &built.report.unresolved_x86_string_moves;
    assert_eq!(sites.len(), 2);
    assert_eq!(
        (sites[0].prefix, sites[0].record, sites[0].element_bytes),
        (Some(8), 9, 8)
    );
    assert_eq!(
        (sites[1].prefix, sites[1].record, sites[1].element_bytes),
        (None, 10, 1)
    );
    assert!(sites
        .iter()
        .all(|s| s.requires_df_clear && s.requires_memory_and_fault_delivery));
}

#[test]
#[ignore = "requires pinned musl source and matching x86-64 original event, SHA-256 and object"]
fn original_musl_x86_memcpy() {
    let bytes = |var| fs::read(env::var_os(var).unwrap()).unwrap();
    let raw = bytes("OCORE_MUSL_MEMCPY_SOURCE");
    let event = bytes("OCORE_MUSL_MEMCPY_EVENT");
    let object = bytes("OCORE_MUSL_MEMCPY_OBJECT");
    assert_eq!(
        digest(&raw).sha256,
        "790bdd75f7736c83ed7a21f8813b20454ead1ccfc49e806a88692d2a471024eb"
    );
    assert_eq!(
        digest(&event).sha256,
        env::var("OCORE_MUSL_MEMCPY_EVENT_SHA256").unwrap()
    );
    assert_eq!(
        digest(&object).sha256,
        "4524681fac9d6f73046ee991b0cb39e5d1384c2302ce97ebd61a39164df33a22"
    );
    let capture: Value = serde_json::from_slice(&event).unwrap();
    assert_eq!(capture["state"], "finished");
    assert_eq!(capture["exit_code"], 0);
    assert_eq!(capture["producer"], "clang-llvm-v1");
    assert_eq!(capture["argv"][0], "--target=x86_64-unknown-linux-musl");
    assert_eq!(capture["argv"], capture["expanded_argv"]);
    for (role, data) in [("sources", &raw), ("outputs", &object)] {
        assert_eq!(capture[role].as_array().unwrap().len(), 1);
        assert_eq!(capture[role][0]["sha256"], digest(data).sha256);
        assert_eq!(capture[role][0]["bytes"], data.len());
    }
    let f = selected(
        std::str::from_utf8(&raw).unwrap(),
        "src/string/x86_64/memcpy.s",
        "memcpy",
        &serde_json::to_vec(&capture["argv"]).unwrap(),
        &event,
        interface(),
    );
    let built = replay(&f);
    assert_eq!(built.report.checked_records, 29);
    assert_eq!(built.report.checked_symbols, 2);
    assert_eq!(built.report.checked_bodies, 1);
    assert_eq!(built.bodies[0].required_records.len(), 24);
    assert_eq!(built.report.unresolved_x86_string_moves.len(), 3);
    assert_eq!(built.unit.bodies[0].contract.blocks.len(), 6);
    check_original(&built);
    println!(
        "{}",
        json!({"report":built.report,"inputs":built.inputs,"object":digest(&object),
        "body":digest(&serde_json::to_vec(&built.unit.bodies[0].contract).unwrap()),
        "modeled_cases":2600,"native_execution":false})
    );
}

#[test]
fn dec_preserves_carry_and_zero_extends_edx() {
    let carry = 1 << CF;
    for (op, n) in [("dec %edx", 32), ("dec %rdx", 64)] {
        let (_, code) = instruction_stream(op).unwrap();
        for x in negate_inputs(n, 0) {
            let (result, flags) = expected_arithmetic(u128::from(x) & mask(n), 1, n, true);
            for seed in [None, Some(0), Some(carry)] {
                let mut state = Model::initialized();
                state.gpr(X86Gpr::Rdx, x.into());
                state.flags_valid = if seed.is_some() { carry } else { 0 };
                state
                    .registers
                    .insert(PhysicalRegister::X86Flags, seed.unwrap_or(0));
                state.execute(&code).unwrap();
                assert_eq!(state.register(word(X86Gpr::Rdx)).unwrap(), result);
                assert_eq!(state.flags(), flags & !carry | seed.unwrap_or(0));
                assert_eq!(
                    state.flags_valid,
                    if seed.is_some() {
                        FLAGS
                    } else {
                        FLAGS & !carry
                    }
                );
            }
        }
    }
    for text in [
        "dec %rsp",
        "dec %dl",
        "dec %dx",
        "dec (%rax)",
        "decq %edx",
        "dec %xmm0",
        "dec $1",
    ] {
        assert!(instruction_stream(text).is_err(), "{text}");
    }
}

#[test]
fn rep_movsq_orders_qwords_and_restarts_at_every_prefix() {
    use X86Gpr::*;
    let built = replay(&sample(SAMPLE, interface()));
    let code = built.unit.bodies[0].contract.blocks[0]
        .instructions
        .iter()
        .filter(|i| matches!(i.source_item, 8 | 9))
        .cloned()
        .collect::<Vec<_>>();
    // Deliberate overlap in the adverse direction. copy_within on each
    // qword differs both from a byte loop and a whole-range snapshot.
    for dst in [0x101, 0x10a, 0x200] {
        let mut expected: Vec<u8> = (0..0x124u16).map(|i| i as u8).collect();
        for k in 0..=4u64 {
            for boundary in [0x100, dst] {
                let mut model = Model::initialized();
                model.registers.insert(PhysicalRegister::X86Flags, FLAGS);
                model.gpr(Rsi, 0x100);
                model.gpr(Rdi, dst.into());
                model.gpr(Rcx, 4);
                model
                    .memory
                    .extend((0..0x124u64).map(|i| (0x100 + i, i as u8)));
                model.repeat_stop = Some(boundary + 8 * k);
                let result = model.execute(&code);
                if k < 4 {
                    assert_eq!(result.unwrap_err(), "restart");
                } else {
                    result.unwrap();
                }
                assert_eq!(model.flags(), FLAGS);
                assert_eq!(model.flags_valid, FLAGS);
                for (reg, v) in [(Rsi, 0x100 + 8 * k), (Rdi, dst + 8 * k), (Rcx, 4 - k)] {
                    assert_eq!(model.register(word(reg)).unwrap(), v.into());
                }
                assert_eq!(model.memory.values().copied().collect::<Vec<_>>(), expected);
                model.repeat_stop = None;
                model.execute(&code).unwrap();
                assert_eq!(model.register(word(Rcx)).unwrap(), 0);
                assert_eq!(model.register(word(Rsi)).unwrap(), 0x120);
                assert_eq!(model.register(word(Rdi)).unwrap(), u128::from(dst + 32));
                let mut full = expected.clone();
                for j in k as usize..4 {
                    full.copy_within(j * 8..j * 8 + 8, dst as usize - 0x100 + j * 8);
                }
                assert_eq!(model.memory.values().copied().collect::<Vec<_>>(), full);
            }
            if k < 4 {
                expected.copy_within(
                    k as usize * 8..k as usize * 8 + 8,
                    dst as usize - 0x100 + k as usize * 8,
                );
            }
        }
    }
    let mut empty = Model::initialized();
    empty.gpr(Rdi, u64::MAX.into());
    empty.gpr(Rsi, u64::MAX.into());
    empty.gpr(Rcx, 0);
    empty.execute(&code).unwrap();
    assert!(empty.memory.is_empty());
    assert_eq!(empty.register(word(Rdi)).unwrap(), u128::from(u64::MAX));
}

#[test]
fn string_move_refuses_inconsistent_interface_and_instruction_ownership() {
    use X86Gpr::*;
    for reg in [Rsi, Rdi, Rdx] {
        let mut i = interface();
        i.entry.initialized.retain(|v| *v != word(reg));
        assert!(sample(SAMPLE, i).construct().is_err());
    }
    for policy in [
        EntryPolicy::NoImplicitFrameOrScratch,
        EntryPolicy::SysvDfClearPrivateFrame,
    ] {
        let mut i = interface();
        i.entry.policy = policy;
        assert!(sample(SAMPLE, i).construct().is_err());
    }
    let mut i = interface();
    i.entry.memory = MemoryInterface::None;
    assert!(sample(SAMPLE, i).construct().is_err());
    for altered in [
        SAMPLE.replace(".hidden other", ".protected other"),
        SAMPLE.replace("movsb", "push %rdx\npop %rdx\nmovsb"),
        SAMPLE.replace("movsb", "mov (%rdi),%rdx\nmovsb"),
    ] {
        assert!(
            sample(&altered, interface()).construct().is_err(),
            "{altered}"
        );
    }
    let f = sample(SAMPLE, interface());
    for bad in [
        "rep",
        "movsq",
        "rep\nmovsb",
        "rep\n1:\nmovsq",
        "rep\n.text\nmovsq",
        "rep\nrep\nmovsq",
        "rep movsq",
        "rep\nmovsq %rax",
        "addr32 rep\nmovsq",
        "rep\nmovsq.d8",
    ] {
        let source = SAMPLE.replace("rep\nmovsq", bad);
        let raw = source.as_bytes();
        let mut witness = f.syntax.source.clone();
        witness.decoded_assembly = digest(raw);
        witness.files[0].identity = digest(raw);
        let p = syntax::inventory::select_identity_mapped_source(
            raw,
            raw,
            0,
            &witness,
            &profile(),
            TARGET,
        )
        .unwrap()
        .read(TARGET)
        .unwrap();
        assert!(!p.syntax_supported, "{source}");
    }
    let good = f.construct().unwrap().unit;
    let reject = |mutant: &unit::MachineUnit| {
        assert!(unit::verify_unit(mutant, &f.whole, &f.unit_raw, &f.raw, TARGET).is_err())
    };
    for n in 0..6 {
        let mut bad = good.clone();
        let contract = &mut bad.bodies[0].contract;
        let code = &mut contract.blocks[0].instructions;
        let op = code
            .iter_mut()
            .find_map(|i| match &mut i.operation {
                MachineOperation::X86RepeatMoveQword {
                    prefix,
                    source,
                    destination,
                    count,
                } => Some((prefix, source, destination, count)),
                _ => None,
            })
            .unwrap();
        match n {
            0 => *op.0 = 9,
            1 => std::mem::swap(op.1, op.2),
            2 => *op.3 = *op.1,
            3 => code.retain(|i| i.source_item != 8),
            4 => contract.format = STACK_CONTROL_FORMAT.into(),
            _ => bad.declarations.symbols[1].visibility = unit::SymbolVisibility::Default,
        }
        reject(&bad);
    }
}

// Drive the lifted CFG, including both backward edges, through the existing
// test-only machine-primitive oracle. Compare with a snapshot of the source
// bytes taken before any stores. The hidden entry is the forward path used
// by musl memmove when the destination is below the source.
fn check_copy(contract: &MachineBodyContract, dst: u64, src: u64, len: u64) {
    use X86Gpr::*;
    let mut m = Model::initialized();
    m.gpr(Rdi, dst.into());
    m.gpr(Rsi, src.into());
    m.gpr(Rdx, len.into());
    m.gpr(Rsp, 0x2008);
    m.flags_valid = 0;
    const RETURN: u64 = 0x1020_3040_5060_7080;
    for (i, b) in RETURN.to_le_bytes().into_iter().enumerate() {
        m.memory.insert(0x2008 + i as u64, b);
    }
    for i in 0..len {
        m.memory.insert(src + i, (i.wrapping_mul(113) + 23) as u8);
    }
    let mut expected = m.memory.clone();
    for i in 0..len {
        expected.insert(dst + i, m.memory[&(src + i)]);
    }
    let mut next = contract.entry;
    // Each scalar loop can execute at most seven times. REP is one site.
    for _ in 0..18 {
        let block = &contract.blocks[next];
        m.values.clear();
        m.execute(&block.instructions).unwrap();
        match &block.terminator.control {
            MachineControl::Branch {
                condition,
                on_true,
                on_false,
            } => {
                let (1, bit) = m.value(*condition).unwrap() else {
                    panic!("bad flag")
                };
                next = if bit == 1 {
                    on_true.target
                } else {
                    on_false.target
                };
            }
            MachineControl::ReturnTo { target, .. } => {
                assert_eq!(m.value(*target).unwrap(), (64, RETURN.into()));
                assert_eq!(m.memory, expected);
                for (reg, val) in [
                    (Rax, dst),
                    (Rsi, src + len),
                    (Rdi, dst + len),
                    (Rcx, 0),
                    (Rdx, 0),
                    (Rsp, 0x2010),
                ] {
                    assert_eq!(m.register(word(reg)).unwrap(), u128::from(val));
                }
                return;
            }
            other => panic!("unexpected terminal: {other:?}"),
        }
    }
    panic!("scalar alignment/tail loop exceeded its bound");
}

fn check_original(built: &construction::ConstructedUnit) {
    let body = &built.unit.bodies[0].contract;
    assert_eq!(
        built
            .parsed
            .label_uses
            .iter()
            .map(|u| (u.record, u.definition.unwrap()))
            .collect::<Vec<_>>(),
        [(8, 16), (10, 16), (15, 11), (22, 27), (26, 23)]
    );
    assert_eq!(
        built
            .report
            .unresolved_x86_string_moves
            .iter()
            .map(|s| (s.prefix, s.record))
            .collect::<Vec<_>>(),
        [(None, 12), (Some(19), 20), (None, 24)]
    );
    let mut count = 0;
    for (block, (yes, no)) in body
        .blocks
        .iter()
        .zip([(3, 1), (3, 2), (2, 3), (5, 4), (4, 5)])
    {
        let MachineControl::Branch {
            on_true, on_false, ..
        } = &block.terminator.control
        else {
            panic!()
        };
        assert_eq!((on_true.target, on_false.target), (yes, no));
    }
    for len in (0..=17).chain([23, 31, 32, 33, 63, 64, 65]) {
        for d in 0..8 {
            for s in 0..8 {
                check_copy(body, 0x800 + d, 0x100 + s, len);
                count += 1;
            }
            for gap in [1, 2, 7, 8, 9] {
                check_copy(body, 0x100 + d, 0x100 + d + gap, len);
                count += 1;
            }
        }
    }
    assert_eq!(count, 2600);
}

#[test]
fn gnu_sign_extension_aliases_remain_non_string_instructions() {
    for op in ["movsb %dil,%eax", "movsw %di,%eax", "movsl %edi,%rax"] {
        let f = construction::tests::fixture_for(&[op, "ret"], TARGET);
        let built = f.construct().unwrap();
        assert_eq!(built.unit.bodies[0].contract.format, STACK_CONTROL_FORMAT);
        assert!(built.report.unresolved_x86_string_moves.is_empty());
    }
}

#[test]
fn numeric_loops_use_source_order_and_cannot_change_after_lifting() {
    let text = SAMPLE.replace(
        "movsb",
        "2: movsb\ndec %rdx\njnz 2b\njz 1f\n1: dec %edx\njnz 1b",
    );
    let mut f = sample(&text, interface());
    // Reverse the IDs without changing their separately selected source order.
    let mut syntax: syntax::SyntaxInventory = serde_json::from_slice(&f.syntax_raw).unwrap();
    let mut body: SelectedInstructionInventory = serde_json::from_slice(&f.body_raw).unwrap();
    let mut unit: unit::SelectedUnitInventory = serde_json::from_slice(&f.unit_raw).unwrap();
    for id in syntax
        .records
        .iter_mut()
        .map(|r| &mut r.id)
        .chain(body.items.iter_mut().map(|i| &mut i.id))
        .chain(unit.required.records.iter_mut().map(|r| &mut r.id))
        .chain(unit.bodies[0].record_ids.iter_mut())
    {
        *id = 0xff - *id;
    }
    body.identity = digest(&serde_json::to_vec(&body.items).unwrap());
    f.body_raw = serde_json::to_vec(&body).unwrap();
    unit.bodies[0].machine_inventory_claim = body.identity;
    unit.bodies[0].inventory = digest(&f.body_raw);
    f.unit_raw = serde_json::to_vec(&unit).unwrap();
    f.whole.inventory = digest(&f.unit_raw);
    f.syntax_raw = serde_json::to_vec(&syntax).unwrap();
    f.syntax.inventory = digest(&f.syntax_raw);
    let mut built = replay(&f);
    assert_eq!(
        built.report.unresolved_x86_string_moves[0].prefix,
        Some(0xff - 8)
    );
    let MachineControl::Branch { on_true, .. } =
        &mut built.unit.bodies[0].contract.blocks[1].terminator.control
    else {
        panic!()
    };
    assert_eq!(on_true.target, 1);
    on_true.target = 2;
    assert!(unit::verify_unit(&built.unit, &f.whole, &f.unit_raw, &f.raw, TARGET).is_err());
}
