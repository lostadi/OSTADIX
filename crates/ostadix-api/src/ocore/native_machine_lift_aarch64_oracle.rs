//! One authored program assembled by GNU as and observed under QEMU user.
//! Only the isolated arithmetic instructions are lifted. No execution of a
//! machine body or a binary from the report, and no original unit admission.
use super::{profile, shifted_writes, R};
use crate::ocore::{
    common::Target,
    native_machine_asm_reader as syntax,
    native_machine_ir::{
        ArtifactIdentity, BinaryKind, MachineInputForm, MachineInstruction, MachineOperation,
        SourceFile, SourceWitness, SOURCE_FORMAT,
    },
    native_machine_lift::{BlockLifter, LiftFlow, LiftIds},
    native_machine_lift_dispatch::lift_instruction,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

const CASES: usize = 1_728;
const VECTORS: usize = 20;
// Versioned workload digests include every opcode, register alias, shift amount,
// input vector and register snapshot in its original order.
const SOURCE: &str = "90ac0d7c8858ab3a2c7cab473c20b9e668ae96d212d16f325d7b2eb546a13846";
const OUTPUT: &str = "97be866db1dc7db741f8185c343a5895b23643e39a85ea86eb64fa9796e641b7";
const INVALID: [&str; 6] = [
    "add x0,x5,x1,lsl 64",
    "sub w0,w5,w1,asr 32",
    "adds x0,x5,x1,lsr -1",
    "subs x0,x5,x1,ror 5",
    "sub x0,x5,w1,lsl 5",
    "adds x0,x5,x1,lsl 1,lsr 2",
];

pub(super) fn identity(raw: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        bytes: raw.len() as u64,
        sha256: hex::encode(Sha256::digest(raw)),
    }
}

fn observations(path: &Path, sha: &str) -> (String, Vec<u8>) {
    let raw = fs::read(path).unwrap();
    assert_eq!(identity(&raw).sha256, sha);
    let report: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(report["schema"], "aarch64-shift-probe/v1");
    assert_eq!(report["status"], "OBSERVED");
    assert_eq!(report["failures"], json!([]));
    assert_eq!(report["host"]["system"], "Linux");
    for key in ["kernel", "machine", "cpu", "python"] {
        assert!(!report["host"][key].as_str().unwrap().is_empty());
    }
    assert_eq!(report["target"], "aarch64-linux-gnu");
    assert_eq!(report["execution"], "qemu-user");
    assert_eq!(report["cpu"], "cortex-a53");
    assert_eq!(report["authored_inputs"], true);
    for key in [
        "native_execution_qualified",
        "runtime_accepted",
        "generated_code_tested",
    ] {
        assert_eq!(report[key], false);
    }
    assert_eq!(report["encodings"], CASES);
    assert_eq!(report["vectors"], VECTORS);
    assert_eq!(report["comparisons"], CASES * VECTORS);
    assert_eq!(report["rejected"], json!(INVALID));
    assert_eq!(report["binary_negatives"], 1);
    assert_eq!(report["output_negatives"], 2);
    assert_eq!(
        report["observed_differences"],
        json!({
            "asr_as_lsr":3142,"unchanged_nzcv":16578,"word_as_xlen":9135
        })
    );
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/ocore-runtime/c-compiler/aarch64_shift_oracle.py");
    assert_eq!(
        report["script"],
        json!(identity(&fs::read(script).unwrap()))
    );

    // Resolve only fixed sibling names. Never trust paths or run commands in a report.
    let held = |name: &str| {
        let bytes = fs::read(path.with_file_name(name)).unwrap();
        assert_eq!(report["files"][name], json!(identity(&bytes)), "{name}");
        bytes
    };
    let log = report["commands"].as_array().unwrap();
    assert_eq!(log.len(), 6 + INVALID.len());
    let command = |index: usize, tool: &str, label: &str, args: Value, code: u8| {
        let stdout = held(&format!("{label}.stdout"));
        let stderr = held(&format!("{label}.stderr"));
        let files = &report["files"];
        let (inputs, products) = match label {
            "assemble" => (
                json!({"trial.s":files["trial.s"]}),
                json!({"trial.o":files["trial.o"]}),
            ),
            "link" => (
                json!({"trial.o":files["trial.o"]}),
                json!({"trial":files["trial"]}),
            ),
            "run" => (json!({"trial":files["trial"]}), json!({})),
            _ if code == 1 => {
                let name = format!("{label}.s");
                (json!({(name.clone()):files[&name]}), json!({}))
            }
            _ => (json!({}), json!({})),
        };
        assert_eq!(
            log[index],
            json!({"tool":tool,"label":label,"argv":args,"status":code,
                       "tool_sha256":report["tools"][tool]["sha256"],
                       "inputs":inputs, "products":products,
                       "stdout":identity(&stdout),"stderr":identity(&stderr)})
        );
        if code == 0 {
            assert!(stderr.is_empty());
        } else {
            assert!(String::from_utf8_lossy(&stderr).contains("Error:"));
        }
        stdout
    };
    for (i, (tool, prefix)) in [
        ("as", "GNU assembler "),
        ("ld", "GNU ld "),
        ("qemu", "qemu-aarch64 version "),
    ]
    .into_iter()
    .enumerate()
    {
        let version = command(i, tool, tool, json!(["--version"]), 0);
        let first = std::str::from_utf8(&version)
            .unwrap()
            .lines()
            .next()
            .unwrap();
        let pin = &report["tools"][tool];
        assert!(first.starts_with(prefix));
        assert_eq!(pin["version"], first);
        assert!(pin["bytes"].as_u64().unwrap() > 0);
        assert_eq!(
            hex::decode(pin["sha256"].as_str().unwrap()).unwrap().len(),
            32
        );
    }
    command(
        3,
        "as",
        "assemble",
        json!(["-EL", "-mabi=lp64", "-o", "trial.o", "trial.s"]),
        0,
    );
    command(
        4,
        "ld",
        "link",
        json!([
            "-static",
            "-nostdlib",
            "--build-id=none",
            "-e",
            "_start",
            "-z",
            "noexecstack",
            "-o",
            "trial",
            "trial.o"
        ]),
        0,
    );
    for name in ["trial.o", "trial"] {
        assert!(!held(name).is_empty());
    }
    let observed = command(
        5,
        "qemu",
        "run",
        json!(["-cpu", "cortex-a53", "./trial"]),
        0,
    );
    for (i, line) in INVALID.iter().enumerate() {
        let name = format!("reject-{i}.s");
        assert_eq!(held(&name), format!(".text\n{line}\n").as_bytes());
        command(
            6 + i,
            "as",
            &format!("reject-{i}"),
            json!(["-o", "bad.o", name]),
            1,
        );
    }
    let source = held("trial.s");
    assert_eq!(identity(&source).sha256, SOURCE);
    assert_eq!(observed.len(), CASES * VECTORS * 32);
    assert_eq!(identity(&observed).sha256, OUTPUT);
    assert!(held("expected.bin") == observed);
    (String::from_utf8(source).unwrap(), observed)
}

fn parse(source: &[u8]) -> syntax::ParsedAssembly {
    parse_fixture(source, "authored-aarch64-shift")
}

pub(super) fn parse_fixture(source: &[u8], id: &str) -> syntax::ParsedAssembly {
    let witness = SourceWitness {
        format: SOURCE_FORMAT.into(),
        input_form: MachineInputForm::ConfiguredAssemblyText,
        unit_id: id.into(),
        files: vec![SourceFile {
            id: 1,
            logical_path: "fixture.s".into(),
            identity: identity(source),
        }],
        decoded_assembly: identity(source),
        build_configuration: identity(b"authored arithmetic fixture"),
        frontend_event: identity(b"synthetic test selection"),
    };
    let target = Target::Aarch64UnknownNone;
    let selected = syntax::inventory::select_identity_mapped_source(
        source,
        source,
        1,
        &witness,
        &profile(),
        target,
    )
    .unwrap();
    let parsed = selected.read(target).unwrap();
    assert!(!parsed.instruction_semantics_lifted && !parsed.machine_body_admitted);
    assert!(!parsed.provider_qualified && !parsed.runtime_qualified && !parsed.native_qualified);
    assert!(
        !parsed.original_source_authenticated && !parsed.selected_floor_authority_authenticated
    );
    parsed
}

pub(super) fn lift(parsed: &syntax::ParsedAssembly, index: usize) -> R<Vec<MachineInstruction>> {
    let item = parsed.records[index].required.id;
    let mut ids = LiftIds::new(1, 1);
    let mut ops = vec![];
    let mut b = BlockLifter::new(&parsed.profile, item, 0, &mut ids, &mut ops);
    assert!(matches!(
        lift_instruction(parsed, index, &mut b)?,
        LiftFlow::Continue
    ));
    drop(b);
    let mut state = 0;
    for op in &ops {
        assert_eq!((op.source_item, op.state_in), (item, state));
        state = op.state_out;
    }
    Ok(ops)
}

#[test]
fn malformed_shift_arithmetic_does_not_lift() {
    for text in INVALID {
        let parsed = parse(format!("{text}\n").as_bytes());
        assert_eq!(parsed.records.len(), 1);
        if parsed.syntax_supported {
            assert!(lift(&parsed, 0).is_err(), "{text}");
        }
    }
}

// GPR and NZCV order is the one used by the authored loads and stores around
// each arithmetic instruction. Alias inputs are always read before writeback.
fn execute(ops: &[MachineInstruction], bits: u16, [x5, x1, x0, nzcv]: [u64; 4]) -> [u64; 4] {
    let mut out = [x0, x1, x5, nzcv];
    let slot = |r| match r {
        0 => 0,
        1 => 1,
        5 => 2,
        _ => panic!("unexpected register {r}"),
    };
    let (write, flags) = shifted_writes(ops, bits, |r| u128::from(out[slot(r)]));
    if let Some((r, value)) = write {
        out[slot(r)] = value as u64;
    }
    if let Some(value) = flags {
        out[3] = (value as u64) << 28;
    }
    out
}

#[test]
#[ignore = "requires OCORE_AARCH64_SHIFT_REPORT and its SHA256 from aarch64_shift_oracle.py"]
fn replay_pinned_aarch64_shift_observations() {
    let path = PathBuf::from(env::var_os("OCORE_AARCH64_SHIFT_REPORT").unwrap());
    let (source, observed) = observations(
        &path,
        &env::var("OCORE_AARCH64_SHIFT_REPORT_SHA256").unwrap(),
    );
    let parsed = parse(source.as_bytes());
    let vectors: Vec<[u64; 4]> = source
        .lines()
        .filter_map(|line| line.strip_prefix(".quad "))
        .map(|v| {
            v.split(", ")
                .map(|n| u64::from_str_radix(n.strip_prefix("0x").unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap()
        })
        .collect();
    assert_eq!(vectors.len(), VECTORS);
    // The pinned assembly marks the cases with a leading tab. Enumerate their
    // byte ranges before inspecting syntax or lift status. Nothing is skipped.
    let mut records = parsed.records.iter().enumerate().peekable();
    let (mut offset, mut count, mut detected) = (0, 0, 0);
    for line in source.split_inclusive('\n') {
        let start = offset + 1;
        offset += line.len();
        if !line.starts_with('\t') {
            continue;
        }
        while records.peek().unwrap().1.required.span.start < start as u64 {
            records.next();
        }
        let (index, record) = records.next().unwrap();
        let span = record.required.span;
        assert_eq!(
            (span.start as usize, span.end as usize),
            (start, offset - 1)
        );
        let bits = if line.contains("\tw") { 32 } else { 64 };
        let ops = lift(&parsed, index).unwrap();
        let mut mutant = ops.clone();
        for op in &mut mutant {
            if let MachineOperation::Binary {
                kind: BinaryKind::RotateRightModuloWidth,
                lhs,
                rhs,
            } = &mut op.operation
            {
                if op.result.unwrap().bits >= 32 {
                    std::mem::swap(lhs, rhs);
                }
            }
        }
        for (j, &vector) in vectors.iter().enumerate() {
            let pos = (j * CASES + count) * 32;
            let qemu = std::array::from_fn(|k| {
                u64::from_le_bytes(observed[pos + k * 8..pos + k * 8 + 8].try_into().unwrap())
            });
            assert_eq!(
                execute(&ops, bits, vector),
                qemu,
                "case {count} vector {j}: {line}"
            );
            if mutant != ops && execute(&mutant, bits, vector) != qemu {
                detected += 1;
            }
        }
        count += 1;
    }
    assert_eq!(count, CASES);
    assert!(detected > 0, "reversed rotate operands went undetected");
}
