//! Consume trusted local observations of a GNU instruction slice in a fixture.
//! The replay interprets the lifted scalar effects, never commands or ELFs.
use super::{
    flag_read, flag_write, scalar_writes,
    shift_oracle::{identity, lift, parse_fixture},
};
use crate::ocore::native_machine_asm_reader as syntax;
use serde_json::{json, Value};
use std::{env, fs, path::Path};

const TRIPLET: &str = " cmp x1, #0\n mov x0, #1\n csel x0, x1, x0, ne\n";
const FORMS: usize = 45;
const ROW: usize = 1600;
const VECTORS: usize = 256;

fn parse(raw: &[u8]) -> syntax::ParsedAssembly {
    let parsed = parse_fixture(raw, "aarch64-csel-diagnostic");
    assert!(parsed.syntax_supported);
    parsed
}

#[test]
fn dispatcher_binds_csel_and_csinc_to_the_original_predicates() {
    use syntax::{Aarch64Opcode::*, Condition::*, Opcode::Aarch64, Syntax::Instruction};
    let mut parsed = parse(TRIPLET.as_bytes());
    assert_eq!(parsed.records.len(), 3);
    let insn = parsed.records[2].syntax.clone();
    let Instruction {
        opcode: Aarch64(ConditionalSelect(NotEqual)),
        operands,
    } = &insn
    else {
        panic!("expected CSEL NE")
    };
    for stale in [
        ConditionalSelect(Equal),
        ConditionalSelectIncrement(NotEqual),
    ] {
        parsed.records[2].syntax = Instruction {
            opcode: Aarch64(stale),
            operands: operands.clone(),
        };
        assert!(lift(&parsed, 2).unwrap_err().reason.contains("differs"));
    }
    parsed.records[2].syntax = insn.clone();
    if let Instruction { operands, .. } = &mut parsed.records[2].syntax {
        operands.swap(1, 2);
    }
    assert!(lift(&parsed, 2).unwrap_err().reason.contains("differs"));
    parsed.records[2].syntax = insn.clone();
    parsed.original = TRIPLET.replace("ne", "eq").into_bytes();
    assert!(lift(&parsed, 2).unwrap_err().reason.contains("differs"));

    let mut csinc = parse(b"csinc x0, x1, x0, ne\n");
    let ops = lift(&csinc, 0).unwrap();
    for (flags, expected) in [(0, 93), (4, 12)] {
        assert_eq!(
            scalar_writes(&ops, 64, |n| if n == 0 { 11 } else { 93 }, Some(flags)),
            (Some((0, expected)), None)
        );
    }
    csinc.records[0].syntax = insn;
    assert!(lift(&csinc, 0).unwrap_err().reason.contains("differs"));
}

fn held(pin: &Value) -> Vec<u8> {
    let data = fs::read(pin["path"].as_str().unwrap()).unwrap();
    let id = identity(&data);
    assert_eq!(pin["bytes"], id.bytes);
    assert_eq!(pin["sha256"], id.sha256);
    data
}

fn observations(path: &Path, sha: &str) -> (Vec<String>, Vec<u8>, Vec<u8>, Value) {
    // Only read the designated trusted local run. No assembly, execution or
    // authority over the original machine body follows from this test.
    let bytes = fs::read(path).unwrap();
    assert_eq!(identity(&bytes).sha256, sha);
    let r: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(r["schema"], "aarch64-csel-probe/v1");
    assert_eq!(r["status"], "OBSERVED");
    assert_eq!(r["failures"], json!([]));
    for gate in [
        "native_execution_qualified",
        "runtime_accepted",
        "machine_body_admitted",
        "generated_code_tested",
        "provider_qualified",
        "all_isa_identity_qualified",
    ] {
        assert_eq!(r[gate], false);
    }
    assert_eq!(r["host"]["system"], "Linux");
    assert_eq!(r["host"]["machine"], "x86_64");
    assert_eq!(r["execution"], "qemu-user");
    assert_eq!(r["cpu"], "cortex-a53");
    assert_eq!(r["target"], "aarch64-linux-gnu");
    assert_eq!(r["vectors"], VECTORS);
    assert_eq!(r["row_bytes"], ROW);
    assert_eq!(r["comparisons"], FORMS * VECTORS);

    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/ocore-runtime/c-compiler/aarch64_csel_oracle.py");
    assert_eq!(held(&r["helpers"][0]), fs::read(script).unwrap());
    let capture: Value = serde_json::from_slice(&held(&r["capture"])).unwrap();
    assert_eq!(capture["schema"], "ostadix.glibc-jump-asm-capture/v1");
    assert_eq!(capture["status"], "BLOCKED");
    for gate in [
        "assembly_imported",
        "ocore_verified",
        "selected_units_readmitted",
        "lowering_complete",
        "artifact_complete",
        "provider_qualified",
        "dependency_closure_complete",
        "link_performed",
        "jump_compatibility_qualified",
        "live_handler_proved",
        "native_execution_qualified",
        "all_isa_identity_qualified",
        "runtime_complete",
        "runtime_accepted",
    ] {
        assert_eq!(capture[gate], false);
    }
    let helpers = capture["helpers"].as_array().unwrap();
    assert!(!helpers.is_empty());
    assert_eq!(&r["helpers"].as_array().unwrap()[1..], helpers);
    for pin in helpers {
        held(pin);
    }
    assert_eq!(capture["failures"], json!([]));
    let a64 = &capture["lanes"]["aarch64-aapcs64"];
    assert_eq!(a64["status"], "ASSEMBLY_CAPTURED");
    let unit = &a64["units"]["__longjmp"];
    assert_eq!(unit["source"], "sysdeps/aarch64/__longjmp.S");
    assert_eq!(r["reference"]["source"], unit["preprocessed"]);
    assert_eq!(r["reference"]["object"], unit["object"]);
    assert_eq!(r["reference"]["offset"], 100);
    assert_eq!(r["reference"]["encoding"], "3f0000f1200080d22010809a");
    let source = String::from_utf8(held(&unit["preprocessed"])).unwrap();
    assert_eq!(source.matches(TRIPLET).count(), 1);
    let original = held(&unit["object"]);
    assert_eq!(
        identity(&original).sha256,
        "1e2555fdd7e336ffd4f0c9ab08e341440a6d6d498025ecf232e9557aa177e24e"
    );
    let tools = &r["tools"];
    let config: Value = serde_json::from_slice(&held(&capture["toolchain"])).unwrap();
    assert_eq!(tools["assembler"], a64["gcc_tools"]["assembler"]);
    assert_eq!(tools["qemu"], config["tools"]["qemu_aarch64"]);
    let sdk = Path::new(tools["assembler"]["path"].as_str().unwrap())
        .parent()
        .unwrap();
    assert_eq!(
        tools["linker"]["path"],
        json!(sdk.join("aarch64-linux-gnu-ld.bfd"))
    );
    let dir = path.parent().unwrap();
    let file = |name: &str, pin: &Value| {
        assert_eq!(pin["path"], json!(dir.join(name)));
        held(pin)
    };
    let commands = r["commands"].as_array().unwrap();
    assert_eq!(commands.len(), 6);
    let command = |idx: usize, tool: &str, name: &str, args: &[&str]| {
        let c = &commands[idx];
        let mut argv = vec![tools[tool]["path"].as_str().unwrap()];
        argv.extend_from_slice(args);
        let mut environment = json!({"LC_ALL":"C","TZ":"UTC"});
        if tool != "qemu" {
            environment["LD_LIBRARY_PATH"] =
                json!(sdk.parent().unwrap().join("lib/x86_64-linux-gnu"));
        }
        assert_eq!(
            *c,
            json!({"name":name,"argv":argv,"environment":environment,
            "cwd":dir,"status":0,"umask":"002","stdout":c["stdout"],"stderr":c["stderr"]})
        );
        assert!(file(&format!("{name}.stderr"), &c["stderr"]).is_empty());
        file(&format!("{name}.stdout"), &c["stdout"])
    };
    for (i, (tool, prefix)) in [
        ("assembler", "GNU assembler "),
        ("linker", "GNU ld "),
        ("qemu", "qemu-aarch64 "),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(!held(&tools[tool]).is_empty());
        let version = String::from_utf8(command(i, tool, tool, &["--version"])).unwrap();
        assert!(version.starts_with(prefix));
        assert_eq!(r["versions"][tool], version.lines().next().unwrap());
    }
    assert!(command(
        3,
        "assembler",
        "assemble",
        &[
            "-EL",
            "-mabi=lp64",
            "--noexecstack",
            "observe.s",
            "-o",
            "observe.o"
        ]
    )
    .is_empty());
    assert!(command(
        4,
        "linker",
        "link",
        &[
            "-static",
            "--no-undefined",
            "--build-id=none",
            "-z",
            "noexecstack",
            "-e",
            "_start",
            "-Ttext=0x400000",
            "-Tdata=0x500000",
            "observe.o",
            "-o",
            "guest"
        ]
    )
    .is_empty());
    let raw = command(5, "qemu", "guest", &["-cpu", "cortex-a53", "./guest"]);
    let input = file("inputs.bin", &r["inputs"]);
    let fixture = file("observe.s", &r["source"]);
    let assembly = std::str::from_utf8(&fixture).unwrap();
    assert_eq!(
        identity(&fixture).sha256,
        "0864c3a2d98a3ea6e83c78465a552fa2c65ba6e074ba178ab608fe104e08ec8a"
    );
    assert_eq!(
        identity(&input).sha256,
        "923c56a9a636bd79980442093f3b7b87b3fecd2ea334228664b6f48d75d66dff"
    );
    assert_eq!(
        identity(&raw).sha256,
        "77e038de2cbd27df4344ba25037125d529b4a2862d109ff43093c7ab74dd5d7e"
    );
    assert_eq!(input.len(), FORMS * ROW * VECTORS);
    assert_eq!(raw.len(), input.len());
    let forms: Vec<String> = (0..FORMS)
        .map(|i| {
            let (_, body) = assembly.split_once(&format!("\nsubject_{i}:\n")).unwrap();
            body.split_once("stp x0,x1,[sp,#272]").unwrap().0.to_owned()
        })
        .collect();
    assert_eq!(forms[0], TRIPLET);
    assert_eq!(json!(forms), r["forms"]);
    let expected: Vec<_> = (0..FORMS).map(|i| 228 + 468 * i + 8 * i.min(5)).collect();
    assert_eq!(r["offsets"], json!(expected));
    fixture_elf(&file("observe.o", &r["object"]), &input, false);
    fixture_elf(&file("guest", &r["image"]), &input, true);
    (forms, input, raw, r["changed_x0"].clone())
}

// These are workload identities for the two PROGBITS payloads. The GNU
// producer may use different offsets, symbol tables and nonloaded sections.
fn fixture_elf(file: &[u8], input: &[u8], linked: bool) {
    let half = |at: usize| u16::from_le_bytes(file[at..at + 2].try_into().unwrap());
    assert_eq!(&file[..7], b"\x7fELF\x02\x01\x01");
    assert_eq!((half(16), half(18)), (if linked { 2 } else { 1 }, 183));
    assert_eq!(word(file, 24), if linked { 0x400000 } else { 0 });
    let at = usize::try_from(word(file, 40)).unwrap();
    assert_eq!(half(58), 64);
    let table = &file[at..at + 64 * usize::from(half(60))];
    let payload = |flags: u64, base: u64| {
        let mut matches = table
            .chunks_exact(64)
            .filter(|s| s[4..8] == 1u32.to_le_bytes() && word(s, 8) == flags);
        let s = matches.next().unwrap();
        assert!(matches.next().is_none());
        assert_eq!(word(s, 16), if linked { base } else { 0 });
        let start = usize::try_from(word(s, 24)).unwrap();
        &file[start..][..usize::try_from(word(s, 32)).unwrap()]
    };
    assert!(payload(3, 0x500000) == input);
    let code = if linked {
        "bcc774f7a01bf7720938e26db94130b7c98511efc99833a37d647616ea25fd04"
    } else {
        "fa7a06ce05c1aa5267f6f3afe500f13c5438c71679ac9aee795320455065a6ca"
    };
    assert_eq!(identity(payload(6, 0x400000)).sha256, code);
}

fn word(row: &[u8], start: usize) -> u64 {
    u64::from_le_bytes(row[start..start + 8].try_into().unwrap())
}

#[test]
#[ignore = "requires OCORE_AARCH64_CSEL_REPORT and its SHA256 from aarch64_csel_oracle.py"]
fn replay_pinned_aarch64_csel_observations() {
    let path = fs::canonicalize(env::var_os("OCORE_AARCH64_CSEL_REPORT").unwrap()).unwrap();
    let sha = env::var("OCORE_AARCH64_CSEL_REPORT_SHA256").unwrap();
    let (forms, input, raw, changed) = observations(&path, &sha);
    let mut differences = [0usize; 4];
    for (i, form) in forms.iter().enumerate() {
        let syntax = parse(form.as_bytes());
        let steps: Vec<_> = form
            .lines()
            .enumerate()
            .map(|(j, s)| {
                let ops = lift(&syntax, j).unwrap();
                let m = s.split_whitespace().next().unwrap();
                assert_eq!(
                    ops.iter().filter(|op| flag_read(op)).count(),
                    usize::from(m == "csel" || m == "csinc")
                );
                assert_eq!(
                    ops.iter().filter(|op| flag_write(op)).count(),
                    usize::from(m == "cmp")
                );
                (ops, if s.contains(" w") { 32 } else { 64 })
            })
            .collect();
        assert_eq!(syntax.records.len(), steps.len());
        for j in 0..VECTORS {
            let pos = (i * VECTORS + j) * ROW;
            let mut row = input[pos..pos + ROW].to_vec();
            let mut regs: [u64; 31] = std::array::from_fn(|k| word(&row, 8 * k));
            let mut nzcv = (word(&row, 248) >> 28) as u8;
            for (ops, bits) in &steps {
                let (reg, flags) =
                    scalar_writes(ops, *bits, |r| u128::from(regs[r as usize]), Some(nzcv));
                if let Some((r, v)) = reg {
                    regs[r as usize] = v.try_into().unwrap();
                }
                if let Some(f) = flags {
                    nzcv = f.try_into().unwrap();
                }
            }
            if (1..=4).contains(&i) {
                differences[i - 1] += usize::from(word(&raw, j * ROW + 272) != regs[0]);
            }
            row.copy_within(256..272, 528);
            row.copy_within(576..1088, 1088);
            for (k, v) in regs.iter().enumerate() {
                row[272 + 8 * k..280 + 8 * k].copy_from_slice(&v.to_le_bytes());
            }
            row[520..528].copy_from_slice(&(u64::from(nzcv) << 28).to_le_bytes());
            row[544..552].copy_from_slice(&(0x500000u64 + pos as u64).to_le_bytes());
            assert!(raw[pos..pos + ROW] == row, "form {i} vector {j} differs");
        }
    }
    assert_eq!(differences, [208, 208, 112, 32]);
    assert_eq!(changed, json!(differences));
}
