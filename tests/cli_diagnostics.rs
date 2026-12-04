//! Real CLI failures: human stderr must be informative while stdout and exit
//! status remain usable by shells, MCP callers, and source-checking tools.

use std::path::Path;
use std::process::{Command, Output};

fn run(binary: &str, arguments: &[&str], directory: &Path) -> Output {
    Command::new(binary)
        .args(arguments)
        .current_dir(directory)
        .env_remove("O_EXECUTOR")
        .env_remove("O_BACKENDS_DIR")
        .env_remove("BACKENDS_DIR")
        .env_remove("O_LANG_ROOT")
        .output()
        .expect("start native CLI")
}

fn failure(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        output.stdout.is_empty(),
        "failure polluted stdout: {output:?}"
    );
    let text = String::from_utf8(output.stderr.clone()).unwrap();
    assert!(
        !text.contains('\x1b'),
        "redirected stderr contains terminal escapes: {text}"
    );
    text
}

#[test]
fn o_parse_failure_marks_original_shebang_coordinates_and_never_invents_a_graph() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("broken é.O"),
        "#!/usr/bin/env O\npython^(\n",
    )
    .unwrap();
    let output = run(
        env!("CARGO_BIN_EXE_O"),
        &["--check", "broken é.O"],
        directory.path(),
    );
    let error = failure(&output);
    assert!(error.contains("phase: parse"), "{error}");
    assert!(error.contains("broken é.O:3:1"), "{error}");
    assert!(error.contains("expected )_python"), "{error}");
    assert!(error.contains("HGraph: not constructed"), "{error}");
    assert!(!error.contains("failed P"), "{error}");
}

#[test]
fn json_failure_remains_one_machine_readable_envelope() {
    let directory = tempfile::tempdir().unwrap();
    let output = run(
        env!("CARGO_BIN_EXE_O"),
        &["--json", "--check", "--eval", "python^("],
        directory.path(),
    );
    assert_eq!(output.status.code(), Some(1));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["ok"], false);
    assert_eq!(value["stage"], "parse");
    assert!(value["error"]
        .as_str()
        .unwrap()
        .contains("Unclosed expression"));
    assert_eq!(
        value["execution_evidence"],
        serde_json::json!({
            "schema": "ostadix.native-execution-evidence/v1",
            "trace": null,
            "admission": null,
            "native_leaves": [],
        }),
        "a parse failure must not invent execution or admission evidence"
    );
    assert_eq!(value.as_object().unwrap().len(), 4);
}

#[test]
fn json_execution_evidence_preserves_submitted_and_parsed_source_identities() {
    let directory = tempfile::tempdir().unwrap();
    let executable = "text^(héllo)_text\n";
    for (file, source) in [
        ("ordinary.O", executable.to_string()),
        ("shebang.O", format!("#!/usr/bin/env O\n{executable}")),
    ] {
        std::fs::write(directory.path().join(file), &source).unwrap();
        for mode in ["graph", "serial"] {
            let output = run(
                env!("CARGO_BIN_EXE_O"),
                &["--json", "--executor", mode, file],
                directory.path(),
            );
            assert!(output.status.success(), "{output:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
            let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(value["ok"], true);
            let evidence = &value["execution_evidence"];
            assert_eq!(evidence["schema"], "ostadix.native-execution-evidence/v1");
            assert_eq!(evidence["execution_mode"], mode);
            assert_eq!(
                evidence["source_sha256"],
                o_lang::evidence::source_sha256(source.as_bytes())
            );
            assert_eq!(
                evidence["parsed_source_sha256"],
                o_lang::evidence::source_sha256(executable.as_bytes())
            );
            assert_eq!(
                evidence["source_identity_scope"],
                "submitted_utf8_before_shebang_removal"
            );
            assert!(evidence["source_intent_gate"].is_null());
            assert!(evidence["admission"].is_object());
            if file == "shebang.O" {
                assert_ne!(evidence["source_sha256"], evidence["parsed_source_sha256"]);
            }
        }
    }
}

#[test]
fn o_runtime_failure_reports_the_real_failed_operation_and_directed_hyperedge() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("failure.O"),
        "#!/usr/bin/env O\n$missing\n",
    )
    .unwrap();
    let output = run(env!("CARGO_BIN_EXE_O"), &["failure.O"], directory.path());
    let error = failure(&output);
    assert!(error.contains("Undefined variable"), "{error}");
    assert!(error.contains("failure.O:2:1"), "{error}");
    assert!(error.contains("failed P0 -> e"), "{error}");
    assert!(error.contains("inputs:"), "{error}");
    assert!(error.contains("outputs:"), "{error}");
    assert!(error.contains("Completion"), "{error}");
    assert!(error.contains("--target dot"), "{error}");
}

#[test]
fn olangc_parse_and_script_failures_keep_source_and_graph_context() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("bad.O"), "python^(\n").unwrap();
    let error = failure(&run(
        env!("CARGO_BIN_EXE_olangc"),
        &["bad.O", "--target", "ir"],
        directory.path(),
    ));
    assert!(error.contains("phase: parse"), "{error}");
    assert!(error.contains("bad.O:2:1"), "{error}");
    std::fs::write(directory.path().join("runtime.O"), "$missing").unwrap();
    let error = failure(&run(
        env!("CARGO_BIN_EXE_olangc"),
        &["runtime.O", "--target", "script"],
        directory.path(),
    ));
    assert!(error.contains("phase: execute script"), "{error}");
    assert!(error.contains("failed P0 -> e"), "{error}");
}

#[test]
fn ocore_type_failure_identifies_native_pipeline_and_the_correct_compilation_unit() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("valid.oc"),
        "module valid;\nfn ok() -> u64 { return 1; }\n",
    )
    .unwrap();
    std::fs::write(
        directory.path().join("bad.oc"),
        "module bad;\nfn wrong() -> u64 { return true; }\n",
    )
    .unwrap();
    let output = run(
        env!("CARGO_BIN_EXE_ocorec"),
        &["valid.oc", "bad.oc", "--emit", "mir", "--output", "-"],
        directory.path(),
    );
    let error = failure(&output);
    assert!(error.contains("bad.oc:2:"), "{error}");
    assert!(error.contains("return true"), "{error}");
    assert!(error.contains("typed HIR -> SSA MIR"), "{error}");
    assert!(
        error.contains("does not construct a hosted O HGraph"),
        "{error}"
    );
    assert!(!error.contains("failed P"), "{error}");
}

#[test]
fn ocore_check_is_parse_only_and_never_writes_an_artifact() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("type_error.oc"),
        "module bad;\nfn wrong() -> u64 { return true; }\n",
    )
    .unwrap();
    let output = run(
        env!("CARGO_BIN_EXE_ocorec"),
        &["--check", "type_error.oc"],
        directory.path(),
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    std::fs::write(
        directory.path().join("syntax_error.oc"),
        "module bad;\nfn broken( -> u64 { return 0; }\n",
    )
    .unwrap();
    let error = failure(&run(
        env!("CARGO_BIN_EXE_ocorec"),
        &["--check", "syntax_error.oc"],
        directory.path(),
    ));
    assert!(error.contains("phase: parse only"), "{error}");
    assert!(error.contains("syntax_error.oc:2:"), "{error}");
    let output = run(
        env!("CARGO_BIN_EXE_ocorec"),
        &["--check", "type_error.oc", "--emit", "mir"],
        directory.path(),
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
fn ocore_mir_document_is_verified_before_output_and_matches_source_on_every_target() {
    let directory = tempfile::tempdir().unwrap();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    std::fs::write(
        directory.path().join("unit.oc"),
        "module unit;\nstatic TABLE: [u64; 2] = [3, 4];\n\
         fn pick(first: bool) -> u64 { if first { return TABLE[0]; } return TABLE[1]; }\n",
    )
    .unwrap();
    let written = run(
        ocorec,
        &["unit.oc", "--emit", "mir-file", "-o", "unit.mir.json"],
        directory.path(),
    );
    assert!(written.status.success(), "{written:?}");
    let document = std::fs::read(directory.path().join("unit.mir.json")).unwrap();
    assert!(document.starts_with(b"{\"format\":\"ocore-mir-v1\","));
    assert!(document.ends_with(b"}\n"));

    let stored = ["unit.mir.json", "--input-kind", "ocore-mir"];
    let checked = run(
        ocorec,
        &[&stored[..], &["--check"]].concat(),
        directory.path(),
    );
    assert!(checked.status.success(), "{checked:?}");
    assert_eq!(checked.stdout, b"ok\n");
    assert!(checked.stderr.is_empty(), "{checked:?}");
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);

    let again = run(
        ocorec,
        &[&stored[..], &["--emit", "mir-file", "-o", "-"]].concat(),
        directory.path(),
    );
    assert_eq!(again.stdout, document, "{again:?}");
    let mut views = vec![vec!["--emit", "mir", "-o", "-"]];
    for target in [
        "x86_64-unknown-none",
        "aarch64-unknown-none",
        "riscv64-unknown-none",
    ] {
        views.push(vec!["--emit", "asm", "--target", target, "-o", "-"]);
    }
    for view in views {
        let source = run(
            ocorec,
            &[&["unit.oc"][..], &view].concat(),
            directory.path(),
        );
        let routed = run(ocorec, &[&stored[..], &view].concat(), directory.path());
        assert!(
            source.status.success() && !source.stdout.is_empty(),
            "{source:?}"
        );
        assert_eq!(routed.stdout, source.stdout, "{view:?}");
    }

    // A re-indented copy holds the same data but is not the canonical encoding.
    let value: serde_json::Value = serde_json::from_slice(&document).unwrap();
    std::fs::write(
        directory.path().join("pretty.mir.json"),
        serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();
    let pretty = ["pretty.mir.json", "--input-kind", "ocore-mir"];
    for arguments in [
        [&pretty[..], &["--check"]].concat(),
        [&pretty[..], &["--emit", "asm", "-o", "pretty.s"]].concat(),
    ] {
        let error = failure(&run(ocorec, &arguments, directory.path()));
        assert!(
            error.contains("cause: O-core MIR document is not in canonical encoding"),
            "{error}"
        );
        assert!(error.contains("phase: O-core MIR verification"), "{error}");
        // The advice is about documents, not about editing `.oc` source.
        assert!(
            error.contains("inspect: ocorec 'pretty.mir.json' --input-kind ocore-mir --check"),
            "{error}"
        );
        assert!(!error.contains(".oc source"), "{error}");
        assert!(!error.contains("parse only"), "{error}");
    }

    // The same bytes with one branch target moved out of the function.
    let text = String::from_utf8(document.clone()).unwrap();
    assert!(text.contains("\"then_block\":"));
    let position = text.find("\"then_block\":").unwrap() + "\"then_block\":".len();
    let end = position + text[position..].find(',').unwrap();
    let tampered = format!("{}9999{}", &text[..position], &text[end..]);
    std::fs::write(directory.path().join("tampered.mir.json"), tampered).unwrap();
    let error = failure(&run(
        ocorec,
        &[
            "tampered.mir.json",
            "--input-kind",
            "ocore-mir",
            "--emit",
            "asm",
            "-o",
            "tampered.s",
        ],
        directory.path(),
    ));
    assert!(
        error.contains("fn unit::pick: bb0: terminator targets a missing block"),
        "{error}"
    );

    // A document handed to the `.oc` front end is named, not parsed.
    let error = failure(&run(
        ocorec,
        &["unit.mir.json", "--emit", "asm", "-o", "unnamed.s"],
        directory.path(),
    ));
    assert!(
        error.contains(
            "is a serialized O-core MIR document, not `.oc` source; pass --input-kind ocore-mir"
        ),
        "{error}"
    );

    // Source may nest an initializer deeper than a document carries. The
    // source route still compiles it; the document is refused, not truncated.
    let mut ty = String::from("u8");
    let mut init = String::from("7");
    for _ in 0..33 {
        ty = format!("[{ty}; 1]");
        init = format!("[{init}]");
    }
    std::fs::write(
        directory.path().join("deep.oc"),
        format!("module deep;\nstatic DEEP: {ty} = {init};\n"),
    )
    .unwrap();
    let direct = run(
        ocorec,
        &["deep.oc", "--emit", "asm", "-o", "-"],
        directory.path(),
    );
    assert!(
        direct.status.success() && !direct.stdout.is_empty(),
        "{direct:?}"
    );
    let error = failure(&run(
        ocorec,
        &["deep.oc", "--emit", "mir-file", "-o", "deep.mir.json"],
        directory.path(),
    ));
    assert!(
        error.contains("static deep::DEEP: initializer nests more than 32 levels"),
        "{error}"
    );

    // Two more names for the document itself: a hard link and a kept listing.
    std::fs::hard_link(
        directory.path().join("unit.mir.json"),
        directory.path().join("linked.s"),
    )
    .unwrap();
    std::fs::hard_link(
        directory.path().join("unit.mir.json"),
        directory.path().join("kept.s"),
    )
    .unwrap();
    let names = |directory: &Path| {
        let mut names: Vec<_> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    let before = names(directory.path());
    assert_eq!(
        before,
        [
            "deep.oc",
            "kept.s",
            "linked.s",
            "pretty.mir.json",
            "tampered.mir.json",
            "unit.mir.json",
            "unit.oc"
        ]
    );
    let stored = ["unit.mir.json", "--input-kind", "ocore-mir"];
    for (arguments, message) in [
        (
            vec![
                "unit.mir.json",
                "unit.mir.json",
                "--input-kind",
                "ocore-mir",
            ],
            "--input-kind ocore-mir requires exactly one MIR document",
        ),
        (
            [&stored[..], &["--emit", "hir"]].concat(),
            "serialized O-core MIR has no .oc AST/HIR",
        ),
        (
            [&stored[..], &["--verify-native"]].concat(),
            "--verify-native applies to native modules",
        ),
        (
            [&stored[..], &["--emit", "mir-file", "-o", "unit.mir.json"]].concat(),
            "output would replace the input O-core MIR document",
        ),
        (
            [&stored[..], &["--emit", "asm", "-o", "linked.s"]].concat(),
            "output would replace the input O-core MIR document",
        ),
        (
            [
                &stored[..],
                &["--emit", "obj", "--keep-asm", "-o", "kept.o"],
            ]
            .concat(),
            "output would replace the input O-core MIR document",
        ),
        (
            vec![
                "unit.mir.json",
                "--input-kind",
                "native-ir",
                "--emit",
                "mir-file",
            ],
            "--emit mir-file requires .oc sources or --input-kind ocore-mir",
        ),
        (
            vec!["--check", "unit.mir.json"],
            "is a serialized O-core MIR document, not `.oc` source; pass --input-kind ocore-mir",
        ),
    ] {
        let refused = run(ocorec, &arguments, directory.path());
        assert_eq!(refused.status.code(), Some(2), "{arguments:?}: {refused:?}");
        assert!(refused.stdout.is_empty(), "{refused:?}");
        let stderr = String::from_utf8(refused.stderr).unwrap();
        assert!(stderr.contains(message), "{arguments:?}: {stderr}");
    }
    // No refusal above wrote, replaced or removed anything.
    assert_eq!(names(directory.path()), before);
    for name in ["unit.mir.json", "linked.s", "kept.s"] {
        assert_eq!(
            std::fs::read(directory.path().join(name)).unwrap(),
            document
        );
    }
}

/// A pure-integer module: unsigned i32 division, compare and select, and an
/// internal helper. `load` adds a memory read, which the MIR route refuses.
fn route_module(triple: &str, abi: Option<&str>, load: bool) -> Vec<u8> {
    let value = |id: u64| serde_json::json!({"kind":"value","id":id});
    let int = |bits: &str| serde_json::json!({"kind":"int","ty":1,"bits":bits});
    let (helper_param, helper_body, argument) = if load {
        (
            3,
            serde_json::json!({"op":"load","pointer":value(0),"alignment":4,"volatile":false}),
            serde_json::json!({"kind":"null","ty":3}),
        )
    } else {
        (
            1,
            serde_json::json!({"op":"binary","kind":"add","lhs":value(0),"rhs":value(0),"flags":[]}),
            value(4),
        )
    };
    serde_json::to_vec(&serde_json::json!({
        "format":"ocore-native-module-v1", "name":"route-cli",
        "target":{"triple":triple, "data_layout":"e-p:64:64-i64:64",
                  "pointer_bits":64, "little_endian":true, "abi":abi},
        "semantics":"llvm_defined_behavior_v1",
        "types":[{"kind":"void"},{"kind":"int","bits":32},{"kind":"int","bits":1},
                 {"kind":"pointer","address_space":0}],
        "globals":[],
        "functions":[
            {"name":"quot", "linkage":"external",
             "signature":{"params":[1,1], "result":1, "abi":"c", "variadic":false},
             "params":[{"id":0,"ty":1},{"id":1,"ty":1}], "entry":0,
             "blocks":[{"id":0, "instructions":[
                {"result":{"id":2,"ty":1},"operation":{"op":"binary","kind":"u_div",
                    "lhs":value(0),"rhs":value(1),"flags":[]}},
                {"result":{"id":3,"ty":2},"operation":{"op":"i_cmp","predicate":"ult",
                    "lhs":value(2),"rhs":int("7")}},
                {"result":{"id":4,"ty":1},"operation":{"op":"select",
                    "condition":value(3),"on_true":value(2),"on_false":int("7")}},
                {"result":{"id":5,"ty":1},"operation":{"op":"call",
                    "callee":{"kind":"symbol","ty":3,"name":"helper"},
                    "signature":{"params":[helper_param], "result":1, "abi":"c", "variadic":false},
                    "args":[argument]}}],
                "terminator":{"op":"return","value":value(5)}}]},
            {"name":"helper", "linkage":"internal",
             "signature":{"params":[helper_param], "result":1, "abi":"c", "variadic":false},
             "params":[{"id":0,"ty":helper_param}], "entry":0,
             "blocks":[{"id":0, "instructions":[
                {"result":{"id":1,"ty":1},"operation":helper_body}],
                "terminator":{"op":"return","value":value(1)}}]}],
        "provenance":{"input_sha256":"0".repeat(64), "frontend":"route-cli",
                      "frontend_version":"1", "importer":"route-cli",
                      "importer_version":"1", "source_function_count":2,
                      "source_global_count":0, "refinements":[]}
    }))
    .unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

#[test]
fn native_mir_route_compiles_refuses_and_attributes_through_the_cli() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    let compiler_sha256 = sha256_hex(&std::fs::read(ocorec).unwrap());
    let receipt = |name: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(dir.join(name)).unwrap()).unwrap()
    };
    let targets = [
        (
            "x86_64-unknown-none",
            "x86_64-unknown-linux-gnu",
            None,
            62u16,
        ),
        (
            "aarch64-unknown-none",
            "aarch64-unknown-linux-gnu",
            None,
            183,
        ),
        (
            "riscv64-unknown-none",
            "riscv64-unknown-linux-gnu",
            Some("lp64d"),
            243,
        ),
    ];
    for (target, triple, abi, machine) in targets {
        let module = format!("{target}.native.json");
        std::fs::write(dir.join(&module), route_module(triple, abi, false)).unwrap();
        let object = format!("{target}.o");
        let kept = format!("{target}.s");
        let receipt_name = format!("{target}.receipt.json");
        // Stale files from an earlier run are replaced, not trusted.
        for name in [&object, &kept, &receipt_name] {
            std::fs::write(dir.join(name), b"stale").unwrap();
        }
        let routed = run(
            ocorec,
            &[
                &module,
                "--input-kind",
                "native-ir",
                "--native-route",
                "mir",
                "--target",
                target,
                "--keep-asm",
                "-o",
                &object,
                "--native-route-receipt",
                &receipt_name,
            ],
            dir,
        );
        assert!(routed.status.success(), "{routed:?}");
        let stderr = String::from_utf8(routed.stderr).unwrap();
        assert!(
            stderr.contains(&format!(
                "ocorec: wrote native route receipt {receipt_name}"
            )),
            "{stderr}"
        );
        let object_bytes = std::fs::read(dir.join(&object)).unwrap();
        let kept_bytes = std::fs::read(dir.join(&kept)).unwrap();
        assert_eq!(&object_bytes[..4], b"\x7fELF");
        assert_eq!(
            u16::from_le_bytes([object_bytes[18], object_bytes[19]]),
            machine
        );
        if abi == Some("lp64d") {
            let flags = u32::from_le_bytes(object_bytes[48..52].try_into().unwrap());
            assert_eq!(
                flags & !1,
                4,
                "the lp64d float ABI did not reach the object"
            );
        }
        let record = receipt(&receipt_name);
        assert_eq!(record["format"], "ocore-native-route-receipt-v1");
        assert_eq!(record["route"], "mir");
        assert_eq!(record["admitted"], true);
        assert_eq!(record["compiler_sha256"], compiler_sha256);
        assert_eq!(record["input_kind"], "native-ir");
        assert_eq!(
            record["input_sha256"],
            sha256_hex(&std::fs::read(dir.join(&module)).unwrap())
        );
        assert_eq!(record["target"], target);
        assert_eq!(record["artifact_sha256"], sha256_hex(&object_bytes));
        assert_eq!(record["assembly_sha256"], sha256_hex(&kept_bytes));

        // The embedded document replays through the plain MIR door.
        let document = format!("{target}.mir.json");
        std::fs::write(
            dir.join(&document),
            record["mir_document"].as_str().unwrap(),
        )
        .unwrap();
        let checked = run(
            ocorec,
            &[&document, "--input-kind", "ocore-mir", "--check"],
            dir,
        );
        assert_eq!(checked.stdout, b"ok\n", "{checked:?}");
        let replay = run(
            ocorec,
            &[
                &document,
                "--input-kind",
                "ocore-mir",
                "--target",
                target,
                "--emit",
                "asm",
                "-o",
                "-",
            ],
            dir,
        );
        assert!(replay.status.success(), "{replay:?}");
        assert_eq!(replay.stdout, kept_bytes);

        // `--emit asm -o -` writes the same assembly on stdout.
        let listing = run(
            ocorec,
            &[
                &module,
                "--input-kind",
                "native-ir",
                "--native-route",
                "mir",
                "--target",
                target,
                "--emit",
                "asm",
                "-o",
                "-",
            ],
            dir,
        );
        assert!(listing.status.success(), "{listing:?}");
        assert_eq!(listing.stdout, kept_bytes);

        // A second run is byte-identical.
        let receipt_bytes = std::fs::read(dir.join(&receipt_name)).unwrap();
        let again = run(
            ocorec,
            &[
                &module,
                "--input-kind",
                "native-ir",
                "--native-route",
                "mir",
                "--target",
                target,
                "--keep-asm",
                "-o",
                &object,
                "--native-route-receipt",
                &receipt_name,
            ],
            dir,
        );
        assert!(again.status.success(), "{again:?}");
        assert_eq!(
            std::fs::read(dir.join(&receipt_name)).unwrap(),
            receipt_bytes
        );
        assert_eq!(std::fs::read(dir.join(&object)).unwrap(), object_bytes);

        // The default route is unchanged by the selector and by a receipt.
        let compile = |extra: &[&str], output: &str| {
            let mut arguments = vec![
                module.as_str(),
                "--input-kind",
                "native-ir",
                "--target",
                target,
                "-o",
                output,
            ];
            arguments.extend_from_slice(extra);
            let result = run(ocorec, &arguments, dir);
            assert!(result.status.success(), "{result:?}");
            std::fs::read(dir.join(output)).unwrap()
        };
        let plain = compile(&[], "plain.o");
        assert_eq!(compile(&["--native-route", "emitter"], "explicit.o"), plain);
        assert_eq!(
            compile(&["--native-route-receipt", "emitter.json"], "receipted.o"),
            plain
        );
        assert_ne!(plain, object_bytes);
        let emitter = receipt("emitter.json");
        assert_eq!(emitter["route"], "native-emitter");
        assert_eq!(emitter["artifact_sha256"], sha256_hex(&plain));
        assert_eq!(emitter["mir_document"], serde_json::Value::Null);
    }

    // A refused module: exit 1, the stale artifacts are gone and only an
    // unadmitted receipt remains.
    std::fs::write(
        dir.join("refused.native.json"),
        route_module("x86_64-unknown-linux-gnu", None, true),
    )
    .unwrap();
    for name in ["refused.o", "refused.s", "refused.receipt.json"] {
        std::fs::write(dir.join(name), b"old route artifact").unwrap();
    }
    let error = failure(&run(
        ocorec,
        &[
            "refused.native.json",
            "--input-kind",
            "native-ir",
            "--native-route",
            "mir",
            "--keep-asm",
            "-o",
            "refused.o",
            "--native-route-receipt",
            "refused.receipt.json",
        ],
        dir,
    ));
    assert!(
        error.contains("ocorec: native MIR route refused: "),
        "{error}"
    );
    assert!(
        error.contains("(function quot, block 0, instruction 3)"),
        "{error}"
    );
    assert!(error.contains(" more"), "{error}");
    assert!(!dir.join("refused.o").exists());
    assert!(!dir.join("refused.s").exists());
    let refused = receipt("refused.receipt.json");
    assert_eq!(refused["admitted"], false);
    let codes: Vec<&str> = refused["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|refusal| refusal["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"memory"), "{codes:?}");
    assert_eq!(refused["artifact_sha256"], serde_json::Value::Null);
    // The default emitter still compiles the same module.
    let emitted = run(
        ocorec,
        &[
            "refused.native.json",
            "--input-kind",
            "native-ir",
            "-o",
            "refused.o",
        ],
        dir,
    );
    assert!(emitted.status.success(), "{emitted:?}");

    // A module for another ISA: exit 1 with target-mismatch on the route,
    // like the default emitter, and no artifact.
    let error = failure(&run(
        ocorec,
        &[
            "x86_64-unknown-none.native.json",
            "--input-kind",
            "native-ir",
            "--native-route",
            "mir",
            "--target",
            "aarch64-unknown-none",
            "-o",
            "mismatch.o",
            "--native-route-receipt",
            "mismatch.json",
        ],
        dir,
    ));
    assert!(
        error.contains("ocorec: native MIR route refused: target-mismatch: "),
        "{error}"
    );
    assert!(!dir.join("mismatch.o").exists());
    assert_eq!(receipt("mismatch.json")["admitted"], false);
    failure(&run(
        ocorec,
        &[
            "x86_64-unknown-none.native.json",
            "--input-kind",
            "native-ir",
            "--target",
            "aarch64-unknown-none",
            "-o",
            "mismatch.o",
        ],
        dir,
    ));
    assert!(!dir.join("mismatch.o").exists());

    // Usage errors: exit 2 before any work; existing files stay untouched.
    for name in ["usage.o", "usage.s", "usage.json"] {
        std::fs::write(dir.join(name), b"untouched").unwrap();
    }
    let route = [
        "x86_64-unknown-none.native.json",
        "--input-kind",
        "native-ir",
        "--native-route",
        "mir",
        "--keep-asm",
        "-o",
        "usage.o",
        "--native-route-receipt",
        "usage.json",
    ];
    for (arguments, message) in [
        (
            [&route[..], &["--emit", "mir-file"]].concat(),
            "carries no ISA stamp (P6)",
        ),
        (
            [&route[..], &["--emit", "mir"]].concat(),
            "--emit mir writes the verified NativeModule on every route",
        ),
        (
            [&route[..], &["--emit", "hir"]].concat(),
            "--native-route mir requires --emit asm or obj",
        ),
        (
            [&route[..], &["--native-map", "usage.map"]].concat(),
            "native maps describe the native emitter's assembly",
        ),
        (
            [&route[..], &["--verify-native"]].concat(),
            "--native-route mir cannot be combined with --verify-native",
        ),
        (
            // clap already refuses --check with -o and --keep-asm.
            vec![
                "x86_64-unknown-none.native.json",
                "--input-kind",
                "native-ir",
                "--native-route",
                "mir",
                "--native-route-receipt",
                "usage.json",
                "--check",
            ],
            "--native-route mir cannot be combined with --check",
        ),
        (
            [&route[..], &["--function-sections"]].concat(),
            "imported native function/data sections are not implemented",
        ),
        (
            vec!["unit.oc", "--native-route", "mir", "-o", "usage.o"],
            "--native-route mir requires --input-kind native-ir or llvm-ir",
        ),
        (
            vec!["unit.oc", "--native-route-receipt", "usage.json"],
            "--native-route-receipt requires --input-kind native-ir or llvm-ir",
        ),
        (
            vec!["--list-targets", "--native-route", "mir"],
            "--native-route mir cannot be combined with --list-targets",
        ),
        (
            vec![
                "x86_64-unknown-none.native.json",
                "--input-kind",
                "native-ir",
                "--native-route-receipt",
                "usage.json",
                "--emit",
                "mir",
                "-o",
                "usage.o",
            ],
            "--native-route-receipt requires --emit asm or obj",
        ),
        (
            vec![
                "x86_64-unknown-none.native.json",
                "--input-kind",
                "native-ir",
                "--native-route",
                "mir",
                "-o",
                "-",
            ],
            "--native-route mir with --emit obj requires an explicit output file",
        ),
    ] {
        let refused = run(ocorec, &arguments, dir);
        assert_eq!(refused.status.code(), Some(2), "{arguments:?}: {refused:?}");
        assert!(refused.stdout.is_empty(), "{refused:?}");
        let stderr = String::from_utf8(refused.stderr).unwrap();
        assert!(stderr.contains(message), "{arguments:?}: {stderr}");
        for name in ["usage.o", "usage.s", "usage.json"] {
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), b"untouched");
        }
    }

    // A receipt that would replace the input is refused with nothing removed.
    let error = failure(&run(
        ocorec,
        &[
            "x86_64-unknown-none.native.json",
            "--input-kind",
            "native-ir",
            "--native-route",
            "mir",
            "-o",
            "usage.o",
            "--native-route-receipt",
            "x86_64-unknown-none.native.json",
        ],
        dir,
    ));
    assert!(
        error.contains("route receipt must not overwrite"),
        "{error}"
    );
    assert_eq!(std::fs::read(dir.join("usage.o")).unwrap(), b"untouched");
    assert_eq!(
        std::fs::read(dir.join("x86_64-unknown-none.native.json")).unwrap(),
        route_module("x86_64-unknown-linux-gnu", None, false)
    );
}

/// LLVM import feeds the route unchanged; the receipt binds the original
/// LLVM input bytes and names the input kind.
#[cfg(target_os = "linux")]
#[test]
fn native_mir_route_accepts_imported_llvm_and_binds_the_original_input() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    let source = b"target triple = \"x86_64-unknown-linux-gnu\"\ntarget datalayout = \"e-p:64:64-i64:64\"\ndefine i32 @quot(i32 %a, i32 %b) {\n  %q = udiv i32 %a, %b\n  ret i32 %q\n}\n";
    std::fs::write(dir.join("quot.ll"), source).unwrap();
    let routed = run(
        ocorec,
        &[
            "quot.ll",
            "--input-kind",
            "llvm-ir",
            "--native-route",
            "mir",
            "-o",
            "quot.o",
            "--native-route-receipt",
            "quot.json",
        ],
        dir,
    );
    assert!(routed.status.success(), "{routed:?}");
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("quot.json")).unwrap()).unwrap();
    assert_eq!(record["route"], "mir");
    assert_eq!(record["input_kind"], "llvm-ir");
    assert_eq!(record["input_sha256"], sha256_hex(source));
    assert_eq!(record["guarded_divisions"], 1);
    assert_eq!(
        record["artifact_sha256"],
        sha256_hex(&std::fs::read(dir.join("quot.o")).unwrap())
    );
}

/// Output preparation: an output that cannot be removed aborts with exit 1,
/// and a receipt may name neither a native map nor the metadata diagnostics
/// file. The refusals leave those files as they were.
#[test]
fn native_route_output_preparation_refuses_before_removing_reserved_files() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    std::fs::write(
        dir.join("m.native.json"),
        route_module("x86_64-unknown-linux-gnu", None, false),
    )
    .unwrap();

    // The output path is a directory: removal fails, nothing is compiled.
    std::fs::create_dir(dir.join("dir.o")).unwrap();
    std::fs::write(dir.join("dir.json"), b"old receipt").unwrap();
    let error = failure(&run(
        ocorec,
        &[
            "m.native.json",
            "--input-kind",
            "native-ir",
            "--native-route",
            "mir",
            "-o",
            "dir.o",
            "--native-route-receipt",
            "dir.json",
        ],
        dir,
    ));
    assert!(error.contains("failed to remove stale dir.o"), "{error}");
    assert!(dir.join("dir.o").is_dir());
    assert_eq!(std::fs::read(dir.join("dir.json")).unwrap(), b"old receipt");

    // A receipt naming the native map of an emitter compile: exit 1 and the
    // earlier map and output stay.
    std::fs::write(dir.join("m.map.json"), b"old map").unwrap();
    std::fs::write(dir.join("m.o"), b"old object").unwrap();
    let error = failure(&run(
        ocorec,
        &[
            "m.native.json",
            "--input-kind",
            "native-ir",
            "-o",
            "m.o",
            "--native-map",
            "m.map.json",
            "--native-route-receipt",
            "m.map.json",
        ],
        dir,
    ));
    assert!(
        error.contains("route receipt must not overwrite"),
        "{error}"
    );
    assert_eq!(std::fs::read(dir.join("m.map.json")).unwrap(), b"old map");
    assert_eq!(std::fs::read(dir.join("m.o")).unwrap(), b"old object");

    // A receipt naming the LLVM metadata diagnostics file: exit 2 before
    // import, with the file untouched.
    std::fs::write(
        dir.join("m.ll"),
        b"target triple = \"x86_64-unknown-linux-gnu\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("meta.json"), b"old diagnostics").unwrap();
    let refused = run(
        ocorec,
        &[
            "m.ll",
            "--input-kind",
            "llvm-ir",
            "--native-route",
            "mir",
            "-o",
            "m.o",
            "--llvm-metadata-diagnostics",
            "meta.json",
            "--native-route-receipt",
            "meta.json",
        ],
        dir,
    );
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    let stderr = String::from_utf8(refused.stderr).unwrap();
    assert!(
        stderr.contains("invalid metadata diagnostic destination"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read(dir.join("meta.json")).unwrap(),
        b"old diagnostics"
    );
    assert_eq!(std::fs::read(dir.join("m.o")).unwrap(), b"old object");
}

/// A refused module never produces an artifact and is never handed to the
/// default emitter, whether or not a receipt is requested: exit 1, nothing on
/// stdout, and stale outputs removed, for every output kind.
#[test]
fn native_mir_route_refusal_without_a_receipt_has_no_fallback_and_no_artifact() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    std::fs::write(
        dir.join("refused.native.json"),
        route_module("x86_64-unknown-linux-gnu", None, true),
    )
    .unwrap();
    std::fs::write(
        dir.join("foreign.native.json"),
        route_module("aarch64-unknown-linux-gnu", None, false),
    )
    .unwrap();
    for (module, code) in [
        ("refused.native.json", "pointer-constant: "),
        ("foreign.native.json", "target-mismatch: "),
    ] {
        for (extra, outputs) in [
            (&["--keep-asm", "-o", "out.o"][..], &["out.o", "out.s"][..]),
            (&["-o", "plain.o"][..], &["plain.o"][..]),
            (
                &["--emit", "asm", "-o", "listing.s"][..],
                &["listing.s"][..],
            ),
            (&["--emit", "asm", "-o", "-"][..], &[][..]),
        ] {
            for name in outputs {
                std::fs::write(dir.join(name), b"stale").unwrap();
            }
            let arguments = [
                &[module, "--input-kind", "native-ir", "--native-route", "mir"][..],
                extra,
            ]
            .concat();
            let refused = run(ocorec, &arguments, dir);
            assert_eq!(
                refused.status.code(),
                Some(1),
                "a refused module without a receipt must exit 1, not fall back: \
                 {arguments:?}: {refused:?}"
            );
            let error = failure(&refused);
            assert!(
                error.contains(&format!("ocorec: native MIR route refused: {code}")),
                "{arguments:?}: {error}"
            );
            assert!(
                !error.contains("unadmitted native route receipt"),
                "{error}"
            );
            for name in outputs {
                assert!(
                    !dir.join(name).exists(),
                    "a refused module must leave no artifact, stale or new: \
                     {arguments:?}: {name}"
                );
            }
        }
    }
}

/// The retained assembly of `--keep-asm -o m.o` is `m.s`; it may not replace
/// the input module, on either route, and the refusal removes nothing.
#[test]
fn native_route_retained_assembly_may_not_replace_the_input() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    let module = route_module("x86_64-unknown-linux-gnu", None, false);
    std::fs::write(dir.join("m.s"), &module).unwrap();
    for route in [
        &["--native-route", "mir"][..],
        &["--native-route", "mir", "--native-route-receipt", "r.json"][..],
        &["--native-route-receipt", "r.json"][..],
    ] {
        std::fs::write(dir.join("m.o"), b"old object").unwrap();
        let arguments = [
            &[
                "m.s",
                "--input-kind",
                "native-ir",
                "--keep-asm",
                "-o",
                "m.o",
            ][..],
            route,
        ]
        .concat();
        let refused = run(ocorec, &arguments, dir);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            refused.status.code() == Some(1)
                && stderr.contains(
                    "native route artifacts must not overwrite an input module, map or the compiler"
                ),
            "a retained assembly naming the input must be refused: {arguments:?}: {refused:?}"
        );
        assert_eq!(
            std::fs::read(dir.join("m.s")).unwrap(),
            module,
            "the refusal must leave the input intact: {arguments:?}"
        );
        assert_eq!(std::fs::read(dir.join("m.o")).unwrap(), b"old object");
        assert!(!dir.join("r.json").exists());
    }
}

/// The selected `--llvm-library` is reserved: an output, a retained assembly
/// or a receipt naming it is refused before import, with the library intact.
#[test]
fn native_route_outputs_may_not_replace_the_selected_llvm_library() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    std::fs::write(
        dir.join("m.ll"),
        b"target triple = \"x86_64-unknown-linux-gnu\"\n",
    )
    .unwrap();
    // Never loaded: every case is refused before import.
    let library = b"selected parser library";
    let pin = sha256_hex(library);
    let artifact = "native route artifacts must not overwrite an input module, map or the compiler";
    let receipt = "route receipt must not overwrite";
    for (name, extra, message) in [
        ("parser.so", &["-o", "parser.so"][..], artifact),
        ("parser.s", &["--keep-asm", "-o", "parser.o"][..], artifact),
        (
            "parser.so",
            &["-o", "m.o", "--native-route-receipt", "parser.so"][..],
            receipt,
        ),
    ] {
        for route in [
            &["--native-route", "mir"][..],
            &["--native-route-receipt", "r.json"][..],
        ] {
            if extra.contains(&"--native-route-receipt") && route[0] == "--native-route-receipt" {
                continue;
            }
            std::fs::write(dir.join(name), library).unwrap();
            let arguments = [
                &[
                    "m.ll",
                    "--input-kind",
                    "llvm-ir",
                    "--llvm-library",
                    name,
                    "--llvm-sha256",
                    pin.as_str(),
                ][..],
                route,
                extra,
            ]
            .concat();
            let refused = run(ocorec, &arguments, dir);
            let stderr = String::from_utf8_lossy(&refused.stderr);
            assert!(
                refused.status.code() == Some(1) && stderr.contains(message),
                "a route output naming the selected LLVM library must be refused: \
                 {arguments:?}: {refused:?}"
            );
            assert_eq!(
                std::fs::read(dir.join(name)).unwrap(),
                library,
                "the selected LLVM library must be left intact: {arguments:?}"
            );
        }
    }
}

/// The first `clang` on PATH, which the driver selects as its assembler.
#[cfg(unix)]
fn clang_on_path() -> std::path::PathBuf {
    std::env::var_os("PATH")
        .and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|directory| directory.join("clang"))
                .find(|candidate| candidate.is_file())
        })
        .expect("clang is required on PATH, as for the other native route tests")
}

/// Install `script` as `clang` in `bin`, and return a PATH that selects it.
/// A child process writes the file, so no descriptor open for writing can be
/// inherited by a concurrent test's child when the script is executed.
#[cfg(unix)]
fn stand_in_clang(bin: &Path, script: &str) -> std::ffi::OsString {
    use std::io::Write as _;
    std::fs::create_dir_all(bin).unwrap();
    let mut writer = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(bin.join("clang"))
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(writer.wait().unwrap().success());
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    std::env::join_paths(
        std::iter::once(bin.to_path_buf()).chain(std::env::split_paths(&inherited)),
    )
    .unwrap()
}

#[cfg(unix)]
fn run_with_path(
    binary: &str,
    arguments: &[&str],
    directory: &Path,
    path: &std::ffi::OsStr,
) -> Output {
    Command::new(binary)
        .args(arguments)
        .current_dir(directory)
        .env_remove("O_EXECUTOR")
        .env_remove("O_BACKENDS_DIR")
        .env_remove("BACKENDS_DIR")
        .env_remove("O_LANG_ROOT")
        .env("PATH", path)
        .output()
        .expect("start native CLI")
}

/// The receipt's `assembler_argv` is the command that actually ran: a
/// stand-in `clang` records its arguments and then runs the real one. Both
/// routes, every target, with and without a retained assembly.
#[cfg(unix)]
#[test]
fn native_route_receipt_assembler_argv_is_the_command_that_ran() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    let clang = clang_on_path();
    let log = dir.join("assembler.argv");
    for path in [&log, &clang] {
        assert!(!path.to_str().unwrap().contains('\''), "{path:?}");
    }
    let path = stand_in_clang(
        &dir.join("bin"),
        &format!(
            "#!/bin/sh\nfor argument in \"$@\"; do printf '%s\\n' \"$argument\"; done > '{}'\nexec '{}' \"$@\"\n",
            log.display(),
            clang.display()
        ),
    );
    for (target, triple, abi) in [
        ("x86_64-unknown-none", "x86_64-unknown-linux-gnu", None),
        ("aarch64-unknown-none", "aarch64-unknown-linux-gnu", None),
        (
            "riscv64-unknown-none",
            "riscv64-unknown-linux-gnu",
            Some("lp64d"),
        ),
    ] {
        std::fs::write(dir.join("m.native.json"), route_module(triple, abi, false)).unwrap();
        for route in [&["--native-route", "mir"][..], &[][..]] {
            for keep in [true, false] {
                let _ = std::fs::remove_file(&log);
                let arguments = [
                    &[
                        "m.native.json",
                        "--input-kind",
                        "native-ir",
                        "--target",
                        target,
                        "-o",
                        "out.o",
                        "--native-route-receipt",
                        "r.json",
                    ][..],
                    route,
                    if keep { &["--keep-asm"][..] } else { &[][..] },
                ]
                .concat();
                let compiled = run_with_path(ocorec, &arguments, dir, &path);
                assert!(compiled.status.success(), "{arguments:?}: {compiled:?}");
                let ran: Vec<String> = std::fs::read_to_string(&log)
                    .expect("the stand-in assembler ran")
                    .lines()
                    .map(str::to_owned)
                    .collect();
                let record: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(dir.join("r.json")).unwrap()).unwrap();
                let reported: Vec<String> =
                    serde_json::from_value(record["assembler_argv"].clone()).unwrap_or_default();
                assert_eq!(
                    reported.first().map(String::as_str),
                    Some("clang"),
                    "the receipt names the assembler it selects: {arguments:?}"
                );
                // Without --keep-asm the assembly is a private temporary.
                let input_at = reported.iter().position(|argument| argument == "<in>");
                let input = if keep {
                    "out.s".to_owned()
                } else {
                    input_at
                        .and_then(|at| ran.get(at - 1))
                        .filter(|argument| argument.ends_with("/module.s"))
                        .cloned()
                        .unwrap_or_else(|| "<a private module.s>".to_owned())
                };
                let expected: Vec<String> = reported
                    .iter()
                    .skip(1)
                    .map(|argument| match argument.as_str() {
                        "<in>" => input.clone(),
                        "<out>" => "out.o".to_owned(),
                        other => other.to_owned(),
                    })
                    .collect();
                assert_eq!(
                    ran, expected,
                    "the receipt's assembler_argv must be exactly the command that ran: \
                     {arguments:?}"
                );
            }
        }
    }
}

/// An assembler failure is a failure, not a refusal: exit 1, no object and
/// no receipt (a stale one is removed), on both routes.
#[cfg(unix)]
#[test]
fn native_route_assembler_failure_writes_no_receipt() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    let path = stand_in_clang(
        &dir.join("bin"),
        "#!/bin/sh\necho 'stand-in assembler refuses' >&2\nexit 1\n",
    );
    for (target, triple, abi) in [
        ("x86_64-unknown-none", "x86_64-unknown-linux-gnu", None),
        (
            "riscv64-unknown-none",
            "riscv64-unknown-linux-gnu",
            Some("lp64d"),
        ),
    ] {
        std::fs::write(dir.join("m.native.json"), route_module(triple, abi, false)).unwrap();
        for route in [&["--native-route", "mir"][..], &[][..]] {
            std::fs::write(dir.join("r.json"), b"stale receipt").unwrap();
            std::fs::write(dir.join("out.o"), b"stale object").unwrap();
            let arguments = [
                &[
                    "m.native.json",
                    "--input-kind",
                    "native-ir",
                    "--target",
                    target,
                    "-o",
                    "out.o",
                    "--native-route-receipt",
                    "r.json",
                ][..],
                route,
            ]
            .concat();
            let failed = run_with_path(ocorec, &arguments, dir, &path);
            let stderr = String::from_utf8_lossy(&failed.stderr);
            assert!(
                failed.status.code() == Some(1)
                    && stderr.contains("assembler failed")
                    && stderr.contains("stand-in assembler refuses"),
                "an assembler failure must fail the compile: {arguments:?}: {failed:?}"
            );
            assert!(
                !dir.join("r.json").exists(),
                "an assembler failure must leave no receipt: {arguments:?}"
            );
            assert!(!dir.join("out.o").exists(), "{arguments:?}");
        }
    }
}

/// With a receipt the refusal is the same on every output, standard output
/// included: exit 1, nothing on stdout, no artifact, and the receipt is the
/// unadmitted one. There is no fallback to the default emitter.
#[test]
fn native_mir_route_refusal_with_a_receipt_has_no_fallback_on_any_output() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    std::fs::write(
        dir.join("refused.native.json"),
        route_module("x86_64-unknown-linux-gnu", None, true),
    )
    .unwrap();
    std::fs::write(
        dir.join("foreign.native.json"),
        route_module("aarch64-unknown-linux-gnu", None, false),
    )
    .unwrap();
    for (module, code) in [
        ("refused.native.json", "pointer-constant: "),
        ("foreign.native.json", "target-mismatch: "),
    ] {
        for (extra, outputs) in [
            (&["--keep-asm", "-o", "out.o"][..], &["out.o", "out.s"][..]),
            (&["-o", "plain.o"][..], &["plain.o"][..]),
            (
                &["--emit", "asm", "-o", "listing.s"][..],
                &["listing.s"][..],
            ),
            (&["--emit", "asm", "-o", "-"][..], &[][..]),
        ] {
            for name in outputs {
                std::fs::write(dir.join(name), b"stale").unwrap();
            }
            std::fs::write(dir.join("r.json"), b"stale receipt").unwrap();
            let arguments = [
                &[
                    module,
                    "--input-kind",
                    "native-ir",
                    "--native-route",
                    "mir",
                    "--native-route-receipt",
                    "r.json",
                ][..],
                extra,
            ]
            .concat();
            let refused = run(ocorec, &arguments, dir);
            assert_eq!(
                refused.status.code(),
                Some(1),
                "a refused module with a receipt must exit 1, not fall back: \
                 {arguments:?}: {refused:?}"
            );
            let error = failure(&refused);
            assert!(
                error.contains(&format!("ocorec: native MIR route refused: {code}")),
                "{arguments:?}: {error}"
            );
            assert!(
                error.contains("ocorec: wrote unadmitted native route receipt r.json"),
                "{arguments:?}: {error}"
            );
            assert!(
                !error.contains("ocorec: wrote native route receipt"),
                "{arguments:?}: {error}"
            );
            let record: serde_json::Value =
                serde_json::from_slice(&std::fs::read(dir.join("r.json")).unwrap()).unwrap();
            assert_eq!(record["route"], "mir", "{arguments:?}");
            assert_eq!(
                record["admitted"], false,
                "the receipt of a refused module is the unadmitted one: {arguments:?}"
            );
            assert_eq!(record["artifact_sha256"], serde_json::Value::Null);
            for name in outputs {
                assert!(
                    !dir.join(name).exists(),
                    "a refused module must leave no artifact, stale or new: \
                     {arguments:?}: {name}"
                );
            }
        }
    }
}

/// The metadata diagnostics file is reserved as well. A route output that is
/// another name of the same file is refused before import, on both routes,
/// and the file is left as it was.
#[cfg(unix)]
#[test]
fn native_route_outputs_may_not_replace_the_metadata_diagnostics_file() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    std::fs::write(
        dir.join("m.ll"),
        b"target triple = \"x86_64-unknown-linux-gnu\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("meta.json"), b"old diagnostics").unwrap();
    std::fs::hard_link(dir.join("meta.json"), dir.join("linked.o")).unwrap();
    for route in [
        &["--native-route", "mir"][..],
        &["--native-route-receipt", "r.json"][..],
    ] {
        let arguments = [
            &[
                "m.ll",
                "--input-kind",
                "llvm-ir",
                "--llvm-metadata-diagnostics",
                "meta.json",
                "-o",
                "linked.o",
            ][..],
            route,
        ]
        .concat();
        let refused = run(ocorec, &arguments, dir);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            refused.status.code() == Some(1)
                && stderr.contains(
                    "native route artifacts must not overwrite an input module, map or the compiler"
                ),
            "a route output that is another name of the metadata diagnostics file must be \
             refused: {arguments:?}: {refused:?}"
        );
        for name in ["meta.json", "linked.o"] {
            assert_eq!(
                std::fs::read(dir.join(name)).unwrap(),
                b"old diagnostics",
                "the refusal must leave the diagnostics file intact: {arguments:?}: {name}"
            );
        }
        assert!(!dir.join("r.json").exists(), "{arguments:?}");
    }
}

/// `route_module` with one more function, which branches indirectly to a
/// block address. The default emitter assembles its object with retained
/// block labels; the MIR route has no rule for an indirect branch.
#[cfg(unix)]
fn route_module_with_block_labels(triple: &str, abi: Option<&str>) -> Vec<u8> {
    let mut module: serde_json::Value =
        serde_json::from_slice(&route_module(triple, abi, false)).unwrap();
    module["functions"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "name":"cold", "linkage":"external",
            "signature":{"params":[], "result":1, "abi":"c", "variadic":false},
            "params":[], "entry":7,
            "blocks":[
                {"id":7, "instructions":[], "terminator":{"op":"indirect_branch",
                    "address":{"kind":"block_address","ty":3,"function":"cold","block":11},
                    "destinations":[11]}},
                {"id":11, "instructions":[], "terminator":{"op":"return",
                    "value":{"kind":"int","ty":1,"bits":"17"}}}]}));
    module["provenance"]["source_function_count"] = serde_json::json!(3);
    serde_json::to_vec(&module).unwrap()
}

/// For a module whose object needs retained block labels, the emitter
/// route's receipt still states the command that ran, label flag included: a
/// stand-in `clang` records its arguments and then runs the real one.
#[cfg(unix)]
#[test]
fn native_emitter_receipt_assembler_argv_keeps_the_block_label_flag() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let ocorec = env!("CARGO_BIN_EXE_ocorec");
    let clang = clang_on_path();
    let log = dir.join("assembler.argv");
    for path in [&log, &clang] {
        assert!(!path.to_str().unwrap().contains('\''), "{path:?}");
    }
    let path = stand_in_clang(
        &dir.join("bin"),
        &format!(
            "#!/bin/sh\nfor argument in \"$@\"; do printf '%s\\n' \"$argument\"; done > '{}'\nexec '{}' \"$@\"\n",
            log.display(),
            clang.display()
        ),
    );
    for (target, triple, abi) in [
        ("x86_64-unknown-none", "x86_64-unknown-linux-gnu", None),
        ("aarch64-unknown-none", "aarch64-unknown-linux-gnu", None),
        (
            "riscv64-unknown-none",
            "riscv64-unknown-linux-gnu",
            Some("lp64d"),
        ),
    ] {
        std::fs::write(
            dir.join("labelled.native.json"),
            route_module_with_block_labels(triple, abi),
        )
        .unwrap();
        let _ = std::fs::remove_file(&log);
        let arguments = [
            "labelled.native.json",
            "--input-kind",
            "native-ir",
            "--target",
            target,
            "--keep-asm",
            "-o",
            "out.o",
            "--native-route-receipt",
            "r.json",
        ];
        let compiled = run_with_path(ocorec, &arguments, dir, &path);
        assert!(compiled.status.success(), "{arguments:?}: {compiled:?}");
        let ran: Vec<String> = std::fs::read_to_string(&log)
            .expect("the stand-in assembler ran")
            .lines()
            .map(str::to_owned)
            .collect();
        assert!(
            ran.iter().any(|argument| argument == "-Wa,-L"),
            "the fixture's object must be assembled with retained block labels: {ran:?}"
        );
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("r.json")).unwrap()).unwrap();
        assert_eq!(record["route"], "native-emitter", "{target}");
        let reported: Vec<String> =
            serde_json::from_value(record["assembler_argv"].clone()).unwrap_or_default();
        assert_eq!(
            reported.first().map(String::as_str),
            Some("clang"),
            "the receipt names the assembler it selects: {target}"
        );
        let expected: Vec<String> = reported
            .iter()
            .skip(1)
            .map(|argument| match argument.as_str() {
                "<in>" => "out.s".to_owned(),
                "<out>" => "out.o".to_owned(),
                other => other.to_owned(),
            })
            .collect();
        assert_eq!(
            ran, expected,
            "the emitter receipt's assembler_argv must be exactly the command that ran, \
             block-label flag included: {target}"
        );
    }
}
