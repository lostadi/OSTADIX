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
