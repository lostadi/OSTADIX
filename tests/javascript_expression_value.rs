//! A JavaScript block that is one expression on one line evaluates to that
//! expression's value when it prints nothing. Printed output and every other
//! block keep the stdout contract, and no block runs twice.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use o_lang::value::OValue;
use serde_json::Value;

mod support;

const EXECUTORS: [&str; 2] = ["serial", "graph"];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Run one source through the freshly built `O --json`, capturing into files
/// so a full pipe cannot stall the wait.
fn run(source: &str, executor: &str) -> (bool, Value, String) {
    let stdout = tempfile::NamedTempFile::new().unwrap();
    let stderr = tempfile::NamedTempFile::new().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_O"))
        .args(["--json", "--executor", executor, "--eval", source])
        .arg(root().join("backends"))
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout.reopen().unwrap()))
        .stderr(Stdio::from(stderr.reopen().unwrap()))
        .spawn()
        .expect("launch freshly compiled O");
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("O did not finish within 60 s: {source}");
        }
        thread::sleep(Duration::from_millis(20));
    };
    let json =
        serde_json::from_str(&fs::read_to_string(stdout.path()).unwrap()).unwrap_or(Value::Null);
    let error = fs::read_to_string(stderr.path()).unwrap();
    (status.success() && json["ok"] == true, json, error)
}

fn value(source: &str, executor: &str) -> OValue {
    let (ok, json, error) = run(source, executor);
    assert!(ok, "{executor}: {source}\n{json}\n{error}");
    serde_json::from_value(json["value"].clone()).expect("tagged OValue result")
}

fn failure(source: &str, executor: &str) -> String {
    let (ok, json, error) = run(source, executor);
    assert!(!ok, "{executor}: {source} unexpectedly succeeded\n{json}");
    format!("{json}\n{error}")
}

fn text_value(source: &str, executor: &str) -> String {
    let (ok, json, error) = run(source, executor);
    assert!(ok, "{executor}: {source}\n{json}\n{error}");
    assert_eq!(json["value"]["t"], "text", "{json}");
    json["value"]["v"]["utf8"].as_str().unwrap().to_owned()
}

/// A JSON string literal naming a fresh log file, for blocks that append to it.
fn log_file(directory: &tempfile::TempDir) -> (std::path::PathBuf, String) {
    let log = directory.path().join("effects.log");
    let literal = serde_json::to_string(log.to_str().unwrap()).unwrap();
    (log, literal)
}

#[test]
fn one_line_expression_returns_its_value() {
    if !support::require_runtime("node") {
        return;
    }
    for executor in EXECUTORS {
        assert_eq!(
            value("javascript^( 6 * 7 )_javascript", executor),
            OValue::int(42)
        );
        assert_eq!(
            value("javascript^( 6 * 7; )_javascript", executor),
            OValue::int(42),
            "one trailing semicolon is allowed"
        );
        assert_eq!(
            value("javascript^(\n6 * 7\n)_javascript", executor),
            OValue::int(42),
            "the text is trimmed before the one-line check"
        );
        assert_eq!(
            value("javascript^( \"42\" )_javascript", executor),
            OValue::str_("42"),
            "a string result stays text"
        );
        assert_eq!(
            value(
                "javascript^( \"a;b\".split(\";\").length )_javascript",
                executor
            ),
            OValue::int(2),
            "a semicolon inside a string literal does not count"
        );
        assert_eq!(
            value("javascript^( 2n ** 53n + 1n )_javascript", executor),
            OValue::int(9007199254740993),
            "BigInt keeps every digit"
        );
        assert_eq!(
            value(
                "javascript^( [1, 2.5, \"x\", null, true] )_javascript",
                executor
            ),
            OValue::list(vec![
                OValue::int(1),
                OValue::float(2.5),
                OValue::str_("x"),
                OValue::Null,
                OValue::bool_(true),
            ])
        );
        assert_eq!(
            value("javascript^( Promise.resolve(7) )_javascript", executor),
            OValue::int(7),
            "a promise is awaited"
        );
        assert_eq!(
            value(
                "javascript^( ({ then(resolve) { resolve(5) } }) )_javascript",
                executor
            ),
            OValue::int(5),
            "any thenable is awaited"
        );
        assert_eq!(
            value("javascript^( new Error(\"boom\") )_javascript", executor),
            OValue::str_("Error: boom"),
            "an Error comes back without a stack naming the temporary directory"
        );
        let map = text_value("javascript^( new Map([[1, 2]]) )_javascript", executor);
        assert!(map.starts_with("Map(1)"), "{map:?}");
        let nested = text_value("javascript^( [new Map([[1, 2]])] )_javascript", executor);
        assert!(
            nested.starts_with("[ Map(1)"),
            "a value JSON would change comes back as text, not [{{}}]: {nested:?}"
        );
        assert_eq!(
            value("javascript^( undefined )_javascript", executor),
            OValue::str_(""),
            "undefined keeps the empty result"
        );
    }
}

#[test]
fn spliced_values_do_not_change_which_rule_applies() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    for executor in EXECUTORS {
        assert_eq!(
            value(
                "let q = python^( 'a;b' )_python\njavascript^( encodeURIComponent($q) )_javascript",
                executor
            ),
            OValue::str_("a%3Bb")
        );
        assert_eq!(
            value(
                "let s = python^( 'O.native_x' )_python\njavascript^( $s.length )_javascript",
                executor
            ),
            OValue::int(10)
        );
    }
}

#[test]
fn values_json_would_change_come_back_as_text() {
    if !support::require_runtime("node") {
        return;
    }
    for executor in EXECUTORS {
        for (expression, shown) in [
            (
                "({ toJSON() { return 1 } })",
                "{ toJSON: [Function: toJSON] }",
            ),
            (
                "Object.defineProperty({ a: 1 }, \"b\", { value: 2 })",
                "{ a: 1 }",
            ),
            (
                "(n => ({ get x() { return n++ ? 1 : NaN } }))(0)",
                "{ x: [Getter] }",
            ),
        ] {
            let source = format!("javascript^( {expression} )_javascript");
            assert_eq!(
                text_value(&source, executor),
                shown,
                "{executor}: {expression}"
            );
        }
        // Node versions differ on brackets around a symbol key.
        let symbol = text_value(
            "javascript^( ({ [Symbol(\"s\")]: 1, a: 2 }) )_javascript",
            executor,
        );
        assert!(
            symbol.starts_with("{ a: 2, ") && symbol.contains("Symbol(s)"),
            "{symbol:?}"
        );
        let key = text_value("javascript^( ({ \"\\ud800\": 1 }) )_javascript", executor);
        assert!(
            key.starts_with("{ '"),
            "a lone surrogate key is not JSON text: {key:?}"
        );

        let directory = tempfile::tempdir().unwrap();
        let (log, literal) = log_file(&directory);
        let getter = format!(
            "javascript^( {{ get x() {{ return require(\"fs\").appendFileSync({literal}, \"g\") || 1 }} }} )_javascript"
        );
        assert_eq!(text_value(&getter, executor), "{ x: [Getter] }");
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            "g",
            "the getter runs once"
        );

        let errors = text_value("javascript^( [new Error(\"boom\")] )_javascript", executor);
        assert!(
            errors.contains("Error: boom") && errors.contains("(main.cjs:"),
            "{errors:?}"
        );
        assert!(
            !errors.contains("o-backend-script"),
            "no stack names the temporary directory: {errors:?}"
        );
    }
}

#[test]
fn native_calls_reach_the_bridge_whatever_the_string_scan_reads() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    // A quote in a comment, a regular expression or a template hides the rest
    // of a block from the string scan. A handle inside a list or map binding
    // still sends a block that mentions `O.native_` to the native bridge.
    let list = "let hs = python[7]^([O.native(lambda value: value + 2)])_python[7]\n";
    let map = "let hm = python[7]^({'f': O.native(lambda value: value + 2)})_python[7]\n";
    let blocks = [
        format!("{list}javascript^(\n// don't forget\nconsole.log(O.native_call(hs[0], 40))\n)_javascript"),
        format!("{list}javascript^( console.log(`${{O.native_call(hs[0], 40)}}`) )_javascript"),
        format!("{list}javascript^( console.log(/'/.test(\"x\") || O.native_call(hs[0], 40)) )_javascript"),
        format!("{map}javascript^(\n// don't forget\nconsole.log(O.native_call(hm.f, 40))\n)_javascript"),
    ];
    for executor in EXECUTORS {
        for source in &blocks {
            assert_eq!(
                value(source, executor),
                OValue::int(42),
                "{executor}: {source}"
            );
        }
    }
}

#[test]
fn nested_expression_still_shows_javascript_number_rounding() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    for executor in EXECUTORS {
        assert_eq!(
            value(
                "javascript^( python^(2**53 + 1)_python % 2 ? \"right\" : \"left\" )_javascript",
                executor
            ),
            OValue::str_("left"),
            "JavaScript reads 9007199254740993 as an even Number"
        );
        assert_eq!(
            value(
                "javascript^( python^(2**3 + 1)_python % 2 ? \"right\" : \"left\" )_javascript",
                executor
            ),
            OValue::str_("right")
        );
    }
}

#[test]
fn printed_output_keeps_the_stdout_contract() {
    if !support::require_runtime("node") {
        return;
    }
    for executor in EXECUTORS {
        assert_eq!(
            value("javascript^( console.log(\"hi\") )_javascript", executor),
            OValue::str_("hi")
        );
        assert_eq!(
            value(
                "javascript^( process.stdout.write(\"42\") )_javascript",
                executor
            ),
            OValue::int(42),
            "stdout wins over the expression's own value"
        );
        assert_eq!(
            value(
                "javascript^(\nconst base = 6\nbase * 7\n)_javascript",
                executor
            ),
            OValue::str_(""),
            "several statements still return only what they print"
        );
        assert_eq!(
            value("javascript^( const base = 6 )_javascript", executor),
            OValue::str_("")
        );
    }
}

#[test]
fn no_block_runs_twice() {
    if !support::require_runtime("node") {
        return;
    }
    for executor in EXECUTORS {
        let directory = tempfile::tempdir().unwrap();
        let (log, log_literal) = log_file(&directory);
        // A block and a label both fail to compile as one expression, then run
        // as statements. Each appends one letter, so a second run would show.
        let block = format!(
            "javascript^( {{ require(\"fs\").appendFileSync({log_literal}, \"b\") }} )_javascript"
        );
        let label = format!(
            "javascript^( effect: require(\"fs\").appendFileSync({log_literal}, \"l\") )_javascript"
        );
        assert_eq!(value(&block, executor), OValue::str_(""));
        assert_eq!(value(&label, executor), OValue::str_(""));
        // An expression that removes its own temporary directory once it has
        // run still runs only once: the started signal is not a file.
        let removes = format!(
            "javascript^( (require(\"fs\").appendFileSync({log_literal}, \"x\"), require(\"fs\").rmSync(__dirname, {{ recursive: true }})) )_javascript"
        );
        assert_eq!(value(&removes, executor), OValue::str_(""));
        // A runtime failure after an effect is an error, not a second try.
        let fails = format!(
            "javascript^( (require(\"fs\").appendFileSync({log_literal}, \"r\"), missingName) )_javascript"
        );
        let error = failure(&fails, executor);
        assert!(error.contains("ReferenceError"), "{error}");
        assert_eq!(fs::read_to_string(&log).unwrap(), "blxr", "{executor}");
    }
}

#[test]
fn failing_expressions_still_fail() {
    if !support::require_runtime("node") {
        return;
    }
    for executor in EXECUTORS {
        let missing = failure("javascript^( missingName + 1 )_javascript", executor);
        assert!(missing.contains("ReferenceError"), "{missing}");
        let rejected = failure(
            "javascript^( Promise.reject(new Error(\"boom from the promise\")) )_javascript",
            executor,
        );
        assert!(rejected.contains("boom from the promise"), "{rejected}");
        let syntax = failure("javascript^( 1 + )_javascript", executor);
        assert!(syntax.contains("SyntaxError"), "{syntax}");
    }
}
