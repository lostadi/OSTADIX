//! A value hole that writes an integer its receiver cannot hold exactly says
//! so on stderr. The run itself does not change: the same value comes back
//! with the same exit status and the same JSON, so the recorded fidelity
//! witnesses still complete.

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
/// so a full pipe cannot stall the wait. The notice setting is always given
/// explicitly so the caller's environment cannot decide the outcome.
fn run(source: &str, executor: &str, notices: Option<&str>) -> (bool, Value, String) {
    let stdout = tempfile::NamedTempFile::new().unwrap();
    let stderr = tempfile::NamedTempFile::new().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_O"));
    command
        .args(["--json", "--executor", executor, "--eval", source])
        .arg(root().join("backends"))
        .env_remove("O_CROSSING_WARNINGS")
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout.reopen().unwrap()))
        .stderr(Stdio::from(stderr.reopen().unwrap()));
    if let Some(setting) = notices {
        command.env("O_CROSSING_WARNINGS", setting);
    }
    let mut child = command.spawn().expect("launch freshly compiled O");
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

fn value_of(json: &Value) -> OValue {
    serde_json::from_value(json["value"].clone()).expect("tagged OValue result")
}

const ROUNDED_IN_JAVASCRIPT: &str = "O^(\n\
    let big = python^(2**53 + 1)_python\n\
    javascript^( console.log(String($big)) )_javascript\n\
    )_O";

#[test]
fn a_rounded_integer_is_named_on_stderr_and_the_run_is_unchanged() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    for executor in EXECUTORS {
        let (ok, json, stderr) = run(ROUNDED_IN_JAVASCRIPT, executor, None);
        assert!(ok, "{executor}\n{json}\n{stderr}");
        assert_eq!(
            value_of(&json),
            OValue::int(9007199254740992),
            "{executor}: the witness still completes on the rounded value"
        );
        assert!(
            stderr.contains("warning: lossy crossing into javascript at P"),
            "{executor}: {stderr}"
        );
        assert!(
            stderr.contains(
                "$big holds 9007199254740993, outside the receiver's exact integer range \
                 [-2^53, 2^53]; a binary64 receiver holds 9007199254740992"
            ),
            "{executor}: {stderr}"
        );
        assert!(
            stderr.contains("O_CROSSING_WARNINGS=off silences this notice"),
            "{executor}: {stderr}"
        );

        let (ok, silenced_json, silenced) = run(ROUNDED_IN_JAVASCRIPT, executor, Some("off"));
        assert!(ok, "{executor}\n{silenced_json}\n{silenced}");
        assert_eq!(value_of(&silenced_json), value_of(&json), "{executor}");
        assert!(
            !silenced.contains("lossy crossing"),
            "{executor}: {silenced}"
        );
    }
}

#[test]
fn nested_positions_are_reported_with_their_paths() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    let source = "O^(\n\
        let rows = python^([1, 2**53 + 1, {\"k\": 2**53 + 3}])_python\n\
        javascript^( console.log(String($rows.length)) )_javascript\n\
        )_O";
    for executor in EXECUTORS {
        let (ok, json, stderr) = run(source, executor, None);
        assert!(ok, "{executor}\n{json}\n{stderr}");
        assert_eq!(value_of(&json), OValue::int(3), "{executor}");
        assert!(
            stderr.contains("$rows[1] holds 9007199254740993,"),
            "{executor}: {stderr}"
        );
        assert!(
            stderr.contains("$rows[2].k holds 9007199254740995,")
                && stderr.contains("a binary64 receiver holds 9007199254740996"),
            "{executor}: {stderr}"
        );
    }
}

#[test]
fn exact_values_and_receivers_that_hold_every_integer_stay_quiet() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    for executor in EXECUTORS {
        for source in [
            // On the edge of the interval.
            "O^(\nlet n = python^(2**53)_python\n\
             javascript^( console.log(String($n)) )_javascript\n)_O",
            // Beyond the interval, but binary64 represents it exactly.
            "O^(\nlet n = python^(2**60)_python\n\
             javascript^( console.log(String($n)) )_javascript\n)_O",
            // Python holds every integer.
            "O^(\nlet n = python^(2**53 + 1)_python\npython^( $n + 0 )_python\n)_O",
        ] {
            let (ok, json, stderr) = run(source, executor, None);
            assert!(ok, "{executor}: {source}\n{json}\n{stderr}");
            assert!(
                !stderr.contains("lossy crossing"),
                "{executor}: {source}\n{stderr}"
            );
        }
    }
}

#[test]
fn an_integer_beyond_sqlite_range_is_named_too() {
    if !support::require_runtimes(&["python3", "sqlite3"]) {
        return;
    }
    let source = "O^(\n\
        let huge = python^(2**63 + 1)_python\n\
        sql^( SELECT $huge AS v; )_sql\n\
        )_O";
    for executor in EXECUTORS {
        let (ok, json, stderr) = run(source, executor, None);
        assert!(ok, "{executor}\n{json}\n{stderr}");
        assert!(
            stderr.contains("warning: lossy crossing into sql at P")
                && stderr.contains(
                    "$huge holds 9223372036854775809, outside the receiver's exact integer \
                     range [-2^63, 2^63 - 1]"
                ),
            "{executor}: {stderr}"
        );
    }
}

#[test]
fn one_value_in_two_holes_of_a_block_is_reported_once() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    let source = "O^(\n\
        let big = python^(2**53 + 1)_python\n\
        javascript^(\n\
        const a = $big;\n\
        const b = $big;\n\
        console.log(String(a + b));\n\
        )_javascript\n\
        )_O";
    for executor in EXECUTORS {
        let (ok, json, stderr) = run(source, executor, None);
        assert!(ok, "{executor}\n{json}\n{stderr}");
        assert_eq!(
            value_of(&json),
            OValue::int(18014398509481984),
            "{executor}"
        );
        assert_eq!(
            stderr.matches("warning: lossy crossing").count(),
            1,
            "{executor}: {stderr}"
        );
    }
}
