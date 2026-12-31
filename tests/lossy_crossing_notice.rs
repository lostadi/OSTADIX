//! A value hole that writes an integer its receiver cannot hold exactly says
//! so on stderr. The run itself does not change: the same value comes back
//! with the same exit status and the same JSON, so the recorded fidelity
//! witnesses still complete. `O` and `o run` give the same notice.

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine as _};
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

/// Build an `o` invocation whose run records stay inside `state`.
fn front_door(state: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_o-cli"));
    command
        .args(args)
        .env("XDG_STATE_HOME", state)
        .env("O_BACKENDS_DIR", root().join("backends"))
        .env_remove("O_CROSSING_WARNINGS")
        .stdin(Stdio::null());
    command
}

/// Run one source through the freshly built `o run`.
fn o_run(source: &str, options: &[&str], notices: Option<&str>) -> Output {
    let state = tempfile::tempdir().unwrap();
    let program = state.path().join("program.O");
    fs::write(&program, source).unwrap();
    let mut command = front_door(state.path(), &["run", program.to_str().unwrap()]);
    command.args(options);
    if let Some(setting) = notices {
        command.env("O_CROSSING_WARNINGS", setting);
    }
    command.output().expect("launch freshly compiled o")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The newest run recorded in `state`: its disposition and its stderr.
fn last_recorded_run(state: &Path) -> (String, Vec<u8>) {
    let inspection = front_door(state, &["inspect", "last-run"])
        .output()
        .expect("inspect the recorded run");
    let inspection: Value = serde_json::from_slice(&inspection.stdout).expect("recorded run");
    let record = &inspection["record"];
    let disposition = record["disposition"].as_str().expect("disposition");
    let retained = record["stderr"]["retained"]
        .as_str()
        .expect("retained stderr");
    (disposition.to_owned(), STANDARD.decode(retained).unwrap())
}

fn names_the_rounded_integer(stderr: &str) -> bool {
    stderr.contains("warning: lossy crossing into javascript at P")
        && stderr.contains(
            "$big holds 9007199254740993, outside the receiver's exact integer range \
             [-2^53, 2^53]; a binary64 receiver holds 9007199254740992",
        )
}

#[test]
fn o_run_gives_the_same_notice_and_the_run_is_unchanged() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    for executor in EXECUTORS {
        for recording in [&[][..], &["--no-record"]] {
            let options = [&["--executor", executor], recording].concat();
            let noted = o_run(ROUNDED_IN_JAVASCRIPT, &options, None);
            let stderr = text(&noted.stderr);
            assert!(noted.status.success(), "{options:?}: {stderr}");
            assert!(names_the_rounded_integer(&stderr), "{options:?}: {stderr}");
            assert!(
                stderr.contains("O_CROSSING_WARNINGS=off silences this notice"),
                "{options:?}: {stderr}"
            );
            assert!(
                text(&noted.stdout).contains("9007199254740992"),
                "{options:?}: the run still completes on the rounded value"
            );

            let silenced = o_run(ROUNDED_IN_JAVASCRIPT, &options, Some("off"));
            assert!(silenced.status.success(), "{options:?}");
            assert_eq!(silenced.stdout, noted.stdout, "{options:?}");
            assert!(
                !text(&silenced.stderr).contains("lossy crossing"),
                "{options:?}: {}",
                text(&silenced.stderr)
            );
        }
    }
}

#[test]
fn o_run_stays_quiet_when_the_receiver_holds_the_integer() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    let exact = "O^(\n\
        let n = python^(2**53)_python\n\
        javascript^( console.log(String($n)) )_javascript\n\
        )_O";
    let output = o_run(exact, &[], None);
    let stderr = text(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(!stderr.contains("lossy crossing"), "{stderr}");
}

#[test]
fn a_failed_o_run_names_the_integer_before_the_error() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    let source = "O^(\n\
        let big = python^(2**53 + 1)_python\n\
        javascript^( throw new Error('no order ' + $big) )_javascript\n\
        )_O";
    for executor in EXECUTORS {
        let output = o_run(source, &["--executor", executor], None);
        let stderr = text(&output.stderr);
        assert!(!output.status.success(), "{executor}: {stderr}");
        assert!(names_the_rounded_integer(&stderr), "{executor}: {stderr}");
        assert!(
            stderr.find("lossy crossing") < stderr.find("no order 9007199254740992"),
            "{executor}: {stderr}"
        );
    }
}

#[test]
fn o_run_json_stays_one_envelope_and_the_record_keeps_the_notice() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    let state = tempfile::tempdir().unwrap();
    let program = state.path().join("program.O");
    fs::write(&program, ROUNDED_IN_JAVASCRIPT).unwrap();
    let output = front_door(state.path(), &["run", program.to_str().unwrap(), "--json"])
        .output()
        .expect("launch freshly compiled o");
    let stderr = text(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let summary: Value = serde_json::from_slice(&output.stdout).expect("one JSON envelope");
    assert_eq!(summary["disposition"], "succeeded");
    assert!(!text(&output.stdout).contains("lossy crossing"));
    assert!(names_the_rounded_integer(&stderr), "{stderr}");

    assert_eq!(
        last_recorded_run(state.path()),
        ("succeeded".to_owned(), output.stderr)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_notice_that_cannot_be_written_does_not_stop_the_run() {
    if !support::require_runtimes(&["python3", "node"]) {
        return;
    }
    let full = || Stdio::from(fs::File::options().write(true).open("/dev/full").unwrap());
    let state = tempfile::tempdir().unwrap();
    let program = state.path().join("program.O");
    fs::write(&program, ROUNDED_IN_JAVASCRIPT).unwrap();
    let program = program.to_str().unwrap();

    let evaluator = Command::new(env!("CARGO_BIN_EXE_O"))
        .arg(program)
        .arg(root().join("backends"))
        .env_remove("O_CROSSING_WARNINGS")
        .stdin(Stdio::null())
        .stderr(full())
        .output()
        .expect("launch freshly compiled O");
    let o_run = |options: &[&str]| {
        front_door(state.path(), &[&["run", program], options].concat())
            .stderr(full())
            .output()
            .expect("launch freshly compiled o")
    };
    for (command, output) in [
        ("O", evaluator),
        ("o run --no-record", o_run(&["--no-record"])),
        ("o run", o_run(&[])),
    ] {
        assert!(output.status.success(), "{command}: {}", output.status);
        assert!(
            text(&output.stdout).contains("9007199254740992"),
            "{command}: {}",
            text(&output.stdout)
        );
    }

    let (disposition, recorded) = last_recorded_run(state.path());
    assert_eq!(disposition, "succeeded");
    assert!(
        names_the_rounded_integer(&text(&recorded)),
        "the record keeps what stderr could not take: {}",
        text(&recorded)
    );
}
