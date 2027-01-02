//! A `lua^(...)_lua` block runs on a real Lua interpreter. O values arrive as
//! Lua globals with their types, printed output becomes the result, and a value
//! Lua cannot hold fails the line that reads it instead of reading as nil.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use o_lang::value::OValue;
use serde_json::Value;

mod support;

const EXECUTORS: [&str; 2] = ["serial", "graph"];

/// Run one source through the freshly built `O --json`, capturing into files
/// so a full pipe cannot stall the wait.
fn run_with(
    source: &str,
    executor: &str,
    configure: impl FnOnce(&mut Command),
) -> (bool, Value, String) {
    let stdout = tempfile::NamedTempFile::new().unwrap();
    let stderr = tempfile::NamedTempFile::new().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_O"));
    command
        .args(["--json", "--executor", executor, "--eval", source])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("backends"))
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout.reopen().unwrap()))
        .stderr(Stdio::from(stderr.reopen().unwrap()));
    configure(&mut command);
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

fn value(source: &str, executor: &str) -> OValue {
    let (ok, json, error) = run_with(source, executor, |_| {});
    assert!(ok, "{executor}: {source}\n{json}\n{error}");
    serde_json::from_value(json["value"].clone()).expect("tagged OValue result")
}

fn failure(source: &str, executor: &str) -> String {
    let (ok, json, error) = run_with(source, executor, |_| {});
    assert!(!ok, "{executor}: {source} unexpectedly succeeded\n{json}");
    format!("{json}\n{error}")
}

#[test]
fn printed_output_is_the_result() {
    if !support::require_runtime("lua") {
        return;
    }
    for executor in EXECUTORS {
        assert_eq!(
            value("lua^( print(\"hello\") )_lua", executor),
            OValue::str_("hello")
        );
        assert_eq!(value("lua^( print(6 * 7) )_lua", executor), OValue::int(42));
        assert_eq!(
            value("lua^( print(7 // 2, 7 / 2) )_lua", executor),
            OValue::str_("3\t3.5"),
            "integers and floats are separate types"
        );
        assert_eq!(
            value("lua^( io.write(\"[1, 2]\") )_lua", executor),
            OValue::list(vec![OValue::int(1), OValue::int(2)]),
            "printed JSON is data"
        );
    }
}

#[test]
fn values_arrive_as_globals_with_their_types() {
    if !support::require_runtimes(&["lua", "python3"]) {
        return;
    }
    let source = r#"O^(
let xs = python^([1, 2.0, "two", [True, {"k v": "deep"}]])_python
let high = python^(2**63 - 1)_python
let low = python^(-(2**63))_python
let text = python^("a\n\"b\"\\\0" + "9\r\u00e9")_python
let none = python^(None)_python
let end = python^(3)_python
lua^(
assert(#xs == 4)
assert(math.type(xs[1]) == "integer" and math.type(xs[2]) == "float")
assert(xs[3] == "two" and xs[4][1] == true and xs[4][2]["k v"] == "deep")
assert(high == math.maxinteger and low == math.mininteger)
assert(math.type(low) == "integer")
assert(text == "a\n\"b\"\\\0" .. "9\r\xc3\xa9")
assert(none == nil)
-- `end` is a Lua keyword, so the O value named `end` is reached by name.
assert(_G["end"] == 3)
print("every value arrived")
)_lua
)_O"#;
    for executor in EXECUTORS {
        assert_eq!(
            value(source, executor),
            OValue::str_("every value arrived"),
            "{executor}"
        );
    }
}

#[test]
fn a_value_lua_cannot_hold_fails_only_the_line_that_reads_it() {
    if !support::require_runtimes(&["lua", "python3"]) {
        return;
    }
    for executor in EXECUTORS {
        let unread = "O^(\n\
             let big = python^(2**63)_python\n\
             lua^(\nlocal row = { big = 1 }\nprint(row.big)\n)_lua\n\
             )_O";
        assert_eq!(
            value(unread, executor),
            OValue::int(1),
            "{executor}: a field with the same name is not a read of the value"
        );
        let read = "O^(\n\
             let big = python^(2**63)_python\n\
             lua^(\nprint(1)\nprint(big)\n)_lua\n\
             )_O";
        let error = failure(read, executor);
        assert!(
            error.contains("main.lua:3: lua binding `big` has an unsupported numeric value"),
            "{executor}: {error}"
        );
    }
}

#[test]
fn an_o_value_hides_the_lua_global_of_the_same_name() {
    if !support::require_runtimes(&["lua", "python3"]) {
        return;
    }
    for executor in EXECUTORS {
        // Lua's own `table` must not stand in for a value that was refused.
        let refused = "O^(\n\
             let table = python^([[\"Ada\", 36], [\"Bo\", None]])_python\n\
             lua^(\nfor _, row in ipairs(table) do print(row[1]) end\n)_lua\n\
             )_O";
        let error = failure(refused, executor);
        assert!(
            error.contains("main.lua:2: lua binding `table[2][2]` is null"),
            "{executor}: {error}"
        );
        // Setting one value must not depend on a global another one replaced.
        let replaced = "O^(\n\
             let math = python^({\"algebra\": 90})_python\n\
             let n = python^(-(2**63))_python\n\
             lua^( print(math.algebra, n) )_lua\n\
             )_O";
        assert_eq!(
            value(replaced, executor),
            OValue::str_("90\t-9223372036854775808"),
            "{executor}"
        );
        let reason = "O^(\n\
             let error = python^(\"disk full\")_python\n\
             let gap = python^([None])_python\n\
             lua^(\nassert(error == \"disk full\")\nprint(gap)\n)_lua\n\
             )_O";
        let error = failure(reason, executor);
        assert!(
            error.contains("main.lua:3: lua binding `gap[1]` is null"),
            "{executor}: {error}"
        );
    }
}

#[test]
fn errors_name_the_blocks_own_lines() {
    if !support::require_runtimes(&["lua", "python3"]) {
        return;
    }
    for executor in EXECUTORS {
        // The binding is set on the blank rest of the `lua^(` line.
        let source = "O^(\n\
             let n = python^(5)_python\n\
             lua^(\nlocal double = n * 2\nerror(\"boom \" .. double)\n)_lua\n\
             )_O";
        let error = failure(source, executor);
        assert!(error.contains("main.lua:3: boom 10"), "{executor}: {error}");
    }
}

#[test]
fn a_dollar_hole_is_refused_before_anything_runs() {
    for executor in EXECUTORS {
        let error = failure(
            "O^(\nlet n = text^(5)_text\nlua^( print($n) )_lua\n)_O",
            executor,
        );
        assert!(
            error.contains("foreign value splice in `lua` rejected"),
            "{executor}: {error}"
        );
    }
}

#[test]
fn an_interpreter_without_64_bit_integers_is_refused() {
    if !support::require_runtime("lua") {
        return;
    }
    for executor in EXECUTORS {
        // Lua runs LUA_INIT first. Taking away `math.type`, which came with
        // Lua 5.3, leaves what an older interpreter looks like to the block.
        let (ok, json, error) = run_with("lua^( print(7 // 2) )_lua", executor, |command| {
            command.env("LUA_INIT", "math.type = nil; _VERSION = 'Lua 5.1'");
        });
        assert!(!ok, "{executor}: {json}");
        let report = format!("{json}\n{error}");
        assert!(
            report.contains("Lua 5.1 is too old for a lua block, which needs Lua 5.3 or newer"),
            "{executor}: {report}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_versioned_interpreter_name_is_enough() {
    if !support::require_runtime("lua") {
        return;
    }
    let bin = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(which::which("lua").unwrap(), bin.path().join("lua5.4")).unwrap();
    for executor in EXECUTORS {
        let (ok, json, error) = run_with("lua^( print(\"found\") )_lua", executor, |command| {
            command.env("PATH", bin.path());
        });
        assert!(ok, "{executor}: {json}\n{error}");
        assert_eq!(json["value"]["v"]["utf8"], "found", "{executor}");
    }
}
