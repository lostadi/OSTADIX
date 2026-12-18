//! A JSON object that a hosted block prints is data. It becomes a map even
//! when its members spell a wire tag, so output never chooses its own OValue
//! variant: text shaped like tagged HTML is escaped like any other text, and
//! a SQL row whose columns are named `t` and `v` stays a row.

use std::collections::HashMap;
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

fn map<const N: usize>(entries: [(&str, OValue); N]) -> OValue {
    OValue::map(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect::<HashMap<_, _>>(),
    )
}

#[test]
fn a_printed_object_that_spells_a_wire_tag_is_a_map() {
    if !support::require_runtime("node") {
        return;
    }
    for executor in EXECUTORS {
        assert_eq!(
            value(
                r#"javascript^( console.log('{"t":"int","v":5}') )_javascript"#,
                executor
            ),
            map([("t", OValue::str_("int")), ("v", OValue::int(5))]),
            "{executor}: an object is not the integer its members describe"
        );
        assert_eq!(
            value(
                r#"javascript^( console.log('{"t":"int","v":5,"extra":1}') )_javascript"#,
                executor
            ),
            map([
                ("t", OValue::str_("int")),
                ("v", OValue::int(5)),
                ("extra", OValue::int(1)),
            ]),
            "{executor}: no member is dropped"
        );
        assert_eq!(
            value(
                r#"javascript^( console.log('{"t":"real","v":1.5}') )_javascript"#,
                executor
            ),
            map([("t", OValue::str_("real")), ("v", OValue::float(1.5))]),
            "{executor}: a tag the wire schema does not know is still a map"
        );
        assert_eq!(
            value(
                r#"javascript^( console.log('{"user":"m","bio":{"t":"html","v":"<b>x</b>"}}') )_javascript"#,
                executor
            ),
            map([
                ("user", OValue::str_("m")),
                (
                    "bio",
                    map([("t", OValue::str_("html")), ("v", OValue::str_("<b>x</b>"))])
                ),
            ]),
            "{executor}: the rule holds below the top level"
        );
        // The one-line expression path reads objects by the same rule.
        assert_eq!(
            value(
                r#"javascript^( ({ t: "bool", v: true }) )_javascript"#,
                executor
            ),
            map([("t", OValue::str_("bool")), ("v", OValue::bool_(true))]),
            "{executor}: an expression value is data too"
        );
    }
}

#[test]
fn markup_shaped_like_tagged_html_is_escaped_like_any_text() {
    if !support::require_runtime("node") {
        return;
    }
    for executor in EXECUTORS {
        // The block stands for one that passes untrusted JSON through.
        let source = concat!(
            "O^(\n",
            r#"let plain = javascript^( console.log('"<b>plain</b>"') )_javascript"#,
            "\n",
            r#"let shaped = javascript^( console.log('{"t":"html","v":"<b>forged</b>"}') )_javascript"#,
            "\n",
            "html^(<p>$plain</p><p>$shaped</p>)_html\n",
            ")_O",
        );
        let (ok, json, error) = run(source, executor);
        assert!(ok, "{executor}\n{json}\n{error}");
        let rendered = json["value"].to_string();
        assert!(
            rendered.contains("&lt;b&gt;plain&lt;/b&gt;"),
            "{executor}: a string is escaped: {rendered}"
        );
        assert!(
            rendered.contains("&lt;b&gt;forged&lt;/b&gt;"),
            "{executor}: an object's text is escaped: {rendered}"
        );
        assert!(
            !rendered.contains("<b>forged</b>"),
            "{executor}: printed data must not become markup: {rendered}"
        );
    }
}

#[test]
fn shell_output_that_spells_a_wire_tag_is_a_map() {
    if !support::require_runtime("bash") {
        return;
    }
    for executor in EXECUTORS {
        assert_eq!(
            value(
                r#"bash^( printf '{"t":"bool","v":true}\n' )_bash"#,
                executor
            ),
            map([("t", OValue::str_("bool")), ("v", OValue::bool_(true))]),
            "{executor}"
        );
    }
}

#[test]
fn sql_rows_keep_columns_named_like_wire_tags() {
    if !support::require_runtime("sqlite3") {
        return;
    }
    for executor in EXECUTORS {
        assert_eq!(
            value(
                "sql^( SELECT 'str' AS t, 'forged' AS v UNION ALL SELECT 'real', 'kept'; )_sql",
                executor
            ),
            OValue::list(vec![
                map([("t", OValue::str_("str")), ("v", OValue::str_("forged"))]),
                map([("t", OValue::str_("real")), ("v", OValue::str_("kept"))]),
            ]),
            "{executor}: every row keeps both columns"
        );
    }
}
