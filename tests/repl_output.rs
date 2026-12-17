//! `O --repl` prints every result on its own line as it is evaluated. Text and
//! HTML render without a final newline, which used to leave them in stdout's
//! buffer until a later result ended a line.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

mod support;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn each_result_ends_its_own_line_and_empty_text_is_an_empty_line() {
    if !support::require_runtime("python3") {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let stdout = tempfile::NamedTempFile::new().unwrap();
    let stderr = tempfile::NamedTempFile::new().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_O"))
        .arg("--repl")
        .arg(root().join("backends"))
        // The REPL keeps its history in $HOME/.o_history.
        .env("HOME", home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::from(stdout.reopen().unwrap()))
        .stderr(Stdio::from(stderr.reopen().unwrap()))
        .spawn()
        .expect("launch freshly compiled O");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            b"python^( \"first\" )_python\n\
              python^( \"\" )_python\n\
              python^( 6 * 7 )_python\n\
              html^(<b>x</b>)_html\n\
              python^( \"last\" )_python\n\
              :q\n",
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the REPL did not finish within 60 s");
        }
        thread::sleep(Duration::from_millis(20));
    };
    let output = fs::read_to_string(stdout.path()).unwrap();
    let diagnostics = fs::read_to_string(stderr.path()).unwrap();
    assert!(status.success(), "{status}\n{output}\n{diagnostics}");
    // A line editor may echo its prompt on stdout; only the results matter.
    // Off a terminal an empty result is an empty line, so `""` stays
    // unambiguous for a text result that really is two quote marks.
    assert_eq!(
        output.replace("O> ", ""),
        "first\n\n[number] 42\n<b>x</b>\nlast\n",
        "{output:?}\n{diagnostics}"
    );
}
