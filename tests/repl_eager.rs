//! Eager blocks in `O --repl`: an opener typed alone runs each line as it is
//! entered, and the closed block is still the program a file would run.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

mod support;

fn backends() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("backends")
}

/// Type `input` into the REPL and return what stdout and stderr got.
fn type_into_repl(input: &str) -> (String, String) {
    let home = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_O"))
        .arg("--repl")
        .arg(backends())
        // The REPL keeps its history in $HOME/.o_history.
        .env("HOME", home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch freshly compiled O");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    let (stdout, stderr) = (text(output.stdout), text(output.stderr));
    assert!(
        output.status.success(),
        "{}\n{stdout}\n{stderr}",
        output.status
    );
    (stdout, stderr)
}

/// Run a program from a file. `None` is a failed run.
fn run_from_file(source: &str) -> Option<String> {
    let directory = tempfile::tempdir().unwrap();
    let program = directory.path().join("program.O");
    fs::write(&program, source).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_O"))
        .arg(&program)
        .arg(backends())
        .output()
        .unwrap();
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).unwrap())
}

/// Times differ from run to run; the rest of a record does not.
fn without_times(source: &str) -> String {
    let mut lines = Vec::new();
    for line in source.lines() {
        let time = line
            .strip_prefix("#(")
            .and_then(|rest| rest.split_once(") 20"))
            .filter(|(number, _)| number.bytes().all(|byte| byte.is_ascii_digit()));
        match time {
            Some((number, _)) => lines.push(format!("#({number}) TIME")),
            None if line.starts_with("#(0)> in ") => lines.push("#(0)> in DIRECTORY".into()),
            None if line.starts_with("#(0)> with ") => lines.push("#(0)> with VARIABLES".into()),
            None => lines.push(line.to_string()),
        }
    }
    lines.join("\n")
}

#[test]
fn each_line_runs_on_entry_and_its_runs_stay_under_it() {
    if !support::require_runtime("bash") {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("saved.O");
    let input = format!(
        ":eager on\n\
         bash^(\n\
         x=1\n\
         echo first\n\
         for n in 1 2; do\n\
         \x20 echo \"${{n}} of ${{x}}\"\n\
         done\n\
         ls /nonexistent-directory 2>/dev/null\n\
         :insert 2 echo inserted\n\
         :run 3\n\
         :edit 3 echo second\n\
         :off 5\n\
         :save {}\n\
         )_bash\n\
         :q\n",
        saved.display()
    );
    let (stdout, stderr) = type_into_repl(&input);
    let source = fs::read_to_string(&saved).unwrap();
    assert_eq!(
        without_times(&source),
        "bash^(\n\
         #(0) TIME\n\
         #(0)> in DIRECTORY\n\
         #(0)> with VARIABLES\n\
         x=1\n\
         #(1) TIME\n\
         echo inserted\n\
         #(1) TIME\n\
         #(1)> inserted\n\
         echo second\n\
         #(1) TIME\n\
         #(1)| echo first\n\
         #(1)> first\n\
         #(2) TIME\n\
         #(2)| echo first\n\
         #(2)> first\n\
         #(3) TIME\n\
         #(3)> second\n\
         for n in 1 2; do\n\
         \x20 echo \"${n} of ${x}\"\n\
         done\n\
         #(1) TIME\n\
         #(1)> 1 of 1\n\
         #(1)> 2 of 1\n\
         # ls /nonexistent-directory 2>/dev/null\n\
         #(1) TIME\n\
         #(1)| ls /nonexistent-directory 2>/dev/null\n\
         #(1)! exit 2\n\
         )_bash",
        "{stdout}\n{stderr}"
    );
    // The line that was typed first runs first, wherever it sits now.
    let times = source
        .lines()
        .filter(|line| line.starts_with("#(") && line.contains(") 20"))
        .map(|line| line.split_once(") ").unwrap().1)
        .collect::<Vec<_>>();
    let (start, x, inserted, first, again, edited, each, list) = (
        times[0], times[1], times[2], times[3], times[4], times[5], times[6], times[7],
    );
    let order = [start, x, first, each, list, inserted, again, edited];
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{order:?}");
    assert!(
        stderr.contains("lines ran again, out of order or are off now"),
        "{stderr}"
    );
    // The comments are comments: the saved block is the program it shows.
    assert_eq!(
        run_from_file(&source).as_deref(),
        Some("inserted\nsecond\n1 of 1\n2 of 1")
    );
    assert!(
        stdout.ends_with("inserted\nsecond\n1 of 1\n2 of 1\n"),
        "{stdout}"
    );
}

#[test]
fn a_closed_block_returns_what_its_text_returns_from_a_file() {
    if !support::require_runtime("bash") || !support::require_runtime("python3") {
        return;
    }
    let cases = [
        "bash^(\necho 4\necho 2\n)_bash",
        "bash^(\nprintf 4\necho 2\n)_bash",
        "bash^(\nfalse\necho \"status $?\"\n)_bash",
        "bash^(\ncd /\npwd\nexport A=b\nenv | grep '^A='\n)_bash",
        "bash^(\nset -u\nf() { echo \"f$1\"; }\nf 1\n)_bash",
        "bash^(\necho one\nreturn 0\n)_bash",
        "bash^(\necho one\nexit 0\n)_bash",
        "bash^(\necho one\nfalse\n)_bash",
        "bash^(\necho one\nreturn 3\n)_bash",
        "bash^(\necho one\nif then fi\necho two\n)_bash",
        "bash^(\necho $((1 / 0))\necho after\n)_bash",
        "bash^(\nset -e\nfalse\n)_bash",
        "bash^(\necho '{\"a\": [1, 2]}'\n)_bash",
        "bash^(\necho \"x\"python^(6 * 7)_python\n)_bash",
        "bash^(\necho '\\python^(1)_python \\$HOME \\)_bash'\n)_bash",
        "bash^(\n# nothing to run\n)_bash",
        "python^(\nx = 20\nx * 2 + 2\n)_python",
        "python^(\nprint('a')\nprint('b', end='')\n)_python",
        "python^(\nprint('a')\n'value'\n)_python",
        "python^(\n5\nx = 1\n)_python",
        "python^(\n__oval_result__ = [1, None]\nprint('later')\n7\n)_python",
        "python^(\ndef f(n):\n    return n + 1\n\nf(1)\n)_python",
        "python^(\nprint('a\\rb')\n)_python",
        "python^(\nprint('lost')\nraise SystemExit(0)\n)_python",
        "python^(\nraise SystemExit(3)\n)_python",
        "python^(\nx = 1\nx[0]\n)_python",
        "python^(\nimport sys\nsys.stdin.read() or 'nothing typed'\n)_python",
        "python^(\ninput('name? ')\n)_python",
    ];
    let mut input = String::from(":eager on\n");
    for case in cases {
        input.push_str("text^(==)_text\n");
        input.push_str(case);
        input.push('\n');
    }
    input.push_str(":q\n");
    let (stdout, stderr) = type_into_repl(&input);
    let answers = stdout.split("==\n").skip(1).collect::<Vec<_>>();
    assert_eq!(answers.len(), cases.len(), "{stdout}\n{stderr}");
    for (case, answer) in cases.iter().zip(answers) {
        // A line that leaves the block closes it, so the closer that this
        // test still types comes back as text.
        let leaves = ["exit", "return", "SystemExit", "set -e"]
            .iter()
            .any(|word| case.contains(word) && !case.contains("return n"));
        let closer = case.rsplit('\n').next().unwrap();
        let value = answer
            .lines()
            .filter(|line| !line.starts_with("#(") && !(leaves && *line == closer))
            .collect::<Vec<_>>()
            .join("\n");
        let expected = run_from_file(case).unwrap_or_default();
        assert_eq!(
            value,
            expected.strip_suffix('\n').unwrap_or(&expected),
            "{case}\n{answer}\n{stderr}"
        );
    }
}

#[test]
fn a_line_that_fails_can_be_changed_and_the_block_goes_on() {
    if !support::require_runtime("bash") || !support::require_runtime("python3") {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("saved.O");
    let (stdout, stderr) = type_into_repl(&format!(
        ":eager on\n\
         let answer = python^(42)_python\n\
         bash^(\n\
         kept=yes\n\
         if then fi\n\
         echo $unset\n\
         return 3\n\
         echo $answer\n\
         :off 2\n\
         :edit 3 echo \"${{kept}}\"\n\
         :off 4\n\
         :save {}\n\
         )_bash\n\
         :q\n",
        saved.display()
    ));
    assert!(
        stdout.contains("#(1)! bash: line 1: syntax error"),
        "{stdout}"
    );
    assert!(
        stdout.ends_with("#(1)! returned 3\n#(1)> 42\n#(2)> yes\nyes\n"),
        "{stdout}\n{stderr}"
    );
    assert!(
        stderr.contains("not run: $unset is an O variable and nothing has set it"),
        "{stderr}"
    );
    // A line that could not start is not in the block. A line that is off is
    // a comment, and no value goes into a comment.
    let source = fs::read_to_string(&saved).unwrap();
    assert!(!source.contains("unset"), "{source}");
    assert!(source.contains("\n# echo \\$answer\n"), "{source}");
    assert_eq!(run_from_file(&source).as_deref(), Some("yes"));
}

#[test]
fn a_frozen_block_waits_for_its_closer_and_keeps_its_indentation() {
    if !support::require_runtime("bash") || !support::require_runtime("python3") {
        return;
    }
    let (stdout, stderr) = type_into_repl(
        ":eager on\n\
         O^(\n\
         \x20 bash[0]^(\n\
         \x20   x=1\n\
         \x20 )_bash[0]\n\
         \x20 python^(\n\
         \x20   for n in range(2):\n\
         \x20       print(n)\n\
         \x20 )_python\n\
         )_O\n\
         :q\n",
    );
    assert_eq!(stdout, "0\n1\n", "{stderr}");
    assert!(!stderr.contains("error"), "{stderr}");
}

#[test]
fn piped_input_keeps_whole_blocks_until_it_asks() {
    if !support::require_runtime("bash") {
        return;
    }
    let block = "bash^(\necho hi\n)_bash\n";
    let (stdout, _) = type_into_repl(&format!("{block}:eager on\n{block}:eager off\n{block}:q\n"));
    assert_eq!(stdout, "hi\n#(1)> hi\nhi\nhi\n");
}

#[test]
fn what_a_line_printed_cannot_become_syntax() {
    if !support::require_runtime("bash") {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("saved.O");
    // Octal keeps the O syntax out of the line that is typed.
    let (stdout, stderr) = type_into_repl(&format!(
        ":eager on\nbash^(\nprintf 'bash\\136(touch {0}\\051_bash \\044HOME \\051_bash\\r\\033[2J'\n:save {0}\n)_bash\n:q\n",
        saved.display()
    ));
    let source = fs::read_to_string(&saved).unwrap();
    let record = source
        .lines()
        .find(|line| line.starts_with("#(1)>"))
        .unwrap_or_else(|| panic!("{source}\n{stdout}\n{stderr}"));
    assert!(record.contains("\\bash^(touch"), "{record}");
    assert!(record.contains("\\$HOME \\)_bash\\r\\u{1b}[2J"), "{record}");
    let value = run_from_file(&source).expect("the saved block still parses and runs");
    assert!(value.starts_with("bash^(touch"), "{value:?}");
}

#[test]
fn a_block_keeps_or_drops_its_environment_as_its_tag_says() {
    if !support::require_runtime("bash") {
        return;
    }
    let (stdout, stderr) = type_into_repl(
        ":eager on\n\
         let answer = bash[4]^(\n\
         kept=yes\n\
         echo 42\n\
         )_bash[4]\n\
         bash^(\n\
         lost=yes\n\
         )_bash\n\
         bash[4]^(echo \"${kept:-no}\")_bash[4]\n\
         bash^(echo \"${lost:-no}\")_bash\n\
         bash^(echo $answer)_bash\n\
         :q\n",
    );
    assert_eq!(
        stdout, "#(1)> 42\n[number] 42\n\nyes\nno\n[number] 42\n",
        "{stderr}"
    );
}

/// The two ends of a new terminal: what a person types goes into the first.
#[cfg(unix)]
fn terminal() -> (fs::File, fs::File) {
    use std::os::fd::FromRawFd;
    let (mut person, mut program) = (0, 0);
    // SAFETY: openpty fills in both descriptors before it returns 0, and
    // nothing else owns them.
    unsafe {
        let made = libc::openpty(
            &mut person,
            &mut program,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        assert_eq!(made, 0, "{}", std::io::Error::last_os_error());
        (
            fs::File::from_raw_fd(person),
            fs::File::from_raw_fd(program),
        )
    }
}

#[cfg(unix)]
#[test]
fn a_terminal_runs_every_line_typed_ahead() {
    if !support::require_runtime("bash") {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let (mut person, program) = terminal();
    let mut child = Command::new(env!("CARGO_BIN_EXE_O"))
        .arg("--repl")
        .arg(backends())
        .env("HOME", home.path())
        .env("TERM", "xterm")
        .stdin(program.try_clone().unwrap())
        .stdout(program.try_clone().unwrap())
        .stderr(program)
        .spawn()
        .unwrap();
    let mut screen = person.try_clone().unwrap();
    let screen = std::thread::spawn(move || {
        let mut shown = Vec::new();
        let mut part = [0; 4096];
        // Reading fails once the program's end is closed.
        while let Ok(length @ 1..) = std::io::Read::read(&mut screen, &mut part) {
            shown.extend_from_slice(&part[..length]);
        }
        String::from_utf8_lossy(&shown).into_owned()
    });
    person
        .write_all(b"bash^(\rsleep 0.5; echo one\recho two\recho three\r)_bash\r:q\r")
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let shown = screen.join().unwrap();
    assert!(status.is_some_and(|status| status.success()), "{shown}");
    let at = [
        "one\r\n",
        "two\r\n",
        "three\r\n",
        "returns those 3 lines of output",
    ]
    .map(|text| {
        shown
            .find(&format!("\u{1b}[0m{text}"))
            .or_else(|| shown.find(text))
    });
    assert!(at.is_sorted() && at[0].is_some(), "{at:?}\n{shown}");
}
