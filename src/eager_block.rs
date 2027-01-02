//! Eager blocks for `O --repl`.
//!
//! An opener typed alone, such as `bash^(`, opens the block. Each line then
//! runs as soon as it is entered, in one process that lasts until the block
//! closes. `O^(` and the other openers still wait for their closer, so the
//! opener itself says which way a block runs.
//!
//! What a line did is kept under it as comments in the block's own language.
//! The block is therefore ordinary O source, and runs from a file as it
//! stands:
//!
//! ```text
//! ls
//! #(1) 2027-01-01T23:41:09.120-05:00
//! #(1)> README.md
//! ```
//!
//! `#(n) TIME` is run n of the line above it. `#(n)>` is what that run printed
//! or returned. `#(n)!` is its stderr, its exception or its exit status.
//! `#(n)|` is the line as it read then, when it has been edited since. Run 0
//! is where the block started. The state a run saw is every run with an
//! earlier time, wherever that sits in the block, because a line can run again
//! after the lines below it.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use rustyline::{error::ReadlineError, DefaultEditor};
use sha2::{Digest, Sha256};

use o_lang::backend;
use o_lang::backend_state::{EagerLineV1, EagerValueSourceV1};
use o_lang::environment::{eager_block_env_id, EnvironmentRefV2};
use o_lang::eval::Evaluator;
use o_lang::ir::BackendRegistry;
use o_lang::parser::{escape_typed_body_literal, ONode, Parser};
use o_lang::value::OValue;

use crate::run_signals::{self, RunSignals};

/// The line-comment sign of every language with eager lines.
const COMMENT: &str = "#";

/// A block opener typed alone on a line, such as `bash^(`, `python[0]^(` or
/// `let files = bash^(`.
#[derive(Clone, Debug, PartialEq)]
pub struct Opener {
    /// The name that a `let` before the opener gives the block's value.
    binding: Option<String>,
    /// The tag as typed. The closer repeats it.
    tag: String,
    canonical: String,
    /// The persistent environment the tag names, if it names one.
    env_id: Option<u32>,
}

impl Opener {
    pub fn parse(line: &str, backends: &HashSet<String>) -> Option<Self> {
        let line = line.trim();
        let after_let = line
            .strip_prefix("let")
            .filter(|rest| rest.starts_with(char::is_whitespace));
        let (binding, block) = match after_let {
            Some(rest) => {
                let (name, block) = rest.split_once('=')?;
                let name = name.trim();
                let mut letters = name.chars();
                if !letters
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    || !letters.all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return None;
                }
                (Some(name.to_string()), block.trim_start())
            }
            None => (None, line),
        };
        let tag = block.strip_suffix("^(")?;
        let nodes = Parser::new(&format!("{tag}^()_{tag}"), backends)
            .parse()
            .ok()?;
        // An attribute such as `{lazy}` already says when the block runs.
        let [ONode::TypedExpr {
            lang,
            env_id,
            attr: None,
            body,
        }] = nodes.as_slice()
        else {
            return None;
        };
        body.is_empty().then(|| Self {
            binding,
            tag: tag.to_string(),
            canonical: BackendRegistry::global().interface_for(lang).canonical,
            env_id: match EnvironmentRefV2::from_encoded(*env_id) {
                EnvironmentRefV2::Persistent(id) => Some(id),
                EnvironmentRefV2::Ephemeral | EnvironmentRefV2::LinkerIsolated => None,
            },
        })
    }

    pub fn runs_eagerly(&self) -> bool {
        backend::supports_eager_lines(&self.canonical)
    }

    /// Whether to say that this block waits for its closer. `O^(` and
    /// `quote^(` are there to hold a whole expression, so they go without.
    pub fn waits_unexpectedly(&self) -> bool {
        !self.runs_eagerly() && !matches!(self.canonical.as_str(), "O" | "quote")
    }
}

// ─── Time ─────────────────────────────────────────────────────────────────────

/// Milliseconds since 1970. Stamps of one block never repeat, so they give its
/// runs one order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Stamp(u64);

#[derive(Debug, Default)]
struct Clock(u64);

impl Clock {
    fn stamp(&mut self) -> Stamp {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        self.0 = now.max(self.0 + 1);
        Stamp(self.0)
    }
}

impl fmt::Display for Stamp {
    /// Local time with its offset, as RFC 3339 writes it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = (self.0 / 1000) as i64;
        let offset = local_offset(seconds);
        let local = seconds + offset;
        let (year, month, day) = civil_date(local.div_euclid(86_400));
        let time = local.rem_euclid(86_400);
        write!(
            formatter,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}{}{:02}:{:02}",
            time / 3600,
            time / 60 % 60,
            time % 60,
            self.0 % 1000,
            if offset < 0 { '-' } else { '+' },
            offset.abs() / 3600,
            offset.abs() / 60 % 60,
        )
    }
}

/// Seconds that local time is ahead of UTC at this moment.
#[cfg(unix)]
fn local_offset(seconds: i64) -> i64 {
    let time = seconds as libc::time_t;
    // SAFETY: `tm` is plain data that localtime_r fills in, and both pointers
    // are valid for the length of the call.
    unsafe {
        let mut local: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&time, &mut local).is_null() {
            0
        } else {
            local.tm_gmtoff as i64
        }
    }
}

#[cfg(not(unix))]
fn local_offset(_seconds: i64) -> i64 {
    0
}

/// The Gregorian date that is `days` after 1970-01-01, counted in 400-year
/// eras that begin on 1 March so that the leap day comes last.
fn civil_date(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
}

// ─── The block and its runs ───────────────────────────────────────────────────

/// One run of a line: when it ran, what the line said then, and what it did.
struct Run {
    number: usize,
    at: Stamp,
    text: String,
    value: OValue,
    report: EagerLineV1,
}

/// A line is the object its runs belong to. Its number is only where it sits
/// now, so its runs stay with it when lines are inserted above it or when its
/// own text changes.
struct Line {
    text: String,
    runs: Vec<Run>,
}

impl Line {
    fn is_code(&self) -> bool {
        is_code(&self.text)
    }
}

fn is_code(text: &str) -> bool {
    text.lines()
        .map(str::trim_start)
        .any(|line| !line.is_empty() && !line.starts_with(COMMENT))
}

/// An eager block, open or closed.
pub struct Block {
    opener: Opener,
    started: Stamp,
    /// Where the block started: its directory and its environment.
    origin: Vec<String>,
    lines: Vec<Line>,
}

/// One line of a run record. A run that printed an empty line leaves no
/// trailing space behind.
fn record(number: usize, mark: char, text: &str) -> String {
    if text.is_empty() {
        format!("{COMMENT}({number}){mark}")
    } else {
        format!("{COMMENT}({number}){mark} {text}")
    }
}

/// Split output into lines and spell out control characters. A raw carriage
/// return would end a Python comment early, and escape codes would act on the
/// terminal of whoever reads the file.
fn output_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    text.strip_suffix('\n')
        .unwrap_or(text)
        .split('\n')
        .map(|line| {
            let mut visible = String::with_capacity(line.len());
            for c in line.chars() {
                if (c.is_control() && c != '\t') || matches!(c, '\u{2028}' | '\u{2029}') {
                    visible.extend(c.escape_default());
                } else {
                    visible.push(c);
                }
            }
            visible
        })
        .collect()
}

impl Run {
    /// What the run put out, each line with its mark.
    fn output(&self) -> Vec<(char, String)> {
        let report = &self.report;
        let value = match report.source {
            EagerValueSourceV1::None => Vec::new(),
            EagerValueSourceV1::Expression | EagerValueSourceV1::Explicit => {
                o_lang::intent::render_ordinary_value_stdout_with_color(&self.value, false)
            }
        };
        let exit = match report.status {
            Some(status) if report.error.is_none() && (status != 0 || report.ended.is_some()) => {
                format!("exit {status}")
            }
            _ => String::new(),
        };
        [
            ('>', report.stdout.as_str()),
            ('>', &String::from_utf8_lossy(&value)),
            ('!', &report.stderr),
            ('!', report.error.as_deref().unwrap_or("")),
            ('!', &exit),
        ]
        .into_iter()
        .flat_map(|(mark, text)| output_lines(text).into_iter().map(move |line| (mark, line)))
        .collect()
    }

    /// The comments that go under the line, which now reads `current`.
    fn comments(&self, current: &str) -> Vec<String> {
        let mut comments = vec![format!("{COMMENT}({}) {}", self.number, self.at)];
        if self.text != current {
            comments.extend(
                self.text
                    .split('\n')
                    .map(|line| record(self.number, '|', line)),
            );
        }
        comments.extend(
            self.output()
                .iter()
                .map(|(mark, line)| record(self.number, *mark, line)),
        );
        comments
    }
}

impl Block {
    /// The block as O source, each line followed by its runs.
    pub fn source(&self, backends: &HashSet<String>) -> String {
        self.render(backends, true)
    }

    fn render(&self, backends: &HashSet<String>, with_runs: bool) -> String {
        let tag = &self.opener.tag;
        let closer = format!(")_{tag}");
        // Output is data. Escaping keeps an opener, a closer or a `$name` that
        // a command printed from becoming syntax when the block is read back.
        let comment = |text: &String| escape_typed_body_literal(text, &closer, backends);
        let mut rows = vec![match &self.opener.binding {
            Some(name) => format!("let {name} = {tag}^("),
            None => format!("{tag}^("),
        }];
        if with_runs {
            rows.push(comment(&format!("{COMMENT}(0) {}", self.started)));
            rows.extend(
                self.origin
                    .iter()
                    .map(|note| comment(&record(0, '>', note))),
            );
        }
        for line in &self.lines {
            rows.push(line.text.clone());
            if with_runs {
                for run in &line.runs {
                    rows.extend(run.comments(&line.text).iter().map(comment));
                }
            }
        }
        rows.push(format!("{closer}\n"));
        rows.join("\n")
    }

    /// Write the block to a new file.
    pub fn save(&self, path: &str, backends: &HashSet<String>) -> Result<()> {
        if path.is_empty() {
            bail!("say where: :save FILE.O");
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| format!("did not write {path}"))?;
        file.write_all(self.source(backends).as_bytes())
            .with_context(|| format!("could not finish writing {path}"))?;
        Ok(())
    }

    /// The lines a static run of this text reaches, with each one's latest run.
    fn reached(&self) -> Vec<(usize, &Run)> {
        let mut reached = Vec::new();
        for (index, line) in self.lines.iter().enumerate() {
            if let Some(run) = line.runs.last().filter(|_| line.is_code()) {
                reached.push((index, run));
                if run.report.ended.is_some() {
                    break;
                }
            }
        }
        reached
    }

    /// The value of the block: what its text returns from a file, read from
    /// the runs instead of running anything again. The error is one line,
    /// because the failure itself is already on the screen.
    fn value(&self) -> std::result::Result<OValue, String> {
        let reached = self.reached();
        let lines = reached
            .iter()
            .map(|(_, run)| (run.value.clone(), run.report.clone()))
            .collect::<Vec<_>>();
        backend::eager_block_value(&self.opener.canonical, &lines).map_err(|_| {
            let failed = reached
                .iter()
                .find_map(|(index, run)| Some((index + 1, run.report.error.as_deref()?)));
            match (failed, reached.last()) {
                (Some((number, error)), _) => {
                    let cause = error.trim_end().lines().last().unwrap_or("it failed");
                    format!("line {number} fails, so the block has no value: {cause}")
                }
                (None, Some((_, run))) => format!(
                    "the block ends with exit {}, so it has no value",
                    run.report.status.unwrap_or(1)
                ),
                (None, None) => "the block has no value".to_string(),
            }
        })
    }

    /// Everything the reached lines printed.
    fn printed(&self) -> String {
        self.reached()
            .iter()
            .map(|(_, run)| run.report.stdout.as_str())
            .collect()
    }

    /// Whether every line that ran did so once and after the lines above it,
    /// which is how a file runs it.
    fn ran_like_a_file(&self) -> bool {
        let mut before = self.started;
        self.lines
            .iter()
            .filter(|line| !line.runs.is_empty())
            .all(|line| {
                let first = line.runs[0].at;
                let in_order = first > before;
                before = first;
                in_order && line.runs.len() == 1 && line.is_code()
            })
    }
}

// ─── Is the statement finished? ───────────────────────────────────────────────

/// Asks the guest language whether the text so far is a whole statement. When
/// the language cannot be asked, or says the text is wrong, the text counts as
/// whole, and running it reports the real error.
enum Checker {
    Bash,
    Python(Option<PythonChecker>),
}

struct PythonChecker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// One JSON string per line in, one word per line out. `codeop` is what
/// Python's own prompt uses, so a compound statement ends at an empty line
/// here as it does there. It compiles the text and never runs it.
const PYTHON_CHECK: &str = r#"
import codeop, json, sys, warnings
warnings.simplefilter("ignore")
for request in sys.stdin:
    try:
        code = codeop.compile_command(json.loads(request), "<line>", "single")
        answer = "more" if code is None else "whole"
    except (SyntaxError, ValueError, OverflowError):
        answer = "whole"
    print(answer, flush=True)
"#;

impl PythonChecker {
    fn start() -> io::Result<Self> {
        let mut child = Command::new("python3")
            .args(["-I", "-c", PYTHON_CHECK])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child.stdin.take().expect("the checker's stdin is piped");
        let stdout = BufReader::new(child.stdout.take().expect("the checker's stdout is piped"));
        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }

    fn wants_more(&mut self, text: &str) -> io::Result<bool> {
        writeln!(self.stdin, "{}", serde_json::to_string(text)?)?;
        self.stdin.flush()?;
        let mut answer = String::new();
        self.stdout.read_line(&mut answer)?;
        Ok(answer.trim() == "more")
    }
}

impl Drop for PythonChecker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Checker {
    fn new(canonical: &str) -> Self {
        match canonical {
            "python" => Self::Python(PythonChecker::start().ok()),
            _ => Self::Bash,
        }
    }

    /// A word that can stand where O puts a value, so the text can be checked
    /// before that value exists.
    fn stand_in(&self) -> &'static str {
        match self {
            Self::Bash => "x",
            Self::Python(_) => "None",
        }
    }

    fn wants_more(&mut self, text: &str) -> bool {
        match self {
            Self::Bash => bash_wants_more(text).unwrap_or(false),
            Self::Python(checker) => checker
                .as_mut()
                .and_then(|checker| checker.wants_more(text).ok())
                .unwrap_or(false),
        }
    }
}

/// `bash -n` reads the text without running it.
fn bash_wants_more(text: &str) -> io::Result<bool> {
    // A trailing backslash joins the next line, and `-n` accepts it as is.
    let backslashes = text.bytes().rev().take_while(|byte| *byte == b'\\').count();
    if backslashes % 2 == 1 {
        return Ok(true);
    }
    let mut child = Command::new("bash")
        .args(["--noprofile", "--norc", "-n"])
        .env("LC_ALL", "C")
        .env_remove("BASH_ENV")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("the checker's stdin is piped");
    let written = stdin.write_all(format!("{text}\n").as_bytes());
    drop(stdin);
    let output = child.wait_with_output()?;
    written?;
    let message = String::from_utf8_lossy(&output.stderr);
    Ok([
        "unexpected end of file",
        "unexpected EOF while looking for matching",
        "here-document",
    ]
    .iter()
    .any(|unfinished| message.contains(unfinished)))
}

// ─── The open block ───────────────────────────────────────────────────────────

/// What the REPL lends to an open block.
pub struct Repl<'a> {
    pub editor: &'a mut DefaultEditor,
    pub evaluator: &'a mut Evaluator,
    pub scope: &'a mut HashMap<String, OValue>,
    pub backends: &'a HashSet<String>,
    pub color: bool,
}

struct Session<'a> {
    repl: Repl<'a>,
    block: Block,
    env_id: u32,
    checker: Checker,
    clock: Clock,
    /// Where the next typed line goes, when `:insert` said so.
    insert_at: Option<usize>,
}

/// One whole line, ready to run. A comment has no node.
struct Typed {
    text: String,
    node: Option<ONode>,
}

/// What a person entered at the block's prompt.
enum Entered {
    Line(Typed),
    Command(String),
    /// The closer, with a line that stood before it and anything after it.
    Close {
        last: Option<Typed>,
        rest: String,
    },
    Nothing,
    /// Ctrl+D, or the end of piped input.
    End,
}

enum Scan {
    More,
    Whole(ONode),
    Closed { last: String, rest: String },
    Wrong(anyhow::Error),
}

/// Why the block stops taking lines.
enum Over {
    Closed,
    /// A line left the block, through `exit` or `return`.
    Left,
    /// Its process is gone, so its state is too.
    Lost,
}

const COMMANDS: [&str; 13] = [
    ":list", ":run", ":edit", ":insert", ":off", ":block", ":save", ":scope", ":vars", ":?",
    ":help", ":q", ":quit",
];

/// Run one eager block from its opener to its closer.
pub fn run(opener: Opener, serial: u32, mut repl: Repl<'_>) -> Result<Block> {
    // A bare block gets an environment of its own, as it does in a file.
    let env_id = opener.env_id.unwrap_or(eager_block_env_id(serial));
    let owned = opener.env_id.is_none();
    let canonical = opener.canonical.clone();
    let mut clock = Clock::default();
    let started = clock.stamp();
    let origin = match origin(&opener, env_id, &mut repl) {
        Ok(origin) => origin,
        Err(error) => {
            if owned {
                let _ = repl.evaluator.end_environment(&canonical, env_id);
            }
            return Err(error);
        }
    };
    let mut session = Session {
        checker: Checker::new(&canonical),
        block: Block {
            opener,
            started,
            origin,
            lines: Vec::new(),
        },
        repl,
        env_id,
        clock,
        insert_at: None,
    };
    let over = session.take_lines();
    if owned {
        // The closed block's process ends with it, and so do its jobs.
        if let Err(error) = session.repl.evaluator.end_environment(&canonical, env_id) {
            session.notice(&format!("closing the block: {error:#}"));
        }
    }
    session.finish(over?)?;
    Ok(session.block)
}

/// Where the block starts: the directory, and a fingerprint of the environment
/// variables. Their values stay out of the record, because a saved block gets
/// shared and an environment often holds tokens.
fn origin(opener: &Opener, env_id: u32, repl: &mut Repl<'_>) -> Result<Vec<String>> {
    let code = match opener.canonical.as_str() {
        "python" => {
            r#"__import__("json").dumps([__import__("os").getcwd(), sorted(f"{k}={v}" for k, v in __import__("os").environ.items())])"#
        }
        _ => r#"printf '%s\0' "$PWD"; export -p"#,
    };
    let probe = ONode::TypedExpr {
        lang: opener.canonical.clone(),
        env_id,
        attr: None,
        body: vec![ONode::RawText(code.to_string())],
    };
    let (value, report) = repl
        .evaluator
        .eval_eager_line(probe, repl.scope, Default::default())?;
    if let Some(error) = report.error {
        bail!("could not read where the block starts: {error}");
    }
    let (directory, variables) = match value {
        OValue::Text { v } => serde_json::from_str::<(String, Vec<String>)>(&v.utf8)
            .context("could not read where the block starts")?,
        _ => {
            let (directory, exports) = report
                .stdout
                .split_once('\0')
                .context("could not read where the block starts")?;
            let variables = exports
                .split("declare -x ")
                .filter(|variable| !variable.is_empty())
                .map(|variable| variable.trim_end().to_string())
                .collect();
            (directory.to_string(), variables)
        }
    };
    let variables = variables
        .into_iter()
        .filter(|variable| {
            let name = variable.split('=').next().unwrap_or(variable);
            // These change from one process to the next, whatever the person set.
            !["O_BACKEND_", "O_ADMITTED_"]
                .iter()
                .any(|own| name.starts_with(own))
                && !matches!(name, "PWD" | "OLDPWD" | "SHLVL" | "_")
        })
        .collect::<Vec<_>>();
    let digest = hex::encode(Sha256::digest(variables.join("\0")));
    Ok(vec![
        format!("in {}", output_lines(&directory).join("\\n")),
        format!(
            "with {} environment variables, fingerprint {}",
            variables.len(),
            &digest[..12]
        ),
    ])
}

impl Session<'_> {
    fn notice(&self, text: &str) {
        if self.repl.color {
            eprintln!("\x1b[90m  {text}\x1b[0m");
        } else {
            eprintln!("  {text}");
        }
    }

    /// Something the person has to change before it can work.
    fn problem(&self, text: &str) {
        if self.repl.color {
            eprintln!("\x1b[31m  {text}\x1b[0m");
        } else {
            eprintln!("  {text}");
        }
    }

    fn take_lines(&mut self) -> Result<Over> {
        loop {
            let at = self.insert_at.unwrap_or(self.block.lines.len());
            let over = match self.read(at + 1, None)? {
                Entered::Line(line) => self.enter(line)?,
                Entered::Command(command) => match self.command(&command) {
                    Ok(over) => over,
                    Err(error) => {
                        self.problem(&format!("{error:#}"));
                        None
                    }
                },
                Entered::Close { last, rest } => {
                    if !rest.trim().is_empty() {
                        self.notice(&format!(
                            "left out what follows the closer: {}",
                            rest.trim()
                        ));
                    }
                    let over = match last {
                        Some(line) => self.enter(line)?,
                        None => None,
                    };
                    over.or(Some(Over::Closed))
                }
                Entered::Nothing => None,
                Entered::End => {
                    eprintln!();
                    Some(Over::Closed)
                }
            };
            if let Some(over) = over {
                return Ok(over);
            }
        }
    }

    /// Read until the text is a whole statement, a command or the closer.
    /// `edit` is the text to start from.
    fn read(&mut self, number: usize, edit: Option<&str>) -> Result<Entered> {
        let prompt = format!("O {} {number}> ", self.block.opener.tag);
        let more = format!("{:>width$}", "... ", width = prompt.chars().count());
        let mut text = String::new();
        let mut begun = false;
        loop {
            let input = match (begun, edit) {
                (true, _) => self.repl.editor.readline(&more),
                (false, Some(old)) => self.repl.editor.readline_with_initial(&prompt, (old, "")),
                (false, None) => self.repl.editor.readline(&prompt),
            };
            let input = match input {
                Ok(input) => input,
                Err(ReadlineError::Interrupted) => {
                    self.notice("^C");
                    return Ok(Entered::Nothing);
                }
                Err(ReadlineError::Eof) => return Ok(Entered::End),
                Err(error) => return Err(error.into()),
            };
            if begun {
                text.push('\n');
            } else {
                let command = input.trim();
                if command.is_empty() {
                    return Ok(Entered::Nothing);
                }
                let name = command.split_whitespace().next().unwrap_or("");
                if COMMANDS.contains(&name) {
                    let _ = self.repl.editor.add_history_entry(command);
                    return Ok(Entered::Command(command.to_string()));
                }
            }
            begun = true;
            text.push_str(&input);
            let entered = match self.scan(&text) {
                Scan::More => continue,
                Scan::Whole(node) => Entered::Line(self.typed(&text, node)),
                Scan::Closed { last, rest } if last.trim().is_empty() => {
                    Entered::Close { last: None, rest }
                }
                Scan::Closed { last, rest } => match self.whole_line(&last) {
                    Ok(line) => Entered::Close {
                        last: Some(line),
                        rest,
                    },
                    Err(error) => self.refuse(&error),
                },
                Scan::Wrong(error) => self.refuse(&error),
            };
            let _ = self.repl.editor.add_history_entry(&text);
            return Ok(entered);
        }
    }

    /// The line did not run and is not in the block. History still has it.
    fn refuse(&self, error: &anyhow::Error) -> Entered {
        self.problem(&format!("not run: {error:#}"));
        Entered::Nothing
    }

    fn typed(&self, text: &str, node: ONode) -> Typed {
        let text = self.tidy(text);
        Typed {
            node: is_code(&text).then_some(node),
            text,
        }
    }

    /// Take text that is already complete as one line of the block.
    fn whole_line(&mut self, text: &str) -> Result<Typed> {
        // The empty line that ends a compound Python statement at the prompt
        // is not part of its text.
        let ending = match self.checker {
            Checker::Python(_) => "\n",
            Checker::Bash => "",
        };
        match self.scan(&format!("{text}{ending}")) {
            Scan::Whole(node) => Ok(self.typed(text, node)),
            Scan::Wrong(error) => Err(error),
            Scan::More => bail!("the line is not finished: {}", text.trim()),
            Scan::Closed { .. } => bail!("the closer belongs at the block's own prompt"),
        }
    }

    /// A Python line that was typed or pasted with indentation would not sit
    /// beside the others in one block.
    fn tidy(&self, text: &str) -> String {
        let text = text.trim_end_matches('\n');
        if self.block.opener.canonical != "python" {
            return text.to_string();
        }
        let indent = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| line.len() - line.trim_start_matches([' ', '\t']).len())
            .min()
            .unwrap_or(0);
        text.lines()
            .map(|line| line.get(indent..).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn scan(&mut self, text: &str) -> Scan {
        let tag = &self.block.opener.tag;
        let (opener, closer) = (format!("{tag}^("), format!(")_{tag}"));
        for (at, _) in text.match_indices(&closer) {
            let end = at + closer.len();
            // `)_bash[0]` does not close `bash^(`.
            let longer = text[end..].chars().next().is_some_and(|next| {
                next == '{'
                    || !tag.ends_with(']')
                        && (next.is_ascii_alphanumeric() || matches!(next, '_' | '['))
            });
            // The parser knows a closer that is escaped or belongs to a block
            // inside this one.
            if !longer
                && Parser::new(&format!("{opener}{}", &text[..end]), self.repl.backends)
                    .parse()
                    .is_ok()
            {
                return Scan::Closed {
                    last: text[..at].to_string(),
                    rest: text[end..].to_string(),
                };
            }
        }
        let whole = format!("{opener}{text}\n{closer}");
        let mut nodes = match Parser::new(&whole, self.repl.backends).parse() {
            Ok(nodes) => nodes,
            // A block inside the line is still open.
            Err(error) if error.to_string().contains("Unclosed expression") => return Scan::More,
            Err(error) => return Scan::Wrong(error),
        };
        let Some(ONode::TypedExpr { env_id, body, .. }) = nodes.first_mut() else {
            return Scan::Wrong(anyhow!("the line is not part of a block"));
        };
        *env_id = self.env_id;
        // O puts a value where `$name` stands before the language sees the
        // line, so the line could not start.
        let unset = body.iter().find_map(|part| match part {
            ONode::VarRef(name) if !self.repl.scope.contains_key(name) => Some(name),
            _ => None,
        });
        if let Some(name) = unset {
            return Scan::Wrong(match self.checker {
                Checker::Bash => anyhow!(
                    "${name} is an O variable and nothing has set it; the shell's own is ${{{name}}}"
                ),
                Checker::Python(_) => {
                    anyhow!("${name} is an O variable and nothing has set it")
                }
            });
        }
        let guest = body
            .iter()
            .map(|part| match part {
                ONode::RawText(text) => text.as_str(),
                _ => self.checker.stand_in(),
            })
            .collect::<String>();
        if self
            .checker
            .wants_more(guest.strip_suffix('\n').unwrap_or(&guest))
        {
            Scan::More
        } else {
            Scan::Whole(nodes.remove(0))
        }
    }

    /// Put a new line in the block and run it.
    fn enter(&mut self, line: Typed) -> Result<Option<Over>> {
        let at = self.insert_at.take().unwrap_or(self.block.lines.len());
        self.block.lines.insert(
            at,
            Line {
                text: String::new(),
                runs: Vec::new(),
            },
        );
        self.rewrite(at, line)
    }

    /// Give a line its text and run it. A comment has nothing to run.
    fn rewrite(&mut self, at: usize, line: Typed) -> Result<Option<Over>> {
        self.block.lines[at].text = line.text;
        match line.node {
            Some(node) => self.run_line(at, node),
            None => Ok(None),
        }
    }

    fn run_line(&mut self, at: usize, node: ONode) -> Result<Option<Over>> {
        let stamp = self.clock.stamp();
        let signals = RunSignals::new().context("could not watch for Ctrl+C")?;
        let outcome = self.repl.evaluator.eval_eager_line(
            node,
            self.repl.scope,
            signals.cancellation().clone(),
        );
        let signal = signals.finish();
        #[cfg(unix)]
        if let Some(signal) = signal.filter(|signal| *signal != libc::SIGINT) {
            run_signals::terminate(signal);
        }
        crate::show_lossy_crossings(self.repl.evaluator);
        let interrupted = signal.is_some() && outcome.is_err();
        let (value, report) = match outcome {
            Ok(answer) => answer,
            Err(error) => {
                let error = if interrupted {
                    "stopped with Ctrl+C".to_string()
                } else {
                    format!("{error:#}")
                };
                let report = EagerLineV1 {
                    error: Some(error),
                    ..Default::default()
                };
                (OValue::Null, report)
            }
        };
        let line = &mut self.block.lines[at];
        let run = Run {
            number: line.runs.len() + 1,
            at: stamp,
            text: line.text.clone(),
            value,
            report,
        };
        print_run(&run)?;
        let (failed, left) = (run.report.error.is_some(), run.report.ended.is_some());
        line.runs.push(run);
        let canonical = &self.block.opener.canonical;
        if !self.repl.evaluator.has_environment(canonical, self.env_id) {
            return Ok(Some(Over::Lost));
        }
        if left {
            return Ok(Some(Over::Left));
        }
        if failed {
            let number = at + 1;
            self.notice(&format!(
                "the block fails here from a file; :edit {number} changes the line, :off {number} makes it a comment"
            ));
        }
        Ok(None)
    }

    fn line_number(&self, word: &str) -> Result<usize> {
        match word.parse::<usize>() {
            Ok(number) if (1..=self.block.lines.len()).contains(&number) => Ok(number - 1),
            Ok(number) => bail!("there is no line {number}; :list shows the lines"),
            Err(_) => bail!("give a line number; :list shows the lines"),
        }
    }

    fn command(&mut self, command: &str) -> Result<Option<Over>> {
        let (name, rest) = command
            .split_once(char::is_whitespace)
            .map_or((command, ""), |(name, rest)| (name, rest.trim_start()));
        let (first, text) = rest
            .split_once(char::is_whitespace)
            .map_or((rest, ""), |(first, text)| (first, text));
        match name {
            ":list" => self.list(),
            ":run" => {
                let at = self.line_number(first)?;
                if !self.block.lines[at].is_code() {
                    bail!("line {} is a comment", at + 1);
                }
                let line = self.whole_line(&self.block.lines[at].text.clone())?;
                return self.rewrite(at, line);
            }
            ":edit" => {
                let at = self.line_number(first)?;
                if !text.is_empty() {
                    let line = self.whole_line(text)?;
                    return self.rewrite(at, line);
                }
                if !io::stdin().is_terminal() {
                    bail!("give the new text: :edit {} TEXT", at + 1);
                }
                let old = self.block.lines[at].text.clone();
                match self.read(at + 1, Some(&old))? {
                    Entered::Line(line) => return self.rewrite(at, line),
                    _ => self.notice(&format!("line {} is as it was", at + 1)),
                }
            }
            ":insert" => {
                let at = self.line_number(first)?;
                if text.is_empty() {
                    self.insert_at = Some(at);
                } else {
                    let line = self.whole_line(text)?;
                    self.insert_at = Some(at);
                    return self.enter(line);
                }
            }
            ":off" => {
                let at = self.line_number(first)?;
                let closer = format!(")_{}", self.block.opener.tag);
                let line = &mut self.block.lines[at];
                if line.is_code() {
                    // O reads a comment too, and takes no value inside one.
                    line.text = escape_typed_body_literal(&line.text, &closer, self.repl.backends)
                        .split('\n')
                        .map(|text| format!("{COMMENT} {text}"))
                        .collect::<Vec<_>>()
                        .join("\n");
                }
                let text = line.text.clone();
                for row in text.split('\n') {
                    self.notice(row);
                }
            }
            ":block" => {
                let source = self.block.source(self.repl.backends);
                io::stdout().write_all(source.as_bytes())?;
            }
            ":save" => {
                self.block.save(rest, self.repl.backends)?;
                self.notice(&format!("saved the block so far to {rest}"));
            }
            ":scope" | ":vars" => crate::print_scope(self.repl.scope, self.repl.color),
            ":q" | ":quit" => self.notice(&format!(
                "close the block first, with )_{} or Ctrl+D",
                self.block.opener.tag
            )),
            _ => print_help(self.repl.color),
        }
        Ok(None)
    }

    fn list(&self) {
        let width = self.block.lines.len().to_string().len();
        for (index, line) in self.block.lines.iter().enumerate() {
            for (row, text) in line.text.split('\n').enumerate() {
                let number = if row == 0 {
                    (index + 1).to_string()
                } else {
                    String::new()
                };
                let runs = match line.runs.len() {
                    runs if row == 0 && runs > 1 => format!("   ({runs} runs)"),
                    _ => String::new(),
                };
                println!("  {number:>width$}  {text}{runs}");
            }
        }
    }

    fn finish(&mut self, over: Over) -> Result<()> {
        // Recalling the closed block runs it whole, as a file would.
        let plain = self.block.render(self.repl.backends, false);
        let _ = self.repl.editor.add_history_entry(plain.trim_end());
        if let Over::Lost = over {
            self.notice(
                "the block's process is gone and its state with it, so the block ends here without a value",
            );
            self.notice(":block shows what ran, :save FILE.O keeps it");
            return Ok(());
        }
        if let Over::Left = over {
            self.notice("that line leaves the block, so the block ends here");
        }
        match self.block.value() {
            Ok(value) => {
                let printed = self.block.printed();
                let printed = printed.strip_suffix('\n').unwrap_or(&printed);
                let shown = match &value {
                    OValue::Text { v } => {
                        !printed.is_empty()
                            && v.utf8.strip_suffix('\n').unwrap_or(&v.utf8) == printed
                    }
                    _ => false,
                };
                // A person has just read this text, line by line.
                if shown && io::stdout().is_terminal() {
                    self.notice(&match printed.split('\n').count() {
                        1 => "returns that line of output".to_string(),
                        lines => format!("returns those {lines} lines of output"),
                    });
                } else {
                    crate::print_repl_result(&value)?;
                }
                if let Some(name) = &self.block.opener.binding {
                    self.repl.scope.insert(name.clone(), value);
                }
            }
            Err(error) => self.problem(&error),
        }
        if !self.block.ran_like_a_file() {
            self.notice(
                "lines ran again, out of order or are off now, so a file can give another answer",
            );
        }
        Ok(())
    }
}

fn print_run(run: &Run) -> io::Result<()> {
    let color = io::stdout().is_terminal();
    let mut stdout = io::stdout().lock();
    for (mark, text) in run.output() {
        let line = record(run.number, mark, &text);
        if color {
            let (head, text) = line.split_at(line.len() - text.len());
            let shade = if mark == '!' { 31 } else { 90 };
            writeln!(stdout, "\x1b[{shade}m{head}\x1b[0m{text}")?;
        } else {
            writeln!(stdout, "{line}")?;
        }
    }
    stdout.flush()
}

fn print_help(color: bool) {
    let (bold, dim, reset) = if color {
        ("\x1b[1m", "\x1b[90m", "\x1b[0m")
    } else {
        ("", "", "")
    };
    eprintln!();
    for (command, meaning) in [
        (")_TAG or Ctrl+D", "close the block and return its value"),
        (":list", "show the lines with their numbers"),
        (":run N", "run line N again"),
        (
            ":edit N [TEXT]",
            "change line N and run it; its runs stay with it",
        ),
        (":insert N [TEXT]", "put the next line before line N"),
        (":off N", "turn line N into a comment"),
        (":block", "show the block with every run under its line"),
        (":save FILE.O", "write that to a new file"),
        (":scope", "show the O variables"),
    ] {
        eprintln!("  {bold}{command:<18}{reset}{dim}{meaning}{reset}");
    }
    eprintln!();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags() -> HashSet<String> {
        crate::registered_backends()
    }

    #[test]
    fn only_an_opener_alone_opens_an_eager_block() {
        let bash = Opener::parse("  bash^(", &tags()).unwrap();
        assert!(bash.runs_eagerly());
        assert_eq!((bash.tag.as_str(), bash.env_id), ("bash", None));
        let python = Opener::parse("let total = py[3]^(", &tags()).unwrap();
        assert!(python.runs_eagerly());
        assert_eq!(python.canonical, "python");
        assert_eq!(python.env_id, Some(3));
        assert_eq!(python.binding.as_deref(), Some("total"));
        let fresh = Opener::parse("python[*]^(", &tags()).unwrap();
        assert_eq!(fresh.env_id, None);
        // These hold a whole expression until it closes.
        for opener in ["O^(", "quote^(", "javascript^(", "html^("] {
            assert!(!Opener::parse(opener, &tags()).unwrap().runs_eagerly());
        }
        for text in [
            "bash^(ls",
            "bash^()_bash",
            "echo bash^(",
            "python{lazy}^(",
            "nosuchlanguage^(",
            "let 1x = bash^(",
            "letter = bash^(",
            "^(",
            "",
        ] {
            assert_eq!(Opener::parse(text, &tags()), None, "{text:?}");
        }
    }

    #[test]
    fn stamps_are_calendar_dates_and_never_repeat() {
        assert_eq!(civil_date(0), (1970, 1, 1));
        assert_eq!(civil_date(-1), (1969, 12, 31));
        assert_eq!(civil_date(11_016), (2000, 2, 29));
        assert_eq!(civil_date(19_782), (2024, 2, 29));
        assert_eq!(civil_date(20_819), (2027, 1, 1));
        let mut clock = Clock::default();
        let stamps = (0..50).map(|_| clock.stamp()).collect::<Vec<_>>();
        assert!(stamps.windows(2).all(|pair| pair[0] < pair[1]));
        let text = stamps[0].to_string();
        assert_eq!(text.len(), "2027-01-01T23:41:09.120-05:00".len(), "{text}");
    }

    #[test]
    fn output_keeps_its_lines_and_spells_out_control_characters() {
        assert!(output_lines("").is_empty());
        assert_eq!(output_lines("\n"), [""]);
        assert_eq!(output_lines("a\n\nb"), ["a", "", "b"]);
        assert_eq!(output_lines("a\tb\rc\u{1b}[0m"), ["a\tb\\rc\\u{1b}[0m"]);
    }

    #[test]
    fn a_line_of_comments_has_nothing_to_run() {
        assert!(is_code("ls # list"));
        assert!(is_code("# first\nls"));
        assert!(!is_code("  # note\n\n# more"));
    }

    #[cfg(unix)]
    #[test]
    fn bash_asks_for_more_only_when_the_text_is_unfinished() {
        if which::which("bash").is_err() {
            return;
        }
        for unfinished in [
            "for i in 1 2; do",
            "echo \"open",
            "cat <<EOF\nbody",
            "echo one \\",
            "true &&",
            "f() {",
            "echo $(date",
        ] {
            assert!(bash_wants_more(unfinished).unwrap(), "{unfinished:?}");
        }
        for whole in [
            "echo hi",
            "cat <<EOF\nbody\nEOF",
            "echo one \\\\",
            "echo )",
            "fi",
        ] {
            assert!(!bash_wants_more(whole).unwrap(), "{whole:?}");
        }
    }

    #[test]
    fn python_asks_for_more_as_its_own_prompt_does() {
        let Ok(mut python) = PythonChecker::start() else {
            return;
        };
        for unfinished in [
            "for n in x:",
            "for n in x:\n    n",
            "f(1,",
            "\"\"\"open",
            "@d",
        ] {
            assert!(python.wants_more(unfinished).unwrap(), "{unfinished:?}");
        }
        for whole in [
            "x = 1",
            "for n in x:\n    n\n",
            "f(1,\n2)",
            "x ==== 1",
            "a = 1\nb = 2",
        ] {
            assert!(!python.wants_more(whole).unwrap(), "{whole:?}");
        }
    }
}
