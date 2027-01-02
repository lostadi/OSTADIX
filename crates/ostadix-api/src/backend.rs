use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use num_bigint::BigInt;
use serde_json::Value;

/// Compatibility projection over the canonical backend-state protocol.
///
/// The implementation is compiled exactly once as [`crate::backend_state`];
/// this historical path preserves source and type identity for existing users.
pub use crate::backend_state as state;

use crate::backend_catalog::{BackendAdapterKind, BackendRegistry};
use crate::backend_state::{
    self, BackendCheckpointV1, BackendRestoreReceiptV1, BackendStateCapabilitiesV1,
    BackendStateErrorV1, BackendStateReasonV1, BackendStateTierV1, BackendWireCommandV2,
    BackendWireResponseV2, EagerLineEndV1, EagerLineV1, EagerValueSourceV1, SQL_CLI_CODEC_V1,
};
use crate::runtime_exec::BackendToolchain;
use crate::value::{FloatFormat, ONumber, OValue};
use crate::wire;

#[cfg(test)]
const NATIVE_BACKEND_HANDLERS: &[&str] = &[
    "bash",
    "shell",
    "javascript",
    "ruby",
    "rust",
    "c",
    "cpp",
    "java",
    "nix",
    "nix_expr",
    "nix_store",
    "sql",
    "haskell",
    "ocaml",
    "racket",
    "lisp",
    "common_lisp",
    "csharp",
    "matlab",
    "mathematica",
    "webassembly",
    "voice",
    "go",
    "erlang",
    "kotlin",
    "typescript",
    "lua",
];

pub fn run_backend_from_env_args() -> Result<bool> {
    let mut args = std::env::args();
    let _program = args.next();
    if args.next().as_deref() != Some("--o-backend") {
        return Ok(false);
    }

    let lang = args
        .next()
        .context("--o-backend requires a language name")?;
    if let Some(extra) = args.next() {
        bail!("unexpected argument after --o-backend {lang}: {extra}");
    }

    run_backend(&lang)?;
    Ok(true)
}

pub fn has_native_backend(lang: &str) -> bool {
    BackendRegistry::global().adapter_for(lang) == BackendAdapterKind::NativeRust
}

pub fn run_backend(lang: &str) -> Result<()> {
    crate::process::lifecycle_trace("backend.startup_started", format!("language={lang}"));
    let tools = BackendToolchain::from_env(lang)?;
    tools.verify_all()?;
    crate::process::lifecycle_trace("backend.tools_verified", format!("language={lang}"));
    if lang == "bash" {
        // fail closed: without the subreaper bit a setsid or double-forked
        // job escapes to init and outlives its block.
        become_bash_subreaper()
            .context("the bash backend could not become the subreaper of its jobs")?;
    }
    // a SIGTERM, from the host's cancel or from our parent's death, stops
    // the backend's children (and for bash, its shell and reparented jobs)
    // before this process exits.
    install_backend_termination(lang == "bash")
        .context("could not install the backend's SIGTERM cleanup")?;
    // armed only after the handler: from here our parent's death runs
    // the cleanup. a parent already gone sent no signal, so stop now.
    #[cfg(target_os = "linux")]
    if let Some(parent) = std::env::var_os(crate::process::BACKEND_PARENT_PID_ENV) {
        let parent = parent
            .to_str()
            .and_then(|text| text.parse::<libc::pid_t>().ok())
            .context("O_BACKEND_PARENT_PID is not a pid")?;
        match crate::process::arm_parent_death_signal(parent) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {
                if lang == "bash" {
                    terminate_bash_now();
                } else {
                    terminate_non_bash_backend_now();
                }
            }
            Err(error) => {
                return Err(error).context("could not arm the backend's parent death signal")
            }
        }
    }
    if !has_native_backend(lang) {
        return proxy_legacy_backend(lang, &tools);
    }
    let mut backend = RustBackend::new(tools);
    if lang == "bash" {
        backend.bash_backend = true;
        backend.plain_bash = std::env::var_os(crate::process::PLAIN_BASH_HELPER_ENV)
            .is_some_and(|value| value == "1");
        // the shell is spawned before the first request, so no block waits
        // for a fork.
        backend.prespawn_bash()?;
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    if crate::process::shim_heartbeat_interval().is_some() {
        let heartbeat = crate::process::HEARTBEAT_CAPABILITY.to_string();
        wire::write_frame(
            &mut stdout.lock(),
            &BackendWireResponseV2::HelloV1 {
                capabilities: vec![heartbeat],
            },
        )?;
    }

    // started by the first step that needs it.
    let mut heartbeat: Option<Heartbeat> = None;
    let mut shutdown_walked = false;
    let loop_result: Result<()> = (|| {
        while let Some(command) = wire::read_frame::<_, BackendWireCommandV2>(&mut reader)? {
            if matches!(&command, BackendWireCommandV2::Shutdown) {
                match backend.shutdown() {
                    Ok(()) => {
                        shutdown_walked = true;
                        wire::write_frame(
                            &mut stdout.lock(),
                            &BackendWireResponseV2::ok(OValue::Null),
                        )?;
                        crate::process::lifecycle_trace(
                            "backend.shutdown_acknowledged",
                            format!("language={lang}"),
                        );
                        return Ok(());
                    }
                    Err(error) => {
                        shutdown_walked = true;
                        wire::write_frame(
                            &mut stdout.lock(),
                            &BackendWireResponseV2::err(format!(
                                "backend shutdown failed: {error:#}"
                            )),
                        )?;
                        return Err(error).context("backend shutdown failed");
                    }
                }
            }
            let response = match command {
            BackendWireCommandV2::ExecMorphismV1 { .. } => BackendWireResponseV2::err(
                "morphism.unsupported-backend: this native adapter has no executable morphism contract",
            ),
            BackendWireCommandV2::Exec {
                code,
                bindings,
                plain_next,
                eager_line,
            } => {
                let mut line = None;
                let result = if lang == "javascript" && javascript_uses_native_bridge(&code, &bindings) {
                    run_javascript_native_bridge(&backend.tools, &code, &bindings, &mut reader, &mut stdout.lock())
                } else {
                    if heartbeat.is_none() {
                        if let Some(interval) = crate::process::shim_heartbeat_interval() {
                            heartbeat = Some(Heartbeat::start(backend.child_pid.clone(), interval)?);
                        }
                    }
                    let _pulse = match &heartbeat {
                        Some(heartbeat) => heartbeat.step(),
                        None => HeartbeatStep { heartbeat: None },
                    };
                    if eager_line {
                        backend.exec_line(lang, &code, bindings).map(|(value, report)| {
                            line = Some(report);
                            value
                        })
                    } else {
                        backend.exec(lang, &code, bindings)
                    }
                };
                // the next plain block's shell, spawned before the answer so
                // the host's next request finds it ready. only when the plan
                // has another plain block ahead: a one-block program spawns
                // exactly one shell.
                if backend.plain_bash && plain_next {
                    if let Err(error) = backend.prespawn_bash() {
                        // the block itself succeeded or failed on its own; the
                        // next block starts its shell inline and reports a
                        // real failure there.
                        crate::process::lifecycle_trace(
                            "backend.plain_bash_prespawn_failed",
                            format!("{error:#}"),
                        );
                    }
                }
                match result {
                    Ok(value) => BackendWireResponseV2::Ok { value, line },
                    Err(error) => BackendWireResponseV2::err(format!("{error:#}")),
                }
            }
            BackendWireCommandV2::Cleanup => match backend.cleanup() {
                Ok(()) => BackendWireResponseV2::ok(OValue::Null),
                Err(error) => BackendWireResponseV2::err(format!("{error:#}")),
            },
            BackendWireCommandV2::Shutdown => unreachable!("shutdown handled before dispatch"),
            BackendWireCommandV2::Ping => BackendWireResponseV2::ok(OValue::Null),
            BackendWireCommandV2::EvalResult { .. } => BackendWireResponseV2::err(
                "backend received eval_result without a pending eval request",
            ),
            BackendWireCommandV2::NativeOperationV1 { .. } => BackendWireResponseV2::err(
                "native.unsupported-owner: this adapter does not retain Python objects",
            ),
            BackendWireCommandV2::StateCapabilitiesV1 => {
                BackendWireResponseV2::StateCapabilitiesV1 {
                    capabilities: backend.state_capabilities(lang),
                }
            }
            BackendWireCommandV2::CheckpointV1 { max_bytes } => {
                backend.checkpoint_response(lang, max_bytes)
            }
            BackendWireCommandV2::RestoreV1 { checkpoint } => {
                backend.restore_response(lang, checkpoint)
            }
        };
            wire::write_frame(&mut stdout.lock(), &response)?;
        }
        Ok(())
    })();

    // stdin EOF or a broken pipe: the host is gone or closing us without a
    // Shutdown frame (which already walked in backend.shutdown()). a bash
    // backend still has its shell and maybe a session's jobs, so it stops
    // them before it exits. a SIGTERM's walk that is already running ends
    // the process itself; this waits on its lock meanwhile.
    if lang == "bash" && !shutdown_walked {
        let shell = SHELL_PID.load(std::sync::atomic::Ordering::SeqCst);
        let mut sweep = stop_backend_descendants(JOB_CLEANUP_WINDOW, (shell != 0).then_some(shell));
        sweep.quiet = true;
        let report = sweep.report();
        loop_result?;
        report?;
        return Ok(());
    }
    loop_result
}

/// Sends `heartbeat_v1` frames on stdout while a native step runs, so the
/// host can tell a long step from a hung one. For bash it reports the session
/// shell's kernel state.
///
/// why one long-lived thread: a thread per step cost every short block a
/// spawn and a join. the thread starts with the first step, and each step
/// only flips a flag under a lock; the first frame of a step comes one
/// interval after it began, so a short step sends none. the heartbeat always
/// runs, since it is how the host tells a dead backend from a slow one.
struct Heartbeat {
    shared: std::sync::Arc<(std::sync::Mutex<HeartbeatState>, std::sync::Condvar)>,
}

#[derive(Default)]
struct HeartbeatState {
    // the step now running, if any; numbered so a frame due for an earlier
    // step is never sent for a later one.
    step: Option<u64>,
    next_step: u64,
}

/// Ends the step's heartbeat on drop, before the step's answer is written.
/// the flag is cleared under the lock the thread writes under, so no frame
/// can follow the answer.
struct HeartbeatStep<'a> {
    heartbeat: Option<&'a Heartbeat>,
}

impl Heartbeat {
    fn start(
        child_pid: std::sync::Arc<std::sync::atomic::AtomicU32>,
        interval: Duration,
    ) -> io::Result<Self> {
        let shared = std::sync::Arc::new((
            std::sync::Mutex::new(HeartbeatState::default()),
            std::sync::Condvar::new(),
        ));
        let watched = std::sync::Arc::clone(&shared);
        thread::Builder::new()
            .name("ostadix-backend-heartbeat".into())
            .spawn(move || {
                let (state, wake) = &*watched;
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    let Some(step) = guard.step else {
                        guard = wake.wait(guard).unwrap_or_else(|e| e.into_inner());
                        continue;
                    };
                    // armed: one interval after the step began, then each
                    // interval while the same step still runs.
                    let (next, _) = wake
                        .wait_timeout_while(guard, interval, |state| state.step == Some(step))
                        .unwrap_or_else(|e| e.into_inner());
                    guard = next;
                    if guard.step != Some(step) {
                        continue;
                    }
                    let pid = child_pid.load(std::sync::atomic::Ordering::Relaxed);
                    let child = (pid != 0).then(|| heartbeat_child(pid));
                    let frame = BackendWireResponseV2::HeartbeatV1 { child };
                    if wire::write_frame(&mut io::stdout().lock(), &frame).is_err() {
                        return;
                    }
                }
            })?;
        Ok(Self { shared })
    }

    fn step(&self) -> HeartbeatStep<'_> {
        let (state, wake) = &*self.shared;
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard.next_step = guard.next_step.wrapping_add(1);
        guard.step = Some(guard.next_step);
        wake.notify_all();
        HeartbeatStep {
            heartbeat: Some(self),
        }
    }
}

impl Drop for HeartbeatStep<'_> {
    fn drop(&mut self) {
        if let Some(heartbeat) = self.heartbeat.take() {
            let (state, wake) = &*heartbeat.shared;
            state.lock().unwrap_or_else(|e| e.into_inner()).step = None;
            wake.notify_all();
        }
    }
}

/// `/proc/<pid>/stat` state letter and utime+stime ticks, or `"gone"`.
fn heartbeat_child(pid: u32) -> crate::backend_state::BackendHeartbeatChildV1 {
    let sampled = fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| {
            let fields = stat
                .rsplit_once(')')?
                .1
                .split_whitespace()
                .collect::<Vec<_>>();
            let state = fields.first()?.to_string();
            let utime = fields.get(11)?.parse::<u64>().ok()?;
            let stime = fields.get(12)?.parse::<u64>().ok()?;
            Some((state, utime + stime))
        });
    let (state, cpu_ticks) = match sampled {
        Some((state, ticks)) if state != "Z" && state != "X" => (state, ticks),
        _ => ("gone".to_string(), 0),
    };
    crate::backend_state::BackendHeartbeatChildV1 {
        pid,
        state,
        cpu_ticks,
    }
}

struct RustBackend {
    sql: Option<SqlState>,
    bash: Option<BashSession>,
    // pid of the process a step drives (the bash session shell or sqlite3;
    // 0 when none), reported in heartbeats.
    // signal that killed the bash session shell mid-block; later blocks fail.
    bash_killed: Option<i32>,
    // a plain-block helper: every block gets a fresh shell, ended (with its
    // jobs) before the answer is written, and the next shell is spawned after.
    plain_bash: bool,
    // this backend serves bash, so it is the subreaper of bash's jobs.
    bash_backend: bool,
    child_pid: std::sync::Arc<std::sync::atomic::AtomicU32>,
    tools: BackendToolchain,
}

/// Helper-only variables a plain block's shell never inherits.
const PLAIN_HELPER_PRIVATE_ENV: [&str; 4] = [
    "O_BACKEND_SESSION_ID",
    "O_BACKEND_LAUNCH_GENERATION",
    "O_BACKEND_NATIVE_INSTANCE_ID",
    crate::process::PLAIN_BASH_HELPER_ENV,
];

/// Persistent `bash` session for one backend process.
///
/// A backend process serves exactly one (language, environment) pair. Plain
/// `bash^(...)_bash` blocks run in a reusable helper backend that gives every
/// block a fresh shell and ends it, with its jobs, before answering, so their
/// variables vanish when the block finishes. Numbered environments such as
/// `bash[0]^(...)_bash[0]` reuse one backend process, and this session keeps
/// shell variables, functions, options, and the working directory across the
/// blocks of that environment only. Each block runs through `source` in the
/// session shell with stdout and stderr redirected to per-block files; a
/// sentinel line on the session's own stdout reports the block's status. A
/// block that exits the shell ends the session, reports that exit status, and
/// the next block of the environment starts a fresh session.
struct BashSession {
    dir: TempDir,
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout: BufReader<ChildStdout>,
    serial: u64,
    // eager REPL lines: the status the line before left, and how much of the
    // session's two line-output files earlier lines already reported.
    line_status: i32,
    line_out: u64,
    line_err: u64,
}

const BASH_SESSION_SENTINEL: &str = "__O_BASH_BLOCK_DONE__";

/// How a block reports a shell that exited under it.
const BASH_SESSION_ENDED: &str = "bash session ended during this block, dropping its \
     variables, functions, and options; the next block starts a fresh session. bash";

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

// ############################################################################
// bash let injection
// ############################################################################

/// Shell text that assigns the received `let` values before a block, and
/// shell text that undoes it after the block.
///
/// An ordinary name is assigned with `declare +x`, so it is never exported
/// even when the session or the O process already exported that name, and it
/// is unset afterwards. A writable bash special such as `PATH`, `HOME`, or
/// `IFS` is assigned with `declare --`, which keeps its export flag,
/// and is left as it is afterwards: in a `bash[N]` session the let value
/// persists for later blocks exactly as the block left it, and a plain block
/// starts a fresh session anyway. Readonly specials never get here; the plan
/// rejects them. Every assignment is checked: one that fails, for example
/// on a name an earlier `bash[N]` block made readonly, clears
/// `__o_inject_ok` and the block does not run.
fn bash_injection(env: &[(String, String)]) -> (String, String) {
    let mut inject = String::new();
    let mut unset = Vec::new();
    for (name, value) in env {
        let quoted = shell_single_quote(value);
        let special = crate::ir::bash_special_name(name);
        if special == Some(crate::ir::BashSpecial::Writable) {
            // session state such as PATH stays assigned, so later blocks of
            // the session see the let value from the first block naming it.
            inject.push_str(&format!("declare -- {name}={quoted} || __o_inject_ok=0; "));
        } else {
            inject.push_str(&format!("declare +x {name}={quoted} || __o_inject_ok=0; "));
            unset.push(name.as_str());
        }
    }
    let restore = if unset.is_empty() {
        String::new()
    } else {
        // a readonly name refuses the unset; `|| :` keeps a persisted
        // `set -e` from ending the session on that.
        format!("unset -v {} 2>/dev/null || :; ", unset.join(" "))
    };
    (inject, restore)
}

/// Shell text for each `let` value a bash block receives, sorted by name.
/// The evaluator already rendered structured values and rejected NUL bytes
/// (`eval_core::bash_let_value`); this repeats the checks for direct callers.
/// It cannot call that helper: eval_core sits on backend's own layer.
fn bash_values(bindings: HashMap<String, OValue>) -> Result<Vec<(String, String)>> {
    let mut values = Vec::with_capacity(bindings.len());
    for (name, value) in bindings {
        let special = crate::ir::bash_special_name(&name).is_some();
        if special && !matches!(value, OValue::Text { .. }) {
            let type_name = value.type_name();
            bail!(
                "let `{name}` names a bash special variable, so a bash block can only receive \
                 it as text, got {type_name}"
            );
        }
        let text = scalar_string(&value).unwrap_or_else(|| value.splice_repr());
        if text.contains('\0') {
            bail!("let `{name}` contains a NUL byte, which a bash variable cannot hold");
        }
        values.push((name, text));
    }
    values.sort();
    Ok(values)
}

impl BashSession {
    fn start(tools: &BackendToolchain, plain: bool) -> Result<Self> {
        let dir = TempDir::new("o-bash-session")?;
        let mut command = tools.command("bash")?;
        // the host's pid is for this backend only.
        command.env_remove(crate::process::BACKEND_PARENT_PID_ENV);
        if plain {
            // a helper serves many plain blocks; its own identity is not the
            // block's, so the shell does not see it.
            for name in PLAIN_HELPER_PRIVATE_ENV {
                command.env_remove(name);
            }
        }
        // the shell stays in the backend's process group: the host kills
        // that group on cancellation or the step limit, and the group kill
        // must reach the shell and the jobs it started.
        let mut child = command
            .args(["--noprofile", "--norc", "-s"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("failed to launch admitted `bash` executable")?;
        if let Ok(pid) = i32::try_from(child.id()) {
            SHELL_PID.store(pid, std::sync::atomic::Ordering::SeqCst);
        }
        let stdin = child.stdin.take().context("bash session has no stdin")?;
        let stdout = child.stdout.take().context("bash session has no stdout")?;
        Ok(Self {
            dir,
            child,
            stdin: Some(BufWriter::new(stdin)),
            stdout: BufReader::new(stdout),
            serial: 0,
            line_status: 0,
            line_out: 0,
            line_err: 0,
        })
    }

    /// Send one request line and return what follows the sentinel it prints
    /// last. `None` means the shell ended before that.
    fn answer(&mut self, request: &str) -> Result<Option<String>> {
        let stdin = self.stdin.as_mut().context("bash session stdin closed")?;
        stdin.write_all(request.as_bytes())?;
        stdin.flush()?;
        let mut line = String::new();
        loop {
            line.clear();
            if self.stdout.read_line(&mut line)? == 0 {
                return Ok(None);
            }
            if let Some(rest) = line.trim_end().strip_prefix(BASH_SESSION_SENTINEL) {
                return Ok(Some(rest.to_string()));
            }
        }
    }

    /// bash names the sourced file in its messages; the session's temp path is
    /// an implementation detail, so it reads as `bash` instead.
    fn readable_stderr(&self, stderr: &[u8], code_path: &Path) -> String {
        String::from_utf8_lossy(stderr)
            .replace(&*code_path.to_string_lossy(), "bash")
            .replace(&*self.dir.path().to_string_lossy(), "<bash session>")
    }

    /// Run one block and return its captured output and exit status, plus
    /// whether the session shell is still alive afterwards.
    #[cfg(unix)]
    fn run(&mut self, code: &str, env: &[(String, String)]) -> Result<(Output, bool)> {
        use std::os::unix::process::ExitStatusExt;
        self.serial += 1;
        let base = self.dir.path().join(format!("block-{}", self.serial));
        let code_path = base.with_extension("sh");
        let out_path = base.with_extension("out");
        let err_path = base.with_extension("err");
        // the block file holds only the user's code, so bash's line numbers
        // in error messages match the block; injection happens on the
        // request line instead.
        let mut script = String::with_capacity(code.len() + 1);
        script.push_str(code);
        script.push('\n');
        fs::write(&code_path, script)?;
        let (inject, restore) = bash_injection(env);
        let request = format!(
            // the injection runs inside the block's capture, so a failed
            // assignment's message reaches the user, and `||` keeps a
            // persisted `set -e` from killing the session on it.
            // the refusal sets the status instead of failing a command, so a
            // persisted `set -e` cannot end the session on it.
            "__o_status=125; {{ __o_inject_ok=1; {inject}if (( __o_inject_ok )); then source {}; __o_status=$?; else printf 'o: a let value could not be assigned, so the block did not run\\n' >&2; fi; }} </dev/null >{} 2>{}; unset -v __o_inject_ok; {restore}printf '\\n{BASH_SESSION_SENTINEL}%d\\n' \"$__o_status\"; unset -v __o_status\n",
            shell_single_quote(&code_path.to_string_lossy()),
            shell_single_quote(&out_path.to_string_lossy()),
            shell_single_quote(&err_path.to_string_lossy()),
        );
        let status_code = self
            .answer(&request)?
            .map(|rest| rest.parse::<i32>().unwrap_or(1));
        let alive = status_code.is_some();
        let status = match status_code {
            Some(code) => std::process::ExitStatus::from_raw((code & 0xff) << 8),
            None => {
                self.stdin.take();
                self.child.wait()?
            }
        };
        // the shell created the capture files before the block ran, so once
        // it has answered, a missing or unreadable one means the output is
        // unknown, never empty. a shell that died before answering already
        // fails the block, and may have died before creating them.
        let capture = |path: &Path, stream: &str| -> Result<Vec<u8>> {
            match fs::read(path) {
                Ok(bytes) => Ok(bytes),
                Err(_) if !alive => Ok(Vec::new()),
                Err(error) => Err(error).with_context(|| {
                    format!("bash block {stream} capture is missing or unreadable")
                }),
            }
        };
        let stderr = self
            .readable_stderr(&capture(&err_path, "stderr")?, &code_path)
            .into_bytes();
        let output = Output {
            status,
            stdout: capture(&out_path, "stdout")?,
            stderr,
        };
        for path in [&code_path, &out_path, &err_path] {
            let _ = fs::remove_file(path);
        }
        Ok((output, alive))
    }

    /// Run one line of an eager REPL block.
    ///
    /// The lines of a block behave as one script. `$?` starts as the status
    /// the line before left. Output is appended to two files that last as long
    /// as the session, so what a background job prints later is reported with
    /// whichever line is running by then instead of being lost.
    #[cfg(unix)]
    fn run_line(&mut self, code: &str, env: &[(String, String)]) -> Result<BashLine> {
        use std::os::unix::process::ExitStatusExt;
        self.serial += 1;
        let code_path = self.dir.path().join(format!("line-{}.sh", self.serial));
        let out_path = self.dir.path().join("lines.out");
        let err_path = self.dir.path().join("lines.err");
        // `return` and `exit` skip the last line of this file, which is how a
        // line that stopped the block is told from a line that failed.
        fs::write(
            &code_path,
            format!("{code}\n__o_line_status=$? __o_line_done=1\n"),
        )?;
        let (inject, restore) = bash_injection(env);
        // on the left of `||`, so a persisted `set -e` does not act on the
        // earlier status a second time.
        let resume = match self.line_status {
            0 => String::new(),
            status => format!("(exit {status}) || "),
        };
        let request = format!(
            "__o_status=125; unset -v __o_line_status __o_line_done; {{ __o_inject_ok=1; {inject}if (( __o_inject_ok )); then {resume}source {}; __o_status=$?; else printf 'o: a let value could not be assigned, so the line did not run\\n' >&2; __o_line_done=1; fi; }} </dev/null >>{} 2>>{}; unset -v __o_inject_ok; {restore}printf '\\n{BASH_SESSION_SENTINEL}%d:%s\\n' \"${{__o_line_status-$__o_status}}\" \"${{__o_line_done-}}\"; unset -v __o_status __o_line_status __o_line_done\n",
            shell_single_quote(&code_path.to_string_lossy()),
            shell_single_quote(&out_path.to_string_lossy()),
            shell_single_quote(&err_path.to_string_lossy()),
        );
        let answer = self.answer(&request)?;
        let alive = answer.is_some();
        let (status, finished) = match answer {
            Some(rest) => {
                let (code, done) = rest.split_once(':').unwrap_or((&rest, ""));
                let code = code.parse::<i32>().unwrap_or(1);
                let status = std::process::ExitStatus::from_raw((code & 0xff) << 8);
                (status, done == "1")
            }
            None => {
                self.stdin.take();
                (self.child.wait()?, false)
            }
        };
        self.line_status = if alive { status.code().unwrap_or(1) } else { 0 };
        let stdout = read_appended(&out_path, &mut self.line_out)?;
        let stderr = read_appended(&err_path, &mut self.line_err)?;
        let stderr = self
            .readable_stderr(&stderr, &code_path)
            .split_inclusive('\n')
            // `set -x` also traces the assignments around the line.
            .filter(|line| !line.trim_start_matches(['+', ' ']).starts_with("__o_"))
            .collect::<String>()
            .into_bytes();
        let _ = fs::remove_file(&code_path);
        Ok(BashLine {
            output: Output {
                status,
                stdout,
                stderr,
            },
            alive,
            finished,
        })
    }

    #[cfg(not(unix))]
    fn run_line(&mut self, code: &str, env: &[(String, String)]) -> Result<BashLine> {
        let (output, alive) = self.run(code, env)?;
        Ok(BashLine {
            output,
            alive,
            finished: alive,
        })
    }

    #[cfg(not(unix))]
    fn run(&mut self, _code: &str, _env: &[(String, String)]) -> Result<(Output, bool)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bash sessions require Unix process and exit-status support",
        )
        .into())
    }

    /// End the shell and every job it left. an error means the jobs could
    /// not be enumerated, so some may still run.
    fn shutdown(&mut self) -> Result<()> {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        // jobs the blocks left behind, including setsid, nohup, and
        // double-forked ones, were reparented to this backend, which is
        // their subreaper; stop them so nothing outlives the block (plain
        // bash) or the session (bash[N]).
        let shell = i32::try_from(self.child.id()).ok();
        stop_backend_descendants(JOB_CLEANUP_WINDOW, shell).report()
    }
}

/// One eager line: its output, whether the shell outlived it, and whether the
/// line ran to its own end instead of leaving through `return` or `exit`.
struct BashLine {
    output: Output,
    alive: bool,
    finished: bool,
}

/// What a session's line-output file gained since `offset`.
#[cfg(unix)]
fn read_appended(path: &Path, offset: &mut u64) -> Result<Vec<u8>> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        // the shell ended before its first line created the file.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("bash line output is unreadable"),
    };
    file.seek(SeekFrom::Start(*offset))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    *offset += bytes.len() as u64;
    Ok(bytes)
}

// ############################################################################
// bash background jobs
// ############################################################################

/// Make this backend process the subreaper of everything bash starts, so a
/// job that leaves its process group or session (`setsid`, `nohup`, a double
/// fork) is reparented here instead of to init. Only the bash backend
/// process does this, never the O process, so other backends' orphans are
/// not mixed in. A descendant that makes itself a subreaper, or that a
/// service manager starts, still escapes; only a cgroup could hold those.
#[cfg(target_os = "linux")]
fn become_bash_subreaper() -> io::Result<()> {
    // SAFETY: PR_SET_CHILD_SUBREAPER takes one integer flag and changes only
    // this process's reparenting attribute.
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn become_bash_subreaper() -> io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn become_bash_subreaper() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "bash job ownership requires Unix process support",
    ))
}

/// How long job cleanup may keep killing and reaping before it reports the
/// jobs still alive. it bounds cleanup only, never a block.
const JOB_CLEANUP_WINDOW: Duration = Duration::from_secs(2);

/// The live children of this process, from `/proc/self/task/*/children`.
///
/// why not a /proc scan: reading every process's stat cost a few ms per plain
/// block on a busy host. as the subreaper this process inherits every orphan
/// bash leaves, so its own children are all that cleanup has to visit; killing
/// one reparents its children here for the next pass. an empty children file
/// is the whole check when nothing is left.
///
/// a task that exited between the listing and the read is skipped; any other
/// unreadable file is an error, since a child it hides would escape cleanup.
/// a kernel without the children files (CONFIG_PROC_CHILDREN off) falls back
/// to the /proc scan, after a one-time warning.
#[cfg(target_os = "linux")]
fn backend_descendants() -> io::Result<Vec<i32>> {
    children_of(None)
}

/// The children of `pid`, or of this process for None; see
/// [`backend_descendants`].
#[cfg(target_os = "linux")]
fn children_of(pid: Option<i32>) -> io::Result<Vec<i32>> {
    let root = match pid {
        Some(pid) => format!("/proc/{pid}/task"),
        None => "/proc/self/task".to_string(),
    };
    let mut children = Vec::new();
    for task in fs::read_dir(&root)? {
        let task = task?;
        let path = task.path().join("children");
        let list = match fs::read_to_string(&path) {
            Ok(list) => list,
            // the task is there but the file is not: no children files on
            // this kernel.
            Err(error)
                if error.kind() == io::ErrorKind::NotFound && task.path().join("stat").exists() =>
            {
                warn_no_children_files();
                let parent = pid.unwrap_or_else(|| std::process::id() as i32);
                return children_by_scan(parent);
            }
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ESRCH) =>
            {
                continue
            }
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("{}: {error}", path.display()),
                ))
            }
        };
        for child in list.split_whitespace() {
            children.push(child.parse::<i32>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unreadable child pid `{child}` in {root}"),
                )
            })?);
        }
    }
    children.sort_unstable();
    children.dedup();
    Ok(children)
}

/// The children of `parent` from every /proc/*/stat: the slow path, only
/// for a kernel without the children files.
#[cfg(target_os = "linux")]
fn children_by_scan(parent: i32) -> io::Result<Vec<i32>> {
    let mut children = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if crate::process::linux_process_observation_disappeared(&error) => continue,
            Err(error) => return Err(error),
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let stat = match fs::read_to_string(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(error) if crate::process::linux_process_observation_disappeared(&error) => continue,
            Err(error) => return Err(error),
        };
        // fields after the parenthesised command: state, ppid.
        let ppid = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|field| field.parse::<i32>().ok());
        if ppid == Some(parent) {
            children.push(pid);
        }
    }
    children.sort_unstable();
    Ok(children)
}

/// Said once per backend: this kernel has no /proc/<pid>/task/*/children.
#[cfg(target_os = "linux")]
fn warn_no_children_files() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        eprintln!(
            "bash backend: /proc/<pid>/task/*/children is missing (CONFIG_PROC_CHILDREN off); \
             job cleanup scans /proc instead"
        );
    });
}

#[cfg(not(target_os = "linux"))]
fn backend_descendants() -> io::Result<Vec<i32>> {
    Ok(Vec::new())
}

/// What one cleanup pass did.
#[derive(Debug, Default)]
struct JobSweep {
    // background jobs stopped: every live (non-zombie) descendant of this
    // backend except the block's own bash, as one snapshot taken before
    // the first kill. why a snapshot: counting what each pass happened to
    // kill or reap depended on timing (a job's children reach this
    // subreaper only as the job dies). `sleep 1 | sleep 2 &` is two jobs; a
    // setsid job is one.
    stopped: usize,
    // children still present when the window ran out.
    survivors: Vec<i32>,
    // why the children could not be listed or reaped, if they could not.
    error: Option<String>,
    // a walk at stdin EOF: the session's jobs were never a block's to
    // report, so only a failure is said.
    quiet: bool,
    // a SIGTERM's walk: the count includes the block's foreground command,
    // so the notice does not call them background processes.
    cancelled: bool,
}

impl JobSweep {
    /// The stderr notice for the block, and an error when cleanup could not
    /// see every job.
    fn report(self) -> Result<()> {
        // one line, written once the walk has finished.
        if self.stopped > 0 && !self.quiet {
            if self.cancelled {
                eprintln!("bash block cancelled; stopped {} process(es)", self.stopped);
            } else {
                eprintln!(
                    "bash block left {} background process(es); they were stopped",
                    self.stopped
                );
            }
        }
        let failed = crate::process::JOB_CLEANUP_FAILED;
        if let Some(error) = self.error {
            bail!("{failed}: {error}");
        }
        // a job that outlived the window means cleanup failed: the block
        // fails, and the host retires this backend instead of reusing it.
        if !self.survivors.is_empty() {
            let pids = self
                .survivors
                .iter()
                .map(i32::to_string)
                .collect::<Vec<_>>()
                .join(" ");
            bail!(
                "{failed}: {} job(s) still alive after {} ms: pid {pids}",
                self.survivors.len(),
                JOB_CLEANUP_WINDOW.as_millis()
            );
        }
        Ok(())
    }
}

/// SIGKILL every child and its process group and reap, until waitpid says
/// no child is left (ECHILD) or `budget` runs out. `shell` is the block's own
/// bash, which the job count leaves out.
///
/// why ECHILD and not an empty scan: a job killed in this pass reparents its
/// own children here only as it dies, so a scan can come back empty while a
/// grandchild is still on its way.
#[cfg(unix)]
fn stop_backend_descendants(budget: Duration, shell: Option<i32>) -> JobSweep {
    // why one lock over the whole walk: a SIGTERM's walk and the block-end
    // walk can overlap; they run one after the other.
    let _walk = WALK.lock().unwrap_or_else(|poison| poison.into_inner());
    let deadline = std::time::Instant::now() + budget;
    let mut sweep = JobSweep::default();
    // a snapshot that cannot be read fails the cleanup, but the kill loop
    // still runs: it kills what it can list.
    let mut initial_empty = false;
    match live_descendant_tree() {
        Ok(tree) => {
            initial_empty = tree.is_empty();
            sweep.stopped = tree.iter().filter(|pid| Some(**pid) != shell).count();
        }
        Err(error) => sweep.error = Some(format!("cannot list the jobs: {error}")),
    }
    let mut walk_error = None;
    // when the initial snapshot saw no live children at all and waitpid(-1)
    // confirms ECHILD, no child or zombie exists, saving a second /proc walk
    // on every plain bash block exit.
    if initial_empty {
        let mut status = 0;
        let reaped = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if reaped < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
            return finish_walk(sweep);
        }
    }
    loop {
        let live = match backend_descendants() {
            Ok(live) => live,
            Err(error) => {
                walk_error = Some(error.to_string());
                break;
            }
        };
        for pid in &live {
            // a job that called setsid leads its own group; killing the group
            // takes its pipeline down in one pass.
            // SAFETY: killpg and kill only signal a pid found as our child.
            unsafe {
                libc::killpg(*pid, libc::SIGKILL);
                libc::kill(*pid, libc::SIGKILL);
            }
        }
        // reap every child that has exited, including reparented ones.
        let mut no_children = false;
        loop {
            let mut status = 0;
            // SAFETY: waitpid with WNOHANG on any child of this process.
            let reaped = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if reaped > 0 {
                continue;
            }
            if reaped < 0 {
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::ECHILD) => no_children = true,
                    _ => walk_error = Some(format!("waitpid: {error}")),
                }
            }
            break;
        }
        if no_children || walk_error.is_some() {
            break;
        }
        if std::time::Instant::now() >= deadline {
            sweep.survivors = backend_descendants().unwrap_or(live);
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    if sweep.error.is_none() {
        sweep.error = walk_error;
    }
    finish_walk(sweep)
}

#[cfg(not(unix))]
fn stop_backend_descendants(_budget: Duration, _shell: Option<i32>) -> JobSweep {
    JobSweep {
        error: Some("unsupported platform: bash job cleanup requires Unix process support".into()),
        ..JobSweep::default()
    }
}

/// The one exit of a cleanup walk. a SIGTERM that landed during the walk
/// reuses it: this walk already signalled every job, so it reports and
/// exits here, still holding the lock, instead of the SIGTERM waiting for
/// it and walking again. that keeps the whole cleanup inside one window,
/// and inside the host's.
#[cfg(unix)]
fn finish_walk(mut sweep: JobSweep) -> JobSweep {
    if TERMINATING.load(std::sync::atomic::Ordering::SeqCst) {
        sweep.quiet = false;
        sweep.cancelled = true;
        if let Err(error) = sweep.report() {
            eprintln!("{error:#}");
        }
        std::process::exit(128 + libc::SIGTERM);
    }
    sweep
}

// Signal termination is a Unix diagnostic. Other platforms must still use
// ExitStatus::success/code to decide whether execution completed successfully.
fn exit_signal(status: &std::process::ExitStatus) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        status.signal()
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        None
    }
}

/// Every live descendant of this process: its children, theirs, and so on.
/// a pid that exits during the walk is skipped.
#[cfg(target_os = "linux")]
fn live_descendant_tree() -> io::Result<Vec<i32>> {
    #[cfg(test)]
    if FAIL_SNAPSHOT.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(io::Error::other("injected /proc read failure"));
    }
    let mut found = Vec::new();
    let mut pending = backend_descendants()?;
    while let Some(pid) = pending.pop() {
        if found.contains(&pid) {
            continue;
        }
        if live_process_group(pid).is_some() {
            found.push(pid);
        }
        // a pid that exits meanwhile has no children left to list.
        if let Ok(children) = children_of(Some(pid)) {
            pending.extend(children);
        }
    }
    Ok(found)
}

#[cfg(not(target_os = "linux"))]
fn live_descendant_tree() -> io::Result<Vec<i32>> {
    backend_descendants()
}

/// Test-only: makes the next job snapshots fail as a /proc read would.
#[cfg(test)]
static FAIL_SNAPSHOT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Serializes the cleanup walks; see [`stop_backend_descendants`].
static WALK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Set once a SIGTERM is being handled.
static TERMINATING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The pid of the bash this backend started last, left out of the job count
/// of a SIGTERM's walk.
static SHELL_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// The process group of `pid`, or None for a zombie or a vanished pid.
#[cfg(target_os = "linux")]
fn live_process_group(pid: i32) -> Option<i32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // fields after the parenthesised command: state, ppid, pgrp.
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
    let state = fields.next()?;
    if state == "Z" || state == "X" {
        return None;
    }
    fields.nth(1)?.parse().ok()
}

#[cfg(not(target_os = "linux"))]
fn live_process_group(pid: i32) -> Option<i32> {
    Some(pid)
}

// ############################################################################
// bash backend termination
// ############################################################################

/// SIGTERM cleanup for the bash backend. the host's cancel and our parent's
/// death (PR_SET_PDEATHSIG) both send SIGTERM; the handler only wakes a
/// thread, which stops the shell and every job and then exits. a SIGKILL
/// would end this subreaper first and hand its setsid jobs to init.
#[cfg(target_os = "linux")]
static BASH_SIGTERM_WAKE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

#[cfg(target_os = "linux")]
extern "C" fn on_bash_sigterm(_: libc::c_int) {
    let fd = BASH_SIGTERM_WAKE.load(std::sync::atomic::Ordering::Relaxed);
    if fd >= 0 {
        let byte = 1u8;
        // SAFETY: write is async-signal-safe; fd is our pipe's write end.
        unsafe { libc::write(fd, (&byte as *const u8).cast(), 1) };
    }
}

#[cfg(target_os = "linux")]
fn install_backend_termination(bash_subreaper: bool) -> io::Result<()> {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::sync::atomic::Ordering;
    if BASH_SIGTERM_WAKE.load(Ordering::Relaxed) >= 0 {
        return Ok(());
    }
    let mut fds = [0; 2];
    // SAFETY: pipe2 fills two fds; O_CLOEXEC keeps them from child processes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fds[0] is a fresh fd owned from here on.
    let mut wake = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    BASH_SIGTERM_WAKE.store(fds[1], Ordering::Relaxed);
    std::thread::Builder::new()
        .name("ostadix-backend-sigterm".into())
        .spawn(move || {
            let mut byte = [0u8; 1];
            loop {
                match wake.read(&mut byte) {
                    Ok(1) => {
                        if bash_subreaper {
                            terminate_bash_now()
                        } else {
                            terminate_non_bash_backend_now()
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    _ => return,
                }
            }
        })?;
    // SAFETY: a zeroed sigaction with a plain handler and an empty mask.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = on_bash_sigterm as *const () as usize;
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: sigemptyset and sigaction on a local struct.
    unsafe { libc::sigemptyset(&mut action.sa_mask) };
    if unsafe { libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Stop the shell and every job, say what was left, and exit.
#[cfg(target_os = "linux")]
fn terminate_bash_now() -> ! {
    TERMINATING.store(true, std::sync::atomic::Ordering::SeqCst);
    let shell = SHELL_PID.load(std::sync::atomic::Ordering::SeqCst);
    // a walk already running sees TERMINATING when it ends, reports and
    // exits, so this only gets the lock if that walk had finished. the
    // walk exits too; should it ever return, say so and exit anyway.
    let _ = stop_backend_descendants(JOB_CLEANUP_WINDOW, (shell != 0).then_some(shell));
    eprintln!("bash job cleanup failed: the SIGTERM walk returned instead of exiting");
    std::process::exit(128 + libc::SIGTERM)
}

/// Stop a non-bash backend and its owned process group when its parent dies.
#[cfg(target_os = "linux")]
fn terminate_non_bash_backend_now() -> ! {
    // every backend runs in its own process group (`process_group(0)`), so
    // killing group 0 takes down any legacy shim (`python3`) or tool child
    // in the group as well as this proxy process.
    unsafe {
        libc::kill(0, libc::SIGKILL);
        libc::_exit(128 + libc::SIGTERM);
    }
}

#[cfg(not(target_os = "linux"))]
fn install_backend_termination(_bash_subreaper: bool) -> std::io::Result<()> {
    Ok(())
}

/// Persistent `sqlite3` CLI session.
///
/// Earlier this backend spawned a fresh `sqlite3 -json <db> <sql>` process per
/// block. That correctly preserved `CREATE TABLE` (file-backed) but dropped
/// connection-local state such as `ATTACH DATABASE … AS alias` between blocks.
/// Keep one interactive session for the lifetime of the backend process so
/// multi-block `sql[0]^(…)_sql[0]` programs match the Python shim semantics.
struct SqlState {
    _dir: TempDir,
    db_path: PathBuf,
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    // why a reader thread: an untimed read_line on the session stdout hung
    // the backend forever on a locked or runaway query. lines arrive over a
    // channel so the wait can be bounded by the per-step limit.
    stdout_rx: Receiver<io::Result<String>>,
    // The child writes diagnostics directly. Reading after the control marker
    // avoids racing a separate stderr collector against stdout completion.
    stderr_path: PathBuf,
    stderr_offset: u64,
    reported_sql_error: bool,
    checkpoint_safe: bool,
    // set once a per-step limit killed the session; its state is gone.
    lost: bool,
}

impl RustBackend {
    fn new(tools: BackendToolchain) -> Self {
        Self {
            sql: None,
            bash: None,
            child_pid: Default::default(),
            bash_killed: None,
            plain_bash: false,
            bash_backend: false,
            tools,
        }
    }

    /// Spawn the shell the next block will use, so the block itself never
    /// waits for a fork.
    fn prespawn_bash(&mut self) -> Result<()> {
        if self.bash.is_none() {
            let session = BashSession::start(&self.tools, self.plain_bash)?;
            // the heartbeat watches this shell from its block on.
            self.child_pid
                .store(session.child.id(), std::sync::atomic::Ordering::Relaxed);
            self.bash = Some(session);
        }
        Ok(())
    }

    fn exec(
        &mut self,
        lang: &str,
        code: &str,
        bindings: HashMap<String, OValue>,
    ) -> Result<OValue> {
        match lang {
            "bash" => {
                if let Some(signal) = self.bash_killed {
                    bail!(
                        "bash session was killed by signal {signal} during an earlier block; its state is gone"
                    );
                }
                let env = bash_values(bindings)?;
                // a bare `$name` splice renders its value into the block text;
                // bash would silently drop a NUL there, so it is an error like
                // a NUL in an injected let.
                if code.contains('\0') {
                    bail!(
                        "bash block contains a NUL byte, probably from a spliced value; \
                         bash cannot hold NUL, so the block did not run"
                    );
                }
                if self.bash.is_none() {
                    let session = BashSession::start(&self.tools, self.plain_bash)?;
                    self.child_pid
                        .store(session.child.id(), std::sync::atomic::Ordering::Relaxed);
                    self.bash = Some(session);
                }
                let session = self.bash.as_mut().expect("bash session started");
                let (output, alive) = session.run(code, &env)?;
                session.line_status = 0;
                if self.plain_bash {
                    return self.finish_plain_bash_block(output, alive);
                }
                if !alive {
                    self.end_bash_shell(&output.status)?;
                    // a failing block that ends the session, for example
                    // under a persisted `set -e`, also drops every variable,
                    // function, and option; say so instead of resetting
                    // silently.
                    return output_to_value(BASH_SESSION_ENDED, output);
                }
                output_to_value("bash", output)
            }
            "shell" => run_shell(&self.tools, "sh", &["-c", code], Some(scalar_env(bindings))),
            "voice" => run_voice(&self.tools, code),
            "javascript" => run_javascript(
                &self.tools,
                &self.child_pid,
                &javascript_preamble(&bindings)?,
                code,
            ),
            "ruby" => run_script(
                &self.tools,
                &self.child_pid,
                "ruby",
                "ruby",
                "rb",
                &ruby_preamble(&bindings)?,
                code,
            ),
            "rust" => run_rust(&self.tools, code),
            "c" => run_c(&self.tools, code),
            "cpp" => run_cpp(&self.tools, code),
            "java" => run_java(&self.tools, code),
            "nix" | "nix_expr" => run_nix(&self.tools, code),
            "nix_store" => run_nix_store(&self.tools, code),
            "sql" => self.run_sql(code),
            "haskell" => run_haskell(&self.tools, code),
            "ocaml" => run_ocaml(&self.tools, code),
            "racket" => run_file_command(&self.tools, "racket", "racket", "rkt", code, &["{file}"]),
            "lisp" | "common_lisp" => run_common_lisp(&self.tools, code),
            "csharp" => run_csharp(&self.tools, code),
            "matlab" => run_matlab(&self.tools, code),
            "mathematica" => run_mathematica(&self.tools, code),
            "webassembly" => run_webassembly(&self.tools, code),
            "go" => run_go(&self.tools, code),
            "erlang" => run_erlang(&self.tools, code),
            "kotlin" => run_kotlin(&self.tools, code),
            "typescript" => run_typescript(&self.tools, &javascript_preamble(&bindings)?, code),
            "lua" => run_lua(&self.tools, &self.child_pid, &lua_preamble(&bindings), code),
            other => bail!("backend `{other}` is not implemented by the Rust backend runner"),
        }
    }

    /// The session shell is gone: clear up after it. A shell killed by a
    /// signal lost its state without any block asking for that, so this block
    /// and every later one fail (fail closed) instead of starting a fresh
    /// shell. Latched before cleanup, so a failed cleanup cannot leave the
    /// session looking alive.
    fn end_bash_shell(&mut self, status: &std::process::ExitStatus) -> Result<()> {
        self.child_pid
            .store(0, std::sync::atomic::Ordering::Relaxed);
        let signal = exit_signal(status);
        if signal.is_some() {
            self.bash_killed = signal;
        }
        if let Some(mut ended) = self.bash.take() {
            ended.shutdown()?;
        }
        if let Some(signal) = signal {
            bail!(
                "bash session was killed by signal {signal} during this block; its state is gone"
            );
        }
        Ok(())
    }

    /// Run one line of an eager REPL block and say what it did. A failing line
    /// is an answer, not an error: the block goes on after it, as a script
    /// does.
    fn exec_line(
        &mut self,
        lang: &str,
        code: &str,
        bindings: HashMap<String, OValue>,
    ) -> Result<(OValue, EagerLineV1)> {
        if lang != "bash" {
            bail!("the {lang} backend does not run eager lines");
        }
        if let Some(signal) = self.bash_killed {
            bail!(
                "bash session was killed by signal {signal} during an earlier block; its state is gone"
            );
        }
        let env = bash_values(bindings)?;
        if code.contains('\0') {
            bail!("the line contains a NUL byte, which bash cannot hold, so it did not run");
        }
        self.prespawn_bash()?;
        let session = self.bash.as_mut().expect("bash session started");
        let line = session.run_line(code, &env)?;
        if !line.alive {
            self.end_bash_shell(&line.output.status)?;
        }
        let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
        let mut report = EagerLineV1 {
            status: line.output.status.code(),
            stdout: text(line.output.stdout),
            stderr: text(line.output.stderr),
            ..Default::default()
        };
        match (line.alive, line.finished, report.status) {
            (true, true, _) => {}
            (false, ..) => report.ended = Some(EagerLineEndV1::Exited),
            (true, false, Some(0)) => report.ended = Some(EagerLineEndV1::Returned),
            // a syntax error, or a `return` that fails: a static run stops
            // here without a value. the shell is still there, so the line can
            // be changed and the block goes on.
            (true, false, status) => {
                let said = std::mem::take(&mut report.stderr);
                report.error = Some(if said.trim().is_empty() {
                    format!("returned {}", status.unwrap_or(1))
                } else {
                    said
                });
            }
        }
        Ok((OValue::Null, report))
    }

    fn run_sql(&mut self, code: &str) -> Result<OValue> {
        let code = code.trim();
        if code.is_empty() {
            return Ok(OValue::Null);
        }

        let child_pid = std::sync::Arc::clone(&self.child_pid);
        let state = self.sql_state()?;
        // heartbeats report the sqlite3 process, as they report the bash shell.
        child_pid.store(state.child.id(), std::sync::atomic::Ordering::Relaxed);
        state.exec(code)
    }

    fn sql_state(&mut self) -> Result<&mut SqlState> {
        if self.sql.is_none() {
            self.sql = Some(SqlState::spawn(&self.tools)?);
        }
        Ok(self.sql.as_mut().expect("sql state was just initialized"))
    }

    fn cleanup(&mut self) -> Result<()> {
        if let Some(mut bash) = self.bash.take() {
            bash.shutdown()?;
        } else if self.bash_backend {
            // no shell now, but a job an earlier block left may still be
            // ours; the walk is one read of an empty children file when not.
            let mut sweep = stop_backend_descendants(JOB_CLEANUP_WINDOW, None);
            sweep.quiet = true;
            sweep.report()?;
        }
        if let Some(mut sql) = self.sql.take() {
            sql.shutdown(crate::process::backend_shutdown_timeout()?)?;
        }
        Ok(())
    }

    fn state_capabilities(&self, lang: &str) -> BackendStateCapabilitiesV1 {
        if lang == "sql" {
            BackendStateCapabilitiesV1::new(
                lang,
                BackendStateTierV1::SemanticSnapshot,
                SQL_CLI_CODEC_V1,
                true,
            )
        } else {
            backend_state::empty_state_capabilities(lang)
        }
    }

    fn checkpoint_response(&mut self, lang: &str, max_bytes: u64) -> BackendWireResponseV2 {
        let checkpoint = if lang == "sql" {
            self.sql_checkpoint()
        } else {
            backend_state::empty_checkpoint(lang, self.tools.executable_set_sha256())
        };
        match checkpoint {
            Ok(checkpoint) => {
                match backend_state::ensure_checkpoint_bound(&checkpoint, max_bytes) {
                    Ok(()) => BackendWireResponseV2::CheckpointV1 { checkpoint },
                    Err(error) => BackendWireResponseV2::StateErrorV1 {
                        error: BackendStateErrorV1::new(
                            lang,
                            "state.checkpoint-too-large",
                            format!("{error:#}"),
                        ),
                    },
                }
            }
            Err(error) => {
                if let Some(pin) = error.downcast_ref::<BackendStatePinRequired>() {
                    BackendWireResponseV2::StatePinRequiredV1 {
                        reason: BackendStateReasonV1::pin_required(
                            lang,
                            pin.path.clone(),
                            pin.message.clone(),
                        ),
                    }
                } else {
                    BackendWireResponseV2::StateErrorV1 {
                        error: BackendStateErrorV1::new(
                            lang,
                            "state.checkpoint-failed",
                            format!("{error:#}"),
                        ),
                    }
                }
            }
        }
    }

    fn restore_response(
        &mut self,
        lang: &str,
        checkpoint: BackendCheckpointV1,
    ) -> BackendWireResponseV2 {
        let result = if lang == "sql" {
            self.restore_sql(&checkpoint)
        } else {
            backend_state::validate_empty_restore(
                lang,
                self.tools.executable_set_sha256(),
                &checkpoint,
            )
        };
        match result.and_then(|()| BackendRestoreReceiptV1::restored(lang, &checkpoint)) {
            Ok(receipt) => BackendWireResponseV2::RestoreV1 { receipt },
            Err(error) => BackendWireResponseV2::StateErrorV1 {
                error: BackendStateErrorV1::new(
                    lang,
                    "state.restore-incompatible",
                    format!("{error:#}"),
                ),
            },
        }
    }

    fn sql_checkpoint(&mut self) -> Result<BackendCheckpointV1> {
        let runtime_binding = self.tools.executable_set_sha256().to_string();
        let sql = self.sql_state()?;
        if !sql.checkpoint_safe {
            return Err(anyhow::Error::new(BackendStatePinRequired {
                path: "$sql.connection".to_string(),
                message: "SQL history used transaction-, attachment-, TEMP-, PRAGMA-, extension-, or connection-local state outside the constrained main-database codec"
                    .to_string(),
            }));
        }
        let database = fs::read(&sql.db_path).with_context(|| {
            format!(
                "failed to read SQL state database {}",
                sql.db_path.display()
            )
        })?;
        BackendCheckpointV1::new(
            "sql",
            BackendStateTierV1::SemanticSnapshot,
            SQL_CLI_CODEC_V1,
            runtime_binding,
            serde_json::json!({
                "profile": "autocommit-main-only",
                "database_b64": BASE64_STANDARD.encode(database),
            }),
            Vec::new(),
        )
    }

    fn restore_sql(&mut self, checkpoint: &BackendCheckpointV1) -> Result<()> {
        checkpoint.validate()?;
        if self.sql.is_some() {
            bail!("state.restore-conflict: SQL actor already owns an open session");
        }
        if checkpoint.backend != "sql"
            || checkpoint.tier != BackendStateTierV1::SemanticSnapshot
            || checkpoint.codec != SQL_CLI_CODEC_V1
            || checkpoint.runtime_binding_sha256 != self.tools.executable_set_sha256()
            || !checkpoint.external_resources.is_empty()
        {
            bail!("SQL checkpoint is incompatible with this backend implementation");
        }
        let object = checkpoint
            .payload
            .as_object()
            .context("SQL checkpoint payload is not an object")?;
        if object.get("profile").and_then(Value::as_str) != Some("autocommit-main-only") {
            bail!("SQL checkpoint has an unsupported connection profile");
        }
        let encoded = object
            .get("database_b64")
            .and_then(Value::as_str)
            .context("SQL checkpoint omitted database_b64")?;
        let database = BASE64_STANDARD
            .decode(encoded)
            .context("SQL checkpoint database is not valid base64")?;
        let mut replacement = SqlState::spawn_with_database(&self.tools, Some(&database))?;
        let integrity = replacement.exec_untracked("PRAGMA integrity_check;")?;
        match integrity {
            OValue::Text { v } if v.utf8 == "ok" => {}
            other => bail!("SQL checkpoint failed integrity_check: {other}"),
        }
        self.sql = Some(replacement);
        Ok(())
    }

    fn shutdown(&mut self) -> Result<()> {
        self.cleanup()
    }

    /// End a plain block's shell and every job it left, then report the
    /// block. a plain block never shares a shell, so nothing latches: a shell
    /// killed by a signal fails only its own block.
    fn finish_plain_bash_block(&mut self, output: Output, alive: bool) -> Result<OValue> {
        self.child_pid
            .store(0, std::sync::atomic::Ordering::Relaxed);
        if let Some(mut ended) = self.bash.take() {
            ended.shutdown()?;
        }
        if !alive {
            if let Some(signal) = exit_signal(&output.status) {
                bail!(
                    "bash session was killed by signal {signal} during this block; its state is gone"
                );
            }
            // the same words a plain block got from its own backend before.
            return output_to_value(BASH_SESSION_ENDED, output);
        }
        output_to_value("bash", output)
    }
}

#[derive(Debug)]
struct BackendStatePinRequired {
    path: String,
    message: String,
}

impl std::fmt::Display for BackendStatePinRequired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for BackendStatePinRequired {}

impl SqlState {
    fn spawn(tools: &BackendToolchain) -> Result<Self> {
        Self::spawn_with_database(tools, None)
    }

    fn spawn_with_database(tools: &BackendToolchain, database: Option<&[u8]>) -> Result<Self> {
        let dir = TempDir::new("o-backend-sql")?;
        let db_path = dir.path().join("state.sqlite3");
        let stderr_path = dir.path().join("stderr.log");
        let stderr = fs::File::create(&stderr_path)?;
        match database {
            Some(database) => fs::write(&db_path, database)
                .with_context(|| format!("failed to restore sql state db {}", db_path.display()))?,
            None => {
                // Ensure the file exists so sqlite3 opens a durable on-disk DB.
                fs::File::create(&db_path).with_context(|| {
                    format!("failed to create sql state db {}", db_path.display())
                })?;
            }
        }

        let mut command = tools.command("sqlite3")?;
        let mut child = command
            .arg("-batch")
            .arg(&db_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(stderr))
            .spawn()
            .context("failed to launch admitted sqlite3 executable")?;

        let stdin = BufWriter::new(
            child
                .stdin
                .take()
                .context("sqlite3 session did not provide stdin")?,
        );
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .context("sqlite3 session did not provide stdout")?,
        );
        let stdout_rx = spawn_line_reader(stdout);
        let mut state = Self {
            _dir: dir,
            db_path,
            child,
            stdin: Some(stdin),
            stdout_rx,
            stderr_path,
            stderr_offset: 0,
            reported_sql_error: false,
            checkpoint_safe: true,
            lost: false,
        };
        // JSON row output for SELECT/WITH/PRAGMA, matching the old -json flag.
        state.write_raw(".mode json\n")?;
        // Drain any mode-switch chatter (usually none).
        let _ = state.drain_stderr();
        Ok(state)
    }

    fn write_raw(&mut self, text: &str) -> Result<()> {
        if self.lost {
            bail!("sqlite3 session was terminated after a timeout; its state is gone");
        }
        if text.len() > crate::process::BOUNDED_WRITE_THRESHOLD {
            if let Some(limit) = crate::process::backend_step_timeout()? {
                return self.write_large(text, limit);
            }
        }
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow!("sqlite3 session command pipe is closed"))?;
        stdin
            .write_all(text.as_bytes())
            .context("failed to write to sqlite3 session")?;
        stdin.flush().context("failed to flush sqlite3 session")?;
        Ok(())
    }

    // why: a payload larger than the pipe buffer blocks until sqlite3 reads,
    // which it never does while a previous statement is stuck.
    #[cold]
    #[cfg(unix)]
    fn write_large(&mut self, text: &str, limit: Duration) -> Result<()> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow!("sqlite3 session command pipe is closed"))?;
        stdin.flush().context("failed to flush sqlite3 session")?;
        use std::os::fd::AsRawFd;
        let fd = stdin.get_ref().as_raw_fd();
        match crate::process::write_all_bounded(fd, text.as_bytes(), limit) {
            Ok(true) => Ok(()),
            Ok(false) => Err(self.kill_after_step_limit(limit, "read no input for")),
            Err(error) => {
                Err(anyhow::Error::new(error).context("failed to write to sqlite3 session"))
            }
        }
    }

    #[cold]
    #[cfg(not(unix))]
    fn write_large(&mut self, _text: &str, _limit: Duration) -> Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bounded sqlite3 session writes require Unix descriptor support",
        )
        .into())
    }

    #[cold]
    fn kill_after_step_limit(&mut self, limit: Duration, what: &str) -> anyhow::Error {
        self.lost = true;
        self.stdin.take();
        let _ = self.child.kill();
        let reaped = reap_legacy_child(&mut self.child, Duration::from_secs(2));
        let limit_text = crate::process::step_limit_text(limit);
        let limit_env = crate::process::BACKEND_STEP_TIMEOUT_ENV;
        let mut message = format!(
            "backend `sql` {what} {limit_text} (per-step limit {limit_env}); sqlite3 session was killed",
        );
        if let Err(error) = reaped {
            message.push_str(&format!("; sqlite3 reap also failed: {error:#}"));
        }
        anyhow!(message)
    }

    fn shutdown(&mut self, timeout: Duration) -> Result<()> {
        self.stdin.take();
        let status = reap_legacy_child(&mut self.child, timeout)?;
        let diagnostics = self.drain_stderr()?;
        if sql_stderr_is_error(&diagnostics) {
            bail!("sqlite3 shutdown failed\n{}", diagnostics.trim_end());
        }
        // The CLI remembers previously reported SQL errors in its final exit
        // status even when later requests succeed. Do not report those twice.
        if status.success() || (self.reported_sql_error && status.code() == Some(1)) {
            Ok(())
        } else {
            bail!("sqlite3 session exited with status {status} during shutdown")
        }
    }

    fn drain_stderr(&mut self) -> Result<String> {
        let mut file = fs::File::open(&self.stderr_path)
            .context("failed to open sqlite3 session diagnostics")?;
        file.seek(SeekFrom::Start(self.stderr_offset))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        self.stderr_offset += bytes.len() as u64;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn exec(&mut self, code: &str) -> Result<OValue> {
        if !sql_checkpoint_profile_accepts(code) {
            // This is a monotone downgrade for the current actor generation.
            // Later SQL cannot prove that an attachment, open transaction, or
            // connection-local mutation was completely undone.
            self.checkpoint_safe = false;
        }
        self.exec_untracked(code)
    }

    fn exec_untracked(&mut self, code: &str) -> Result<OValue> {
        // Clear stale stderr from prior statements.
        let _ = self.drain_stderr()?;

        // A .read input has its own EOF. An unfinished SQL quote therefore
        // fails inside that file instead of swallowing the next control line.
        let input_path = self._dir.path().join("step.sql");
        let output_path = self._dir.path().join("step-output.json");
        fs::write(&input_path, code).context("failed to stage sqlite3 input")?;
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|error| anyhow!("{error}"))?;
        let marker = format!("__O_SQL_DONE_{}__", hex::encode(random));
        let control = format!(
            ".bail off\n.mode json\n.output {}\n.read {}\n.output stdout\n.print {marker}\n",
            sqlite_shell_path(&output_path)?,
            sqlite_shell_path(&input_path)?,
        );
        self.write_raw(&control)?;

        // The host also owns cancellation and kills the complete backend
        // process group, including sqlite3, when a step loses its session.
        let limit = crate::process::backend_step_timeout()?;
        let deadline = limit.map(|limit| std::time::Instant::now() + limit);
        let mut unexpected_output = String::new();
        loop {
            let received = match deadline {
                Some(deadline) => self
                    .stdout_rx
                    .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())),
                None => self
                    .stdout_rx
                    .recv()
                    .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
            };
            let line = match received {
                Ok(line) => line.context("failed to read sqlite3 session stdout")?,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let limit = limit.expect("a timeout implies a limit");
                    return Err(self.kill_after_step_limit(limit, "step exceeded"));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => String::new(),
            };
            if line.is_empty() {
                let err = self.drain_stderr()?;
                bail!(
                    "sqlite3 session closed unexpectedly{}",
                    if err.is_empty() {
                        String::new()
                    } else {
                        format!(": {err}")
                    }
                );
            }
            if line.trim_end_matches(['\r', '\n']) == marker {
                break;
            }
            // Preserve output redirected by guest CLI commands as an explicit
            // format error after the independent completion marker arrives.
            unexpected_output.push_str(&line);
        }

        let err = self.drain_stderr()?;
        if sql_stderr_is_error(&err) {
            self.reported_sql_error = true;
            // Preserve the historical error envelope from the one-shot CLI path
            // so existing triage / test string matches keep working.
            bail!("sqlite3 execution failed (code 1)\n{}", err.trim_end());
        }
        if !unexpected_output.is_empty() {
            bail!(
                "sqlite3 changed its control output unexpectedly\n{}",
                unexpected_output.trim_end()
            );
        }

        let output =
            fs::read_to_string(&output_path).context("failed to read sqlite3 statement output")?;
        let trimmed = output.trim();
        if trimmed.is_empty() {
            if sql_has_query_result(code) {
                return Ok(OValue::list(Vec::new()));
            }
            return Ok(OValue::str_("Statement executed successfully"));
        }

        // sqlite3 emits one JSON document per result-producing statement.
        // Match the shim's established last-query result for a SQL script.
        let mut json = None;
        for value in serde_json::Deserializer::from_str(trimmed).into_iter::<Value>() {
            json = Some(value.context("sqlite3 returned non-JSON")?);
        }
        let json = json.context("sqlite3 returned no JSON result")?;
        sqlite_json_to_ovalue(json)
    }
}

/// Quote a SQLite CLI argument, whose double-quoted form uses C escapes.
fn sqlite_shell_path(path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .context("sqlite3 temporary path is not UTF-8")?;
    let mut quoted = String::from("\"");
    for character in text.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            character if character.is_ascii_control() => {
                quoted.push_str(&format!("\\{:03o}", character as u32));
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    Ok(quoted)
}

/// Conservative profile accepted by the first SQL semantic codec.
///
/// False positives only pin a session. Missing a stateful construct would lose
/// state, so unfamiliar connection control is rejected by broad token checks.
fn sql_checkpoint_profile_accepts(code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    const PINNING_TOKENS: &[&str] = &[
        "attach",
        "detach",
        "begin",
        "commit",
        "rollback",
        "savepoint",
        "release",
        "pragma",
        " temp ",
        "temporary",
        "load_extension",
        ".load",
        ".open",
        ".restore",
        ".backup",
        "create virtual table",
        "last_insert_rowid",
        "changes(",
        "total_changes(",
        "random(",
        "randomblob(",
    ];
    !PINNING_TOKENS.iter().any(|token| lower.contains(token))
        && !lower.trim_start().starts_with('.')
        && !lower.contains("\n.")
}

/// Forward lines from `reader` over a channel; EOF ends the channel.
fn spawn_line_reader<R: io::Read + Send + 'static>(reader: R) -> Receiver<io::Result<String>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => return,
                Ok(_) => {
                    if sender.send(Ok(line)).is_err() {
                        return;
                    }
                }
                Err(error) => {
                    let _ = sender.send(Err(error));
                    return;
                }
            }
        }
    });
    receiver
}

impl Drop for SqlState {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = reap_legacy_child(&mut self.child, Duration::from_millis(250));
    }
}

fn sql_stderr_is_error(err: &str) -> bool {
    let trimmed = err.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("error")
        || lower.contains("parse error")
        || lower.contains("incomplete sql")
        || lower.starts_with("usage:")
}

fn proxy_legacy_backend(lang: &str, tools: &BackendToolchain) -> Result<()> {
    let shim = std::env::var_os("O_BACKEND_LEGACY_SHIM")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("backend `{lang}` has no Rust adapter and no legacy shim path"))?;
    if !shim.exists() {
        bail!(
            "backend `{lang}` has no Rust adapter and legacy shim does not exist: {}",
            shim.display()
        );
    }

    let mut command = tools.command("python3")?;
    command.env(
        crate::process::BACKEND_PARENT_PID_ENV,
        std::process::id().to_string(),
    );
    let mut child = command
        .arg(&shim)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| {
            format!(
                "failed to launch admitted Python executable for legacy backend shim: {}",
                shim.display()
            )
        })?;
    crate::process::lifecycle_trace(
        "proxy.shim_spawned",
        format!("language={lang} shim_pid={}", child.id()),
    );

    let child_stdin = match child.stdin.take() {
        Some(stdin) => stdin,
        None => {
            let cleanup = reap_legacy_child(&mut child, Duration::from_millis(250));
            return match cleanup {
                Ok(_) => Err(anyhow!("legacy backend did not provide stdin")),
                Err(cleanup) => Err(anyhow!(
                    "legacy backend did not provide stdin; cleanup also failed: {cleanup:#}"
                )),
            };
        }
    };
    let child_stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            drop(child_stdin);
            let cleanup = reap_legacy_child(&mut child, Duration::from_millis(250));
            return match cleanup {
                Ok(_) => Err(anyhow!("legacy backend did not provide stdout")),
                Err(cleanup) => Err(anyhow!(
                    "legacy backend did not provide stdout; cleanup also failed: {cleanup:#}"
                )),
            };
        }
    };
    let mut child_stdin = Some(BufWriter::new(child_stdin));
    // why a reader thread: a grandchild of the shim can hold the shim's
    // stdout open after the shim died, so a blocking read would never see
    // eof. frames arrive over a channel and the wait polls the shim's exit.
    let (frames_tx, frames) = mpsc::channel();
    thread::Builder::new()
        .name("ostadix-proxy-reader".into())
        .spawn(move || {
            let mut child_stdout = BufReader::new(child_stdout);
            loop {
                let frame = wire::read_frame::<_, BackendWireResponseV2>(&mut child_stdout);
                let last = !matches!(frame, Ok(Some(_)));
                if frames_tx.send(frame).is_err() || last {
                    return;
                }
            }
        })
        .context("failed to create legacy backend reader")?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    while let Some(command) = wire::read_frame::<_, BackendWireCommandV2>(&mut reader)? {
        if matches!(&command, BackendWireCommandV2::Shutdown) {
            crate::process::lifecycle_trace(
                "proxy.shutdown_received",
                format!("language={lang} shim_pid={}", child.id()),
            );
            // Legacy shims already exit on command-channel EOF. The proxy owns
            // that compatibility translation, so every shim gets one uniform
            // terminal command without duplicating protocol branches.
            child_stdin.take();
            let status =
                reap_legacy_child(&mut child, crate::process::backend_shutdown_timeout()?)?;
            if !status.success() {
                wire::write_frame(
                    &mut writer,
                    &BackendWireResponseV2::err(format!(
                        "legacy backend shim exited with status {status} during shutdown"
                    )),
                )?;
                bail!("legacy backend shim exited with status {status} during shutdown");
            }
            crate::process::lifecycle_trace(
                "proxy.shim_reaped",
                format!("language={lang} shim_pid={}", child.id()),
            );
            wire::write_frame(&mut writer, &BackendWireResponseV2::ok(OValue::Null))?;
            crate::process::lifecycle_trace(
                "proxy.shutdown_acknowledged",
                format!("language={lang}"),
            );
            return Ok(());
        }

        wire::write_frame(
            child_stdin
                .as_mut()
                .context("legacy backend command pipe is closed")?,
            &command,
        )?;
        // hello and heartbeat frames are forwarded as they arrive; the
        // command's answer is the first frame that is neither.
        loop {
            let response = match frames.recv_timeout(Duration::from_millis(100)) {
                Ok(frame) => frame?
                    .ok_or_else(|| anyhow!("legacy backend shim closed stdout unexpectedly"))?,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    bail!("legacy backend shim closed stdout unexpectedly")
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(status) = child.try_wait()? {
                        // a last answer may have been read just before the exit.
                        if let Ok(Ok(Some(response))) =
                            frames.recv_timeout(Duration::from_millis(50))
                        {
                            if !matches!(
                                response,
                                BackendWireResponseV2::HeartbeatV1 { .. }
                                    | BackendWireResponseV2::HelloV1 { .. }
                            ) {
                                wire::write_frame(&mut writer, &response)?;
                                break;
                            }
                        }
                        bail!("legacy backend shim exited with status {status} during the step");
                    }
                    continue;
                }
            };
            let heartbeat = matches!(
                response,
                BackendWireResponseV2::HeartbeatV1 { .. } | BackendWireResponseV2::HelloV1 { .. }
            );
            wire::write_frame(&mut writer, &response)?;
            if !heartbeat {
                break;
            }
        }
    }

    child_stdin.take();
    let status = reap_legacy_child(&mut child, Duration::from_millis(250))?;
    if status.success() {
        Ok(())
    } else {
        bail!("legacy backend shim exited with status {status}")
    }
}

fn reap_legacy_child(child: &mut Child, grace: Duration) -> Result<std::process::ExitStatus> {
    let deadline = std::time::Instant::now()
        .checked_add(grace)
        .ok_or_else(|| anyhow!("legacy backend shutdown deadline overflowed"))?;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let forced_deadline = std::time::Instant::now()
                .checked_add(Duration::from_millis(250))
                .ok_or_else(|| anyhow!("legacy backend forced-reap deadline overflowed"))?;
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                if std::time::Instant::now() >= forced_deadline {
                    bail!(
                        "legacy backend shim {} did not become waitable after termination",
                        child.id()
                    );
                }
                thread::sleep(Duration::from_millis(2));
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
}

const PERSONAL_VOICE: &str = "Lee Ostadi\u{2019}s Voice";
const FALLBACK_VOICE: &str = "Aaron Compact";

fn run_voice(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let text = code.trim();
    if text.is_empty() {
        return Ok(OValue::str_(""));
    }
    match speak_with(tools, PERSONAL_VOICE, text) {
        Ok(()) => Ok(OValue::str_(text)),
        Err(error) => {
            eprintln!(
                "voice: {PERSONAL_VOICE} did not open ({error}); speaking with {FALLBACK_VOICE}"
            );
            speak_with(tools, FALLBACK_VOICE, text).with_context(|| {
                format!("{PERSONAL_VOICE} failed ({error}); {FALLBACK_VOICE} also failed")
            })?;
            Ok(OValue::str_(text))
        }
    }
}

fn speak_with(tools: &BackendToolchain, voice: &str, text: &str) -> Result<()> {
    let temp = TempDir::new("o-backend-voice")?;
    let path = temp.path().join("speech.txt");
    fs::write(&path, text).with_context(|| format!("failed to write speech for voice {voice}"))?;
    let output = tools
        .command("say")?
        .arg("-v")
        .arg(voice)
        .arg("-f")
        .arg(&path)
        .output()
        .with_context(|| format!("failed to launch admitted `say` for voice {voice}"))?;
    expect_success(format!("say -v {voice}"), &output)?;
    Ok(())
}

fn run_shell(
    tools: &BackendToolchain,
    program: &str,
    args: &[&str],
    env: Option<HashMap<String, String>>,
) -> Result<OValue> {
    let mut command = tools.command(program)?;
    command.args(args);
    if let Some(env) = env {
        command.envs(env);
    }
    output_to_value(
        program,
        command
            .output()
            .with_context(|| format!("failed to launch admitted `{program}` executable"))?,
    )
}

fn run_script(
    tools: &BackendToolchain,
    child_pid: &std::sync::atomic::AtomicU32,
    lang: &str,
    program: &str,
    suffix: &str,
    preamble: &str,
    code: &str,
) -> Result<OValue> {
    crate::process::lifecycle_trace(
        "backend.script_prepare_started",
        format!("language={lang} command={program}"),
    );
    let temp = TempDir::new("o-backend-script")?;
    let source = temp.path().join(format!("main.{suffix}"));
    let mut source_file = fs::File::create(&source)?;
    source_file.write_all(preamble.as_bytes())?;
    source_file.write_all(code.as_bytes())?;
    drop(source_file);
    let output = run_script_file(tools, child_pid, lang, program, &source, |_| {})?;
    output_to_value(lang, output)
}

/// Launch one prepared script file and collect its output, publishing the
/// owned engine PID while it runs.
fn run_script_file(
    tools: &BackendToolchain,
    child_pid: &std::sync::atomic::AtomicU32,
    lang: &str,
    program: &str,
    source: &Path,
    configure: impl FnOnce(&mut Command),
) -> Result<Output> {
    let mut command = tools.command(program)?;
    crate::process::lifecycle_trace(
        "backend.script_tool_verified",
        format!("language={lang} command={program}"),
    );
    // Options come before the script; whatever follows it is the script's own.
    configure(&mut command);
    // These are Command::output's defaults. Keep the stream semantics while
    // exposing the owned engine PID before waiting for its output.
    command
        .arg(source)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = command
        .spawn()
        .with_context(|| format!("failed to launch admitted `{program}` executable"))?;
    let pid = child.id();
    child_pid.store(pid, std::sync::atomic::Ordering::Relaxed);
    crate::process::lifecycle_trace(
        "backend.script_spawned",
        format!("language={lang} command={program} child_pid={pid}"),
    );
    let output = child.wait_with_output();
    child_pid.store(0, std::sync::atomic::Ordering::Relaxed);
    let output = output.with_context(|| format!("failed to collect `{program}` output"))?;
    crate::process::lifecycle_trace(
        "backend.script_output_collected",
        format!(
            "language={lang} child_pid={pid} status={} stdout_bytes={} stderr_bytes={}",
            output.status,
            output.stdout.len(),
            output.stderr.len()
        ),
    );
    Ok(output)
}

/// A JavaScript block written as one expression on one line, such as
/// `x % 2 ? "right" : "left"`, evaluates to that expression's value when it
/// prints nothing, the way a trailing Python expression does. Output on stdout
/// keeps its existing meaning, and every other block runs exactly as before.
fn run_javascript(
    tools: &BackendToolchain,
    child_pid: &std::sync::atomic::AtomicU32,
    preamble: &str,
    code: &str,
) -> Result<OValue> {
    if let Some(value) = try_javascript_expression(tools, child_pid, preamble, code)? {
        return Ok(value);
    }
    run_script(tools, child_pid, "javascript", "node", "js", preamble, code)
}

#[cfg(unix)]
fn try_javascript_expression(
    tools: &BackendToolchain,
    child_pid: &std::sync::atomic::AtomicU32,
    preamble: &str,
    code: &str,
) -> Result<Option<OValue>> {
    match javascript_expression_candidate(code) {
        Some(expression) => run_javascript_expression(tools, child_pid, preamble, expression),
        None => Ok(None),
    }
}

/// The started signal needs an inherited descriptor, so elsewhere every block
/// keeps the stdout contract.
#[cfg(not(unix))]
fn try_javascript_expression(
    _tools: &BackendToolchain,
    _child_pid: &std::sync::atomic::AtomicU32,
    _preamble: &str,
    _code: &str,
) -> Result<Option<OValue>> {
    Ok(None)
}

/// Whether a JavaScript block goes to the native-handle bridge. Every
/// `O.native_` function takes a handle, and a usable handle arrives only
/// through a binding, at top level or inside a list or map; a spliced one is
/// an opaque literal that the bridge refuses. A top-level handle always
/// selects the bridge, as before. A mention of `O.native_` selects it when the
/// string scan finds it outside string literals, so a spliced value that only
/// mentions it does not; or when a binding carries a handle anywhere, because
/// a quote in a comment, a regular expression or a template can hide a real
/// call from the scan.
fn javascript_uses_native_bridge(code: &str, bindings: &HashMap<String, OValue>) -> bool {
    bindings
        .values()
        .any(|value| matches!(value, OValue::Native { .. }))
        || (code.contains("O.native_")
            && (javascript_outside_strings(code).contains("O.native_")
                || bindings.values().any(carries_native_handle)))
}

fn carries_native_handle(value: &OValue) -> bool {
    match value {
        OValue::Native { .. } => true,
        OValue::List { v } => v.iter().any(carries_native_handle),
        OValue::Map { v } => v.values().any(carries_native_handle),
        _ => false,
    }
}

/// `code` with the contents of its string and template literals removed, so a
/// search for `;` or `O.native_` sees the block's own code and never a spliced
/// value, which always arrives as a quoted literal. This is a scan, not a
/// parse: a quote inside a regular expression or a comment can hide code from
/// it. For the expression check that only lets more blocks try a compile that
/// Node still decides; for the bridge see `javascript_uses_native_bridge`.
fn javascript_outside_strings(code: &str) -> String {
    let mut outside = String::with_capacity(code.len());
    let mut chars = code.chars();
    while let Some(ch) = chars.next() {
        outside.push(ch);
        if !matches!(ch, '"' | '\'' | '`') {
            continue;
        }
        while let Some(inner) = chars.next() {
            if inner == '\\' {
                chars.next();
            } else if inner == ch {
                outside.push(ch);
                break;
            }
        }
    }
    outside
}

/// The text of a block that may be one JavaScript expression: after trimming,
/// a single line with no semicolon outside its string literals except one at
/// the end, not starting with a comment or a statement keyword. Anything else
/// that is not an expression fails when Node compiles the program, before any
/// of it runs. Refusing a candidate only means the block runs the ordinary way.
#[cfg_attr(not(unix), allow(dead_code))]
fn javascript_expression_candidate(code: &str) -> Option<&str> {
    const STATEMENT_KEYWORDS: &[&str] = &[
        "async function",
        "await",
        "break",
        "class",
        "const",
        "continue",
        "debugger",
        "do",
        "export",
        "for",
        "function",
        "if",
        "import",
        "let",
        "return",
        "switch",
        "throw",
        "try",
        "var",
        "while",
        "with",
    ];
    let body = code.trim();
    let body = body.strip_suffix(';').map_or(body, str::trim_end);
    if body.is_empty()
        || body.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
        || javascript_outside_strings(body).contains(';')
        || body.starts_with("//")
        || body.starts_with("/*")
        || body.starts_with("#!")
    {
        return None;
    }
    let starts_statement = STATEMENT_KEYWORDS.iter().any(|keyword| {
        body.strip_prefix(keyword).is_some_and(|rest| {
            !rest.starts_with(|ch: char| ch == '_' || ch == '$' || ch.is_alphanumeric())
        })
    });
    (!starts_statement).then_some(body)
}

/// Settles the expression's value and writes one JSON record for
/// `javascript_expression_value`. A promise or any other thenable is awaited,
/// reading its `then` once. `undefined` writes nothing, so the block keeps its
/// empty result. BigInt keeps every digit, and an Error comes back as its
/// `name: message` line without a stack, which would name this run's temporary
/// directory. Arrays and plain objects become structured values only when
/// JSON holds every element and property exactly; anything that JSON would
/// drop or change, such as a Map, a Date, `undefined`, NaN, -0, a getter, a
/// symbol key or a value from `toJSON`, makes the whole value come back as its
/// `util.inspect` text instead, with this run's temporary directory taken out
/// of any stack it shows.
#[cfg_attr(not(unix), allow(dead_code))]
const JAVASCRIPT_EXPRESSION_REPORT: &str = r#"((value, load, target) => {
  const fs = load("fs");
  const path = load("path");
  const util = load("util");
  const LOSSY = {};
  const wellFormed = (text) => text.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "\ufffd");
  const plain = (object) => {
    if (util.types.isProxy(object)) return false;
    const prototype = Object.getPrototypeOf(object);
    return Array.isArray(object) ? prototype === Array.prototype : prototype === Object.prototype || prototype === null;
  };
  // JSON writes an array's elements and an object's enumerable string keys,
  // so a symbol key or a hidden property would be dropped.
  const whole = (object) =>
    Object.getOwnPropertySymbols(object).length === 0 &&
    (Array.isArray(object) || Object.getOwnPropertyNames(object).length === Object.keys(object).length);
  // Reads each property's descriptor rather than the property, so no getter
  // or trap runs twice. An accessor, or a value that toJSON replaced, is not
  // data that JSON holds.
  function exact(key, converted) {
    const own = Object.getOwnPropertyDescriptor(this, key);
    if (own === undefined || !("value" in own) || own.value !== converted || wellFormed(key) !== key) throw LOSSY;
    switch (typeof converted) {
      case "undefined": case "function": case "symbol": case "bigint": throw LOSSY;
      case "number": if (!Number.isFinite(converted) || Object.is(converted, -0)) throw LOSSY; break;
      case "string": if (wellFormed(converted) !== converted) throw LOSSY; break;
      case "object": if (converted !== null && !(plain(converted) && whole(converted))) throw LOSSY; break;
      default: break;
    }
    return converted;
  }
  const directory = path.dirname(target);
  let real = directory;
  try {
    real = fs.realpathSync(directory);
  } catch (error) {}
  // A stack in inspected text names this run's temporary directory.
  const local = (text) => [real, directory].reduce((shown, place) => shown.split(place + path.sep).join(""), text);
  const encode = (settled) => {
    switch (typeof settled) {
      case "string": return { t: "text", v: wellFormed(settled) };
      case "number": return { t: "number", v: Object.is(settled, -0) ? "-0" : String(settled) };
      case "bigint": return { t: "number", v: settled.toString() };
      case "boolean": return { t: "bool", v: settled };
      case "symbol": case "function": return { t: "text", v: wellFormed(String(settled)) };
      default: break;
    }
    if (settled === null) return { t: "null" };
    if (settled instanceof Error) return { t: "text", v: wellFormed(String(settled)) };
    if (plain(settled)) {
      try {
        const json = JSON.stringify(settled, exact);
        if (typeof json === "string") return { t: "json", v: json };
      } catch (error) {}
    }
    return { t: "text", v: wellFormed(local(util.inspect(settled))) };
  };
  const record = (settled) => {
    if (settled !== undefined) fs.writeFileSync(target, JSON.stringify(encode(settled)));
  };
  let then;
  try {
    if (value !== null && (typeof value === "object" || typeof value === "function")) then = value.then;
  } catch (error) {
    then = undefined;
  }
  if (typeof then === "function") new Promise((resolve, reject) => then.call(value, resolve, reject)).then(record);
  else record(value);
})"#;

/// Run a candidate as a CommonJS program. Before any of the block's code it
/// writes one byte to fd 3 and closes it; the other end is a socket only this
/// process reads, so once the byte is sent the block cannot take it back. Its
/// last statement records the expression's value. When Node exits without
/// sending the byte, the program failed before it began: the candidate was
/// not one expression and none of it ran, so this returns None and the
/// caller runs the block the ordinary way. Anything short of a clean "never
/// started" counts as started, so no part of a block runs twice.
#[cfg(unix)]
fn run_javascript_expression(
    tools: &BackendToolchain,
    child_pid: &std::sync::atomic::AtomicU32,
    preamble: &str,
    expression: &str,
) -> Result<Option<OValue>> {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    crate::process::lifecycle_trace(
        "backend.script_prepare_started",
        "language=javascript command=node expression=true",
    );
    let temp = TempDir::new("o-backend-script")?;
    // .cjs keeps Node from rerunning a failed CommonJS compile as an ES module.
    let source = temp.path().join("main.cjs");
    let result = temp.path().join("value.json");
    let Some(result_path) = result.to_str() else {
        return Ok(None);
    };
    let program = format!(
        "const __o_expression_load__ = require;\n\
         __o_expression_load__(\"fs\").writeSync(3, \"s\");\n\
         __o_expression_load__(\"fs\").closeSync(3);\n\
         {preamble}\
         const __o_expression_value__ = (\n{expression}\n);\n\
         {JAVASCRIPT_EXPRESSION_REPORT}(__o_expression_value__, __o_expression_load__, {result_path});\n",
        result_path = serde_json::to_string(result_path)?,
    );
    fs::write(&source, program)?;
    let (signal, child_signal) = UnixStream::pair()?;
    let child_fd = child_signal.as_raw_fd();
    let output = run_script_file(tools, child_pid, "javascript", "node", &source, |command| {
        // SAFETY: dup2/fcntl are async-signal-safe; no allocation or locks in
        // the child hook. FD3 is reserved only in this one Node process.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(child_fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    })?;
    // Node has exited. With the parent's copy closed as well, a byte that was
    // never sent reads as end of file; a descriptor still held elsewhere reads
    // as would-block and counts as started.
    drop(child_signal);
    signal.set_nonblocking(true)?;
    let mut byte = [0_u8; 1];
    if matches!((&signal).read(&mut byte), Ok(0)) {
        crate::process::lifecycle_trace(
            "backend.script_expression_declined",
            format!("language=javascript status={}", output.status),
        );
        return Ok(None);
    }
    if !output.stdout.is_empty() || !output.status.success() {
        return output_to_value("javascript", output).map(Some);
    }
    match fs::read_to_string(&result) {
        Ok(record) => javascript_expression_value(&record).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(Some(stdout_to_ovalue(String::new())))
        }
        Err(error) => Err(error).context("failed to read the JavaScript expression value"),
    }
}

/// Decode the record written by `JAVASCRIPT_EXPRESSION_REPORT`. Numbers lift
/// exactly as printing them would; strings stay text instead of being read as
/// numbers or JSON.
#[cfg_attr(not(unix), allow(dead_code))]
fn javascript_expression_value(record: &str) -> Result<OValue> {
    let record: Value =
        serde_json::from_str(record).context("JavaScript expression value is not JSON")?;
    let text = || {
        record
            .get("v")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .context("JavaScript expression value has no text")
    };
    Ok(match record.get("t").and_then(Value::as_str) {
        Some("text") => OValue::str_(text()?),
        Some("number") => stdout_to_ovalue(text()?),
        Some("bool") => OValue::bool_(
            record
                .get("v")
                .and_then(Value::as_bool)
                .context("JavaScript expression boolean has no value")?,
        ),
        Some("null") => OValue::Null,
        Some("json") => {
            let json = text()?;
            match serde_json::from_str::<Value>(&json)
                .ok()
                .and_then(|value| json_value_to_ovalue(value).ok())
            {
                Some(value) => value,
                None => OValue::str_(json),
            }
        }
        other => bail!("unknown JavaScript expression value kind {other:?}"),
    })
}

// A dedicated inherited socket carries callbacks; ordinary stdout/stderr keep
// their existing meanings and can contain arbitrary bytes without impersonating
// protocol frames. The parent evaluator remains the operation coordinator.
#[cfg(unix)]
fn run_javascript_native_bridge(
    tools: &BackendToolchain,
    code: &str,
    bindings: &HashMap<String, OValue>,
    host_input: &mut impl io::Read,
    host_output: &mut impl Write,
) -> Result<OValue> {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    let temp = TempDir::new("o-native-javascript")?;
    let source = temp.path().join("main.js");
    fs::write(
        &source,
        format!(
            "{JAVASCRIPT_NATIVE_BRIDGE}\n{}\n{code}",
            javascript_preamble(bindings)?
        ),
    )?;
    let (socket, child_socket) = UnixStream::pair()?;
    let child_fd = child_socket.as_raw_fd();
    let mut command = tools.command("node")?;
    command
        .arg(source)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: dup2/fcntl are async-signal-safe; no allocation or locks in the
    // child hook. FD3 is reserved only in this child's native bridge process.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(child_fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn()?;
    drop(child_socket);
    let output = thread::spawn(move || child.wait_with_output());
    let mut socket_reader = BufReader::new(socket.try_clone()?);
    let mut socket_writer = socket;
    let bridge = (|| -> Result<()> {
        loop {
            use std::io::Read as _;
            let mut line = Vec::new();
            let read = (&mut socket_reader)
                .take(16 * 1024 * 1024 + 1)
                .read_until(b'\n', &mut line)?;
            if read == 0 {
                return Ok(());
            }
            if read > 16 * 1024 * 1024 || line.last() != Some(&b'\n') {
                bail!("native.request-too-large: JavaScript bridge frame exceeds 16 MiB");
            }
            let request: BackendWireResponseV2 = serde_json::from_slice(&line)?;
            if !matches!(request, BackendWireResponseV2::EvalRequest { .. }) {
                bail!("native.invalid-request: bridge accepts only evaluator callbacks");
            }
            wire::write_frame(host_output, &request)?;
            let response = wire::read_frame::<_, BackendWireCommandV2>(host_input)?
                .context("native.coordinator-closed: callback did not receive a result")?;
            let BackendWireCommandV2::EvalResult { value } = response else {
                bail!("native.invalid-response: callback expected eval_result");
            };
            serde_json::to_writer(&mut socket_writer, &value)?;
            socket_writer.write_all(b"\n")?;
        }
    })();
    // EOF also wakes a consumer blocked on an operation when the coordinator
    // rejects a frame. The outer owned process group/deadline handles programs
    // that deliberately ignore that failure or retain a duplicate socket.
    let _ = socket_writer.shutdown(std::net::Shutdown::Both);
    let result = output
        .join()
        .map_err(|_| anyhow!("JavaScript output reader panicked"))??;
    bridge?;
    output_to_value("javascript", result)
}

#[cfg(not(unix))]
fn run_javascript_native_bridge(
    _tools: &BackendToolchain,
    _code: &str,
    _bindings: &HashMap<String, OValue>,
    _host_input: &mut impl io::Read,
    _host_output: &mut impl Write,
) -> Result<OValue> {
    bail!(
        "native.unsupported-transport: JavaScript owner operations currently require Unix sockets"
    )
}

const JAVASCRIPT_NATIVE_BRIDGE: &str = r#"
(() => {
  const fs = require('fs');
  const wire = (value, seen = new Set(), depth = 0) => {
    if (depth > 64) throw Error('native.argument-depth');
    if (value === null) return {t:'null'};
    if (typeof value === 'boolean') return {t:'bool',v:value};
    if (typeof value === 'string') return {t:'text',v:{utf8:value,encoding:'utf-8'}};
    if (typeof value === 'bigint') return {t:'number',v:{kind:'int',v:value.toString()}};
    if (typeof value === 'number') {
      if (!Number.isFinite(value)) throw Error('native.nonfinite-argument');
      if (Number.isSafeInteger(value) && !Object.is(value,-0))
        return {t:'number',v:{kind:'int',v:value.toString()}};
      const bits=Buffer.alloc(8); bits.writeDoubleBE(value);
      return {t:'number',v:{kind:'binary_float',format:'f64',bits:[...bits]}};
    }
    if (typeof value !== 'object') throw Error('native.unsupported-argument');
    if (value.t === 'native') return value;
    if (seen.has(value)) throw Error('native.aliased-argument: pass a native handle for identity');
    seen.add(value);
    if (Array.isArray(value)) return {t:'list',v:value.map(v=>wire(v,seen,depth+1))};
    if (![Object.prototype,null].includes(Object.getPrototypeOf(value))) throw Error('native.unsupported-argument');
    const result={};
    for (const key of Reflect.ownKeys(value)) {
      const entry=Object.getOwnPropertyDescriptor(value,key);
      if (typeof key!=='string' || !('value' in entry)) throw Error('native.unsupported-argument');
      Object.defineProperty(result,key,{value:wire(entry.value,seen,depth+1),enumerable:true});
    }
    return {t:'map',v:result};
  };
  const lift = value => {
    if (value.t==='error') throw Error(value.msg);
    if (value.t==='native') return value;
    if (value.t==='null') return null;
    if (value.t==='bool') return value.v;
    if (value.t==='text') return value.v.utf8;
    if (value.t==='number' && value.v.kind==='int') {
      const n=BigInt(value.v.v); return n>=BigInt(Number.MIN_SAFE_INTEGER)&&n<=BigInt(Number.MAX_SAFE_INTEGER)?Number(n):n;
    }
    if (value.t==='number' && value.v.kind==='binary_float' && value.v.format==='f64')
      return Buffer.from(value.v.bits).readDoubleBE();
    throw Error('native.unsupported-result');
  };
  const invoke=(name,bindings) => {
    const names=Object.keys(bindings), scope={};
    for(const key of names) scope[key]=wire(bindings[key]);
    const request={status:'eval_request',src:name+'('+names.map(n=>'$'+n).join(',')+')',scope:{t:'scope',bindings:scope}};
    const encoded=Buffer.from(JSON.stringify(request)+'\n');
    if(encoded.length>16*1024*1024) throw Error('native.request-too-large');
    let offset=0; while(offset<encoded.length) offset+=fs.writeSync(3,encoded,offset);
    const bytes=[], byte=Buffer.alloc(1);
    while(true) {
      if(fs.readSync(3,byte,0,1,null)===0) throw Error('native.coordinator-closed');
      if(byte[0]===10) break;
      if(bytes.length>=16*1024*1024) throw Error('native.response-too-large');
      bytes.push(byte[0]);
    }
    return lift(JSON.parse(Buffer.from(bytes).toString('utf8')));
  };
  globalThis.O=Object.freeze({
    native_call:(handle,...args)=>invoke('native_call',{handle,args}),
    native_get:(handle,name)=>invoke('native_get',{handle,name}),
    native_set:(handle,name,value)=>invoke('native_set',{handle,name,value}),
    native_release:handle=>invoke('native_release',{handle})
  });
})();
"#;

fn run_file_command(
    tools: &BackendToolchain,
    label: &str,
    program: &str,
    suffix: &str,
    code: &str,
    args: &[&str],
) -> Result<OValue> {
    let temp = TempDir::new("o-backend-file")?;
    let source = temp.path().join(format!("main.{suffix}"));
    fs::write(&source, code)?;
    let source_text = source.to_string_lossy();
    let mut command = tools.command(program)?;
    for arg in args {
        if *arg == "{file}" {
            command.arg(source_text.as_ref());
        } else {
            command.arg(arg);
        }
    }
    output_to_value(
        label,
        command
            .output()
            .with_context(|| format!("failed to launch admitted `{program}` executable"))?,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NativeOptProfile {
    O0,
    O1,
    O2,
    O3,
    Native,
}

impl NativeOptProfile {
    fn from_env() -> Result<Self> {
        match std::env::var("O_OPT") {
            Err(std::env::VarError::NotPresent) => Ok(Self::O2),
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("invalid non-UTF-8 O_OPT value; expected one of: 0, 1, 2, 3, debug, release, native")
            }
            Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "" | "2" | "o2" | "release" | "default" => Ok(Self::O2),
                "0" | "o0" | "debug" => Ok(Self::O0),
                "1" | "o1" => Ok(Self::O1),
                "3" | "o3" => Ok(Self::O3),
                "native" => Ok(Self::Native),
                other => bail!(
                    "invalid O_OPT=`{other}`; expected one of: 0, 1, 2, 3, debug, release, native"
                ),
            },
        }
    }

    fn rust_args(self) -> &'static [&'static str] {
        match self {
            Self::O0 => &[],
            Self::O1 => &["-C", "opt-level=1"],
            Self::O2 => &["-C", "opt-level=2"],
            Self::O3 => &["-C", "opt-level=3"],
            Self::Native => &["-C", "opt-level=2", "-C", "target-cpu=native"],
        }
    }

    /// The Go compiler optimizes by default and has no numbered levels, so
    /// only the unoptimized profile changes its arguments.
    fn go_args(self) -> &'static [&'static str] {
        match self {
            Self::O0 => &["-gcflags=all=-N -l"],
            Self::O1 | Self::O2 | Self::O3 | Self::Native => &[],
        }
    }

    fn cc_args(self) -> &'static [&'static str] {
        match self {
            Self::O0 => &["-O0"],
            Self::O1 => &["-O1"],
            Self::O2 => &["-O2"],
            Self::O3 => &["-O3"],
            #[cfg(target_arch = "aarch64")]
            Self::Native => &["-O2", "-mcpu=native"],
            #[cfg(not(target_arch = "aarch64"))]
            Self::Native => &["-O2", "-march=native"],
        }
    }
}

fn run_rust(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-rust")?;
    let source = temp.path().join("main.rs");
    let binary = temp.path().join("main");
    fs::write(&source, code)?;
    let opt = NativeOptProfile::from_env()?;
    let mut compiler = tools.command("rustc")?;
    for arg in opt.rust_args() {
        compiler.arg(arg);
    }
    expect_success(
        "rustc compilation failed",
        &compiler
            .arg(&source)
            .arg("-o")
            .arg(&binary)
            .output()
            .context("failed to launch admitted rustc executable")?,
    )?;
    output_to_value(
        "rust program",
        Command::new(&binary)
            .output()
            .context("failed to execute compiled Rust program")?,
    )
}

fn run_c(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-c")?;
    let source = temp.path().join("main.c");
    let binary = temp.path().join("main");
    fs::write(&source, code)?;
    let opt = NativeOptProfile::from_env()?;
    let mut compiler = tools.command("cc")?;
    for arg in opt.cc_args() {
        compiler.arg(arg);
    }
    expect_success(
        "cc compilation failed",
        &compiler
            .arg("-std=c17")
            .arg("-o")
            .arg(&binary)
            .arg(&source)
            .output()
            .context("failed to launch admitted cc executable")?,
    )?;
    output_to_value(
        "C program",
        Command::new(&binary)
            .output()
            .context("failed to execute compiled C program")?,
    )
}

fn run_cpp(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-cpp")?;
    let source = temp.path().join("main.cpp");
    let binary = temp.path().join("main");
    fs::write(&source, code)?;
    let opt = NativeOptProfile::from_env()?;
    let mut compiler = tools.command("g++")?;
    for arg in opt.cc_args() {
        compiler.arg(arg);
    }
    expect_success(
        "g++ compilation failed",
        &compiler
            .arg("-std=c++17")
            .arg("-o")
            .arg(&binary)
            .arg(&source)
            .output()
            .context("failed to launch admitted g++ executable")?,
    )?;
    output_to_value(
        "C++ program",
        Command::new(&binary)
            .output()
            .context("failed to execute compiled C++ program")?,
    )
}

fn run_java(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-java")?;
    let class_name = java_class_name(code);
    let source = temp.path().join(format!("{class_name}.java"));
    fs::write(&source, code)?;
    let mut compiler = tools.command("javac")?;
    expect_success(
        "javac compilation failed",
        &compiler
            .arg(&source)
            .output()
            .context("failed to launch admitted javac executable")?,
    )?;
    let mut runtime = tools.command("java")?;
    output_to_value(
        "java",
        runtime
            .arg("-cp")
            .arg(temp.path())
            .arg(class_name)
            .output()
            .context("failed to launch admitted java executable")?,
    )
}

/// A Go block is a whole program: `package main` with a `func main`.
///
/// The build runs from the block's private directory. `go build` reads the
/// module around its working directory, so a `go.mod` near the caller would
/// otherwise decide what a one-file build may import.
fn run_go(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-go")?;
    let source = temp.path().join("main.go");
    let binary = temp.path().join("main");
    fs::write(&source, code)?;
    let opt = NativeOptProfile::from_env()?;
    let mut compiler = tools.command("go")?;
    compiler.current_dir(temp.path()).arg("build");
    for arg in opt.go_args() {
        compiler.arg(arg);
    }
    if !go_build_cache_is_locatable() {
        // Go refuses to build without a cache directory. With no home to
        // keep one in, the block's own directory holds it for this build.
        compiler.env("GOCACHE", temp.path().join("gocache"));
    }
    expect_success(
        "go build failed",
        &compiler
            .arg("-o")
            .arg(&binary)
            .arg(&source)
            .output()
            .context("failed to launch admitted go executable")?,
    )?;
    output_to_value(
        "Go program",
        Command::new(&binary)
            .output()
            .context("failed to execute compiled Go program")?,
    )
}

/// Whether Go can find its build cache from the environment it inherits.
fn go_build_cache_is_locatable() -> bool {
    ["GOCACHE", "XDG_CACHE_HOME", "HOME"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

const ESCRIPT_INTERPRETER_LINE: &str = "#!/usr/bin/env escript";

/// The text of the escript file for an Erlang block.
///
/// escript never reads the first line of a script as Erlang; it is the
/// interpreter line. A block body normally opens with the rest of its `^(`
/// line, which is blank, so the interpreter line takes that line's place and
/// every position escript reports is a line of the block. A body that
/// supplies its own `#!` line is a whole escript and is run as written.
fn erlang_escript_source(code: &str) -> String {
    if code.starts_with("#!") {
        return code.to_string();
    }
    match code.split_once('\n') {
        Some((first, rest)) if first.trim().is_empty() => {
            if rest.starts_with("#!") {
                rest.to_string()
            } else {
                format!("{ESCRIPT_INTERPRETER_LINE}\n{rest}")
            }
        }
        _ => format!("{ESCRIPT_INTERPRETER_LINE}\n{code}"),
    }
}

/// An Erlang block is an escript: forms with a `main/1`, run by the Erlang
/// runtime's own script launcher.
///
/// escript compiles a script before running it, by default since Erlang/OTP
/// 27 and on any release when the script says `-mode(compile).`, and the
/// compiler prints its warnings on standard output, where they would become
/// part of the block's value. A check-only pass finds them first. A block
/// with warnings then runs interpreted, which reports them on standard
/// error; a block without any runs in escript's own mode for that release.
fn run_erlang(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-erlang")?;
    let source = temp.path().join("main.erl");
    fs::write(&source, erlang_escript_source(code))?;
    let mut checker = tools.command("escript")?;
    let check = checker
        .arg("-s")
        .arg(&source)
        .output()
        .context("failed to launch admitted escript executable")?;
    expect_success("escript found errors in the Erlang block", &check)?;
    let mut command = tools.command("escript")?;
    if !check.stdout.trim_ascii().is_empty() {
        command.arg("-i");
    }
    output_to_value(
        "Erlang",
        command
            .arg(&source)
            .output()
            .context("failed to launch admitted escript executable")?,
    )
}

/// A Kotlin block is a whole program with a top-level `fun main`. kotlinc
/// compiles it to a runnable jar and the admitted JVM runs that jar.
fn run_kotlin(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-kotlin")?;
    let source = temp.path().join("main.kt");
    let jar = temp.path().join("main.jar");
    fs::write(&source, code)?;
    let mut compiler = tools.command("kotlinc")?;
    expect_success(
        "kotlinc compilation failed",
        &compiler
            // kotlinc is a launcher script that starts a JVM of its own
            // choosing. JAVACMD makes that the admitted one.
            .env("JAVACMD", tools.command_path("java")?)
            .arg(&source)
            .arg("-include-runtime")
            .arg("-d")
            .arg(&jar)
            .output()
            .context("failed to launch admitted kotlinc executable")?,
    )?;
    let mut runtime = tools.command("java")?;
    output_to_value(
        "Kotlin",
        runtime
            .arg("-jar")
            .arg(&jar)
            .output()
            .context("failed to launch admitted java executable")?,
    )
}

/// Node's own type declarations, when they are installed beside the
/// TypeScript compiler: `<packages>/typescript/bin/tsc` next to
/// `<packages>/@types/node`. That is how Debian and a global npm prefix lay
/// them out. Returns the `@types` directory.
fn typescript_node_type_root(tsc: &Path) -> Option<PathBuf> {
    let tsc = fs::canonicalize(tsc).ok()?;
    let packages = tsc.parent()?.parent()?.parent()?;
    let root = packages.join("@types");
    root.join("node")
        .join("package.json")
        .is_file()
        .then_some(root)
}

/// The project file for one TypeScript block.
///
/// The block is an ES module checked under `strict` and compiled for Node.
/// With Node's declarations present the block is typed as a Node program;
/// without them it keeps the compiler's default library, which still
/// declares `console`.
fn typescript_project(node_type_root: Option<&Path>) -> Value {
    let mut options = serde_json::json!({
        "target": "es2022",
        "module": "nodenext",
        "moduleDetection": "force",
        "strict": true,
        "noEmitOnError": true,
        "skipLibCheck": true,
        "rootDir": ".",
        "outDir": "out",
    });
    if let Some(root) = node_type_root {
        options["lib"] = serde_json::json!(["esnext"]);
        options["typeRoots"] = serde_json::json!([root]);
        options["types"] = serde_json::json!(["node"]);
    }
    serde_json::json!({ "compilerOptions": options, "files": ["main.mts"] })
}

/// A TypeScript block is type-checked and compiled by `tsc`, then run by
/// Node. A type error fails the block before any of it runs. O bindings
/// arrive as the same constants a JavaScript block receives.
fn run_typescript(tools: &BackendToolchain, preamble: &str, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-typescript")?;
    let mut source = fs::File::create(temp.path().join("main.mts"))?;
    source.write_all(preamble.as_bytes())?;
    source.write_all(code.as_bytes())?;
    drop(source);
    let node_type_root = typescript_node_type_root(tools.command_path("tsc")?);
    fs::write(
        temp.path().join("tsconfig.json"),
        serde_json::to_vec(&typescript_project(node_type_root.as_deref()))?,
    )?;
    let mut compiler = tools.command("tsc")?;
    // tsc is a Node program started through `env node`. The admitted Node's
    // directory goes first on its PATH so that lookup finds the same Node
    // that will run the block.
    if let Some(node_dir) = tools.command_path("node")?.parent() {
        let mut path = vec![node_dir.to_path_buf()];
        if let Some(inherited) = std::env::var_os("PATH") {
            path.extend(std::env::split_paths(&inherited));
        }
        compiler.env(
            "PATH",
            std::env::join_paths(path).context("could not extend PATH for tsc")?,
        );
    }
    expect_success(
        "tsc compilation failed",
        &compiler
            // From the project's own directory, so diagnostics name
            // `main.mts` and not a path to this run's temporary directory.
            .current_dir(temp.path())
            .arg("--pretty")
            .arg("false")
            .arg("-p")
            .arg(".")
            .output()
            .context("failed to launch admitted tsc executable")?,
    )?;
    let mut runtime = tools.command("node")?;
    output_to_value(
        "TypeScript",
        runtime
            .arg(temp.path().join("out").join("main.mjs"))
            .output()
            .context("failed to launch admitted node executable")?,
    )
}

/// Lua runs this before it reads the block. Its integers have had 64 bits only
/// since Lua 5.3, and an older interpreter would round them without a word.
const LUA_VERSION_CHECK: &str = r#"if not math.type then error(_VERSION .. " is too old for a lua block, which needs Lua 5.3 or newer", 0) end"#;

/// A Lua block is a script. Its standard output is the result.
fn run_lua(
    tools: &BackendToolchain,
    child_pid: &std::sync::atomic::AtomicU32,
    preamble: &str,
    code: &str,
) -> Result<OValue> {
    let program = BackendRegistry::global()
        .runtime_requirements_for("lua")
        .alternatives
        .iter()
        .flat_map(|alternative| alternative.iter().copied())
        .find(|program| tools.contains(program))
        .context("admitted Lua runtime alternative contains no interpreter")?;
    crate::process::lifecycle_trace(
        "backend.script_prepare_started",
        format!("language=lua command={program}"),
    );
    let temp = TempDir::new("o-backend-script")?;
    let source = temp.path().join("main.lua");
    fs::write(&source, [preamble, code].concat())?;
    let output = run_script_file(tools, child_pid, "lua", program, &source, |command| {
        command.args(["-e", LUA_VERSION_CHECK]);
    })?;
    output_to_value("lua", output)
}

fn run_nix(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let mut command = tools.command("nix")?;
    let output = command
        .args([
            "--extra-experimental-features",
            "nix-command",
            "eval",
            "--json",
            "--impure",
            "--expr",
            code,
        ])
        .output()
        .context("failed to launch admitted nix executable")?;
    expect_success("nix eval failed", &output)?;
    let json: Value =
        serde_json::from_slice(&output.stdout).context("nix eval returned non-JSON")?;
    json_value_to_ovalue(json)
}

fn run_nix_store(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let mut command = tools.command("nix")?;
    let output = command
        .args([
            "--extra-experimental-features",
            "nix-command",
            "eval",
            "--raw",
            "--impure",
            "--expr",
            code,
        ])
        .output()
        .context("failed to launch admitted nix executable")?;
    expect_success("nix eval --raw failed", &output)?;
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !path.starts_with("/nix/store/") {
        bail!("expression did not evaluate to a Nix store path: {path:?}");
    }
    Ok(OValue::store_path(path))
}

fn run_haskell(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-haskell")?;
    let source = temp.path().join("Main.hs");
    fs::write(&source, code)?;
    if tools.contains("runghc") {
        let mut command = tools.command("runghc")?;
        return output_to_value(
            "Haskell",
            command
                .arg(&source)
                .output()
                .context("failed to launch admitted runghc executable")?,
        );
    }
    if tools.contains("ghc") {
        let binary = temp.path().join("Main");
        let mut compiler = tools.command("ghc")?;
        expect_success(
            "ghc compilation failed",
            &compiler
                .arg("-o")
                .arg(&binary)
                .arg(&source)
                .output()
                .context("failed to launch admitted ghc executable")?,
        )?;
        return output_to_value(
            "Haskell",
            Command::new(&binary)
                .output()
                .context("failed to execute compiled Haskell program")?,
        );
    }
    bail!("admitted Haskell runtime alternative contains neither `runghc` nor `ghc`")
}

fn run_ocaml(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-ocaml")?;
    let source = temp.path().join("main.ml");
    fs::write(&source, code)?;
    if tools.contains("ocaml") {
        let mut command = tools.command("ocaml")?;
        return output_to_value(
            "OCaml",
            command
                .arg(&source)
                .output()
                .context("failed to launch admitted ocaml executable")?,
        );
    }
    let compiler = if tools.contains("ocamlopt") {
        Some("ocamlopt")
    } else if tools.contains("ocamlc") {
        Some("ocamlc")
    } else {
        None
    };
    let Some(compiler) = compiler else {
        bail!("admitted OCaml runtime alternative contains no supported executable");
    };
    let binary = temp.path().join("main");
    let mut compiler_command = tools.command(compiler)?;
    expect_success(
        format!("{compiler} compilation failed"),
        &compiler_command
            .arg("-o")
            .arg(&binary)
            .arg(&source)
            .output()
            .with_context(|| format!("failed to launch admitted {compiler} executable"))?,
    )?;
    output_to_value(
        "OCaml",
        Command::new(&binary)
            .output()
            .context("failed to execute compiled OCaml program")?,
    )
}

fn run_common_lisp(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-lisp")?;
    let source = temp.path().join("main.lisp");
    fs::write(&source, code)?;
    if tools.contains("sbcl") {
        let mut command = tools.command("sbcl")?;
        return output_to_value(
            "Common Lisp",
            command
                .arg("--script")
                .arg(&source)
                .output()
                .context("failed to launch admitted sbcl executable")?,
        );
    }
    if tools.contains("clisp") {
        let mut command = tools.command("clisp")?;
        return output_to_value(
            "Common Lisp",
            command
                .arg(&source)
                .output()
                .context("failed to launch admitted clisp executable")?,
        );
    }
    if tools.contains("ecl") {
        let mut command = tools.command("ecl")?;
        return output_to_value(
            "Common Lisp",
            command
                .arg("--shell")
                .arg(&source)
                .output()
                .context("failed to launch admitted ecl executable")?,
        );
    }
    bail!("admitted Common Lisp runtime alternative contains no supported executable")
}

fn run_csharp(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-csharp")?;
    if tools.contains("dotnet") {
        let mut project_command = tools.command("dotnet")?;
        // Build servers must not outlive this task's owned process group.
        project_command
            .env("MSBUILDDISABLENODEREUSE", "1")
            .env("DOTNET_CLI_USE_MSBUILD_SERVER", "0")
            .env("UseSharedCompilation", "false");
        expect_success(
            "dotnet project creation failed",
            &project_command
                .args(["new", "console", "--force", "-o"])
                .arg(temp.path())
                .output()
                .context("failed to launch admitted dotnet executable")?,
        )?;
        fs::write(temp.path().join("Program.cs"), code)?;
        let mut run_command = tools.command("dotnet")?;
        run_command
            .env("MSBUILDDISABLENODEREUSE", "1")
            .env("DOTNET_CLI_USE_MSBUILD_SERVER", "0")
            .env("UseSharedCompilation", "false");
        return output_to_value(
            "C#",
            run_command
                .arg("run")
                .arg("--project")
                .arg(temp.path())
                .output()
                .context("failed to launch admitted dotnet executable for `dotnet run`")?,
        );
    }
    if tools.contains("mcs") && tools.contains("mono") {
        let source = temp.path().join("Program.cs");
        let binary = temp.path().join("Program.exe");
        fs::write(&source, code)?;
        let mut compiler = tools.command("mcs")?;
        expect_success(
            "mcs compilation failed",
            &compiler
                .arg(format!("-out:{}", binary.display()))
                .arg(&source)
                .output()
                .context("failed to launch admitted mcs executable")?,
        )?;
        let mut runtime = tools.command("mono")?;
        return output_to_value(
            "C#",
            runtime
                .arg(&binary)
                .output()
                .context("failed to launch admitted mono executable")?,
        );
    }
    bail!("admitted C# runtime alternative is neither `dotnet` nor `mcs + mono`")
}

fn run_matlab(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-matlab")?;
    let source = temp.path().join("script.m");
    fs::write(&source, code)?;
    if tools.contains("octave") {
        let mut command = tools.command("octave")?;
        return output_to_value(
            "MATLAB/Octave",
            command
                .args(["--no-gui", "--norc", "--silent"])
                .arg(&source)
                .output()
                .context("failed to launch admitted octave executable")?,
        );
    }
    if tools.contains("matlab") {
        let script_dir = temp.path().to_string_lossy();
        let mut command = tools.command("matlab")?;
        return output_to_value(
            "MATLAB",
            command
                .arg("-batch")
                .arg(format!("addpath('{script_dir}'); script"))
                .output()
                .context("failed to launch admitted matlab executable")?,
        );
    }
    bail!("admitted MATLAB runtime alternative contains neither `octave` nor `matlab`")
}

fn run_mathematica(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    run_file_command(
        tools,
        "Mathematica",
        "wolframscript",
        "wls",
        code,
        &["-file", "{file}"],
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WebAssemblyTextConverter {
    Wat2Wasm,
    WasmTools,
}

impl WebAssemblyTextConverter {
    const fn logical_command(self) -> &'static str {
        match self {
            Self::Wat2Wasm => "wat2wasm",
            Self::WasmTools => "wasm-tools",
        }
    }

    const fn failure_label(self) -> &'static str {
        match self {
            Self::Wat2Wasm => "wat2wasm failed",
            Self::WasmTools => "wasm-tools parse failed",
        }
    }

    fn configure(self, command: &mut Command, wat: &Path, wasm: &Path) {
        match self {
            Self::Wat2Wasm => {
                command.arg(wat).arg("-o").arg(wasm);
            }
            Self::WasmTools => {
                command.arg("parse").arg(wat).arg("-o").arg(wasm);
            }
        }
    }
}

fn select_webassembly_text_converter(
    has_wat2wasm: bool,
    has_wasm_tools: bool,
) -> Result<WebAssemblyTextConverter> {
    if has_wat2wasm {
        Ok(WebAssemblyTextConverter::Wat2Wasm)
    } else if has_wasm_tools {
        Ok(WebAssemblyTextConverter::WasmTools)
    } else {
        bail!("admitted WebAssembly alternative contains no WAT text converter")
    }
}

fn run_webassembly(tools: &BackendToolchain, code: &str) -> Result<OValue> {
    let temp = TempDir::new("o-backend-wasm")?;
    let wasm = temp.path().join("module.wasm");
    if code.trim_start().starts_with("(module") || code.trim_start().starts_with("(func") {
        let wat = temp.path().join("module.wat");
        fs::write(&wat, code)?;
        let converter_kind = select_webassembly_text_converter(
            tools.contains("wat2wasm"),
            tools.contains("wasm-tools"),
        )?;
        let converter_name = converter_kind.logical_command();
        let mut converter = tools.command(converter_name)?;
        converter_kind.configure(&mut converter, &wat, &wasm);
        expect_success(
            converter_kind.failure_label(),
            &converter.output().with_context(|| {
                format!("failed to launch admitted {converter_name} executable")
            })?,
        )?;
    } else {
        fs::write(&wasm, code.as_bytes())?;
    }

    if tools.contains("wasmtime") {
        let mut command = tools.command("wasmtime")?;
        return output_to_value(
            "wasmtime",
            command
                .arg(&wasm)
                .output()
                .context("failed to launch admitted wasmtime executable")?,
        );
    }
    if tools.contains("wasmer") {
        let mut command = tools.command("wasmer")?;
        return output_to_value(
            "wasmer",
            command
                .arg("run")
                .arg(&wasm)
                .output()
                .context("failed to launch admitted wasmer executable")?,
        );
    }
    bail!("admitted WebAssembly runtime alternative contains neither `wasmtime` nor `wasmer`")
}

/// Whether a block of this canonical backend can run one line at a time. It
/// takes a backend that keeps state between blocks: where every run starts a
/// fresh process, a line could not see the one before it.
pub fn supports_eager_lines(canonical: &str) -> bool {
    matches!(canonical, "bash" | "python")
}

/// The value a static run of these lines returns, in the order the block holds
/// them. This follows `output_to_value` for bash and the result order of
/// `python_shim.py` for Python.
pub fn eager_block_value(canonical: &str, lines: &[(OValue, EagerLineV1)]) -> Result<OValue> {
    if let Some(error) = lines.iter().find_map(|(_, line)| line.error.as_deref()) {
        bail!("{error}");
    }
    let last = lines.last();
    let stdout: String = lines.iter().map(|(_, line)| line.stdout.as_str()).collect();
    match canonical {
        "bash" => bash_block_value(
            last.is_some_and(|(_, line)| line.ended == Some(EagerLineEndV1::Exited)),
            last.and_then(|(_, line)| line.status).unwrap_or(0),
            stdout,
            &lines
                .iter()
                .map(|(_, line)| line.stderr.as_str())
                .collect::<String>(),
        ),
        "python" => {
            // SystemExit(0) is a null result, whatever the block printed.
            if last.is_some_and(|(_, line)| line.ended.is_some()) {
                return Ok(OValue::Null);
            }
            let explicit = lines
                .iter()
                .rev()
                .find(|(_, line)| line.source == EagerValueSourceV1::Explicit);
            let trailing = last.filter(|(_, line)| line.source == EagerValueSourceV1::Expression);
            Ok(match explicit.or(trailing) {
                Some((value, _)) => value.clone(),
                None if stdout.is_empty() => OValue::Null,
                None => OValue::str_(stdout),
            })
        }
        other => bail!("the {other} backend does not run eager lines"),
    }
}

/// The value a bash block returns for everything it printed and the status it
/// ended with, as [`RustBackend::exec`] computes it for a static run.
fn bash_block_value(
    shell_exited: bool,
    status: i32,
    stdout: String,
    stderr: &str,
) -> Result<OValue> {
    if status != 0 {
        let label = if shell_exited {
            BASH_SESSION_ENDED
        } else {
            "bash"
        };
        return Err(exit_failure(
            &format!("{label} exited with failure"),
            Some(status),
            stdout.as_bytes(),
            stderr.as_bytes(),
        ));
    }
    Ok(stdout_to_ovalue(stdout))
}

fn output_to_value(label: &str, output: Output) -> Result<OValue> {
    expect_success(format!("{label} exited with failure"), &output)?;
    let stdout = match String::from_utf8(output.stdout) {
        Ok(stdout) => stdout,
        Err(error) => String::from_utf8_lossy(&error.into_bytes()).into_owned(),
    };
    Ok(stdout_to_ovalue(stdout))
}

fn expect_success(label: impl AsRef<str>, output: &Output) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    Err(exit_failure(
        label.as_ref(),
        output.status.code(),
        &output.stdout,
        &output.stderr,
    ))
}

/// The error for a program that ended with this exit code, or with a signal
/// when it has none. It takes no `ExitStatus`, because a WASI build cannot make
/// one.
fn exit_failure(label: &str, code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> anyhow::Error {
    let stderr = String::from_utf8_lossy(stderr);
    let stdout = String::from_utf8_lossy(stdout);
    let code = code.map_or_else(|| "signal".to_string(), |code| code.to_string());
    if stdout.trim().is_empty() {
        return anyhow!("{label} (code {code})\n{}", stderr.trim());
    }
    anyhow!(
        "{label} (code {code})\nSTDERR:\n{}\nSTDOUT:\n{}",
        stderr.trim(),
        stdout.trim()
    )
}

fn stdout_to_ovalue(mut text: String) -> OValue {
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    let stripped = text.trim();
    if !stripped.is_empty() {
        // Preserve the existing JSON interpretation of bare negative zero.
        if stripped == "-0" {
            return float_to_ovalue(-0.0);
        }

        // Exact scalar branches first: std's f64 parser is correctly rounded and
        // BigInt keeps integers past u64. serde_json would otherwise claim every
        // valid JSON number before these branches could run.
        if is_integer_literal(stripped) {
            if let Ok(int) = stripped.parse::<i64>() {
                return OValue::int(int);
            }
            if let Some(big) = BigInt::parse_bytes(stripped.as_bytes(), 10) {
                return OValue::big_int(big);
            }
        }

        if is_float_literal(stripped) {
            if let Ok(float) = stripped.parse::<f64>() {
                return float_to_ovalue(float);
            }
        }

        if let Ok(json) = serde_json::from_str::<Value>(stripped) {
            if let Ok(value) = json_value_to_ovalue(json) {
                return value;
            }
        }
    }
    OValue::str_(text)
}

fn json_value_to_ovalue(value: Value) -> Result<OValue> {
    Ok(match value {
        Value::Null => OValue::Null,
        Value::Bool(v) => OValue::bool_(v),
        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                OValue::int(value)
            } else if let Some(value) = number.as_u64() {
                match i64::try_from(value) {
                    Ok(value) => OValue::int(value),
                    Err(_) => OValue::big_int(BigInt::from(value)),
                }
            } else if let Some(value) = number.as_f64() {
                float_to_ovalue(value)
            } else {
                OValue::str_(number.to_string())
            }
        }
        Value::String(v) => OValue::str_(v),
        Value::Array(values) => OValue::list(
            values
                .into_iter()
                .map(json_value_to_ovalue)
                .collect::<Result<Vec<_>>>()?,
        ),
        Value::Object(map) => match guest_native_capsule(&map) {
            Some(capsule) => capsule,
            None => OValue::map(
                map.into_iter()
                    .map(|(key, value)| Ok((key, json_value_to_ovalue(value)?)))
                    .collect::<Result<HashMap<_, _>>>()?,
            ),
        },
    })
}

/// Guest-produced JSON is data, so an object never selects its own OValue
/// variant. `{"t":"html","v":"<b>x</b>"}` printed by a guest is a two-key
/// map, not trusted markup; an object tagged `request` is not a deferred
/// computation; and a result row whose columns happen to be named `t` and
/// `v` stays a row. The `"t"` discriminant belongs to the framed adapter
/// protocol, where the trusted side of the boundary writes it.
///
/// The one exception is the native capsule. The runtime hands those to a
/// guest as JSON object literals, a guest that returns one must get the same
/// capsule back, and its owner checks the handle before any descriptor
/// effect. The object has to deserialize as a `native` capsule and serialize
/// back to exactly the object that was read, so nothing is dropped or
/// invented on the way in.
fn guest_native_capsule(map: &serde_json::Map<String, Value>) -> Option<OValue> {
    if map.get("t").and_then(Value::as_str) != Some("native") {
        return None;
    }
    let object = Value::Object(map.clone());
    let capsule = serde_json::from_value::<OValue>(object.clone()).ok()?;
    if !matches!(capsule, OValue::Native { .. }) {
        return None;
    }
    (serde_json::to_value(&capsule).ok()? == object).then_some(capsule)
}

fn sqlite_json_to_ovalue(value: Value) -> Result<OValue> {
    let Value::Array(rows) = value else {
        return json_value_to_ovalue(value);
    };
    if rows.len() == 1 {
        if let Some(object) = rows[0].as_object() {
            if object.len() == 1 {
                if let Some((_, value)) = object.iter().next() {
                    return json_value_to_ovalue(value.clone());
                }
            }
        }
    }
    json_value_to_ovalue(Value::Array(rows))
}

fn sql_has_query_result(code: &str) -> bool {
    code.split(';')
        .map(str::trim)
        .rfind(|stmt| !stmt.is_empty())
        .is_some_and(|stmt| {
            let upper = stmt
                .chars()
                .take_while(|ch| !ch.is_whitespace() && *ch != '(')
                .collect::<String>()
                .to_ascii_uppercase();
            matches!(upper.as_str(), "SELECT" | "WITH" | "PRAGMA")
        })
}

fn float_to_ovalue(value: f64) -> OValue {
    if value.is_finite() {
        OValue::float(value)
    } else {
        OValue::number(ONumber::BinaryFloat {
            format: FloatFormat::F64,
            bits: value.to_bits().to_be_bytes().to_vec(),
        })
    }
}

fn is_integer_literal(value: &str) -> bool {
    let rest = value
        .strip_prefix('+')
        .or_else(|| value.strip_prefix('-'))
        .unwrap_or(value);
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

fn is_float_literal(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    (lower.contains('.') || lower.contains('e')) && lower.parse::<f64>().is_ok()
}

fn scalar_env(bindings: HashMap<String, OValue>) -> HashMap<String, String> {
    bindings
        .into_iter()
        .filter_map(|(name, value)| scalar_string(&value).map(|value| (name, value)))
        .collect()
}

fn scalar_string(value: &OValue) -> Option<String> {
    match value {
        OValue::Text {
            v: crate::value::OText { utf8: v, .. },
        } => Some(v.clone()),
        OValue::Number { v } => number_scalar_string(v),
        OValue::Bool { v } => Some(v.to_string()),
        _ => None,
    }
}

fn number_scalar_string(value: &ONumber) -> Option<String> {
    match value {
        ONumber::Int { v } => Some(v.to_string()),
        ONumber::BinaryFloat {
            format: FloatFormat::F32,
            bits,
        } if bits.len() == 4 => {
            let mut raw = [0_u8; 4];
            raw.copy_from_slice(bits);
            let value = f32::from_bits(u32::from_be_bytes(raw)) as f64;
            value.is_finite().then(|| value.to_string())
        }
        ONumber::BinaryFloat {
            format: FloatFormat::F64,
            bits,
        } if bits.len() == 8 => {
            let mut raw = [0_u8; 8];
            raw.copy_from_slice(bits);
            let value = f64::from_bits(u64::from_be_bytes(raw));
            value.is_finite().then(|| value.to_string())
        }
        _ => None,
    }
}

fn javascript_number_literal(value: &ONumber) -> Option<String> {
    match value {
        ONumber::Int { v } => {
            let max_safe = num_bigint::BigInt::from(9_007_199_254_740_991_i64);
            let min_safe = -&max_safe;
            if v >= &min_safe && v <= &max_safe {
                Some(v.to_string())
            } else {
                Some(format!("{v}n"))
            }
        }
        ONumber::BinaryFloat {
            format: FloatFormat::F32,
            bits,
        } if bits.len() == 4 => {
            let mut raw = [0_u8; 4];
            raw.copy_from_slice(bits);
            let value = f32::from_bits(u32::from_be_bytes(raw)) as f64;
            if !value.is_finite() {
                None
            } else if value == 0.0 && value.is_sign_negative() {
                Some("-0".to_string())
            } else {
                Some(value.to_string())
            }
        }
        ONumber::BinaryFloat {
            format: FloatFormat::F64,
            bits,
        } if bits.len() == 8 => {
            let mut raw = [0_u8; 8];
            raw.copy_from_slice(bits);
            let value = f64::from_bits(u64::from_be_bytes(raw));
            if !value.is_finite() {
                None
            } else if value == 0.0 && value.is_sign_negative() {
                Some("-0".to_string())
            } else {
                Some(value.to_string())
            }
        }
        _ => None,
    }
}

fn javascript_value_literal(value: &OValue, path: &str) -> Result<String> {
    match value {
        OValue::Text { v } => Ok(serde_json::to_string(&v.utf8).unwrap_or_else(|_| "null".to_string())),
        OValue::Number { v } => javascript_number_literal(v).ok_or_else(|| {
            anyhow!(
                "javascript binding `{path}` has unsupported numeric value `{}` (non-finite float or exact rational/decimal/complex cannot cross as a JavaScript binding)",
                value.type_name()
            )
        }),
        OValue::Bool { v } => Ok(if *v { "true".to_string() } else { "false".to_string() }),
        OValue::Null => Ok("null".to_string()),
        OValue::List { v } => {
            let mut items = Vec::with_capacity(v.len());
            for (idx, item) in v.iter().enumerate() {
                items.push(javascript_value_literal(item, &format!("{path}[{idx}]"))?);
            }
            Ok(format!("[{}]", items.join(", ")))
        }
        OValue::Map { v } => {
            let mut keys = v.keys().collect::<Vec<_>>();
            keys.sort();
            let mut entries = Vec::with_capacity(keys.len());
            for key in keys {
                let key_json = serde_json::to_string(key)?;
                let item = javascript_value_literal(&v[key], &format!("{path}.{key}"))?;
                entries.push(format!("{key_json}: {item}"));
            }
            Ok(format!("{{{}}}", entries.join(", ")))
        }
        OValue::Native { .. } => Ok(serde_json::to_string(value)?),
        other => bail!(
            "javascript binding `{path}` has unsupported value type `{}`",
            other.type_name()
        ),
    }
}

fn javascript_preamble(bindings: &HashMap<String, OValue>) -> Result<String> {
    let mut names = bindings.keys().collect::<Vec<_>>();
    names.sort();
    let mut preamble = String::new();
    for name in names {
        if !is_identifier(name) {
            continue;
        }
        let value = &bindings[name];
        match value {
            OValue::Text { .. }
            | OValue::Number { .. }
            | OValue::Bool { .. }
            | OValue::Null
            | OValue::List { .. }
            | OValue::Map { .. }
            | OValue::Native { .. } => {
                let expr = javascript_value_literal(value, name)?;
                preamble.push_str(&format!("const {name} = {expr};\n"));
            }
            _ => {}
        }
    }
    Ok(preamble)
}

fn ruby_preamble(bindings: &HashMap<String, OValue>) -> Result<String> {
    let mut names = bindings.keys().collect::<Vec<_>>();
    names.sort();
    let mut preamble = String::new();
    for name in names {
        if !is_identifier(name) {
            continue;
        }
        let value = &bindings[name];
        match value {
            OValue::Text { v } => {
                preamble.push_str(&format!(
                    "{name} = {}\n",
                    serde_json::to_string(&v.utf8).unwrap_or_else(|_| "nil".to_string())
                ));
            }
            OValue::Number { v } => {
                let Some(scalar) = number_scalar_string(v) else {
                    bail!(
                        "ruby binding `{name}` has unsupported numeric value `{}`",
                        value.type_name()
                    );
                };
                preamble.push_str(&format!("{name} = {scalar}\n"));
            }
            OValue::Bool { v } => {
                preamble.push_str(&format!("{name} = {}\n", if *v { "true" } else { "false" }));
            }
            OValue::Null => preamble.push_str(&format!("{name} = nil\n")),
            _ => {}
        }
    }
    Ok(preamble)
}

/// Set each O value as a Lua global, all on the block's first line, so that the
/// line numbers in Lua's messages stay the block's own. `_G["name"]` also
/// takes a name that is a Lua keyword, such as `end`. The locals keep this
/// working when an O value replaces one of the globals it uses.
///
/// An unset global reads as nil, so a value Lua cannot hold is not left out
/// quietly: reading it raises the reason at the line that reads it.
fn lua_preamble(bindings: &HashMap<String, OValue>) -> String {
    if bindings.is_empty() {
        return String::new();
    }
    let mut names = bindings.keys().collect::<Vec<_>>();
    names.sort();
    let mut preamble = String::from("do local _G,error,setmetatable=_G,error,setmetatable;");
    let mut refused = String::new();
    for name in names {
        let key = lua_string_literal(name);
        let literal = lua_value_literal(&bindings[name], name).unwrap_or_else(|reason| {
            let reason = lua_string_literal(&reason.to_string());
            refused.push_str(&format!("[{key}]={reason},"));
            "nil".to_string()
        });
        preamble.push_str(&format!("_G[{key}]={literal};"));
    }
    if !refused.is_empty() {
        preamble.push_str(&format!(
            "local refused={{{refused}}};\
             setmetatable(_G,{{__index=function(_,name) \
             if refused[name] then error(refused[name],2) end end}});"
        ));
    }
    preamble.push_str("end;");
    preamble
}

/// Write a value as a Lua expression. Lists and maps become tables, and `path`
/// names a place in one the way Lua indexes it, from 1.
fn lua_value_literal(value: &OValue, path: &str) -> Result<String> {
    match value {
        OValue::Null => Ok("nil".to_string()),
        OValue::Bool { v } => Ok(v.to_string()),
        OValue::Text { v } => Ok(lua_string_literal(&v.utf8)),
        OValue::Number { v } => lua_number_literal(v).ok_or_else(|| {
            anyhow!(
                "lua binding `{path}` has an unsupported numeric value (an integer beyond 64 bits, a non-finite float or an exact rational, decimal or complex number cannot cross as a Lua binding)"
            )
        }),
        OValue::List { v } => {
            let mut items = Vec::with_capacity(v.len());
            for (index, item) in v.iter().enumerate() {
                let place = format!("{path}[{}]", index + 1);
                if matches!(item, OValue::Null) {
                    bail!("lua binding `{place}` is null, and a Lua list cannot hold nil");
                }
                items.push(lua_value_literal(item, &place)?);
            }
            Ok(format!("{{{}}}", items.join(",")))
        }
        OValue::Map { v } => {
            let mut keys = v.keys().collect::<Vec<_>>();
            keys.sort();
            let mut entries = Vec::with_capacity(keys.len());
            for key in keys {
                let item = lua_value_literal(&v[key], &format!("{path}.{key}"))?;
                entries.push(format!("[{}]={item}", lua_string_literal(key)));
            }
            Ok(format!("{{{}}}", entries.join(",")))
        }
        other => bail!(
            "lua binding `{path}` has unsupported value type `{}`",
            other.type_name()
        ),
    }
}

/// A float keeps its point or exponent, which is what makes it a float in Lua.
fn lua_number_literal(value: &ONumber) -> Option<String> {
    let float = match value {
        // Lua reads the digits before the sign, and 2^63 is a float. Only a
        // hexadecimal integer wraps around.
        ONumber::Int { v } if *v == BigInt::from(i64::MIN) => {
            return Some("0x8000000000000000".to_string());
        }
        ONumber::Int { v } => return i64::try_from(v).ok().map(|integer| integer.to_string()),
        ONumber::BinaryFloat {
            format: FloatFormat::F32,
            bits,
        } => f64::from(f32::from_be_bytes(bits.as_slice().try_into().ok()?)),
        ONumber::BinaryFloat {
            format: FloatFormat::F64,
            bits,
        } => f64::from_be_bytes(bits.as_slice().try_into().ok()?),
        _ => return None,
    };
    float.is_finite().then(|| format!("{float:?}"))
}

/// Lua strings are bytes, so UTF-8 passes as it is. A control character is
/// written by its three-digit code, which keeps the string on one line.
fn lua_string_literal(text: &str) -> String {
    let mut literal = String::with_capacity(text.len() + 2);
    literal.push('"');
    for ch in text.chars() {
        match ch {
            '"' | '\\' => literal.extend(['\\', ch]),
            ch if ch.is_ascii_control() => literal.push_str(&format!("\\{:03}", ch as u32)),
            ch => literal.push(ch),
        }
    }
    literal.push('"');
    literal
}

fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn java_class_name(code: &str) -> String {
    find_class_after(code, "public class")
        .or_else(|| find_class_after(code, "class"))
        .unwrap_or_else(|| "Main".to_string())
}

fn find_class_after(code: &str, marker: &str) -> Option<String> {
    let idx = code.find(marker)?;
    let after = &code[idx + marker.len()..];
    let name = after.split_whitespace().next()?;
    let name = name
        .chars()
        .take_while(|ch| *ch == '_' || ch.is_ascii_alphanumeric())
        .collect::<String>();
    (!name.is_empty()).then_some(name)
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// A fresh directory only this user can enter: block files hold user code.
    /// the name is random and `create` refuses an existing path, symlinks
    /// included, so honouring TMPDIR cannot hand the files to someone else.
    #[cfg(unix)]
    fn new(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        let mut builder = fs::DirBuilder::new();
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        for _ in 0..16 {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).map_err(|error| anyhow!("{error}"))?;
            let path = base.join(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                hex::encode(random)
            ));
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error).context("failed to create backend temp dir"),
            }
        }
        bail!("failed to create unique backend temp dir")
    }

    #[cfg(not(unix))]
    fn new(_prefix: &str) -> Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private backend directories require Unix permission support",
        )
        .into())
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn javascript_expression_candidates_are_one_semicolon_free_line() {
        use super::javascript_expression_candidate as candidate;
        for (code, expected) in [
            (" 6 * 7 ", Some("6 * 7")),
            ("6 * 7;", Some("6 * 7")),
            ("\n6 * 7\n", Some("6 * 7")),
            (
                "encodeURIComponent(\"a;b\")",
                Some("encodeURIComponent(\"a;b\")"),
            ),
            ("`a;${1}`.length", Some("`a;${1}`.length")),
            ("'it\\'s;'.length", Some("'it\\'s;'.length")),
            ("documentTitle", Some("documentTitle")),
            ("a; b", None),
            ("6 *\n7", None),
            ("const x = 1", None),
            ("await fetch(url)", None),
            ("import(\"fs\")", None),
            ("// comment", None),
            ("", None),
            (";", None),
        ] {
            assert_eq!(candidate(code), expected, "{code:?}");
        }
    }

    #[test]
    fn javascript_outside_strings_drops_only_literal_contents() {
        use super::javascript_outside_strings as outside;
        assert_eq!(outside("f(\"O.native_x;\") + g"), "f(\"\") + g");
        assert_eq!(outside("O.native_call(h, 'a\\'b')"), "O.native_call(h, '')");
        assert_eq!(outside("`x${y}`;"), "``;");
        assert_eq!(outside("\"unterminated"), "\"");
    }

    // the /proc scan that stands in for missing children files finds the
    // same child as the children files do.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_children_scan_fallback_finds_what_the_children_files_list() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let listed = super::children_of(None).unwrap();
        let scanned = super::children_by_scan(std::process::id() as i32).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(listed.contains(&pid), "{listed:?}");
        assert!(scanned.contains(&pid), "{scanned:?}");
    }

    // 08c-M2: a job snapshot that cannot be read must not stop the SIGTERM
    // walk. the walk still kills the setsid job, reports the failure, and
    // exits 143; nothing panics. it runs in a child copy of this test
    // binary, because the walk reaps every child of its process and exits.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_job_snapshot_still_stops_the_jobs_on_sigterm() {
        use std::time::{Duration, Instant};
        const CHILD: &str = "O_TEST_FAILED_SNAPSHOT_CHILD";
        if let Some(pidfile) = std::env::var_os(CHILD) {
            super::become_bash_subreaper().unwrap();
            let pidfile = std::path::PathBuf::from(pidfile);
            let status = std::process::Command::new("bash")
                .arg("-c")
                .arg(format!(
                    "setsid sleep 7996 >/dev/null 2>&1 </dev/null & echo $! > {}",
                    pidfile.display()
                ))
                .status()
                .unwrap();
            assert!(status.success());
            // bash has exited, so the setsid job is now this process's child.
            super::FAIL_SNAPSHOT.store(true, std::sync::atomic::Ordering::SeqCst);
            super::terminate_bash_now();
        }
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("job.pid");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "backend::tests::a_failed_job_snapshot_still_stops_the_jobs_on_sigterm",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, &pidfile)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > Duration::from_secs(20) {
                let _ = child.kill();
                panic!("the SIGTERM walk did not exit");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut stderr = String::new();
        std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
        let job: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let alive = |pid: i32| {
            std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
                stat.rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().next())
                    .is_some_and(|state| state != "Z" && state != "X")
            })
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while alive(job) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let survived = alive(job);
        if survived {
            // SAFETY: the test stops the job its child started.
            unsafe { libc::kill(job, libc::SIGKILL) };
        }
        assert!(!stderr.contains("panicked"), "the walk panicked: {stderr}");
        assert!(
            !survived,
            "the setsid job {job} outlived the SIGTERM walk: {stderr}"
        );
        assert_eq!(status.code(), Some(128 + libc::SIGTERM), "{stderr}");
        assert!(
            stderr.contains("bash job cleanup failed: cannot list the jobs"),
            "{stderr}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn backend_temp_dirs_are_private_and_unpredictable() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let first = super::TempDir::new("o-backend-mode-test")?;
        let second = super::TempDir::new("o-backend-mode-test")?;
        let mode = std::fs::metadata(first.path())?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "backend temp dir is {mode:o}");
        // the random part is 32 hex digits, so a planted name cannot be guessed.
        let name = first
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let random = name.rsplit('-').next().unwrap();
        assert_eq!(random.len(), 32, "{name}");
        assert_ne!(first.path(), second.path());
        Ok(())
    }

    #[test]
    #[cfg(not(unix))]
    fn backend_temp_dirs_refuse_unsupported_private_permissions() {
        let error = match super::TempDir::new("o-backend-unsupported-test") {
            Ok(_) => panic!("a private backend directory needs a platform realization"),
            Err(error) => error,
        };
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::Unsupported,
        );
        assert!(error.to_string().contains("Unix permission support"));
    }

    #[test]
    #[cfg(unix)]
    fn exit_signal_distinguishes_signal_termination_from_exit_codes() {
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(
            super::exit_signal(&std::process::ExitStatus::from_raw(libc::SIGTERM)),
            Some(libc::SIGTERM),
        );
        for code in [0, 1, 128 + libc::SIGTERM] {
            let status = std::process::ExitStatus::from_raw(code << 8);
            assert_eq!(super::exit_signal(&status), None);
            assert_eq!(status.success(), code == 0);
            assert_eq!(status.code(), Some(code));
        }
    }

    #[test]
    fn sqlite_session_read_is_bounded_by_the_step_limit() -> anyhow::Result<()> {
        // y-d-08: the session read_line had no bound; a stuck statement hung
        // the backend forever. a stand-in child that never answers plays a
        // locked sqlite3.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            crate::process::set_step_timeout_override(Some(std::time::Duration::from_millis(300)));
            let outcome = (|| -> anyhow::Result<()> {
                let dir = super::TempDir::new("o-backend-sql-test")?;
                let mut child = std::process::Command::new("sh")
                    .args(["-c", "exec sleep 5"])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()?;
                let stdin = std::io::BufWriter::new(child.stdin.take().unwrap());
                let stdout_rx = super::spawn_line_reader(child.stdout.take().unwrap());
                let stderr_path = dir.path().join("stderr.log");
                std::fs::write(&stderr_path, [])?;
                let mut state = super::SqlState {
                    db_path: dir.path().join("state.sqlite3"),
                    _dir: dir,
                    child,
                    stdin: Some(stdin),
                    stdout_rx,
                    stderr_path,
                    stderr_offset: 0,
                    reported_sql_error: false,
                    checkpoint_safe: true,
                    lost: false,
                };
                let error = state
                    .exec("SELECT 1;")
                    .expect_err("a silent sqlite3 must not hang");
                assert!(
                    format!("{error:#}").contains(
                        "step exceeded 300 ms (per-step limit O_BACKEND_STEP_TIMEOUT_MS)"
                    ),
                    "{error:#}"
                );
                let error = state
                    .exec("SELECT 1;")
                    .expect_err("a killed session must stay dead");
                assert!(
                    format!("{error:#}").contains("its state is gone"),
                    "{error:#}"
                );
                Ok(())
            })();
            let _ = done_tx.send(outcome);
        });
        match done_rx.recv_timeout(std::time::Duration::from_secs(20)) {
            Ok(outcome) => outcome,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("sqlite session read hung past the per-step limit")
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                panic!("test body panicked; see the assertion above")
            }
        }
    }

    #[test]
    fn sqlite_file_requests_recover_from_syntax_errors_and_marker_collisions() -> anyhow::Result<()>
    {
        use std::time::Duration;
        crate::process::set_step_timeout_override(Some(Duration::from_secs(2)));
        let dir = super::TempDir::new("o-backend-sql test-'\"")?;
        let db_path = dir.path().join("state.sqlite3");
        let stderr_path = dir.path().join("stderr.log");
        let mut child = Command::new("sqlite3")
            .arg("-batch")
            .arg(&db_path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::from(std::fs::File::create(
                &stderr_path,
            )?))
            .spawn()?;
        let stdin = std::io::BufWriter::new(child.stdin.take().unwrap());
        let stdout_rx = super::spawn_line_reader(child.stdout.take().unwrap());
        let mut state = super::SqlState {
            _dir: dir,
            db_path,
            child,
            stdin: Some(stdin),
            stdout_rx,
            stderr_path,
            stderr_offset: 0,
            reported_sql_error: false,
            checkpoint_safe: true,
            lost: false,
        };
        let start = std::time::Instant::now();
        let error = state.exec("SELECT 'unterminated;").unwrap_err();
        assert!(
            format!("{error:#}").contains("sqlite3 execution failed"),
            "{error:#}"
        );
        assert!(!format!("{error:#}").contains("step exceeded"), "{error:#}");
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(
            state.exec("SELECT 'semi;colon' AS value;")?,
            OValue::str_("semi;colon")
        );
        assert_eq!(state.exec("SELECT 1; SELECT 2;")?, OValue::int(2));
        assert_eq!(
            state.exec(
                "CREATE TABLE items(value); CREATE TABLE audit(value); \
                CREATE TRIGGER item_log AFTER INSERT ON items BEGIN \
                INSERT INTO audit VALUES(new.value); \
                INSERT INTO audit VALUES(new.value + 1); END; \
                INSERT INTO items VALUES(4); SELECT SUM(value) FROM audit;"
            )?,
            OValue::int(9)
        );
        assert_eq!(
            state.exec("SELECT '__O_SQL_DONE__';")?,
            OValue::str_("__O_SQL_DONE__")
        );
        let error = state.exec(".print __O_SQL_DONE__\nSELECT 7;").unwrap_err();
        assert!(
            format!("{error:#}").contains("sqlite3 returned non-JSON"),
            "{error:#}"
        );
        let error = state.exec(".output stdout\nSELECT 8;").unwrap_err();
        assert!(
            format!("{error:#}").contains("sqlite3 changed its control output unexpectedly"),
            "{error:#}"
        );
        assert_eq!(state.exec("SELECT 42;")?, OValue::int(42));
        state.shutdown(Duration::from_secs(2))?;
        crate::process::set_step_timeout_override(None);
        Ok(())
    }

    use std::path::Path;
    use std::process::Command;

    use super::{
        has_native_backend, select_webassembly_text_converter, sql_checkpoint_profile_accepts,
        stdout_to_ovalue, WebAssemblyTextConverter,
    };
    use crate::value::OValue;

    #[test]
    fn webassembly_text_converter_selection_and_argv_are_fail_closed() {
        assert_eq!(
            select_webassembly_text_converter(true, true).unwrap(),
            WebAssemblyTextConverter::Wat2Wasm
        );
        assert_eq!(
            select_webassembly_text_converter(false, true).unwrap(),
            WebAssemblyTextConverter::WasmTools
        );
        assert!(select_webassembly_text_converter(false, false)
            .unwrap_err()
            .to_string()
            .contains("no WAT text converter"));

        let wat = Path::new("module.wat");
        let wasm = Path::new("module.wasm");
        let mut wabt = Command::new("wat2wasm");
        WebAssemblyTextConverter::Wat2Wasm.configure(&mut wabt, wat, wasm);
        assert_eq!(
            wabt.get_args().collect::<Vec<_>>(),
            [wat.as_os_str(), "-o".as_ref(), wasm.as_os_str()]
        );

        let mut wasm_tools = Command::new("wasm-tools");
        WebAssemblyTextConverter::WasmTools.configure(&mut wasm_tools, wat, wasm);
        assert_eq!(
            wasm_tools.get_args().collect::<Vec<_>>(),
            [
                "parse".as_ref(),
                wat.as_os_str(),
                "-o".as_ref(),
                wasm.as_os_str(),
            ]
        );
    }

    #[test]
    fn sql_checkpoint_profile_is_portable_only_for_main_autocommit_state() {
        assert!(sql_checkpoint_profile_accepts(
            "CREATE TABLE items(value INTEGER); INSERT INTO items VALUES (42);"
        ));
        assert!(sql_checkpoint_profile_accepts(
            "SELECT value FROM items ORDER BY value;"
        ));
        for source in [
            "ATTACH DATABASE 'other.db' AS other;",
            "BEGIN; INSERT INTO items VALUES (1);",
            "CREATE TEMP TABLE transient(value INTEGER);",
            "PRAGMA foreign_keys = ON;",
            "SELECT last_insert_rowid();",
            ".load './extension'",
        ] {
            assert!(!sql_checkpoint_profile_accepts(source), "{source}");
        }
    }

    proptest::proptest! {
        // Every finite f64, printed with enough digits to round-trip, must come
        // back as the same 64-bit pattern, alone or inside a JSON array.
        #[test]
        fn stdout_float_inference_is_bit_exact(bits in proptest::prelude::any::<u64>()) {
            let x = f64::from_bits(bits);
            proptest::prop_assume!(x.is_finite());
            let scalar = stdout_to_ovalue(format!("{:.17e}\n", x));
            proptest::prop_assert_eq!(scalar.as_float().unwrap().to_bits(), bits);
            let listed = stdout_to_ovalue(format!("[{:.17e}]\n", x));
            proptest::prop_assert_eq!(listed, OValue::list(vec![OValue::float(x)]));
        }
    }

    #[test]
    fn stdout_bare_negative_zero_preserves_sign() {
        let scalar = stdout_to_ovalue("-0\n".into());
        assert_eq!(scalar.as_float().unwrap().to_bits(), (-0.0_f64).to_bits());
        let listed = stdout_to_ovalue("[-0]\n".into());
        assert_eq!(listed, OValue::list(vec![OValue::float(-0.0)]));
    }

    #[test]
    fn stdout_integers_beyond_u64_stay_integers() {
        assert_eq!(
            stdout_to_ovalue("18446744073709551616\n".into()),
            OValue::big_int(18_446_744_073_709_551_616_u128)
        );
        assert_eq!(
            stdout_to_ovalue("18446744073709551617\n".into()),
            OValue::big_int(18_446_744_073_709_551_617_u128)
        );
    }

    #[test]
    fn stdout_conversion_preserves_text_and_terminal_newline_semantics() {
        assert_eq!(stdout_to_ovalue("42\n".into()), OValue::int(42));
        assert_eq!(
            stdout_to_ovalue("  plain text  \r\n".into()),
            OValue::str_("  plain text  ")
        );
        assert_eq!(
            stdout_to_ovalue("plain text\n\n".into()),
            OValue::str_("plain text\n")
        );
        assert_eq!(stdout_to_ovalue("\n".into()), OValue::str_(""));
    }

    fn plain_map<const N: usize>(entries: [(&str, OValue); N]) -> OValue {
        OValue::map(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect::<std::collections::HashMap<_, _>>(),
        )
    }

    #[test]
    fn guest_json_objects_stay_maps_even_when_they_spell_a_wire_tag() {
        let lifted = |text: &str| stdout_to_ovalue(format!("{text}\n"));

        assert_eq!(
            lifted(r#"{"t":"int","v":5}"#),
            plain_map([("t", OValue::str_("int")), ("v", OValue::int(5))])
        );
        assert_eq!(
            lifted(r#"{"t":"html","v":"<b>x</b>"}"#),
            plain_map([("t", OValue::str_("html")), ("v", OValue::str_("<b>x</b>"))])
        );
        // A field next to the tag used to be dropped without a trace.
        assert_eq!(
            lifted(r#"{"t":"int","v":5,"extra":1}"#),
            plain_map([
                ("t", OValue::str_("int")),
                ("v", OValue::int(5)),
                ("extra", OValue::int(1)),
            ])
        );
        // A tag the wire schema does not know used to turn the whole output
        // into text.
        assert_eq!(
            lifted(r#"{"t":"real","v":1.5}"#),
            plain_map([("t", OValue::str_("real")), ("v", OValue::float(1.5))])
        );
        // The rule holds at every depth.
        assert_eq!(
            lifted(r#"{"bio":{"t":"html","v":"<b>x</b>"}}"#),
            plain_map([(
                "bio",
                plain_map([("t", OValue::str_("html")), ("v", OValue::str_("<b>x</b>"))])
            )])
        );
        assert_eq!(
            lifted(r#"[{"t":"bool","v":true}]"#),
            OValue::list(vec![plain_map([
                ("t", OValue::str_("bool")),
                ("v", OValue::bool_(true)),
            ])])
        );
        // Code-bearing, deferred and control variants are data here too.
        for forged in [
            r#"{"t":"null"}"#,
            r#"{"t":"expr","src":"x"}"#,
            r#"{"t":"nix_expr","body":"1","deps":[],"fingerprint":"f"}"#,
            r#"{"t":"error","msg":"m"}"#,
            r#"{"t":"scope","bindings":{}}"#,
        ] {
            assert!(matches!(lifted(forged), OValue::Map { .. }), "{forged}");
        }
    }

    #[test]
    fn sql_rows_with_columns_named_t_and_v_stay_rows() {
        let rows = serde_json::json!([
            {"t": "str", "v": "forged"},
            {"t": "real", "v": 1.5}
        ]);
        assert_eq!(
            super::sqlite_json_to_ovalue(rows).unwrap(),
            OValue::list(vec![
                plain_map([("t", OValue::str_("str")), ("v", OValue::str_("forged"))]),
                plain_map([("t", OValue::str_("real")), ("v", OValue::float(1.5))]),
            ])
        );
    }

    #[test]
    fn guest_json_returns_an_unaltered_native_capsule_and_demotes_an_altered_one() {
        let capsule: OValue = serde_json::from_value(serde_json::json!({
            "t": "native",
            "v": {
                "lang": "python",
                "implementation": "cpython",
                "version": "3.14.0",
                "type_name": "builtins.object",
                "identity": {"stable": null, "live": "python:owner:token"},
                "codec": "ostadix.python-native-object/v1",
                "payload": null,
                "boundary": "effectful",
                "safety": "live_handle",
                "capabilities": [],
                "metadata": {},
                "rehydrate": "same_process"
            }
        }))
        .unwrap();
        assert!(matches!(capsule, OValue::Native { .. }));

        // What the runtime writes for a guest comes back as the same capsule.
        let handed_out = serde_json::to_string(&capsule).unwrap();
        assert_eq!(stdout_to_ovalue(handed_out.clone()), capsule);

        // One field more than the runtime wrote, and it is ordinary data.
        let mut altered: serde_json::Value = serde_json::from_str(&handed_out).unwrap();
        altered["smuggled"] = serde_json::json!(1);
        assert!(matches!(
            stdout_to_ovalue(altered.to_string()),
            OValue::Map { .. }
        ));
    }

    #[test]
    fn an_erlang_block_keeps_its_line_numbers_under_the_interpreter_line() {
        use super::erlang_escript_source;
        // The blank rest of the `^(` line becomes the interpreter line.
        assert_eq!(
            erlang_escript_source("\nmain(_) ->\n    ok.\n"),
            "#!/usr/bin/env escript\nmain(_) ->\n    ok.\n"
        );
        assert_eq!(
            erlang_escript_source("  \r\nmain(_) -> ok.\r\n"),
            "#!/usr/bin/env escript\nmain(_) -> ok.\r\n"
        );
        // A one-line block has no blank line to give up.
        assert_eq!(
            erlang_escript_source("main(_) -> ok."),
            "#!/usr/bin/env escript\nmain(_) -> ok."
        );
        // A body with its own interpreter line is a whole escript.
        let whole = "#!/usr/bin/env escript\n%%! +S 1\nmain(_) -> ok.\n";
        assert_eq!(erlang_escript_source(whole), whole);
        assert_eq!(erlang_escript_source(&format!("\n{whole}")), whole);
        assert_eq!(erlang_escript_source(""), "#!/usr/bin/env escript\n");
    }

    #[test]
    fn a_typescript_project_is_a_strict_node_module() {
        use super::typescript_project;
        let plain = typescript_project(None);
        let options = &plain["compilerOptions"];
        assert_eq!(plain["files"], serde_json::json!(["main.mts"]));
        assert_eq!(options["module"], "nodenext");
        assert_eq!(options["strict"], true);
        assert_eq!(options["noEmitOnError"], true);
        assert_eq!(options["outDir"], "out");
        // Without Node's declarations the default library stays, since it is
        // what declares `console`.
        assert!(options.get("lib").is_none());
        assert!(options.get("types").is_none());
        assert!(options.get("typeRoots").is_none());

        let typed = typescript_project(Some(Path::new("/opt/packages/@types")));
        let options = &typed["compilerOptions"];
        assert_eq!(options["lib"], serde_json::json!(["esnext"]));
        assert_eq!(options["types"], serde_json::json!(["node"]));
        assert_eq!(
            options["typeRoots"],
            serde_json::json!(["/opt/packages/@types"])
        );
    }

    #[cfg(unix)]
    #[test]
    fn node_types_are_found_only_beside_the_typescript_compiler() -> anyhow::Result<()> {
        use super::{typescript_node_type_root, TempDir};
        use std::fs;
        let temp = TempDir::new("o-backend-test-typescript")?;
        let packages = temp.path().join("packages");
        let compiler = packages.join("typescript").join("bin");
        fs::create_dir_all(&compiler)?;
        let tsc = compiler.join("tsc");
        fs::write(&tsc, "#!/usr/bin/env node\n")?;
        // The launcher on PATH is usually a link into the package.
        let bin = temp.path().join("bin");
        fs::create_dir_all(&bin)?;
        let link = bin.join("tsc");
        std::os::unix::fs::symlink(&tsc, &link)?;

        assert_eq!(typescript_node_type_root(&link), None);

        let node_types = packages.join("@types").join("node");
        fs::create_dir_all(&node_types)?;
        assert_eq!(
            typescript_node_type_root(&link),
            None,
            "a directory without a package is not an installed declaration set"
        );
        fs::write(node_types.join("package.json"), "{}")?;
        assert_eq!(
            typescript_node_type_root(&link),
            Some(fs::canonicalize(packages.join("@types"))?)
        );
        assert_eq!(
            typescript_node_type_root(&temp.path().join("missing")),
            None
        );
        Ok(())
    }

    #[test]
    fn only_the_unoptimized_profile_changes_the_go_build() {
        use super::NativeOptProfile;
        assert_eq!(NativeOptProfile::O0.go_args(), ["-gcflags=all=-N -l"]);
        for profile in [
            NativeOptProfile::O1,
            NativeOptProfile::O2,
            NativeOptProfile::O3,
            NativeOptProfile::Native,
        ] {
            assert!(profile.go_args().is_empty(), "{profile:?}");
        }
    }

    #[test]
    fn lua_bindings_are_globals_set_on_the_blocks_first_line() {
        use super::lua_preamble;
        use crate::value::OValue;
        use std::collections::HashMap;

        assert_eq!(lua_preamble(&HashMap::new()), "");
        let preamble = lua_preamble(&HashMap::from([
            ("n".to_owned(), OValue::int(42)),
            ("name".to_owned(), OValue::str_("Ada\nLovelace")),
            ("ok".to_owned(), OValue::bool_(true)),
            ("none".to_owned(), OValue::Null),
            // `end` closes blocks in Lua, so `end=3` would not parse.
            ("end".to_owned(), OValue::int(3)),
        ]));
        assert_eq!(
            preamble,
            concat!(
                "do local _G,error,setmetatable=_G,error,setmetatable;",
                r#"_G["end"]=3;_G["n"]=42;_G["name"]="Ada\010Lovelace";_G["none"]=nil;_G["ok"]=true;"#,
                "end;"
            )
        );
        assert!(
            !preamble.contains('\n'),
            "a second line would shift every line number that Lua reports"
        );
    }

    #[test]
    fn lua_literals_keep_the_value_and_its_number_type() {
        use super::lua_value_literal;
        use crate::value::{FloatFormat, ONumber, OValue};
        use std::collections::HashMap;

        let single = OValue::number(ONumber::BinaryFloat {
            format: FloatFormat::F32,
            bits: 0.1_f32.to_bits().to_be_bytes().to_vec(),
        });
        for (value, literal) in [
            (OValue::int(-7), "-7"),
            (OValue::int(i64::MAX), "9223372036854775807"),
            // Lua reads the digits before the sign, and 2^63 is a float. Only a
            // hexadecimal integer wraps around.
            (OValue::int(i64::MIN), "0x8000000000000000"),
            // Without the point Lua would make these integers.
            (OValue::float(3.0), "3.0"),
            (OValue::float(-0.0), "-0.0"),
            (OValue::float(1e300), "1e300"),
            (OValue::float(0.1 + 0.2), "0.30000000000000004"),
            (single, "0.10000000149011612"),
            (OValue::str_(""), r#""""#),
            (
                OValue::str_("a\"b\\c\r\u{0}9\u{7f}é"),
                r#""a\"b\\c\013\0009\127é""#,
            ),
            (
                OValue::list(vec![
                    OValue::int(1),
                    OValue::str_("two"),
                    OValue::list(vec![OValue::bool_(false)]),
                ]),
                r#"{1,"two",{false}}"#,
            ),
            (
                OValue::map(HashMap::from([
                    ("b c".to_owned(), OValue::int(2)),
                    ("a".to_owned(), OValue::Null),
                ])),
                r#"{["a"]=nil,["b c"]=2}"#,
            ),
        ] {
            assert_eq!(lua_value_literal(&value, "x").unwrap(), literal);
        }
    }

    #[test]
    fn a_value_lua_cannot_hold_is_refused_where_the_block_reads_it() {
        use super::{lua_preamble, lua_value_literal};
        use crate::value::{ONumber, OValue};
        use std::collections::HashMap;

        let number = "an unsupported numeric value (an integer beyond 64 bits, a non-finite \
                      float or an exact rational, decimal or complex number cannot cross as a \
                      Lua binding)";
        for (value, reason) in [
            (
                OValue::big_int(9_223_372_036_854_775_808_u128),
                format!("lua binding `x` has {number}"),
            ),
            (
                OValue::float(f64::INFINITY),
                format!("lua binding `x` has {number}"),
            ),
            (
                OValue::number(ONumber::Decimal {
                    coeff: 1.into(),
                    exp10: -1,
                    special: None,
                }),
                format!("lua binding `x` has {number}"),
            ),
            (
                OValue::blob(b"png", "image/png"),
                "lua binding `x` has unsupported value type `blob`".to_owned(),
            ),
            // `ipairs` stops at a nil and `#` may, so later items would go missing.
            (
                OValue::list(vec![OValue::int(1), OValue::Null, OValue::int(3)]),
                "lua binding `x[2]` is null, and a Lua list cannot hold nil".to_owned(),
            ),
            // The message names the place as Lua would index it.
            (
                OValue::map(HashMap::from([(
                    "rows".to_owned(),
                    OValue::list(vec![OValue::float(f64::NAN)]),
                )])),
                format!("lua binding `x.rows[1]` has {number}"),
            ),
        ] {
            assert_eq!(
                lua_value_literal(&value, "x").unwrap_err().to_string(),
                reason
            );
        }

        // An unset Lua global reads as nil, so leaving the binding out without
        // a word would hand the block a wrong value. Clearing it first also
        // hides Lua's own global of that name, such as `table`.
        let preamble = lua_preamble(&HashMap::from([
            ("n".to_owned(), OValue::int(1)),
            ("table".to_owned(), OValue::blob(b"png", "image/png")),
        ]));
        assert_eq!(
            preamble,
            concat!(
                "do local _G,error,setmetatable=_G,error,setmetatable;",
                r#"_G["n"]=1;_G["table"]=nil;"#,
                r#"local refused={["table"]="lua binding `table` has unsupported value type `blob`",};"#,
                "setmetatable(_G,{__index=function(_,name) ",
                "if refused[name] then error(refused[name],2) end end});end;",
            )
        );
    }

    #[test]
    fn production_native_launches_cannot_reselect_from_ambient_path() {
        let source = include_str!("backend.rs");
        let (production, _) = source
            .rsplit_once("#[cfg(test)]\nmod tests")
            .expect("backend unit-test module remains the final source section");

        assert!(
            !production.contains("which::which"),
            "production backend dispatch must never reselect an executable from PATH"
        );
        for (offset, _) in production.match_indices("Command::new(") {
            let launch = &production[offset..];
            assert!(
                launch.starts_with("Command::new(&binary)"),
                "only freshly compiled absolute temp binaries may bypass the admitted toolchain: {}",
                launch.lines().next().unwrap_or_default()
            );
        }
    }

    #[test]
    fn native_backend_dispatch_is_projected_from_the_canonical_catalog() {
        let catalog_native = crate::backend_catalog::BackendRegistry::global()
            .canonical_specs()
            .iter()
            .filter(|spec| spec.adapter == crate::backend_catalog::BackendAdapterKind::NativeRust)
            .map(|spec| spec.name)
            .collect::<std::collections::BTreeSet<_>>();
        let implemented = super::NATIVE_BACKEND_HANDLERS
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(catalog_native, implemented);

        for backend in super::NATIVE_BACKEND_HANDLERS {
            assert!(has_native_backend(backend), "{backend}");
        }

        for backend in [
            "O",
            "quote",
            "html",
            "markdown",
            "latex",
            "text",
            "python",
            "py",
            "nixos_test",
            "ubuntu_vm",
            "unknown",
        ] {
            assert!(!has_native_backend(backend), "{backend}");
        }
    }
}

#[cfg(test)]
mod eager_line_tests {
    use super::*;

    fn printed(stdout: &str) -> (OValue, EagerLineV1) {
        (
            OValue::Null,
            EagerLineV1 {
                stdout: stdout.into(),
                status: Some(0),
                ..Default::default()
            },
        )
    }

    fn valued(value: OValue, source: EagerValueSourceV1) -> (OValue, EagerLineV1) {
        (
            value,
            EagerLineV1 {
                source,
                ..Default::default()
            },
        )
    }

    #[test]
    fn a_shell_block_is_read_as_one_output_not_line_by_line() {
        // Each line alone would be a number; the block is two lines of text.
        let value = eager_block_value("bash", &[printed("1\n"), printed("2\n")]).unwrap();
        assert_eq!(value, OValue::str_("1\n2"));
        let value = eager_block_value("bash", &[printed("4"), printed("2\n")]).unwrap();
        assert_eq!(value, OValue::int(42));
        assert_eq!(eager_block_value("bash", &[]).unwrap(), OValue::str_(""));
    }

    #[test]
    fn only_the_last_shell_status_fails_the_block() {
        let mut failed = printed("");
        failed.1.status = Some(3);
        failed.1.stderr = "no such thing\n".into();
        assert_eq!(
            eager_block_value("bash", &[failed.clone(), printed("ok\n")]).unwrap(),
            OValue::str_("ok")
        );
        let error = eager_block_value("bash", &[printed("ok\n"), failed]).unwrap_err();
        assert!(error.to_string().contains("(code 3)"), "{error}");
        assert!(error.to_string().contains("no such thing"), "{error}");
    }

    #[test]
    fn python_prefers_an_explicit_result_then_the_last_expression_then_output() {
        use EagerValueSourceV1::{Explicit, Expression};
        let explicit = valued(OValue::int(1), Explicit);
        let expression = valued(OValue::int(2), Expression);
        assert_eq!(
            eager_block_value("python", &[explicit, printed("x\n"), expression.clone()]).unwrap(),
            OValue::int(1)
        );
        assert_eq!(
            eager_block_value("python", &[printed("x\n"), expression.clone()]).unwrap(),
            OValue::int(2)
        );
        // An expression counts only in last place.
        assert_eq!(
            eager_block_value("python", &[expression, printed("x\n")]).unwrap(),
            OValue::str_("x\n")
        );
        assert_eq!(eager_block_value("python", &[]).unwrap(), OValue::Null);
    }

    #[test]
    fn an_error_on_any_line_is_the_blocks_error() {
        let mut failed = printed("");
        failed.1.error = Some("NameError: nope".into());
        let error = eager_block_value("python", &[failed, printed("later\n")]).unwrap_err();
        assert_eq!(error.to_string(), "NameError: nope");
    }
}
