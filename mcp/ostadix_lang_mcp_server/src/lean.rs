use rmcp::{model::CallToolResult, ErrorData as McpError};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const LEAN_BIN_ENV: &str = "OSTADIX_LEAN";
const VERSION_ENV: &str = "OSTADIX_LEAN_VERSION";
// Keep the default aligned with scripts/install_lean.py. Other deployments
// can opt into a different *exact* release, never a floating channel.
const DEFAULT_VERSION: &str = "4.24.0";
const MAX_SOURCE_BYTES: usize = 1024 * 1024;
const MAX_DECLARATIONS: usize = 64;
const STANDARD_AXIOMS: [&str; 3] = ["propext", "Classical.choice", "Quot.sound"];

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CheckArgs {
    /// Complete Lean 4 module source. Supply exactly one of source or path.
    source: Option<String>,
    /// Existing Lean 4 source file. Relative paths resolve against cwd, then O_LANG_ROOT.
    path: Option<String>,
    /// Working directory used for imports and relative paths.
    cwd: Option<String>,
    /// Compiler deadline in seconds. Omitted or zero means unlimited.
    pub(super) timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifyArgs {
    /// Complete Lean 4 module source containing every named declaration and its proof.
    source: Option<String>,
    /// Existing Lean 4 source file containing every named declaration and its proof.
    path: Option<String>,
    /// Working directory used for imports and relative paths.
    cwd: Option<String>,
    /// Nonempty list of fully qualified ASCII declaration names to inspect with #print axioms.
    declarations: Vec<String>,
    /// Complete permitted axiom set. Omit for propext, Classical.choice, and Quot.sound; pass [] to require axiom-free proofs. sorryAx is always rejected.
    #[serde(default = "default_allowed_axioms")]
    allowed_axioms: Vec<String>,
    /// Compiler deadline in seconds. Omitted or zero means unlimited.
    pub(super) timeout_secs: Option<u64>,
}

fn default_allowed_axioms() -> Vec<String> {
    STANDARD_AXIOMS.map(str::to_string).to_vec()
}

struct Workspace {
    path: PathBuf,
}

impl Workspace {
    fn new() -> Result<Self, String> {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| format!("read clock for Lean workspace: {error}"))?
            .as_nanos();
        for attempt in 0..100_u8 {
            let path = std::env::temp_dir().join(format!(
                "ostadix-lean-{}-{unique}-{attempt}",
                std::process::id()
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                            .map_err(|error| format!("secure Lean workspace: {error}"))?;
                    }
                    return Ok(Self { path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(format!("create Lean workspace: {error}")),
            }
        }
        Err("could not allocate a unique Lean workspace".to_string())
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct PreparedSource {
    _workspace: Workspace,
    snapshot: PathBuf,
    display_path: String,
    source_kind: &'static str,
    source_sha256: String,
    source_bytes: usize,
    cwd: PathBuf,
    text: String,
}

fn timeout_secs(requested: Option<u64>) -> u64 {
    requested.unwrap_or_default()
}

fn version_timeout_secs(compiler_timeout: u64) -> u64 {
    if compiler_timeout == 0 {
        30
    } else {
        compiler_timeout
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.split('.').all(|component| {
            let mut characters = component.chars();
            characters
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
                && characters.all(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '_' | '\'')
                })
        })
}

fn validate_names(names: &[String], label: &str) -> Result<(), String> {
    if names.len() > MAX_DECLARATIONS {
        return Err(format!("{label} accepts at most {MAX_DECLARATIONS} names"));
    }
    let unique = names.iter().collect::<BTreeSet<_>>();
    if unique.len() != names.len() {
        return Err(format!("{label} must not contain duplicates"));
    }
    if let Some(name) = names.iter().find(|name| !valid_name(name)) {
        return Err(format!(
            "invalid fully qualified ASCII Lean name in {label}: {name:?}"
        ));
    }
    Ok(())
}

fn prepare_source(
    root: &Path,
    source: Option<String>,
    path: Option<String>,
    cwd: Option<String>,
) -> Result<PreparedSource, String> {
    let (text, cwd, display_path, source_kind) = match (source, path) {
        (Some(_), Some(_)) | (None, None) => {
            return Err("supply exactly one of source or path".to_string())
        }
        (Some(text), None) => {
            let cwd = super::resolve_directory(root, cwd.as_deref(), "Lean cwd")?;
            (text, cwd, "<inline>".to_string(), "inline")
        }
        (None, Some(path)) => {
            let (source_path, cwd) = super::resolve_run_target(root, &path, cwd.as_deref())?;
            let bytes = std::fs::read(&source_path)
                .map_err(|error| format!("read Lean source {}: {error}", source_path.display()))?;
            let text = String::from_utf8(bytes)
                .map_err(|_| "Lean source must be valid UTF-8".to_string())?;
            (text, cwd, source_path.display().to_string(), "path")
        }
    };
    if text.is_empty() {
        return Err("Lean source must not be empty".to_string());
    }
    if text.len() > MAX_SOURCE_BYTES {
        return Err(format!(
            "Lean source exceeds the {} byte limit",
            MAX_SOURCE_BYTES
        ));
    }
    let source_sha256 = hex::encode(Sha256::digest(text.as_bytes()));
    let workspace = Workspace::new()?;
    let snapshot = workspace.path.join("OstadixCheck.lean");
    std::fs::write(&snapshot, text.as_bytes())
        .map_err(|error| format!("write private Lean source snapshot: {error}"))?;
    Ok(PreparedSource {
        _workspace: workspace,
        snapshot,
        display_path,
        source_kind,
        source_sha256,
        source_bytes: text.len(),
        cwd,
        text,
    })
}

#[derive(Debug)]
struct Failure {
    class: &'static str,
    message: String,
}

impl Failure {
    fn new(class: &'static str, message: impl Into<String>) -> Self {
        Self {
            class,
            message: message.into(),
        }
    }
}

impl From<String> for Failure {
    fn from(error: String) -> Self {
        Self::new("request_preparation_failed", error)
    }
}

fn parse_pin(pin: &str) -> Result<&str, Failure> {
    let components = pin.split('.').collect::<Vec<_>>();
    if components.len() != 3
        || components[0] != "4"
        || components
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(Failure::new(
            "toolchain_configuration",
            format!("{VERSION_ENV} must be an exact Lean 4 version such as {DEFAULT_VERSION}"),
        ));
    }
    Ok(pin)
}

fn configured_pin() -> Result<String, Failure> {
    let version = std::env::var_os(VERSION_ENV).unwrap_or_else(|| DEFAULT_VERSION.into());
    parse_pin(&version.to_string_lossy()).map(str::to_owned)
}

// An elan proxy may be a hard link, a symlink, or a separate executable.
// Never ask the proxy for a version: even that can trigger a download and
// inherit a project-local lean-toolchain override.
fn installed_lean(path: &Path, pin: &str) -> Result<PathBuf, Failure> {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_owned());
    let bin = canonical.parent().unwrap_or(Path::new(""));
    let prefix = bin.parent().unwrap_or(Path::new(""));
    let elan_home = std::env::var_os("ELAN_HOME").map(PathBuf::from);
    let in_elan_bin =
        bin.ends_with("bin") && (prefix.ends_with(".elan") || elan_home.as_deref() == Some(prefix));
    let elan_name = format!("elan{}", std::env::consts::EXE_SUFFIX);
    let proxy = in_elan_bin
        || canonical.ends_with(&elan_name)
        || (bin.join(&elan_name).is_file() && !bin.join("../lib/lean").is_dir());
    let executable = if proxy {
        let home = elan_home
            .or_else(|| in_elan_bin.then(|| prefix.to_owned()))
            .or_else(|| std::env::home_dir().map(|dir| dir.join(".elan")))
            .ok_or_else(|| {
                Failure::new(
                    "toolchain_configuration",
                    "set ELAN_HOME or point OSTADIX_LEAN directly at the installed compiler",
                )
            })?;
        home.join(format!(
            "toolchains/leanprover--lean4---v{pin}/bin/lean{}",
            std::env::consts::EXE_SUFFIX
        ))
    } else {
        path.to_owned()
    };
    which::which(&executable).map_err(|_| Failure::new(
        "toolchain_missing",
        format!("Lean {pin} is missing or not executable at {}. Install it first or set {LEAN_BIN_ENV} to the installed compiler. No download attempted.", executable.display())
    ))
}

fn resolve_lean(
    cwd: &Path,
    runtime_search: &super::RuntimeSearchPath,
    pin: &str,
) -> Result<PathBuf, Failure> {
    let path = if let Some(configured) = std::env::var_os(LEAN_BIN_ENV) {
        let path = PathBuf::from(configured);
        if !path.is_absolute() {
            return Err(Failure::new(
                "toolchain_configuration",
                format!("{LEAN_BIN_ENV} must be an absolute path"),
            ));
        }
        path
    } else {
        which::which_in("lean", Some(&runtime_search.encoded), cwd).map_err(|_| {
            Failure::new("toolchain_missing", format!("Lean {pin} is unavailable. Install lean on PATH or set {LEAN_BIN_ENV} to its absolute path"))
        })?
    };
    installed_lean(&path, pin)
}

fn base_result(prepared: &PreparedSource, version: &str, lean: &Path, pin: &str) -> Value {
    json!({
        "source": {
            "kind": prepared.source_kind,
            "path": prepared.display_path,
            "bytes": prepared.source_bytes,
            "sha256": prepared.source_sha256,
        },
        "toolchain": {
            "name": "Lean 4",
            "version": version,
            "pinned_version": pin,
            "executable": lean,
        },
        "scope": "Lean checks only the submitted formal module; natural-language claims and unconstrained agent inference are not proved"
    })
}

fn diagnostics(stdout: &str, stderr: &str, prepared: &PreparedSource) -> Value {
    let clean = |text: &str| {
        text.replace(
            &prepared.snapshot.display().to_string(),
            &prepared.display_path,
        )
    };
    json!({"stdout": clean(stdout), "stderr": clean(stderr)})
}

fn assert_identity(identity: &str, pin: &str) -> Result<(), Failure> {
    if identity.lines().count() != 1 || !identity.starts_with(&format!("Lean (version {pin},")) {
        return Err(Failure::new(
            "toolchain_version_mismatch",
            format!("expected Lean {pin}, got {identity:?} from lean --version"),
        ));
    }
    Ok(())
}

async fn version(lean: &Path, cwd: &Path, timeout: u64, pin: &str) -> Result<String, Failure> {
    let (code, stdout, stderr) = super::run_structured_cmd(
        lean,
        &["--version"],
        Some(cwd),
        &[],
        version_timeout_secs(timeout),
    )
    .await
    .map_err(|error| {
        let class = if error.starts_with("timeout after ") {
            "toolchain_probe_timeout"
        } else {
            "toolchain_probe_failed"
        };
        Failure::new(
            class,
            format!("Lean {pin} version probe ({}): {error}", lean.display()),
        )
    })?;
    if code != 0 {
        return Err(Failure::new(
            "toolchain_probe_failed",
            format!("lean --version failed: {stdout}{stderr}"),
        ));
    }
    let identity = stdout.trim();
    assert_identity(identity, pin)?;
    Ok(identity.to_string())
}

async fn compile(
    prepared: &PreparedSource,
    runtime_search: &super::RuntimeSearchPath,
    timeout: u64,
) -> Result<(Value, i32, String, String), Failure> {
    let pin = configured_pin()?;
    let lean = resolve_lean(&prepared.cwd, runtime_search, &pin)?;
    let started = std::time::Instant::now();
    let identity = version(&lean, &prepared.cwd, timeout, &pin).await?;
    let snapshot = prepared
        .snapshot
        .to_str()
        .ok_or_else(|| "Lean snapshot path is not UTF-8".to_string())?;
    let remaining = timeout.saturating_sub(started.elapsed().as_secs());
    if timeout != 0 && remaining == 0 {
        return Err(Failure::new(
            "compiler_timeout",
            "Lean deadline expired before elaboration",
        ));
    }
    let (code, stdout, stderr) = super::run_structured_cmd(
        &lean,
        &["--trust=0", "--json", snapshot],
        Some(&prepared.cwd),
        &[(
            "PATH",
            runtime_search.encoded.to_string_lossy().into_owned(),
        )],
        remaining,
    )
    .await
    .map_err(|error| {
        let class = if error.starts_with("timeout after ") {
            "compiler_timeout"
        } else {
            "compiler_failed"
        };
        Failure::new(class, format!("Lean {pin} elaboration: {error}"))
    })?;
    Ok((
        base_result(prepared, &identity, &lean, &pin),
        code,
        stdout,
        stderr,
    ))
}

fn infrastructure_failure(schema: &str, error: Failure) -> Value {
    json!({
        "schema": schema,
        "status": "infrastructure_failed",
        "checked": false,
        "verified": false,
        "error_class": error.class,
        "error": error.message,
        "toolchain": { "name":"Lean 4", "pinned_version":configured_pin().ok() },
    })
}

fn respond(value: Value, accepted: bool) -> Result<CallToolResult, McpError> {
    if accepted {
        super::structured_result(value)
    } else {
        Ok(CallToolResult::structured_error(value))
    }
}

pub(crate) async fn check(
    args: CheckArgs,
    runtime_search: &super::RuntimeSearchPath,
) -> Result<CallToolResult, McpError> {
    match check_inner(args, runtime_search).await {
        Ok((value, checked)) => respond(value, checked),
        Err(error) => respond(
            infrastructure_failure("ostadix.lean-check/v1", error),
            false,
        ),
    }
}

async fn check_inner(
    args: CheckArgs,
    runtime_search: &super::RuntimeSearchPath,
) -> Result<(Value, bool), Failure> {
    let timeout = timeout_secs(args.timeout_secs);
    let prepared = prepare_source(&runtime_search.root, args.source, args.path, args.cwd)?;
    let (mut result, code, stdout, stderr) = compile(&prepared, runtime_search, timeout).await?;
    let checked = code == 0;
    result["schema"] = "ostadix.lean-check/v1".into();
    result["status"] = if checked { "checked" } else { "rejected" }.into();
    result["checked"] = checked.into();
    result["verified"] = false.into();
    result["exit_code"] = code.into();
    result["diagnostics"] = diagnostics(&stdout, &stderr, &prepared);
    Ok((result, checked))
}

pub(crate) async fn verify(
    args: VerifyArgs,
    runtime_search: &super::RuntimeSearchPath,
) -> Result<CallToolResult, McpError> {
    match verify_inner(args, runtime_search, false).await {
        Ok((value, verified)) => respond(value, verified),
        Err(error) => respond(
            infrastructure_failure("ostadix.lean-verification/v1", error),
            false,
        ),
    }
}

fn proposition_from_check(data: &str) -> Result<String, String> {
    let mut depth: i32 = 0;
    for (idx, ch) in data.char_indices() {
        match ch {
            '(' | '{' | '[' | '⟨' => depth += 1,
            ')' | '}' | ']' | '⟩' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| "Lean check report has an unbalanced type".to_string())?;
            }
            ':' if depth == 0 => {
                let rest = data[idx + ch.len_utf8()..].trim();
                if rest.is_empty() {
                    return Err("Lean check report has an empty proposition".to_string());
                }
                return Ok(rest.to_string());
            }
            _ => {}
        }
    }
    Err("Lean check report has no proposition".to_string())
}

fn report_names_declaration(declaration: &str, data: &str) -> bool {
    let data = data.trim();
    let Some(rest) = data.strip_prefix(declaration) else {
        return false;
    };
    !rest.starts_with(|character: char| {
        character.is_ascii_alphanumeric() || matches!(character, '_' | '\'' | '.')
    })
}

fn parse_check_proposition(output: &str, declaration: &str) -> Result<String, String> {
    let mut found = None;
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let message: Value = serde_json::from_str(line).map_err(|error| {
            format!("Lean returned non-JSON diagnostic output during verification: {error}")
        })?;
        let Some(report) = message.get("data").and_then(Value::as_str) else {
            continue;
        };
        if !report_names_declaration(declaration, report) {
            continue;
        }
        let proposition = proposition_from_check(report.trim())?;
        if found.replace(proposition).is_some() {
            return Err(format!("duplicate #check report for {declaration}"));
        }
    }
    found.ok_or_else(|| format!("Lean returned no exact #check report for {declaration}"))
}

fn parse_axiom_dependencies(output: &str, declaration: &str) -> Result<Vec<String>, String> {
    let depends = format!("'{declaration}' depends on axioms: [");
    let independent = format!("'{declaration}' does not depend on any axioms");
    let mut found = None;
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let message: Value = serde_json::from_str(line).map_err(|error| {
            format!("Lean returned non-JSON diagnostic output during verification: {error}")
        })?;
        let Some(report) = message.get("data").and_then(Value::as_str) else {
            continue;
        };
        let report = report.trim();
        let axioms = if report == independent {
            Vec::new()
        } else if let Some(rest) = report.strip_prefix(&depends) {
            let rest = rest
                .strip_suffix(']')
                .ok_or_else(|| format!("malformed axiom report for {declaration}"))?;
            if rest.trim().is_empty() {
                Vec::new()
            } else {
                rest.split(',')
                    .map(|name| name.trim().to_string())
                    .collect()
            }
        } else {
            continue;
        };
        if axioms.iter().any(|name| !valid_name(name)) {
            return Err(format!("invalid axiom name in report for {declaration}"));
        }
        if found.replace(axioms).is_some() {
            return Err(format!("duplicate #print axioms report for {declaration}"));
        }
    }
    found.ok_or_else(|| format!("Lean returned no exact #print axioms report for {declaration}"))
}

fn attach_proposition(record: &mut Value, capture: bool, output: &str, declaration: &str) {
    if !capture {
        return;
    }
    match parse_check_proposition(output, declaration) {
        Ok(proposition) => record["proposition"] = proposition.into(),
        Err(error) => record["proposition_error"] = error.into(),
    }
}

pub(crate) async fn verify_claim(
    source: Option<String>,
    path: Option<String>,
    cwd: Option<String>,
    declarations: Vec<String>,
    allowed_axioms: Option<Vec<String>>,
    timeout_secs: Option<u64>,
    runtime_search: &super::RuntimeSearchPath,
) -> Result<(Value, bool), String> {
    verify_inner(
        VerifyArgs {
            source,
            path,
            cwd,
            declarations,
            allowed_axioms: allowed_axioms.unwrap_or_else(default_allowed_axioms),
            timeout_secs,
        },
        runtime_search,
        true,
    )
    .await
    .map_err(|error| format!("{}: {}", error.class, error.message))
}

async fn verify_inner(
    args: VerifyArgs,
    runtime_search: &super::RuntimeSearchPath,
    capture_propositions: bool,
) -> Result<(Value, bool), Failure> {
    let timeout = timeout_secs(args.timeout_secs);
    if args.declarations.is_empty() {
        return Err("declarations must name at least one proved declaration"
            .to_string()
            .into());
    }
    validate_names(&args.declarations, "declarations")?;
    validate_names(&args.allowed_axioms, "allowed_axioms")?;
    let allowed = args
        .allowed_axioms
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let mut prepared = prepare_source(&runtime_search.root, args.source, args.path, args.cwd)?;
    for declaration in &args.declarations {
        if capture_propositions {
            prepared.text.push_str(&format!("\n#check {declaration}\n"));
        }
        prepared
            .text
            .push_str(&format!("\n#print axioms {declaration}\n"));
    }
    std::fs::write(&prepared.snapshot, prepared.text.as_bytes())
        .map_err(|error| format!("write Lean verification snapshot: {error}"))?;
    let (mut result, code, stdout, stderr) = compile(&prepared, runtime_search, timeout).await?;
    let combined = format!("{stdout}\n{stderr}");
    let mut declarations = Vec::new();
    let mut verified = code == 0;
    for declaration in &args.declarations {
        match parse_axiom_dependencies(&combined, declaration) {
            Ok(axioms) => {
                let disallowed = axioms
                    .iter()
                    .filter(|name| name.as_str() == "sorryAx" || !allowed.contains(name.as_str()))
                    .cloned()
                    .collect::<Vec<_>>();
                if !disallowed.is_empty() {
                    verified = false;
                }
                let mut record = json!({
                    "name": declaration,
                    "axioms": axioms,
                    "disallowed_axioms": disallowed,
                    "verified": disallowed.is_empty() && code == 0,
                });
                attach_proposition(&mut record, capture_propositions, &combined, declaration);
                declarations.push(record);
            }
            Err(error) => {
                verified = false;
                let mut record = json!({
                    "name": declaration,
                    "verified": false,
                    "error": error,
                });
                attach_proposition(&mut record, capture_propositions, &combined, declaration);
                declarations.push(record);
            }
        }
    }
    result["schema"] = "ostadix.lean-verification/v1".into();
    result["status"] = if verified { "verified" } else { "rejected" }.into();
    result["checked"] = (code == 0).into();
    result["verified"] = verified.into();
    result["exit_code"] = code.into();
    result["declarations"] = declarations.into();
    result["allowed_axioms"] = args.allowed_axioms.into();
    result["diagnostics"] = diagnostics(&stdout, &stderr, &prepared);
    Ok((result, verified))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_is_exact_and_checked_against_identity() {
        for malformed in [
            "stable",
            "4.37",
            "3.37.1",
            "4../",
            "4.37.1-rc1",
            "4.37.1/../x",
        ] {
            assert!(parse_pin(malformed).is_err());
        }
        let pin = parse_pin("4.37.1").unwrap();
        assert_identity(
            "Lean (version 4.37.1, x86_64-unknown-linux-gnu, Release)",
            pin,
        )
        .unwrap();
        for mismatch in [
            "Lean (version 4.37.10, Release)",
            "Lean (version 4.36.0, Release)",
            "lean",
        ] {
            let error = assert_identity(mismatch, pin).unwrap_err();
            assert_eq!(error.class, "toolchain_version_mismatch");
            assert_eq!(infrastructure_failure("test", error)["verified"], false);
        }
    }

    #[cfg(unix)]
    #[test]
    fn missing_elan_toolchain_does_not_fall_back_to_the_proxy() {
        let fixture = Workspace::new().unwrap();
        let bin = fixture.path.join(".elan/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let proxy = bin.join("lean");
        std::fs::copy("/bin/sh", &proxy).unwrap();
        let error = installed_lean(&proxy, "4.99999.0").unwrap_err();
        assert_eq!(error.class, "toolchain_missing");
        assert!(error
            .message
            .contains("leanprover--lean4---v4.99999.0/bin/lean"));
    }

    #[test]
    fn names_cannot_inject_lean_commands() {
        for valid in ["theorem_one", "Nat.add_succ", "Foo._private.bar'"] {
            assert!(valid_name(valid), "valid name rejected: {valid}");
        }
        for invalid in [
            "",
            ".foo",
            "foo.",
            "foo..bar",
            "foo\n#print axioms sorryAx",
            "foo bar",
            "1foo",
            "foo-bar",
        ] {
            assert!(!valid_name(invalid), "invalid name accepted: {invalid}");
        }
    }

    #[test]
    fn axiom_reports_require_exact_declarations() {
        let report = |data: &str| serde_json::json!({"data": data}).to_string();
        assert_eq!(
            parse_axiom_dependencies(&report("'proof' does not depend on any axioms"), "proof")
                .unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_axiom_dependencies(
                &report("'proof' depends on axioms: [propext, Classical.choice, Quot.sound]"),
                "proof"
            )
            .unwrap(),
            ["propext", "Classical.choice", "Quot.sound"]
        );
        assert!(parse_axiom_dependencies(
            &report("'other' does not depend on any axioms"),
            "proof"
        )
        .is_err());
        assert!(
            parse_axiom_dependencies(&report("'proof' depends on axioms: [sorryAx]"), "other")
                .is_err()
        );
        assert!(
            parse_axiom_dependencies("'proof' does not depend on any axioms", "proof").is_err()
        );
        assert!(parse_axiom_dependencies(
            &format!(
                "{}\n{}",
                report("'proof' does not depend on any axioms"),
                report("'proof' depends on axioms: [sorryAx]")
            ),
            "proof"
        )
        .is_err());
    }

    #[test]
    fn check_reports_yield_the_top_level_proposition() {
        let report = |data: &str| serde_json::json!({"data": data}).to_string();
        assert_eq!(
            proposition_from_check("and_commutes (p q : Prop) : p ∧ q → q ∧ p").unwrap(),
            "p ∧ q → q ∧ p"
        );
        assert_eq!(
            proposition_from_check("Nat.add : Nat → Nat → Nat").unwrap(),
            "Nat → Nat → Nat"
        );
        assert_eq!(
            proposition_from_check("foo : (p : Prop) → p → p").unwrap(),
            "(p : Prop) → p → p"
        );
        assert_eq!(
            proposition_from_check(
                "And.imp : ∀ {a b c d : Prop}, (a → c) → (b → d) → a ∧ b → c ∧ d"
            )
            .unwrap(),
            "∀ {a b c d : Prop}, (a → c) → (b → d) → a ∧ b → c ∧ d"
        );
        assert!(proposition_from_check("and_commutes (p q : Prop)").is_err());
        assert_eq!(
            parse_check_proposition(
                &report("and_commutes (p q : Prop) : p ∧ q → q ∧ p"),
                "and_commutes"
            )
            .unwrap(),
            "p ∧ q → q ∧ p"
        );
        assert!(parse_check_proposition(
            &report("and_commutes (p q : Prop) : p ∧ q → q ∧ p"),
            "and_commute"
        )
        .is_err());
        assert!(parse_check_proposition(
            &report("'and_commutes' does not depend on any axioms"),
            "and_commutes"
        )
        .is_err());
        assert!(parse_check_proposition(
            &format!("{}\n{}", report("proof : True"), report("proof : False")),
            "proof"
        )
        .is_err());
    }

    #[test]
    fn sorry_is_never_an_allowed_axiom() {
        let allowed = BTreeSet::from(["sorryAx".to_string()]);
        let axioms = ["sorryAx".to_string()];
        let disallowed = axioms
            .iter()
            .filter(|name| name.as_str() == "sorryAx" || !allowed.contains(name.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(disallowed.len(), 1);
    }

    #[test]
    fn compiler_deadline_is_opt_in_and_version_probe_remains_bounded() {
        assert_eq!(timeout_secs(None), 0);
        assert_eq!(timeout_secs(Some(0)), 0);
        assert_eq!(timeout_secs(Some(1)), 1);
        assert_eq!(timeout_secs(Some(1800)), 1800);
        assert_eq!(version_timeout_secs(0), 30);
        assert_eq!(version_timeout_secs(1), 1);
        assert_eq!(version_timeout_secs(1800), 1800);
        let allowed = default_allowed_axioms();
        assert_eq!(allowed, STANDARD_AXIOMS);
    }
}
