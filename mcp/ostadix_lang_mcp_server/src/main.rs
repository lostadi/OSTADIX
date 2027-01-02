//! Ostadix-lang / O-lang MCP server (stdio and Streamable HTTP).
//!
//! Exposes toolchain helpers so agents can run `O` / `olangc` with a correct
//! backends path — avoiding the relative-`backends` and `$VAR` splice traps.
//!
//! Logging goes to **stderr** only (stdout is MCP JSON-RPC).

mod capabilities;
mod claim;
mod execution;
mod http;
mod installation;
mod lean;
mod oauth;
mod operation;
mod progress;
#[path = "../../../crates/ostadix-api/src/runtime_provenance.rs"]
mod runtime_provenance;
mod tool_schema;
mod unified;
mod watcher_resources;

use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{
        CallToolResult, ContentBlock, ListResourcesResult, PaginatedRequestParams,
        ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
        ResourceContents, ServerCapabilities, ServerConfig,
    },
    schemars,
    service::RequestContext,
    tool, tool_handler, tool_router,
    transport::stdio,
    ErrorData as McpError, RoleServer, ServerHandler, ServiceExt,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
#[cfg(unix)]
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

const INTENT_SCHEMA_V1: &str = "oexec.execution-intent/v1";
const DEFAULT_INTENT_TTL_SECS: u64 = 120;
const MAX_INTENT_TTL_SECS: u64 = 900;
const MAX_LIVE_INTENTS: usize = 64;
const MAX_INFORMATION_STATE_PATH_BYTES: usize = 4096;
const MAX_OLANGC_MATERIALIZE_PATH_BYTES: usize = 4096;
const MAX_INFORMATION_HEAD_NAME_BYTES: usize = 128;
const MAX_INFORMATION_INSPECTION_STDOUT_BYTES: usize = 256 * 1024;
const MAX_INFORMATION_INSPECTION_STDERR_BYTES: usize = 16 * 1024;
const MAX_COMMAND_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_COMMAND_STDERR_BYTES: usize = 256 * 1024;
const DEFAULT_INFORMATION_INSPECTION_TIMEOUT_SECS: u64 = 10;
const MAX_INFORMATION_INSPECTION_TIMEOUT_SECS: u64 = 30;
const O_INFO_BIN_ENV: &str = "OSTADIX_O_INFO_BIN";
const O_CLI_BIN_ENV: &str = "OSTADIX_O_CLI_BIN";
const OCTL_BIN_ENV: &str = "OSTADIX_OCTL_BIN";
const INFORMATION_NON_AUTHORITY_NOTICE: &str =
    "information presence and signatures grant no execution authority";

#[derive(Clone)]
struct OstadixMcp {
    http_mode: bool,
    tool_router: ToolRouter<Self>,
    runtime_search: RuntimeSearchPath,
    intents: Arc<Mutex<IntentStore>>,
    jobs: execution::JobManager,
}

impl OstadixMcp {
    fn new(runtime_search: RuntimeSearchPath) -> Self {
        let mut tool_router = Self::tool_router();
        for route in tool_router.map.values_mut() {
            tool_schema::normalize(Arc::make_mut(&mut route.attr.input_schema));
        }
        Self {
            http_mode: false,
            tool_router,
            runtime_search,
            intents: Arc::new(Mutex::new(IntentStore::default())),
            jobs: execution::JobManager::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct IntentLease {
    program: PathBuf,
    cwd: PathBuf,
    root: PathBuf,
    backends: PathBuf,
    source_sha256: String,
    execution_intent_sha256: String,
    expires_at: Instant,
}

#[derive(Default)]
struct IntentStore {
    leases: BTreeMap<String, IntentLease>,
    reservations: BTreeSet<String>,
}

impl IntentStore {
    fn prune_expired(&mut self, now: Instant) {
        self.leases.retain(|_, lease| lease.expires_at > now);
    }

    fn reserve(&mut self, handle: String, now: Instant) -> Result<(), String> {
        self.prune_expired(now);
        if self.leases.len() + self.reservations.len() >= MAX_LIVE_INTENTS {
            return Err(format!(
                "execution-intent store is full (maximum {MAX_LIVE_INTENTS} live or in-progress handles)"
            ));
        }
        if self.leases.contains_key(&handle) || self.reservations.contains(&handle) {
            return Err("execution-intent handle collision".to_string());
        }
        self.reservations.insert(handle);
        Ok(())
    }

    fn cancel_reservation(&mut self, handle: &str) {
        self.reservations.remove(handle);
    }

    fn insert_reserved(&mut self, handle: String, lease: IntentLease) -> Result<(), String> {
        if !self.reservations.remove(&handle) {
            return Err("execution-intent reservation expired or was not established".to_string());
        }
        if self.leases.contains_key(&handle) {
            return Err("execution-intent handle collision".to_string());
        }
        self.leases.insert(handle, lease);
        Ok(())
    }

    /// Atomically consume a handle before target validation or dispatch. A
    /// failed execution attempt cannot replay the same bearer handle.
    fn take(&mut self, handle: &str, now: Instant) -> Result<IntentLease, String> {
        let lease = self
            .leases
            .remove(handle)
            .ok_or_else(|| "unknown or already-consumed execution-intent handle".to_string())?;
        if lease.expires_at <= now {
            return Err("execution-intent handle expired".to_string());
        }
        Ok(lease)
    }
}

/// Cancellation-safe reservation for one expensive intent analysis. The store
/// uses a standard mutex because every critical section is in-memory and
/// nonblocking; this lets Drop release a reservation even if an async MCP call
/// is cancelled while `olangc` is running.
struct IntentReservation {
    store: Arc<Mutex<IntentStore>>,
    handle: String,
    active: bool,
}

impl IntentReservation {
    fn acquire(
        store: Arc<Mutex<IntentStore>>,
        handle: String,
        now: Instant,
    ) -> Result<Self, String> {
        store
            .lock()
            .map_err(|_| "execution-intent store lock is poisoned".to_string())?
            .reserve(handle.clone(), now)?;
        Ok(Self {
            store,
            handle,
            active: true,
        })
    }

    fn commit(mut self, lease: IntentLease) -> Result<(), String> {
        self.store
            .lock()
            .map_err(|_| "execution-intent store lock is poisoned".to_string())?
            .insert_reserved(self.handle.clone(), lease)?;
        self.active = false;
        Ok(())
    }
}

impl Drop for IntentReservation {
    fn drop(&mut self) {
        if self.active {
            if let Ok(mut store) = self.store.lock() {
                store.cancel_reservation(&self.handle);
            }
        }
    }
}

fn random_intent_handle() -> Result<String, String> {
    let mut bytes = [0_u8; 32];
    fill_handle_entropy(&mut bytes)?;
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(encoded, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(encoded)
}

#[cfg(unix)]
fn fill_handle_entropy(bytes: &mut [u8]) -> Result<(), String> {
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(bytes))
        .map_err(|error| format!("obtain handle entropy from /dev/urandom: {error}"))
}

#[cfg(not(unix))]
fn fill_handle_entropy(_bytes: &mut [u8]) -> Result<(), String> {
    Err(
        "execution-intent handles require an operating-system entropy source on this platform"
            .to_string(),
    )
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Debug, Deserialize)]
struct ExecutionIntentDocument {
    schema: String,
    source_sha256: String,
    execution_intent_sha256: String,
}

fn parse_execution_intent(stdout: &str) -> Result<ExecutionIntentDocument, String> {
    let document: ExecutionIntentDocument = serde_json::from_str(stdout)
        .map_err(|error| format!("olangc returned invalid execution-intent JSON: {error}"))?;
    if document.schema != INTENT_SCHEMA_V1 {
        return Err(format!(
            "olangc returned unsupported execution-intent schema {:?}",
            document.schema
        ));
    }
    if !is_sha256(&document.source_sha256) || !is_sha256(&document.execution_intent_sha256) {
        return Err("olangc returned a malformed execution-intent digest".to_string());
    }
    Ok(document)
}

fn validate_intent_target(
    lease: &IntentLease,
    program: &Path,
    cwd: &Path,
    root: &Path,
    backends: &Path,
) -> Result<(), String> {
    if lease.program != program {
        return Err(format!(
            "execution-intent program mismatch: analyzed={} requested={}",
            lease.program.display(),
            program.display()
        ));
    }
    if lease.cwd != cwd {
        return Err(format!(
            "execution-intent cwd mismatch: analyzed={} requested={}",
            lease.cwd.display(),
            cwd.display()
        ));
    }
    if lease.root != root {
        return Err(format!(
            "execution-intent root mismatch: analyzed={} current={}",
            lease.root.display(),
            root.display()
        ));
    }
    if lease.backends != backends {
        return Err(format!(
            "execution-intent backends mismatch: analyzed={} current={}",
            lease.backends.display(),
            backends.display()
        ));
    }
    Ok(())
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn canonical_directory(path: &Path) -> Option<PathBuf> {
    if path.is_dir() {
        path.canonicalize().ok()
    } else {
        None
    }
}

fn is_lang_root(path: &Path) -> bool {
    path.join("Cargo.toml").is_file()
        && path.join("backends/python_shim.py").is_file()
        && path.join("examples/hello.O").is_file()
}

fn resolve_lang_root() -> anyhow::Result<PathBuf> {
    installation::root(
        std::env::var_os("O_LANG_ROOT").as_deref().map(Path::new),
        std::env::current_exe().ok().as_deref(),
        std::env::current_dir().ok().as_deref(),
        &home_dir(),
    )
}

fn resolve_backends(root: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("O_BACKENDS_DIR") {
        let pb = PathBuf::from(p);
        if let Some(canonical) = canonical_directory(&pb) {
            return canonical;
        }
    }
    if let Some(backends) = std::env::current_exe()
        .ok()
        .and_then(|executable| installation::backends(root, &executable))
    {
        return backends;
    }
    let backends = root.join("backends");
    canonical_directory(&backends).unwrap_or(backends)
}

fn resolve_o_bin(root: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("OLANG") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    capabilities::binary_path(root, "O").unwrap_or_else(|| PathBuf::from("O"))
}

fn resolve_o_cli(root: &Path) -> PathBuf {
    if let Ok(path) = std::env::var(O_CLI_BIN_ENV) {
        let path = PathBuf::from(path);
        if path.is_file() {
            return path;
        }
    }
    capabilities::binary_path(root, "o-cli")
        .or_else(|| which::which("o").ok())
        .unwrap_or_else(|| PathBuf::from("o-cli"))
}

fn resolve_octl(root: &Path) -> PathBuf {
    if let Ok(path) = std::env::var(OCTL_BIN_ENV) {
        let path = PathBuf::from(path);
        if path.is_file() {
            return path;
        }
    }
    capabilities::binary_path(root, "octl").unwrap_or_else(|| PathBuf::from("octl"))
}

fn resolve_olangc(root: &Path) -> PathBuf {
    capabilities::binary_path(root, "olangc").unwrap_or_else(|| PathBuf::from("olangc"))
}

fn resolve_o_info_with_override(
    root: &Path,
    configured: Option<&OsStr>,
) -> Result<PathBuf, String> {
    let candidate = match configured {
        Some(value) => {
            if value.is_empty() {
                return Err(format!("{O_INFO_BIN_ENV} must not be empty"));
            }
            let path = PathBuf::from(value);
            if !path.is_absolute() {
                return Err(format!("{O_INFO_BIN_ENV} must be an absolute path"));
            }
            path
        }
        None => root.join("target/release/o-info"),
    };
    let metadata = std::fs::symlink_metadata(&candidate).map_err(|_| {
        format!(
            "local o-info is unavailable at the fixed path {}",
            candidate.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err("fixed o-info path must not be a symlink".to_string());
    }
    if !metadata.is_file() {
        return Err(format!(
            "local o-info is unavailable at the fixed path {}",
            candidate.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err("fixed o-info path must be executable".to_string());
        }
    }
    candidate
        .canonicalize()
        .map_err(|error| format!("resolve local o-info {}: {error}", candidate.display()))
}

fn resolve_o_info(root: &Path) -> Result<PathBuf, String> {
    let configured = std::env::var_os(O_INFO_BIN_ENV);
    resolve_o_info_with_override(root, configured.as_deref())
}

const RUNTIME_PATH_MODE_ENV: &str = "OSTADIX_RUNTIME_PATH_MODE";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuntimePathMode {
    InheritedOnly,
    InheritedPlusExplicit,
    DiscoverLocal,
}

impl RuntimePathMode {
    fn name(self) -> &'static str {
        match self {
            Self::InheritedOnly => "inherited-only",
            Self::InheritedPlusExplicit => "inherited-plus-explicit",
            Self::DiscoverLocal => "discover-local",
        }
    }
}

impl FromStr for RuntimePathMode {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "inherited-only" => Ok(Self::InheritedOnly),
            "inherited-plus-explicit" => Ok(Self::InheritedPlusExplicit),
            "discover-local" => Ok(Self::DiscoverLocal),
            _ => anyhow::bail!(
                "invalid {RUNTIME_PATH_MODE_ENV}={value:?}; expected inherited-only, inherited-plus-explicit, or discover-local"
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RuntimePathEntry {
    directory: PathBuf,
    source: String,
}

#[derive(Clone, Debug)]
struct RuntimeSearchPath {
    // Resolve once at startup for both stdio and every HTTP session.
    root: PathBuf,
    backends: PathBuf,
    mode: RuntimePathMode,
    entries: Vec<RuntimePathEntry>,
    encoded: OsString,
}

impl RuntimeSearchPath {
    fn new(
        root: &Path,
        mode: RuntimePathMode,
        entries: Vec<RuntimePathEntry>,
    ) -> anyhow::Result<Self> {
        let encoded = std::env::join_paths(entries.iter().map(|entry| &entry.directory))
            .map_err(|error| anyhow::anyhow!("cannot encode runtime search PATH: {error}"))?;
        Ok(Self {
            root: root.to_path_buf(),
            backends: resolve_backends(root),
            mode,
            entries,
            encoded,
        })
    }

    fn source_for_executable(&self, executable: &Path) -> &str {
        let parent = executable.parent();
        self.entries
            .iter()
            .find(|entry| {
                parent == Some(entry.directory.as_path())
                    || parent
                        .and_then(|path| path.canonicalize().ok())
                        .zip(entry.directory.canonicalize().ok())
                        .is_some_and(|(left, right)| left == right)
            })
            .map_or("untracked", |entry| entry.source.as_str())
    }
}

fn append_runtime_path(
    entries: &mut Vec<RuntimePathEntry>,
    candidate: PathBuf,
    source: impl Into<String>,
) {
    if !entries.iter().any(|entry| entry.directory == candidate) {
        entries.push(RuntimePathEntry {
            directory: candidate,
            source: source.into(),
        });
    }
}

fn append_existing_runtime_path(
    entries: &mut Vec<RuntimePathEntry>,
    candidate: PathBuf,
    source: impl Into<String>,
) {
    if candidate.is_dir() {
        append_runtime_path(entries, candidate, source);
    }
}

fn append_path_list(entries: &mut Vec<RuntimePathEntry>, encoded: Option<&OsStr>, source: &str) {
    let Some(encoded) = encoded else {
        return;
    };
    for (ordinal, candidate) in std::env::split_paths(encoded).enumerate() {
        append_runtime_path(entries, candidate, format!("{source}:{ordinal}"));
    }
}

/// Preserve the client's PATH, then append local runtime locations commonly
/// omitted by GUI/MCP launchers. Appending rather than prepending ensures this
/// discovery fallback never silently replaces an explicitly selected runtime.
#[cfg(test)]
fn runtime_search_path_with_mode(
    root: &Path,
    home: &Path,
    inherited: Option<&OsStr>,
    explicit_extra: Option<&OsStr>,
    mode: RuntimePathMode,
) -> anyhow::Result<RuntimeSearchPath> {
    runtime_search_path_with_mode_and_manager_environment(
        root,
        home,
        inherited,
        explicit_extra,
        mode,
        &[],
    )
}

fn runtime_search_path_with_mode_and_manager_environment(
    root: &Path,
    home: &Path,
    inherited: Option<&OsStr>,
    explicit_extra: Option<&OsStr>,
    mode: RuntimePathMode,
    manager_environment: &[(OsString, OsString)],
) -> anyhow::Result<RuntimeSearchPath> {
    let mut entries = Vec::new();
    append_path_list(&mut entries, inherited, "inherited");
    if mode != RuntimePathMode::InheritedOnly {
        append_path_list(&mut entries, explicit_extra, "explicit");
    }

    if mode == RuntimePathMode::DiscoverLocal {
        append_existing_runtime_path(
            &mut entries,
            root.join("target/release"),
            "repository-release",
        );
        for (relative, label) in [
            (".local/bin", "home-local-bin"),
            (".cargo/bin", "home-cargo-bin"),
            (".nix-profile/bin", "home-nix-profile"),
            (".volta/bin", "home-volta"),
            (".pyenv/shims", "home-pyenv"),
            (".rbenv/shims", "home-rbenv"),
            (".asdf/shims", "home-asdf"),
            (".local/share/mise/shims", "home-mise"),
            (".local/share/fnm/aliases/default/bin", "home-fnm"),
            (".ghcup/bin", "home-ghcup"),
            (".cabal/bin", "home-cabal"),
            (".opam/default/bin", "home-opam"),
            (".dotnet", "home-dotnet"),
            (".dotnet/tools", "home-dotnet-tools"),
            (".wasmtime/bin", "home-wasmtime"),
            (".wasmer/bin", "home-wasmer"),
            (".bun/bin", "home-bun"),
            (".sdkman/candidates/java/current/bin", "home-sdkman-java"),
            ("miniforge3/bin", "home-miniforge"),
            ("miniconda3/bin", "home-miniconda"),
            ("anaconda3/bin", "home-anaconda"),
        ] {
            append_existing_runtime_path(&mut entries, home.join(relative), label);
        }
        append_termux_runtime_paths(&mut entries, home, manager_environment);
        // Explicit runtime-manager roots are more specific than generic
        // machine fallbacks and therefore retain precedence over them.
        append_environment_runtime_paths(&mut entries, manager_environment);
        for candidate in [
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin",
            "/opt/homebrew/opt/openjdk/bin",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/usr/local/opt/openjdk/bin",
            "/nix/var/nix/profiles/default/bin",
            "/run/current-system/sw/bin",
            "/Library/Frameworks/Mono.framework/Versions/Current/Commands",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
        ] {
            append_existing_runtime_path(
                &mut entries,
                PathBuf::from(candidate),
                format!("system-fallback:{candidate}"),
            );
        }
    }

    RuntimeSearchPath::new(root, mode, entries)
}

/// Add Termux's package prefix without relying on the launcher's PATH. Android
/// GUI and MCP hosts commonly retain HOME but omit both PREFIX and the Termux
/// bin directory. The `.../files/home` layout is stable across Termux package
/// IDs, so it is a safer fallback than baking in `/data/data/com.termux`.
fn append_termux_runtime_paths(
    entries: &mut Vec<RuntimePathEntry>,
    home: &Path,
    environment: &[(OsString, OsString)],
) {
    for variable in ["TERMUX__PREFIX", "PREFIX"] {
        if let Some((_, prefix)) = environment
            .iter()
            .find(|(key, _)| key == OsStr::new(variable))
        {
            let prefix = PathBuf::from(prefix);
            if variable == "PREFIX" && !is_termux_prefix(&prefix) {
                continue;
            }
            append_existing_runtime_path(
                entries,
                prefix.join("bin"),
                format!("termux-env:{variable}"),
            );
        }
    }

    if home.file_name() == Some(OsStr::new("home")) {
        if let Some(files_root) = home
            .parent()
            .filter(|parent| parent.file_name() == Some(OsStr::new("files")))
        {
            append_existing_runtime_path(entries, files_root.join("usr/bin"), "termux-home-prefix");
        }
    }
}

fn is_termux_prefix(prefix: &Path) -> bool {
    prefix.file_name() == Some(OsStr::new("usr"))
        && prefix
            .parent()
            .is_some_and(|parent| parent.file_name() == Some(OsStr::new("files")))
}

fn append_environment_runtime_paths(
    entries: &mut Vec<RuntimePathEntry>,
    environment: &[(OsString, OsString)],
) {
    let value = |name: &str| {
        environment
            .iter()
            .find(|(key, _)| key == OsStr::new(name))
            .map(|(_, value)| value.as_os_str())
    };
    for variable in ["NVM_BIN", "PNPM_HOME"] {
        if let Some(path) = value(variable) {
            append_existing_runtime_path(
                entries,
                PathBuf::from(path),
                format!("manager-env:{variable}"),
            );
        }
    }
    for variable in [
        "CONDA_PREFIX",
        "VIRTUAL_ENV",
        "JAVA_HOME",
        "OPAM_SWITCH_PREFIX",
        "CARGO_HOME",
        "VOLTA_HOME",
        "GEM_HOME",
    ] {
        if let Some(prefix) = value(variable) {
            append_existing_runtime_path(
                entries,
                PathBuf::from(prefix).join("bin"),
                format!("manager-env:{variable}"),
            );
        }
    }
    for variable in ["PYENV_ROOT", "RBENV_ROOT"] {
        if let Some(prefix) = value(variable) {
            append_existing_runtime_path(
                entries,
                PathBuf::from(prefix).join("shims"),
                format!("manager-env:{variable}"),
            );
        }
    }
    if let Some(root) = value("DOTNET_ROOT") {
        append_existing_runtime_path(entries, PathBuf::from(root), "manager-env:DOTNET_ROOT");
    }
}

fn runtime_search_path(root: &Path) -> anyhow::Result<RuntimeSearchPath> {
    let mode = std::env::var_os(RUNTIME_PATH_MODE_ENV)
        .map(|value| value.to_string_lossy().parse())
        .transpose()?
        .unwrap_or(RuntimePathMode::DiscoverLocal);
    let inherited = std::env::var_os("PATH");
    let explicit_extra = std::env::var_os("OSTADIX_RUNTIME_PATH");
    let manager_environment = runtime_manager_environment();
    runtime_search_path_with_mode_and_manager_environment(
        root,
        &home_dir(),
        inherited.as_deref(),
        explicit_extra.as_deref(),
        mode,
        &manager_environment,
    )
}

fn runtime_manager_environment() -> Vec<(OsString, OsString)> {
    [
        "NVM_BIN",
        "PNPM_HOME",
        "CONDA_PREFIX",
        "VIRTUAL_ENV",
        "JAVA_HOME",
        "OPAM_SWITCH_PREFIX",
        "CARGO_HOME",
        "VOLTA_HOME",
        "GEM_HOME",
        "PYENV_ROOT",
        "RBENV_ROOT",
        "DOTNET_ROOT",
        "TERMUX__PREFIX",
        "PREFIX",
    ]
    .into_iter()
    .filter_map(|name| std::env::var_os(name).map(|value| (OsString::from(name), value)))
    .collect()
}

#[derive(Clone, Copy, Debug)]
struct CatalogRuntimeRequirement {
    key: &'static str,
    builtin: bool,
    precision: &'static str,
    alternatives: &'static [&'static [&'static str]],
}

#[derive(Clone, Copy, Debug)]
struct CatalogBackendRuntime {
    name: &'static str,
    requirement_key: &'static str,
    integer_exactness: &'static str,
    integer_exactness_bits: Option<u16>,
    integer_exactness_min: Option<&'static str>,
    integer_exactness_max: Option<&'static str>,
    rich_numbers: &'static str,
    state_support: &'static str,
    state_codec: Option<&'static str>,
    state_compatibility: Option<&'static str>,
    state_manifest_schema: Option<&'static str>,
    morphism_profile: Option<&'static str>,
}

macro_rules! backend_catalog_metadata {
    (
        current_schema: $current_schema:literal,
        legacy_schema_v5: $legacy_schema_v5:literal,
        legacy_schema_v4: $legacy_schema_v4:literal,
        legacy_schema_v3: $legacy_schema_v3:literal $(,)?
    ) => {
        const CATALOG_SCHEMA: &str = $current_schema;
        const CATALOG_LEGACY_SCHEMA_V5: &str = $legacy_schema_v5;
        const CATALOG_LEGACY_SCHEMA_V4: &str = $legacy_schema_v4;
        const CATALOG_LEGACY_SCHEMA_V3: &str = $legacy_schema_v3;
    };
}

macro_rules! catalog_integer_exactness {
    (Unknown) => {
        (
            "unknown",
            None::<u16>,
            None::<&'static str>,
            None::<&'static str>,
        )
    };
    (ExactMagnitudeBits($bits:literal)) => {
        (
            "exact-magnitude-bits",
            Some($bits),
            None::<&'static str>,
            None::<&'static str>,
        )
    };
    (TwosComplementBits($bits:literal)) => {
        (
            "twos-complement-bits",
            Some($bits),
            None::<&'static str>,
            None::<&'static str>,
        )
    };
    (ExactRange { min: $min:literal, max: $max:literal }) => {
        ("exact-range", None::<u16>, Some($min), Some($max))
    };
    (Arbitrary) => {
        (
            "arbitrary",
            None::<u16>,
            None::<&'static str>,
            None::<&'static str>,
        )
    };
}

macro_rules! catalog_rich_numbers {
    (Unknown) => {
        "unknown"
    };
    (Preserved) => {
        "preserved"
    };
    (Collapsed) => {
        "collapsed"
    };
}

macro_rules! catalog_state_support {
    (Stateless) => {
        (
            "stateless",
            None::<&'static str>,
            None::<&'static str>,
            None::<&'static str>,
        )
    };
    (SemanticSnapshot { codec: $codec:literal, compatibility: ExactImplementation }) => {
        (
            "semantic-snapshot",
            Some($codec),
            Some("exact-implementation"),
            None::<&'static str>,
        )
    };
    (
        SemanticSnapshot {
            codec: $codec:literal,
            compatibility: CompatibilityClass($class:literal)
        }
    ) => {
        (
            "semantic-snapshot",
            Some($codec),
            Some($class),
            None::<&'static str>,
        )
    };
    (ExternalPinned { manifest_schema: $manifest_schema:literal }) => {
        (
            "external-pinned",
            None::<&'static str>,
            None::<&'static str>,
            Some($manifest_schema),
        )
    };
}

// Dependency-isolated projection of the catalog-owned profile labels. The MCP
// intentionally does not link the runtime's nominal morphism type.
macro_rules! catalog_morphism_profile {
    (None) => {
        None::<&'static str>
    };
    (PythonPlainData) => {
        Some("python-plain-data")
    };
    (JavascriptBindingStdout) => {
        Some("javascript-binding-stdout")
    };
    (RustSourceConstantStdout) => {
        Some("rust-source-constant-stdout")
    };
}

macro_rules! runtime_requirement_precision_name {
    (Exact) => {
        "exact"
    };
    (ConservativeAllSources) => {
        "conservative-all-sources"
    };
}

macro_rules! runtime_requirement_catalog {
    (
        $(
            {
                key: $key:literal,
                builtin: $builtin:literal,
                precision: $precision:ident,
                alternatives: [$([$($command:literal),* $(,)?]),* $(,)?],
            }
        ),* $(,)?
    ) => {
        const CATALOG_RUNTIME_REQUIREMENTS: &[CatalogRuntimeRequirement] = &[
            $(
                CatalogRuntimeRequirement {
                    key: $key,
                    builtin: $builtin,
                    precision: runtime_requirement_precision_name!($precision),
                    alternatives: &[$(&[$($command),*]),*],
                },
            )*
        ];
    };
}

macro_rules! backend_catalog {
    (
        $(
            {
                name: $name:literal,
                aliases: [$($alias:literal),* $(,)?],
                pure: $pure:literal,
                renderer: $renderer:ident,
                execution: $execution:ident,
                authorities: [$($authority:ident),* $(,)?],
                adapter: $adapter:ident,
                runtime: $runtime:literal,
                integer_exactness: $integer_exactness:ident
                    $(($($integer_arguments:literal),* $(,)?))?
                    $({ min: $integer_min:literal, max: $integer_max:literal })?,
                rich_numbers: $rich_numbers:ident,
                state_support: $state_support:ident
                    $({
                        $($state_key:ident: $state_value:tt),* $(,)?
                    })?,
                morphism_profile: $morphism_profile:ident,
            }
        ),* $(,)?
    ) => {
        const CATALOG_BACKEND_RUNTIMES: &[CatalogBackendRuntime] = &[
            $(
                CatalogBackendRuntime {
                    name: $name,
                    requirement_key: $runtime,
                    integer_exactness: catalog_integer_exactness!(
                        $integer_exactness
                        $(($($integer_arguments),*))?
                        $({ min: $integer_min, max: $integer_max })?
                    ).0,
                    integer_exactness_bits: catalog_integer_exactness!(
                        $integer_exactness
                        $(($($integer_arguments),*))?
                        $({ min: $integer_min, max: $integer_max })?
                    ).1,
                    integer_exactness_min: catalog_integer_exactness!(
                        $integer_exactness
                        $(($($integer_arguments),*))?
                        $({ min: $integer_min, max: $integer_max })?
                    ).2,
                    integer_exactness_max: catalog_integer_exactness!(
                        $integer_exactness
                        $(($($integer_arguments),*))?
                        $({ min: $integer_min, max: $integer_max })?
                    ).3,
                    rich_numbers: catalog_rich_numbers!($rich_numbers),
                    state_support: catalog_state_support!(
                        $state_support
                        $({ $($state_key: $state_value),* })?
                    ).0,
                    state_codec: catalog_state_support!(
                        $state_support
                        $({ $($state_key: $state_value),* })?
                    ).1,
                    state_compatibility: catalog_state_support!(
                        $state_support
                        $({ $($state_key: $state_value),* })?
                    ).2,
                    state_manifest_schema: catalog_state_support!(
                        $state_support
                        $({ $($state_key: $state_value),* })?
                    ).3,
                    morphism_profile: catalog_morphism_profile!($morphism_profile),
                },
            )*
        ];
    };
}

// Compile-time projection of the engine-owned catalog. The MCP crate remains
// dependency-isolated while consuming the identical backend declarations.
include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/ostadix-api/src/backend_catalog.inc.rs"
));

fn catalog_backends_for(requirement_key: &str) -> Vec<&'static str> {
    CATALOG_BACKEND_RUNTIMES
        .iter()
        .filter(|backend| backend.requirement_key == requirement_key)
        .map(|backend| backend.name)
        .collect()
}

struct RuntimeDiscovery {
    search: RuntimeSearchPath,
    lines: Vec<String>,
    backend_count: usize,
    builtin_backends: usize,
    located_backends: usize,
    missing_backends: usize,
}

impl RuntimeDiscovery {
    fn summary(&self) -> String {
        format!(
            "runtime-summary backend-count={} builtin-backends={} located-backends={} missing-backends={}",
            self.backend_count,
            self.builtin_backends,
            self.located_backends,
            self.missing_backends
        )
    }

    fn to_text(&self) -> String {
        let mut out = format!(
            "runtime-catalog-schema={CATALOG_SCHEMA}\nruntime-catalog-legacy-schema-v5={CATALOG_LEGACY_SCHEMA_V5}\nruntime-catalog-legacy-schema-v4={CATALOG_LEGACY_SCHEMA_V4}\nruntime-catalog-legacy-schema-v3={CATALOG_LEGACY_SCHEMA_V3}\nruntime-catalog-projection=compiled-mcp-snapshot\nruntime-search-mode={}\nruntime-search-path={}\n{}\n",
            self.search.mode.name(),
            self.search.encoded.to_string_lossy(),
            self.summary()
        );
        for (index, entry) in self.search.entries.iter().enumerate() {
            writeln!(
                out,
                "runtime-search-entry index={index} source={} path={}",
                entry.source,
                entry.directory.display()
            )
            .expect("writing to a String cannot fail");
        }
        for line in &self.lines {
            writeln!(out, "{line}").expect("writing to a String cannot fail");
        }
        out.push_str(
            "runtime-note discovery is descriptive; missing optional runtimes do not block unrelated backends\n",
        );
        out.push_str(
            "runtime-note only declared and located are established here; invocability, compatibility, authorization, health, and per-operation admission require separate evidence\n",
        );
        out.push_str(
            "runtime-note morphism profiles are bounded shadow descriptions; they do not authorize execution or claim generic backend crossings\n",
        );
        out
    }
}

fn discover_runtimes(search: &RuntimeSearchPath, root: &Path) -> RuntimeDiscovery {
    let cwd = std::env::current_dir().unwrap_or_else(|_| root.to_path_buf());
    let builtin_backends = CATALOG_RUNTIME_REQUIREMENTS
        .iter()
        .filter(|requirement| requirement.builtin)
        .flat_map(|requirement| catalog_backends_for(requirement.key))
        .collect::<Vec<_>>();
    let builtin_precision = CATALOG_RUNTIME_REQUIREMENTS
        .iter()
        .find(|requirement| requirement.builtin)
        .map_or("unknown", |requirement| requirement.precision);
    let mut lines = vec![format!(
        "runtime backends={} status=builtin precision={builtin_precision} declared=catalog located=not-required invocable=not-probed compatible=not-probed authorized=operation-scoped-deferred healthy=not-probed admitted=operation-scoped-not-evaluated selected=ostadix-runtime",
        builtin_backends.join(",")
    )];
    let mut located_backends = 0;
    let mut missing_backends = 0;

    for requirement in CATALOG_RUNTIME_REQUIREMENTS
        .iter()
        .filter(|requirement| !requirement.builtin)
    {
        let backends = catalog_backends_for(requirement.key);
        let selected = requirement.alternatives.iter().find_map(|alternative| {
            let resolved = alternative
                .iter()
                .map(|command| {
                    which::which_in(command, Some(&search.encoded), &cwd)
                        .ok()
                        .map(|path| (*command, path))
                })
                .collect::<Option<Vec<_>>>()?;
            Some(resolved)
        });
        let backend_names = backends.join(",");
        match selected {
            Some(resolved) => {
                located_backends += backends.len();
                let commands = resolved
                    .iter()
                    .map(|(command, _)| *command)
                    .collect::<Vec<_>>()
                    .join("+");
                let paths = resolved
                    .iter()
                    .map(|(command, path)| format!("{command}={}", path.display()))
                    .collect::<Vec<_>>()
                    .join(",");
                let path_sources = resolved
                    .iter()
                    .map(|(command, path)| {
                        format!("{command}={}", search.source_for_executable(path))
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                lines.push(format!(
                    "runtime backends={backend_names} status=located precision={} declared=catalog located=satisfied invocable=not-probed compatible=not-probed authorized=operation-scoped-deferred healthy=not-probed admitted=operation-scoped-not-evaluated selected={commands} paths=[{paths}] path-sources=[{path_sources}]",
                    requirement.precision
                ));
            }
            None => {
                missing_backends += backends.len();
                let alternatives = requirement
                    .alternatives
                    .iter()
                    .map(|alternative| alternative.join("+"))
                    .collect::<Vec<_>>()
                    .join("|");
                lines.push(format!(
                    "runtime backends={backend_names} status=missing precision={} declared=catalog located=unsatisfied invocable=not-probed compatible=not-probed authorized=operation-scoped-deferred healthy=not-probed admitted=operation-scoped-not-evaluated alternatives=[{alternatives}]",
                    requirement.precision
                ));
            }
        }
    }

    for backend in CATALOG_BACKEND_RUNTIMES {
        let integer_exactness = match (
            backend.integer_exactness_bits,
            backend.integer_exactness_min,
            backend.integer_exactness_max,
        ) {
            (Some(bits), None, None) => format!("{}:{bits}", backend.integer_exactness),
            (None, Some(min), Some(max)) => {
                format!("{}:[{min},{max}]", backend.integer_exactness)
            }
            (None, None, None) => backend.integer_exactness.to_string(),
            _ => unreachable!("catalog exactness projection has inconsistent parameters"),
        };
        let state_detail = match (
            backend.state_codec,
            backend.state_compatibility,
            backend.state_manifest_schema,
        ) {
            (Some(codec), Some(compatibility), None) => {
                format!(" codec={codec} compatibility={compatibility}")
            }
            (None, None, Some(manifest_schema)) => {
                format!(" manifest-schema={manifest_schema}")
            }
            (None, None, None) => String::new(),
            _ => unreachable!("catalog state projection has inconsistent parameters"),
        };
        lines.push(format!(
            "runtime-capability backend={} integer-exactness={} rich-numbers={} state-support={}{} morphism-profile={} provenance=catalog",
            backend.name,
            integer_exactness,
            backend.rich_numbers,
            backend.state_support,
            state_detail,
            backend.morphism_profile.unwrap_or("none"),
        ));
    }

    RuntimeDiscovery {
        search: search.clone(),
        lines,
        backend_count: CATALOG_BACKEND_RUNTIMES.len(),
        builtin_backends: builtin_backends.len(),
        located_backends,
        missing_backends,
    }
}

fn text_ok(s: impl Into<String>) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(s.into())]))
}

fn text_with_provenance(
    mut text: String,
    provenance: serde_json::Value,
) -> Result<CallToolResult, McpError> {
    text.push_str(&runtime_provenance::summary(&provenance));
    let content = vec![ContentBlock::text(text)];
    let failed = provenance["executionCheck"]["requested"] == true
        && provenance["executionCheck"]["status"] != "passed";
    let mut response = if failed {
        CallToolResult::error(content)
    } else {
        CallToolResult::success(content)
    };
    response.structured_content = Some(provenance);
    Ok(response)
}

async fn environment_provenance(
    root: PathBuf,
    backends: PathBuf,
    evaluator: PathBuf,
    compiler: PathBuf,
    execution_check: bool,
    timeout_secs: u64,
    http_mode: bool,
) -> Result<serde_json::Value, McpError> {
    tokio::task::spawn_blocking(move || {
        let mut report = runtime_provenance::collect(
            Some(&root),
            Some(&backends),
            &[("O", evaluator.clone()), ("olangc", compiler)],
            Some(&home_dir()),
            runtime_provenance::BuildIdentity {
                source_root: option_env!("OSTADIX_BUILD_SOURCE_ROOT"),
                commit: option_env!("OSTADIX_BUILD_COMMIT"),
                dirty: option_env!("OSTADIX_BUILD_DIRTY"),
                target: option_env!("OSTADIX_BUILD_TARGET"),
                host: option_env!("OSTADIX_BUILD_HOST"),
                profile: option_env!("OSTADIX_BUILD_PROFILE"),
            },
        );
        report["transport"] = if http_mode {
            "streamable-http"
        } else {
            "stdio"
        }
        .into();
        if execution_check {
            report["executionCheck"] = runtime_provenance::python_probe(
                &evaluator,
                &backends,
                Duration::from_secs(timeout_secs),
            );
        }
        report
    })
    .await
    .map_err(|_| McpError::internal_error("runtime provenance task failed", None))
}

fn text_err(s: impl Into<String>) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::error(vec![ContentBlock::text(s.into())]))
}

fn structured_command_result(
    code: i32,
    stdout: &str,
    stderr: &str,
    execution_mode: &str,
    attachment: Option<(&str, serde_json::Value)>,
) -> Result<CallToolResult, McpError> {
    match serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        Ok(mut value) => {
            if let Some(object) = value.as_object_mut() {
                object.insert("execution_mode".into(), execution_mode.into());
                if !stderr.is_empty() {
                    object.insert("diagnostics".into(), stderr.into());
                }
                if let Some((name, attachment)) = attachment {
                    object.insert(name.into(), attachment);
                }
            }
            if code == 0 {
                Ok(CallToolResult::structured(value))
            } else {
                Ok(CallToolResult::structured_error(value))
            }
        }
        Err(error) => text_err(format!(
            "execution command returned invalid JSON ({error})\n{}",
            format_run(code, stdout, stderr)
        )),
    }
}

fn structured_runner_error(
    error: impl Into<String>,
    execution_mode: &str,
) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::structured_error(serde_json::json!({
        "schema": "ostadix.mcp-execution-failure/v1",
        "execution_mode": execution_mode,
        "disposition": "infrastructure_failed",
        "output": {
            "complete": false
        },
        "replayed": false,
        "failure": {
            "stage": "mcp_runner",
            "message": error.into()
        }
    })))
}

const TIMEOUT_STDERR_BYTES: usize = 4096;

fn command_timeout(timeout_secs: u64, stderr: &[u8]) -> String {
    let mut message = format!("timeout after {timeout_secs}s");
    if !stderr.is_empty() {
        let preview = &stderr[..stderr.len().min(TIMEOUT_STDERR_BYTES)];
        message.push_str("\nstderr: ");
        message.push_str(&String::from_utf8_lossy(preview));
        if stderr.len() > preview.len() {
            message.push_str("\n[stderr truncated]");
        }
    }
    message
}

async fn run_cmd(
    program: &Path,
    args: &[&str],
    cwd: Option<&Path>,
    env: &[(&str, String)],
    timeout_secs: u64,
) -> Result<(i32, String, String), String> {
    // Legacy tools retain their text contract, but share the same concurrent,
    // disk-backed execution and cancellation cleanup as the full CLI gateway.
    let jobs = execution::JobManager::new();
    let cwd = match cwd {
        Some(cwd) => cwd.to_path_buf(),
        None => std::env::current_dir().map_err(|error| error.to_string())?,
    };
    let started = jobs
        .start(execution::ExecutionRequest {
            program: program.to_path_buf(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            cwd,
            env: env
                .iter()
                .map(|(key, value)| ((*key).into(), value.clone()))
                .collect(),
            stdin: None,
            timeout_secs: (timeout_secs != 0).then_some(timeout_secs),
            pty: false,
        })
        .await?;
    let id = started["job_id"].as_str().ok_or("missing job_id")?;
    let _ = jobs.write(id, "", true).await;
    let status = jobs.wait(id).await?;
    if status["state"] == "timed_out" {
        let page = jobs.read(id, "stderr", 0, TIMEOUT_STDERR_BYTES + 1).await;
        let stderr = page.as_ref().ok().and_then(|p| p["text"].as_str());
        return Err(command_timeout(
            timeout_secs,
            stderr.unwrap_or_default().as_bytes(),
        ));
    }
    if let Some(error) = status["error"].as_str() {
        if status["exit_code"].is_null() || status["exit_code"] == 0 {
            return Err(error.into());
        }
    }
    let mut output = Vec::new();
    for stream in ["stdout", "stderr"] {
        let page = jobs.read(id, stream, 0, 262144).await?;
        let mut text = page["text"].as_str().unwrap_or_default().to_string();
        if page["next_offset"].as_u64() < page["total_bytes"].as_u64() {
            text.push_str(&format!(
                "\n[MCP preview truncated; full {stream} log: {}]\n",
                page["path"]
            ));
        }
        output.push(text);
    }
    Ok((
        status["exit_code"].as_i64().unwrap_or(-1) as i32,
        output.remove(0),
        output.remove(0),
    ))
}

// Structured front-door responses require complete, bounded JSON. Expert
// command and background APIs continue to spool full output through JobManager.
async fn run_structured_cmd(
    program: &Path,
    args: &[&str],
    cwd: Option<&Path>,
    env: &[(&str, String)],
    timeout_secs: u64,
) -> Result<(i32, String, String), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("O_QUIET", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Keep abnormal future cancellation from orphaning the group leader;
        // the explicit timeout path below kills and reaps the whole group.
        .kill_on_drop(true);
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", program.display()))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "child stdout was not piped".to_string())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "child stderr was not piped".to_string())?;
    let pid = child.id().ok_or("spawn returned no process ID")?;
    let session_guard = execution::SessionGuard::new(pid);
    let mut stdout_task = tokio::spawn(read_information_pipe_bounded(
        stdout_pipe,
        MAX_COMMAND_STDOUT_BYTES,
    ));
    // Keep partial diagnostics in this future. Waiting for EOF in an
    // independent task would discard them on timeout or a held-open pipe.
    let mut stderr_pipe = stderr_pipe.take(MAX_COMMAND_STDERR_BYTES as u64 + 1);
    let mut stderr_bytes = Vec::new();
    let mut stderr_eof = false;
    let timeout = async {
        if timeout_secs == 0 {
            std::future::pending::<()>().await;
        } else {
            tokio::time::sleep(Duration::from_secs(timeout_secs)).await;
        }
    };
    tokio::pin!(timeout);
    let mut status = None;
    let mut exited = false;
    let mut stdout_bytes = None;

    while !exited || stdout_bytes.is_none() || !stderr_eof {
        tokio::select! {
            waited = execution::observe_exit(&mut child, pid), if !exited => match waited {
                Ok((_, value)) => { status = value; exited = true; },
                Err(error) => {
                    terminate_command_child(&mut child, &session_guard).await?;
                    stdout_task.abort();
                    return Err(format!("wait: {error}"));
                }
            },
            output = &mut stdout_task, if stdout_bytes.is_none() => match output {
                Ok(Ok(bytes)) => stdout_bytes = Some(bytes),
                Ok(Err(())) => {
                    terminate_command_child(&mut child, &session_guard).await?;
                    return Err(format!("stdout exceeded {MAX_COMMAND_STDOUT_BYTES} bytes"));
                }
                Err(error) => {
                    terminate_command_child(&mut child, &session_guard).await?;
                    return Err(format!("read stdout task failed: {error}"));
                }
            },
            output = stderr_pipe.read_buf(&mut stderr_bytes), if !stderr_eof => match output {
                Ok(0) => stderr_eof = true,
                Ok(_) if stderr_bytes.len() <= MAX_COMMAND_STDERR_BYTES => (),
                result => {
                    terminate_command_child(&mut child, &session_guard).await?;
                    stdout_task.abort();
                    return Err(match result {
                        Err(error) => format!("read stderr failed: {error}"),
                        Ok(_) => format!("stderr exceeded {MAX_COMMAND_STDERR_BYTES} bytes"),
                    });
                }
            },
            _ = &mut timeout => {
                terminate_command_child(&mut child, &session_guard).await?;
                stdout_task.abort();
                // Collect final buffered bytes without trusting descendants
                // to close inherited descriptors after the deadline.
                if !stderr_eof && stderr_bytes.len() <= TIMEOUT_STDERR_BYTES {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(100),
                        stderr_pipe.take((TIMEOUT_STDERR_BYTES + 1 - stderr_bytes.len()) as u64)
                            .read_to_end(&mut stderr_bytes),
                    ).await;
                }
                return Err(command_timeout(timeout_secs, &stderr_bytes));
            }
        }
    }

    // Keep the Unix leader unreaped until its output drains. Disarm cleanup
    // before releasing the PID/session identity, as the native job manager does.
    session_guard.disarm();
    let status = match status {
        Some(status) => status,
        None => child
            .wait()
            .await
            .map_err(|error| format!("reap process: {error}"))?,
    };
    let stdout_bytes = stdout_bytes.expect("run loop requires stdout");
    let code = status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    Ok((code, stdout, stderr))
}

async fn terminate_command_child(
    child: &mut tokio::process::Child,
    session: &execution::SessionGuard,
) -> Result<(), String> {
    let cleanup = session.terminate();
    let _ = child.start_kill();
    session.disarm();
    let _ = child.wait().await;
    cleanup
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InformationInspectRunError {
    Spawn,
    Timeout,
    StdoutLimit,
    StderrLimit,
    Io,
    InvalidUtf8,
}

impl InformationInspectRunError {
    fn public_message(self) -> &'static str {
        match self {
            Self::Spawn => "could not start the fixed local o-info inspector",
            Self::Timeout => "local o-info read-only inspection timed out",
            Self::StdoutLimit => "local o-info exceeded the stdout inspection bound",
            Self::StderrLimit => "local o-info exceeded the stderr inspection bound",
            Self::Io => "local o-info inspection failed while collecting bounded output",
            Self::InvalidUtf8 => "local o-info returned non-UTF-8 inspection output",
        }
    }
}

async fn read_information_pipe_bounded<R: AsyncRead + Unpin>(
    reader: R,
    maximum: usize,
) -> Result<Vec<u8>, ()> {
    let limit = u64::try_from(maximum)
        .map_err(|_| ())?
        .checked_add(1)
        .ok_or(())?;
    let mut bytes = Vec::with_capacity(maximum.min(16 * 1024));
    reader
        .take(limit)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| ())?;
    if bytes.len() > maximum {
        Err(())
    } else {
        Ok(bytes)
    }
}

async fn terminate_information_child(
    child: &mut tokio::process::Child,
    #[cfg(unix)] process_group_id: Option<u32>,
) {
    #[cfg(unix)]
    if let Some(pid) = process_group_id {
        if let Ok(group_id) = i32::try_from(pid) {
            // SAFETY: this inspector child is placed in a fresh process group.
            unsafe {
                libc::kill(-group_id, libc::SIGKILL);
            }
        }
    }
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.kill().await;
    }
    let _ = child.wait().await;
}

async fn run_information_inspect_bounded(
    program: &Path,
    args: &[&str],
    cwd: &Path,
    timeout_secs: u64,
) -> Result<(i32, String, String), InformationInspectRunError> {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command
        .spawn()
        .map_err(|_| InformationInspectRunError::Spawn)?;
    let stdout = child.stdout.take().ok_or(InformationInspectRunError::Io)?;
    let stderr = child.stderr.take().ok_or(InformationInspectRunError::Io)?;
    #[cfg(unix)]
    let process_group_id = child.id();

    let mut stdout_task = tokio::spawn(read_information_pipe_bounded(
        stdout,
        MAX_INFORMATION_INSPECTION_STDOUT_BYTES,
    ));
    let mut stderr_task = tokio::spawn(read_information_pipe_bounded(
        stderr,
        MAX_INFORMATION_INSPECTION_STDERR_BYTES,
    ));
    let timeout = tokio::time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(timeout);
    let mut status = None;
    let mut stdout_bytes = None;
    let mut stderr_bytes = None;

    while status.is_none() || stdout_bytes.is_none() || stderr_bytes.is_none() {
        tokio::select! {
            waited = child.wait(), if status.is_none() => {
                match waited {
                    Ok(value) => status = Some(value),
                    Err(_) => {
                        terminate_information_child(&mut child, #[cfg(unix)] process_group_id).await;
                        stdout_task.abort();
                        stderr_task.abort();
                        return Err(InformationInspectRunError::Io);
                    }
                }
            }
            read = &mut stdout_task, if stdout_bytes.is_none() => {
                match read {
                    Ok(Ok(bytes)) => stdout_bytes = Some(bytes),
                    Ok(Err(())) => {
                        terminate_information_child(&mut child, #[cfg(unix)] process_group_id).await;
                        stderr_task.abort();
                        return Err(InformationInspectRunError::StdoutLimit);
                    }
                    Err(_) => {
                        terminate_information_child(&mut child, #[cfg(unix)] process_group_id).await;
                        stderr_task.abort();
                        return Err(InformationInspectRunError::Io);
                    }
                }
            }
            read = &mut stderr_task, if stderr_bytes.is_none() => {
                match read {
                    Ok(Ok(bytes)) => stderr_bytes = Some(bytes),
                    Ok(Err(())) => {
                        terminate_information_child(&mut child, #[cfg(unix)] process_group_id).await;
                        stdout_task.abort();
                        return Err(InformationInspectRunError::StderrLimit);
                    }
                    Err(_) => {
                        terminate_information_child(&mut child, #[cfg(unix)] process_group_id).await;
                        stdout_task.abort();
                        return Err(InformationInspectRunError::Io);
                    }
                }
            }
            _ = &mut timeout => {
                terminate_information_child(&mut child, #[cfg(unix)] process_group_id).await;
                stdout_task.abort();
                stderr_task.abort();
                return Err(InformationInspectRunError::Timeout);
            }
        }
    }

    let code = status
        .expect("inspection status completed")
        .code()
        .unwrap_or(-1);
    let stdout = String::from_utf8(stdout_bytes.expect("inspection stdout completed"))
        .map_err(|_| InformationInspectRunError::InvalidUtf8)?;
    let stderr = String::from_utf8(stderr_bytes.expect("inspection stderr completed"))
        .map_err(|_| InformationInspectRunError::InvalidUtf8)?;
    Ok((code, stdout, stderr))
}

fn resolve_directory(base: &Path, requested: Option<&str>, label: &str) -> Result<PathBuf, String> {
    let candidate = requested
        .map(PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                base.join(path)
            }
        })
        .unwrap_or_else(|| base.to_path_buf());
    if !candidate.is_dir() {
        return Err(format!(
            "{label} is not a directory: {}",
            candidate.display()
        ));
    }
    candidate
        .canonicalize()
        .map_err(|error| format!("resolve {label} {}: {error}", candidate.display()))
}

fn resolve_information_state(root: &Path, requested: &str) -> Result<PathBuf, String> {
    let requested = PathBuf::from(requested);
    let candidate = if requested.is_absolute() {
        requested
    } else {
        root.join(requested)
    };
    let metadata = std::fs::symlink_metadata(&candidate)
        .map_err(|_| "information state is not an existing directory".to_string())?;
    if metadata.file_type().is_symlink() {
        return Err("information state root must not be a symlink".to_string());
    }
    if !metadata.is_dir() {
        return Err("information state is not an existing directory".to_string());
    }
    candidate
        .canonicalize()
        .map_err(|_| "could not resolve information state directory".to_string())
}

fn resolve_file(base: &Path, requested: &str, label: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(requested);
    let candidate = if path.is_absolute() {
        path
    } else {
        base.join(path)
    };
    if !candidate.is_file() {
        return Err(format!("{label} is not a file: {}", candidate.display()));
    }
    candidate
        .canonicalize()
        .map_err(|error| format!("resolve {label} {}: {error}", candidate.display()))
}

fn resolve_new_directory_under(base: &Path, requested: &str) -> Result<PathBuf, String> {
    if requested.is_empty()
        || requested.len() > MAX_OLANGC_MATERIALIZE_PATH_BYTES
        || requested.chars().any(char::is_control)
    {
        return Err(
            "materialize_only must be a nonempty path of at most 4096 UTF-8 bytes without control characters"
                .to_string(),
        );
    }
    let requested_path = PathBuf::from(requested);
    if requested_path
        .components()
        .any(|component| component == std::path::Component::ParentDir)
    {
        return Err("materialize_only must not contain parent traversal".to_string());
    }
    let canonical_base = base
        .canonicalize()
        .map_err(|error| format!("resolve MCP server cwd {}: {error}", base.display()))?;
    let candidate = if requested_path.is_absolute() {
        requested_path
    } else {
        canonical_base.join(requested_path)
    };
    let name = candidate
        .file_name()
        .ok_or_else(|| "materialize_only must name a new child directory".to_string())?;
    let parent = candidate
        .parent()
        .ok_or_else(|| "materialize_only has no parent directory".to_string())?;
    let canonical_parent = parent.canonicalize().map_err(|error| {
        format!(
            "materialize_only parent must be an existing directory: {}: {error}",
            parent.display()
        )
    })?;
    if !canonical_parent.starts_with(&canonical_base) {
        return Err(format!(
            "materialize_only escaped the MCP server cwd: {}",
            canonical_base.display()
        ));
    }
    let resolved = canonical_parent.join(name);
    match std::fs::symlink_metadata(&resolved) {
        Ok(_) => Err(format!(
            "materialize_only destination already exists: {}",
            resolved.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(resolved),
        Err(error) => Err(format!(
            "inspect materialize_only destination {}: {error}",
            resolved.display()
        )),
    }
}

fn resolve_search_corpus(
    root: &Path,
    requested: Option<&str>,
) -> Result<(PathBuf, PathBuf, bool), String> {
    if let Some(requested) = requested {
        let work = resolve_directory(root, Some(requested), "work")?;
        let corpus = resolve_directory(&work, Some("search"), "search corpus")?;
        require_contained_search_corpus(&work, &corpus)?;
        return Ok((work, corpus, false));
    }
    if let Some(requested) = std::env::var_os("A18_WORK") {
        let work = resolve_directory(root, Some(&requested.to_string_lossy()), "A18_WORK")?;
        let corpus = resolve_directory(&work, Some("search"), "search corpus")?;
        require_contained_search_corpus(&work, &corpus)?;
        return Ok((work, corpus, false));
    }
    let conventional = home_dir().join("a18re");
    // A leftover ~/a18re directory without a search corpus must not hide the
    // bundled programs. Explicit work/A18_WORK selections still fail clearly.
    if conventional.join("search").is_dir() {
        let work = conventional
            .canonicalize()
            .map_err(|error| format!("resolve work {}: {error}", conventional.display()))?;
        let corpus = resolve_directory(&work, Some("search"), "search corpus")?;
        require_contained_search_corpus(&work, &corpus)?;
        return Ok((work, corpus, false));
    }
    let work = resolve_directory(root, None, "bundled work")?;
    let corpus = resolve_directory(&work, Some("examples"), "bundled corpus")?;
    require_contained_search_corpus(&work, &corpus)?;
    Ok((work, corpus, true))
}

fn require_contained_search_corpus(work: &Path, corpus: &Path) -> Result<(), String> {
    if corpus.starts_with(work) {
        Ok(())
    } else {
        Err(format!(
            "search corpus escapes selected work root {}: {}",
            work.display(),
            corpus.display()
        ))
    }
}

fn resolve_search_program(corpus: &Path, requested: &str) -> Result<PathBuf, String> {
    let corpus = corpus
        .canonicalize()
        .map_err(|error| format!("resolve search corpus {}: {error}", corpus.display()))?;
    let requested = requested.trim();
    let stem = requested.strip_suffix(".O").unwrap_or(requested);
    if stem.is_empty()
        || stem.len() > 128
        || !stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(
            "search program name must be a 1..128 byte ASCII letter/digit/_/- leaf token"
                .to_string(),
        );
    }
    let program = resolve_file(&corpus, &format!("{stem}.O"), "search program")?;
    if !program.starts_with(&corpus) {
        return Err(format!(
            "search program escapes selected corpus {}: {}",
            corpus.display(),
            program.display()
        ));
    }
    Ok(program)
}

fn resolve_run_target(
    root: &Path,
    requested_path: &str,
    requested_cwd: Option<&str>,
) -> Result<(PathBuf, PathBuf), String> {
    let input_path = Path::new(requested_path);
    let cwd = match requested_cwd {
        Some(requested) => resolve_directory(root, Some(requested), "cwd")?,
        None if input_path.is_absolute() => {
            let parent = input_path.parent().ok_or_else(|| {
                format!(
                    "absolute program has no parent directory: {}",
                    input_path.display()
                )
            })?;
            resolve_directory(parent, None, "program cwd")?
        }
        None => resolve_directory(root, None, "cwd")?,
    };
    let program = resolve_file(&cwd, requested_path, "program")?;
    Ok((program, cwd))
}

fn resolve_unified_run_target(
    root: &Path,
    requested_path: &str,
    requested_cwd: Option<&str>,
) -> Result<(PathBuf, PathBuf), String> {
    match resolve_run_target(root, requested_path, requested_cwd) {
        Ok(target) => Ok(target),
        Err(file_error) => {
            let input_path = Path::new(requested_path);
            let cwd = match requested_cwd {
                Some(requested) => resolve_directory(root, Some(requested), "cwd")?,
                None if input_path.is_absolute() => resolve_directory(
                    input_path.parent().ok_or_else(|| {
                        format!("absolute target has no parent: {}", input_path.display())
                    })?,
                    None,
                    "target cwd",
                )?,
                None => resolve_directory(root, None, "cwd")?,
            };
            resolve_directory(&cwd, Some(requested_path), "project target")
                .map(|target| (target, cwd))
                .map_err(|_| file_error)
        }
    }
}

fn format_run(code: i32, stdout: &str, stderr: &str) -> String {
    let mut s = format!("exit={code}\n");
    if !stdout.is_empty() {
        s.push_str("--- stdout ---\n");
        s.push_str(stdout);
        if !stdout.ends_with('\n') {
            s.push('\n');
        }
    }
    if !stderr.is_empty() {
        s.push_str("--- stderr ---\n");
        s.push_str(stderr);
        if !stderr.ends_with('\n') {
            s.push('\n');
        }
    }
    s
}

// Empty args for zero-parameter tools — emits `type: object` so strict MCP
// clients (OpenCode, TS SDK) accept tools/list instead of rejecting `{}`.
#[derive(Debug, Default, Deserialize)]
struct EmptyArgs {}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct DoctorArgs {
    /// Explicitly run only the fixed Python 1 + 1 smoke. Default false: inventory only.
    execution_check: Option<bool>,
    /// Fixed smoke deadline in seconds (1..10); default 5. No arbitrary source or command is accepted.
    timeout_secs: Option<u64>,
}

impl schemars::JsonSchema for EmptyArgs {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "EmptyArgs".into()
    }

    fn inline_schema() -> bool {
        true
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        // Schemars omits an empty object `properties` map. Some
        // strict MCP clients require the keyword even for zero-argument tools,
        // so construct the exact zero-argument object contract explicitly.
        schemars::json_schema!({
            "type": "object",
            "description": "No parameters",
            "properties": {}
        })
    }
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
struct CapabilityArgs {
    /// Optional case-insensitive capability, command, or family search.
    query: Option<String>,
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
struct GuideArgs {
    /// Exact command ID from o_capabilities, or a workflow topic such as all, start, operations, runtime, returns, compiler, musl, reports, jobs, projects, mesh, core, live, capacity, device, agents.
    topic: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct CliArgs {
    /// Exact command ID from o_capabilities, such as O, o, olangc, o-link, octl or ocorec.
    /// For an o subcommand use command "o" with args such as ["check","--help"].
    command: String,
    /// Literal argument array. All CLI options/subcommands are available; no shell expansion is performed.
    #[serde(default)]
    args: Vec<String>,
    /// Working directory; relative paths resolve against O_LANG_ROOT.
    cwd: Option<String>,
    /// Per-child environment overrides; never changes another job or the MCP process environment.
    #[serde(default)]
    env: BTreeMap<String, String>,
    /// Initial stdin text. Foreground pipe jobs receive EOF after this text; background jobs keep input open.
    stdin: Option<String>,
    /// Execution deadline in seconds. Omitted or zero means unlimited in foreground and background.
    timeout_secs: Option<u64>,
    /// Return a job_id immediately. Use status/read/write/cancel with the same HTTP owner or local session.
    #[serde(default)]
    background: bool,
    /// Allocate a Unix terminal for REPLs and terminal programs. Terminal output is merged in stdout.
    #[serde(default)]
    pty: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct EvalArgs {
    /// Complete inline O source, including nested hosted languages. Passed literally to O --eval.
    source: String,
    /// Interpreter options, such as --json, --executor graph, --workers, or backend grants.
    #[serde(default)]
    args: Vec<String>,
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    stdin: Option<String>,
    /// Execution deadline in seconds. Omitted or zero means unlimited.
    timeout_secs: Option<u64>,
    #[serde(default)]
    background: bool,
    #[serde(default)]
    pty: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct JobArgs {
    /// Job ID returned to this authenticated HTTP owner or local session. Jobs end on server shutdown.
    job_id: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct JobStatusArgs {
    /// Job ID returned to this authenticated HTTP owner or local session. Jobs end on server shutdown.
    job_id: String,
    /// Wait up to 10000 ms for the job to stop. Omit or use 0 for an immediate snapshot.
    /// Expiry returns the current status and leaves the job and its timeout unchanged.
    #[serde(default)]
    #[schemars(range(max = execution::MAX_STATUS_WAIT_MS))]
    wait_ms: u64,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = JobReadArgs::include_limit_alias)]
struct JobReadArgs {
    job_id: String,
    /// stdout (default) or stderr; PTY output is merged in stdout.
    stream: Option<String>,
    /// Byte cursor from next_offset, default zero. Use follow_up until both
    /// complete (job stopped) and eof (no more bytes on this stream) are true.
    /// Keep this cursor when polling status, which suggests reads from the start.
    offset: Option<u64>,
    /// Maximum bytes in this page, default 65536, clamped to 1..262144.
    /// The response field limit_bytes is accepted as an alias. Supply only one.
    #[serde(alias = "limit_bytes")]
    limit: Option<usize>,
    /// utf8_lossy (default) for text previews, or base64 for lossless binary/UTF-8 byte retrieval.
    encoding: Option<String>,
}

impl JobReadArgs {
    // Schemars omits serde aliases. Strict clients otherwise reject the same
    // limit_bytes field the server advertises and accepts.
    fn include_limit_alias(schema: &mut schemars::Schema) {
        if let Some(properties) = schema.get_mut("properties") {
            properties["limit_bytes"] = properties["limit"].clone();
            properties["limit_bytes"]["description"] =
                "Alias for limit. Omit this field when supplying limit.".into();
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct JobWriteArgs {
    job_id: String,
    /// Literal stdin text, including newlines or terminal control characters when needed.
    #[serde(default)]
    input: String,
    /// Close pipe stdin after writing; on a canonical PTY send terminal EOF.
    #[serde(default)]
    close: bool,
    /// Maximum seconds to wait for input acceptance, including any earlier write; default 30. Zero disables the deadline.
    timeout_secs: Option<u64>,
}

fn structured_result(value: serde_json::Value) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::structured(value))
}

fn structured_failure(error: impl Into<String>) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::structured_error(
        serde_json::json!({"error": error.into()}),
    ))
}

/// No implicit execution deadline; only a caller-selected positive budget applies.
fn execution_timeout(timeout_secs: Option<u64>) -> Option<u64> {
    timeout_secs.filter(|seconds| *seconds != 0)
}

fn validate_child_input(args: &[String], env: &BTreeMap<String, String>) -> Result<(), String> {
    if args.iter().any(|arg| arg.contains('\0')) {
        return Err("command arguments must not contain NUL bytes".into());
    }
    for (key, value) in env {
        if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
            return Err("environment names must be nonempty and contain neither '=' nor NUL; values must not contain NUL".into());
        }
    }
    Ok(())
}

struct ForegroundJobGuard {
    jobs: execution::JobManager,
    id: String,
    active: bool,
}

impl Drop for ForegroundJobGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = self.jobs.request_cancel(&self.id);
        }
    }
}

impl OstadixMcp {
    async fn execute_cli(&self, args: CliArgs) -> Result<CallToolResult, McpError> {
        self.execute_cli_retained(args, ()).await
    }

    async fn execute_cli_retained<T: Send + 'static>(
        &self,
        args: CliArgs,
        retained: T,
    ) -> Result<CallToolResult, McpError> {
        if let Err(error) = validate_child_input(&args.args, &args.env) {
            return structured_failure(error);
        }
        let root = self.runtime_search.root.clone();
        let backends = self.runtime_search.backends.clone();
        let cwd = match resolve_directory(&root, args.cwd.as_deref(), "working directory") {
            Ok(cwd) => cwd,
            Err(error) => return structured_failure(error),
        };
        let (program, mut argv) = match capabilities::resolve_command(&root, &args.command) {
            Ok(command) => command,
            Err(error) => {
                if let Some(help) = capabilities::start_command_help(&args.command) {
                    return Ok(CallToolResult::structured_error(serde_json::json!({
                        "error": error,
                        "dispatched": false,
                        "hint": "Use command \"o\" and put the subcommand first in args.",
                        "help_example": help["mcp"],
                        "follow_up": [{"tool":"o_guide","arguments":{"topic":"start"}}]
                    })));
                }
                return structured_failure(error);
            }
        };
        let cwd = if capabilities::help_in_checkout(&args.command, &args.args) {
            root.clone()
        } else {
            cwd
        };
        argv.extend(args.args);
        let mut env = BTreeMap::from([
            ("O_LANG_ROOT".into(), root.display().to_string()),
            ("O_BACKENDS_DIR".into(), backends.display().to_string()),
            ("A18_WORK".into(), cwd.display().to_string()),
        ]);
        // The dispatcher also works when binaries are installed through PATH
        // or built in target/debug. Preserve explicitly selected launchers.
        for (key, command) in [
            ("O_LANG_OCLI_BIN", "o-cli"),
            ("O_LANG_OLANGC_BIN", "olangc"),
            ("O_LANG_EVALUATOR_BIN", "O"),
            ("O_LANG_LIVE_BIN", "o-live-host"),
            ("O_LANG_OGIT_BIN", "ogit"),
            ("O_LANG_NODE_BIN", "o-node"),
            ("O_LANG_OCTL_BIN", "octl"),
            ("O_LANG_REGISTRY_BIN", "o-registry"),
            ("O_LANG_INFO_BIN", "o-info"),
            ("O_LANG_DEVICE_BIN", "ostadix-device"),
        ] {
            if std::env::var_os(key).is_none() {
                if let Ok((binary, prefix)) = capabilities::resolve_command(&root, command) {
                    if prefix.is_empty() {
                        env.insert(key.into(), binary.display().to_string());
                    }
                }
            }
        }
        env.extend(args.env);
        let timeout_secs = execution_timeout(args.timeout_secs);
        let started = match self
            .jobs
            .start_retained(
                execution::ExecutionRequest {
                    program,
                    args: argv,
                    cwd,
                    env,
                    stdin: args.stdin,
                    timeout_secs,
                    pty: args.pty,
                },
                retained,
            )
            .await
        {
            Ok(started) => started,
            Err(error) => return structured_failure(error),
        };
        if args.background {
            return structured_result(started);
        }
        let Some(id) = started["job_id"].as_str() else {
            return structured_failure("job manager returned no job_id");
        };
        let mut guard = ForegroundJobGuard {
            jobs: self.jobs.clone(),
            id: id.into(),
            active: true,
        };
        // Noninteractive foreground commands must observe EOF even when no
        // input was supplied. A PTY remains interactive until exit/deadline.
        if !args.pty {
            let _ = self.jobs.write(id, "", true).await;
        }
        let mut result = match self.jobs.wait(id).await {
            Ok(result) => result,
            Err(error) => return structured_failure(error),
        };
        guard.active = false;
        for stream in ["stdout", "stderr"] {
            match self.jobs.read(id, stream, 0, 65536).await {
                Ok(page) => result[stream] = page,
                Err(error) => return structured_failure(error),
            }
        }
        if result["state"] == "completed" && result["exit_code"] == 0 {
            structured_result(result)
        } else {
            Ok(CallToolResult::structured_error(result))
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RunOArgs {
    #[schemars(
        description = "Existing .O program or project path. Supply exactly one of path or source"
    )]
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    #[schemars(description = "Complete .O source document. Supply exactly one of source or path")]
    source: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional working directory (relative paths use O_LANG_ROOT)")]
    cwd: Option<String>,
    #[serde(default)]
    #[schemars(
        description = "MCP deadline seconds; omitted or zero means unlimited. Selected-node native IO/publication deadlines still apply"
    )]
    timeout_secs: Option<u64>,
    #[serde(default)]
    #[schemars(
        description = "Operation mode: execute (default) or check (non-executing unified static plan and graph validation)"
    )]
    mode: Option<String>,
    #[serde(default)]
    #[schemars(
        description = "Execution placement: local (default unified front door), node (complete document on one selected hosted node), or project_mesh (project route on authenticated peers; never ordinary OIR graph splitting)"
    )]
    placement: Option<String>,
    #[serde(default)]
    #[schemars(
        description = "Optional discovered node identity for placement=node; omitted uses the remembered or deterministic node selection"
    )]
    node_id: Option<String>,
    #[serde(default)]
    #[schemars(
        description = "Optional project route ID when a project or lifted bundle has no unambiguous default"
    )]
    route: Option<String>,
}

struct StagedSource(PathBuf);

impl Drop for StagedSource {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn stage_source(source: &str) -> Result<(StagedSource, PathBuf), String> {
    let (guard, directory) = private_staging_directory("source").await?;
    let program = directory.join("program.O");
    tokio::fs::write(&program, source)
        .await
        .map_err(|error| format!("stage complete .O source: {error}"))?;
    Ok((guard, program))
}

const PYTHON_SMOKE_SOURCE: &str = "O^(\npython^(\n__oval_result__ = 1 + 1\n)_python\n)_O\n";

fn python_smoke_succeeded(code: i32, stdout: &str) -> bool {
    code == 0 && matches!(stdout.trim(), "2" | "[number] 2")
}

async fn run_python_smoke(
    root: &Path,
    backends: &Path,
    o_bin: &Path,
) -> Result<(i32, String, String), String> {
    // This fixed Python-only source is independent of user-edited examples.
    // Hold the guard across execution so every completion path removes it.
    let (_staged, program) = stage_source(PYTHON_SMOKE_SOURCE).await?;
    run_cmd(
        o_bin,
        &[
            program.to_str().ok_or("smoke source path is not UTF-8")?,
            backends.to_str().ok_or("backends path is not UTF-8")?,
        ],
        Some(root),
        &[
            ("O_LANG_ROOT", root.display().to_string()),
            ("O_BACKENDS_DIR", backends.display().to_string()),
        ],
        60,
    )
    .await
}

async fn private_staging_directory(kind: &str) -> Result<(StagedSource, PathBuf), String> {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock cannot stage {kind}: {error}"))?
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "ostadix-mcp-{kind}-{}-{unique}",
        std::process::id()
    ));
    tokio::fs::create_dir(&directory)
        .await
        .map_err(|error| format!("create private {kind} staging directory: {error}"))?;
    let guard = StagedSource(directory.clone());
    #[cfg(unix)]
    tokio::fs::set_permissions(
        &directory,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .await
    .map_err(|error| format!("secure private {kind} staging directory: {error}"))?;
    Ok((guard, directory))
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct AnalyzeIntentArgs {
    #[schemars(
        description = "Path to a .O program (absolute paths default cwd to their parent; relative paths use cwd/O_LANG_ROOT)"
    )]
    path: String,
    #[serde(default)]
    #[schemars(description = "Optional working directory (relative paths use O_LANG_ROOT)")]
    cwd: Option<String>,
    #[serde(default)]
    #[schemars(description = "One-use handle lifetime in seconds (default 120; maximum 900)")]
    ttl_secs: Option<u64>,
    #[serde(default)]
    #[schemars(description = "Deadline seconds; omitted or zero means unlimited")]
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ExecuteIntentArgs {
    #[schemars(description = "Opaque one-use handle returned by o_analyze_intent")]
    handle: String,
    #[schemars(description = "Path resolving to the same canonical .O program analyzed earlier")]
    path: String,
    #[serde(default)]
    #[schemars(
        description = "Working directory resolving to the same canonical cwd analyzed earlier"
    )]
    cwd: Option<String>,
    #[serde(default)]
    #[schemars(description = "Deadline seconds; omitted or zero means unlimited")]
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct OlangcArgs {
    /// Default true for binary/wasm builds. Set false to wait for the legacy text response.
    background: Option<bool>,
    #[schemars(description = "Path to a .O program (relative paths use O_LANG_ROOT)")]
    path: String,
    #[serde(default)]
    #[schemars(
        description = "olangc target: ir | dot | script | wasm | binary. Omitted target defaults to binary and builds an executable; script executes the program. Use ir or dot for non-executing analysis."
    )]
    target: Option<String>,
    #[serde(default)]
    #[schemars(description = "Optional -o output path (relative paths use O_LANG_ROOT)")]
    output: Option<String>,
    #[serde(default)]
    #[schemars(
        description = "Materialize the exact binary/WASM Cargo project into a new directory beneath the MCP server cwd without invoking Cargo"
    )]
    materialize_only: Option<String>,
    #[serde(default)]
    #[schemars(description = "Deadline seconds; omitted or zero means unlimited")]
    timeout_secs: Option<u64>,
}

impl OlangcArgs {
    fn background(&self) -> bool {
        self.background.unwrap_or(
            self.materialize_only.is_none()
                && matches!(
                    self.target.as_deref().unwrap_or("binary"),
                    "binary" | "wasm"
                ),
        )
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SearchRunArgs {
    #[schemars(
        description = "Leaf O program name, with optional .O suffix; bundled names resolve under examples/, external work names under search/"
    )]
    name: String,
    #[serde(default)]
    #[schemars(
        description = "Optional a18re/work root; default A18_WORK, existing ~/a18re, or the bundled O_LANG_ROOT"
    )]
    work: Option<String>,
    #[serde(default)]
    #[schemars(description = "Deadline seconds; omitted or zero means unlimited")]
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct InformationInspectArgs {
    #[schemars(
        description = "Existing local Information V1 state directory (absolute or relative to O_LANG_ROOT; maximum 4096 UTF-8 bytes)"
    )]
    state: String,
    #[serde(default)]
    #[schemars(
        description = "Fixed local head name (default main; maximum 128 ASCII token bytes)"
    )]
    head: Option<String>,
    #[serde(default)]
    #[schemars(description = "Read-only inspection timeout seconds (default 10; maximum 30)")]
    timeout_secs: Option<u64>,
}

fn validate_information_head_name(name: &str) -> Result<(), String> {
    if name.len() > MAX_INFORMATION_HEAD_NAME_BYTES
        || name.is_empty()
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err("invalid bounded information head name".to_string());
    }
    Ok(())
}

fn lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn sanitize_information_head_output(stdout: &str, expected_head: &str) -> Result<String, String> {
    let mut lines = stdout.lines();
    let summary = lines
        .next()
        .ok_or_else(|| "o-info head returned no summary".to_string())?;
    let prefix = "head state=";
    let summary = summary
        .strip_prefix(prefix)
        .ok_or_else(|| "o-info head returned an unexpected summary prefix".to_string())?;
    let marker = format!(" name={expected_head} revision=");
    let marker_at = summary
        .rfind(&marker)
        .ok_or_else(|| "o-info head returned an unexpected head name".to_string())?;
    let state = &summary[..marker_at];
    if state.is_empty() || state.chars().any(char::is_control) {
        return Err("o-info head returned an invalid state token".to_string());
    }
    let remainder = &summary[marker_at + marker.len()..];

    let mut sanitized = format!("head={expected_head}\n");
    let expected_fact_count;
    if remainder == "none" {
        sanitized.push_str("revision=none\nfacts=0\n");
        expected_fact_count = 0_usize;
    } else {
        let (revision, rest) = remainder
            .split_once(" snapshot=")
            .ok_or_else(|| "o-info head omitted snapshot identity".to_string())?;
        let (snapshot, facts) = rest
            .split_once(" facts=")
            .ok_or_else(|| "o-info head omitted fact count".to_string())?;
        if !lowercase_sha256(revision) || !lowercase_sha256(snapshot) {
            return Err("o-info head returned a malformed object identity".to_string());
        }
        expected_fact_count = facts
            .parse::<usize>()
            .map_err(|_| "o-info head returned a malformed fact count".to_string())?;
        sanitized.push_str(&format!(
            "revision={revision}\nsnapshot={snapshot}\nfacts={expected_fact_count}\n"
        ));
    }

    let mut facts = BTreeSet::new();
    let mut authority_seen = false;
    for line in lines {
        if line == format!("authority={INFORMATION_NON_AUTHORITY_NOTICE}") {
            if authority_seen {
                return Err("o-info head repeated its authority notice".to_string());
            }
            authority_seen = true;
            continue;
        }
        if authority_seen {
            return Err("o-info head emitted content after its authority notice".to_string());
        }
        let fact = line
            .strip_prefix("fact=")
            .ok_or_else(|| "o-info head returned an unexpected output key".to_string())?;
        if !lowercase_sha256(fact) || !facts.insert(fact.to_string()) {
            return Err("o-info head returned a malformed or duplicate fact identity".to_string());
        }
    }
    if !authority_seen || facts.len() != expected_fact_count {
        return Err("o-info head fact count or authority notice mismatch".to_string());
    }
    for fact in facts {
        sanitized.push_str(&format!("fact={fact}\n"));
    }
    sanitized.push_str(&format!(
        "authority={INFORMATION_NON_AUTHORITY_NOTICE}\nsource=local-o-info-read-only\n"
    ));
    if sanitized.len() > MAX_INFORMATION_INSPECTION_STDOUT_BYTES {
        return Err("sanitized information inspection exceeds its output bound".to_string());
    }
    Ok(sanitized)
}

#[tool_router]
impl OstadixMcp {
    #[tool(
        description = "Discover every Ostadix command family, resolved executables, help invocations, and task guides. Search with one or more words, such as hello, compile wasm or runtime compiler. Use o_guide with topic start for a first program.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn o_capabilities(
        &self,
        Parameters(args): Parameters<CapabilityArgs>,
    ) -> Result<CallToolResult, McpError> {
        structured_result(capabilities::catalog(
            &self.runtime_search.root,
            args.query.as_deref(),
        ))
    }

    #[tool(
        description = "Read shared workflows or pass an exact command ID from o_capabilities for its reference and supported help. This does not run the command. Use topic start for the first program and exact o_execute examples. Other topics include operations, runtime, returns, compiler, musl, reports, jobs, projects, mesh, core, live, capacity, device, or agents. Defaults to topic all; the human CLI exposes the same content with o guide.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn o_guide(
        &self,
        Parameters(args): Parameters<GuideArgs>,
    ) -> Result<CallToolResult, McpError> {
        let topic = args.topic.as_deref().unwrap_or("all");
        match capabilities::guide_response(topic) {
            Some(reply) => structured_result(reply),
            None => {
                let error = format!(
                    "unknown guide topic. Choose {} or an exact command ID from o_capabilities",
                    capabilities::GUIDE_TOPICS.join(", ")
                );
                let suggestions = capabilities::guide_suggestions(topic);
                if suggestions.is_empty() {
                    return structured_failure(error);
                }
                let follow_up: Vec<_> = suggestions
                    .iter()
                    .map(|name| serde_json::json!({"tool":"o_guide", "arguments":{"topic":name}}))
                    .collect();
                Ok(CallToolResult::structured_error(serde_json::json!({
                    "error": error, "suggestions": suggestions, "follow_up": follow_up
                })))
            }
        }
    }

    #[tool(
        description = "Elaborate and type-check exactly one complete Lean 4 module source or existing path with the configured real Lean toolchain. Returns source/toolchain identity and bounded diagnostics. A successful check is not a proof verification; use o_lean_verify with named declarations and an axiom policy for formal reasoning claims.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn o_lean_check(
        &self,
        Parameters(args): Parameters<lean::CheckArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => text_err("request cancelled"),
            result = progress::track(&context, args.timeout_secs, true, lean::check(args, &self.runtime_search)) => result,
        }
    }

    #[tool(
        description = "Verify named Lean 4 declarations through real elaboration, zero-trust kernel checking, and exact structured #print axioms reports. Fails closed on compiler errors, missing reports, sorryAx, or axioms outside the caller's allowlist; defaults to propext, Classical.choice, and Quot.sound, with [] requiring axiom-free proofs. Success proves only the submitted formal declarations under the reported axioms, never a natural-language claim or unconstrained inference.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn o_lean_verify(
        &self,
        Parameters(args): Parameters<lean::VerifyArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => text_err("request cancelled"),
            result = progress::track(&context, args.timeout_secs, true, lean::verify(args, &self.runtime_search)) => result,
        }
    }

    #[tool(
        description = "Judge one non-code claim. statement_verified is true only when mode formal succeeds and statement is exactly the proposition Lean reports for the named declarations, joined by newlines when there are several. A paraphrase stays unverified. mode citation accepts only an exact excerpt and does not verify the statement. Omitting mode leaves the claim unproved. Do not upgrade the returned status in prose.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn o_claim(
        &self,
        Parameters(args): Parameters<claim::ClaimArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => text_err("request cancelled"),
            result = progress::track(&context, args.timeout_secs, true, claim::judge(args, &self.runtime_search)) => result,
        }
    }

    #[tool(
        description = "Primary Ostadix computation interface. Supply exactly one complete O source or existing program/project path. Execute by default. Use action check to parse O and inspect backend_syntax_checks, plan for static inspection, or compile for an artifact. Preserves native runtime admission, project placement, structured results and job evidence; route selects project work and node sends a complete ordinary document to one authenticated peer. mode admitted binds local ordinary O source and intent before fresh admission. Expert CLI tools remain available.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn o_execute(
        &self,
        Parameters(args): Parameters<unified::ExecuteArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        progress::track(
            &context,
            args.timeout_secs,
            !args.background(),
            self.execute_computation(args, &context),
        )
        .await
    }

    #[tool(
        description = "Manage a declared operation through the same native planner, executor and retained records as the human o CLI. Describe by default; list realizations, plan or explain compatibility and selection, explicitly run, observe an exact retained run, or replan with caller-supplied target exclusions. Replanning does not dispatch. Returns the unchanged native JSON report plus job evidence. Use o_guide topic operations for the full workflow and o_cli for expert record inspection/verification.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn o_operation(
        &self,
        Parameters(args): Parameters<operation::OperationArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        progress::track(
            &context,
            args.timeout_secs,
            !args.background,
            self.execute_operation(args, &context),
        )
        .await
    }

    #[tool(
        description = "Run any cataloged Ostadix CLI with full literal argv, cwd, per-child env, stdin, optional PTY, and background jobs. Includes compiler/linker, projects, node/session/registry, O-core, live, capacity, and device operations. The selected CLI retains its own admission rules; this is direct execution and may mutate local or remote state.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn o_cli(
        &self,
        Parameters(args): Parameters<CliArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => text_err("request cancelled"),
            result = progress::track(&context, args.timeout_secs, !args.background, self.execute_legacy_o_cli(args)) => result,
        }
    }

    async fn execute_legacy_o_cli(&self, args: CliArgs) -> Result<CallToolResult, McpError> {
        self.execute_cli(args).await
    }

    #[tool(
        description = "Execute inline polyglot O source via O --eval without a temporary source file. Supports interpreter options, cwd, per-call env, stdin, PTY, and background jobs; hosted code has the same capabilities as normal O execution.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn o_eval(
        &self,
        Parameters(args): Parameters<EvalArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => text_err("request cancelled"),
            result = progress::track(&context, args.timeout_secs, !args.background, self.execute_legacy_o_eval(args)) => result,
        }
    }

    async fn execute_legacy_o_eval(&self, args: EvalArgs) -> Result<CallToolResult, McpError> {
        let mut argv = args.args;
        argv.extend(["--eval".to_string(), args.source]);
        self.execute_cli(CliArgs {
            command: "O".into(),
            args: argv,
            cwd: args.cwd,
            env: args.env,
            stdin: args.stdin,
            timeout_secs: args.timeout_secs,
            background: args.background,
            pty: args.pty,
        })
        .await
    }

    #[tool(
        description = "List managed jobs for this authenticated HTTP owner or local session, including elapsed time, remaining explicit timeout, completion and exit status. Does not wait for running work.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn o_job_list(
        &self,
        Parameters(_args): Parameters<EmptyArgs>,
    ) -> Result<CallToolResult, McpError> {
        match self.jobs.list().await {
            Ok(value) => structured_result(value),
            Err(error) => structured_failure(error),
        }
    }

    #[tool(
        description = "Inspect a managed job's state, elapsed_ms, remaining_ms (null without an explicit timeout), exit code, log paths, and cleanup evidence. Optional wait_ms (0..10000) waits for a terminal state or returns the current status. Terminal timers are frozen. Check state and exit_code for success.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn o_job_status(
        &self,
        Parameters(args): Parameters<JobStatusArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => text_err("request cancelled"),
            result = self.jobs.status_with_wait(&args.job_id, args.wait_ms) => match result {
                Ok(value) => structured_result(value),
                Err(error) => structured_failure(error),
            },
        }
    }

    #[tool(
        description = "Read a bounded stdout or stderr page using byte cursors. Complete output remains in disk logs; reading does not block or stop execution.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn o_job_read(
        &self,
        Parameters(args): Parameters<JobReadArgs>,
    ) -> Result<CallToolResult, McpError> {
        match self
            .jobs
            .read_encoded(
                &args.job_id,
                args.stream.as_deref().unwrap_or("stdout"),
                args.offset.unwrap_or(0),
                args.limit.unwrap_or(65536),
                args.encoding.as_deref().unwrap_or("utf8_lossy"),
            )
            .await
        {
            Ok(value) => structured_result(value),
            Err(error) => structured_failure(error),
        }
    }

    #[tool(
        description = "Send literal input or EOF to a running managed job, including REPLs and PTY terminal programs. Input can cause the selected program to perform actions.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn o_job_write(
        &self,
        Parameters(args): Parameters<JobWriteArgs>,
    ) -> Result<CallToolResult, McpError> {
        match self
            .jobs
            .write_with_timeout(
                &args.job_id,
                &args.input,
                args.close,
                args.timeout_secs
                    .or(Some(30))
                    .filter(|seconds| *seconds != 0),
            )
            .await
        {
            Ok(value) => structured_result(value),
            Err(error) => structured_failure(error),
        }
    }

    #[tool(
        description = "Cancel one managed job and wait for its owned process cleanup. Other jobs continue independently.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn o_job_cancel(
        &self,
        Parameters(args): Parameters<JobArgs>,
    ) -> Result<CallToolResult, McpError> {
        match self.jobs.cancel(&args.job_id).await {
            Ok(value) => structured_result(value),
            Err(error) => structured_failure(error),
        }
    }

    #[tool(
        description = "Report exact running MCP binary hash/architecture, compiled source identity, independently observed source root/commit/dirty state, selected tools/backends, client configuration file hashes and all-runtime inventory. Read-only; no execution health claim. Returns legacy text plus structured runtime provenance.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn o_env(
        &self,
        Parameters(_args): Parameters<EmptyArgs>,
    ) -> Result<CallToolResult, McpError> {
        let root = self.runtime_search.root.clone();
        let backends = self.runtime_search.backends.clone();
        let o_bin = resolve_o_bin(&root);
        let olangc = resolve_olangc(&root);
        let shim = backends.join("python_shim.py");
        let runtimes = discover_runtimes(&self.runtime_search, &root);
        let msg = format!(
            "O_LANG_ROOT={}\nO_BACKENDS_DIR={}\nO_bin={}\nolangc={}\npython_shim={} ({})\n{}\nnote=always pass absolute backends dir to O; never bare \"backends\" from unrelated cwd; never put $VAR inside .O sources\n",
            root.display(),
            backends.display(),
            o_bin.display(),
            olangc.display(),
            shim.display(),
            if shim.is_file() { "ok" } else { "MISSING" },
            runtimes.summary()
        );
        let provenance =
            environment_provenance(root, backends, o_bin, olangc, false, 5, self.http_mode).await?;
        text_with_provenance(msg, provenance)
    }

    #[tool(
        description = "Discover executable requirements for every canonical Ostadix backend without blocking on missing optional runtimes"
    )]
    async fn o_runtimes(
        &self,
        Parameters(_args): Parameters<EmptyArgs>,
    ) -> Result<CallToolResult, McpError> {
        let root = self.runtime_search.root.clone();
        text_ok(discover_runtimes(&self.runtime_search, &root).to_text())
    }

    #[tool(
        description = "Inspect exactly one existing local Information V1 head through the fixed read-only o-info path; no cloud, network, mutation, dispatch, or arbitrary subcommands"
    )]
    async fn o_information_inspect(
        &self,
        Parameters(args): Parameters<InformationInspectArgs>,
    ) -> Result<CallToolResult, McpError> {
        if args.state.len() > MAX_INFORMATION_STATE_PATH_BYTES
            || args.state.is_empty()
            || args.state.chars().any(char::is_control)
        {
            return text_err("invalid bounded information state path");
        }
        let head = args.head.as_deref().unwrap_or("main");
        if let Err(error) = validate_information_head_name(head) {
            return text_err(error);
        }
        let timeout = args
            .timeout_secs
            .unwrap_or(DEFAULT_INFORMATION_INSPECTION_TIMEOUT_SECS);
        if timeout == 0 || timeout > MAX_INFORMATION_INSPECTION_TIMEOUT_SECS {
            return text_err(format!(
                "information inspection timeout must be between 1 and {MAX_INFORMATION_INSPECTION_TIMEOUT_SECS} seconds"
            ));
        }

        let root = self.runtime_search.root.clone();
        let state = match resolve_information_state(&root, &args.state) {
            Ok(state) => state,
            Err(error) => return text_err(error),
        };
        let o_info = match resolve_o_info(&root) {
            Ok(path) => path,
            Err(error) => return text_err(error),
        };
        let state_text = match state.to_str() {
            Some(path) => path.to_string(),
            None => return text_err("resolved information state path is not UTF-8"),
        };
        match run_information_inspect_bounded(
            &o_info,
            &["head", "--state", &state_text, "--head", head],
            &root,
            timeout,
        )
        .await
        {
            Ok((code, stdout, stderr)) => {
                if stdout.len() > MAX_INFORMATION_INSPECTION_STDOUT_BYTES
                    || stderr.len() > MAX_INFORMATION_INSPECTION_STDERR_BYTES
                {
                    return text_err("local o-info exceeded the MCP inspection output bound");
                }
                if code != 0 {
                    return text_err("local o-info read-only inspection rejected the state/head");
                }
                if !stderr.is_empty() {
                    return text_err("local o-info emitted unexpected stderr during inspection");
                }
                match sanitize_information_head_output(&stdout, head) {
                    Ok(output) => text_ok(output),
                    Err(error) => text_err(error),
                }
            }
            Err(error) => text_err(error.public_message()),
        }
    }

    #[tool(
        description = "Smoke-test O toolchain with a fixed Python-only computation (expect 2) and correct backends path"
    )]
    async fn o_smoke(
        &self,
        Parameters(_args): Parameters<EmptyArgs>,
    ) -> Result<CallToolResult, McpError> {
        let root = self.runtime_search.root.clone();
        let backends = self.runtime_search.backends.clone();
        let o_bin = resolve_o_bin(&root);
        if !backends.join("python_shim.py").is_file() {
            return text_err(format!(
                "backends invalid: {} (no python_shim.py)",
                backends.display()
            ));
        }
        match run_python_smoke(&root, &backends, &o_bin).await {
            Ok((code, stdout, stderr)) => {
                let body = format_run(code, &stdout, &stderr);
                if python_smoke_succeeded(code, &stdout) {
                    text_ok(format!("SMOKE_OK\n{body}"))
                } else {
                    text_err(format!("SMOKE_FAIL\n{body}"))
                }
            }
            Err(e) => text_err(e),
        }
    }

    #[tool(
        description = "Execute one complete .O source document or existing path through Ostadix's unified, project-aware front door and return its structured result"
    )]
    async fn o_run(
        &self,
        Parameters(args): Parameters<RunOArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => text_err("request cancelled"),
            result = progress::track(&context, args.timeout_secs, true, self.execute_legacy_o_run(args)) => result,
        }
    }

    async fn execute_legacy_o_run(&self, args: RunOArgs) -> Result<CallToolResult, McpError> {
        let root = self.runtime_search.root.clone();
        let backends = self.runtime_search.backends.clone();
        let o_cli = resolve_o_cli(&root);
        let (path, cwd, _staged) = match (&args.path, &args.source) {
            (Some(_), Some(_)) | (None, None) => {
                return text_err("o_run requires exactly one of `source` or `path`");
            }
            (Some(requested), None) => {
                let (path, cwd) =
                    match resolve_unified_run_target(&root, requested, args.cwd.as_deref()) {
                        Ok(target) => target,
                        Err(error) => return text_err(error),
                    };
                (path, cwd, None)
            }
            (None, Some(source)) => {
                let cwd = match resolve_directory(&root, args.cwd.as_deref(), "cwd") {
                    Ok(cwd) => cwd,
                    Err(error) => return text_err(error),
                };
                let (staged, path) = match stage_source(source).await {
                    Ok(staged) => staged,
                    Err(error) => return text_err(error),
                };
                (path, cwd, Some(staged))
            }
        };
        let timeout = args.timeout_secs.unwrap_or_default();
        let mode = args.mode.as_deref().unwrap_or("execute");
        if mode != "execute" && mode != "check" {
            return text_err(format!(
                "unsupported mode `{mode}`; expected `execute` or `check`"
            ));
        }
        let placement = args.placement.as_deref().unwrap_or("local");
        if mode == "check" {
            if placement != "local" {
                return text_err(
                    "mode=check is non-executing and requires placement=local; it never contacts a node or mesh",
                );
            }
            if args.node_id.is_some() {
                return text_err("node_id is unavailable for mode=check");
            }
            if !backends.is_dir() {
                return text_err(format!("backends missing: {}", backends.display()));
            }
            let path_text = path.to_string_lossy().into_owned();
            let route_arg = args.route.as_ref().map(|route| format!("--route={route}"));
            let mut command_args = vec!["plan", path_text.as_str(), "--json"];
            if let Some(route_arg) = route_arg.as_deref() {
                command_args.push(route_arg);
            }
            return match run_structured_cmd(
                &o_cli,
                &command_args,
                Some(&cwd),
                &[
                    ("O_LANG_ROOT", root.display().to_string()),
                    ("O_BACKENDS_DIR", backends.display().to_string()),
                    ("A18_WORK", cwd.display().to_string()),
                ],
                timeout,
            )
            .await
            {
                Ok((code, stdout, stderr)) => structured_command_result(
                    code,
                    &stdout,
                    &stderr,
                    "nonexecuting_unified_static_plan",
                    None,
                ),
                Err(error) => structured_runner_error(error, "nonexecuting_unified_static_plan"),
            };
        }
        if placement == "node" {
            if args.route.is_some() {
                return text_err("route is available only for local project-aware execution");
            }
            if timeout > 86_400 {
                return text_err("explicit node placement timeout must not exceed 86400 seconds");
            }
            let octl = resolve_octl(&root);
            let deadline = timeout.to_string();
            let path_text = path.to_string_lossy().into_owned();
            let mut command_args = vec!["node", "run", path_text.as_str()];
            if let Some(node_id) = args.node_id.as_deref() {
                command_args.extend(["--node", node_id]);
            }
            // Omitted/zero disables the MCP deadline. Without an explicit
            // deadline, octl retains its separate native network contract.
            if timeout != 0 {
                command_args.extend(["--deadline-seconds", deadline.as_str()]);
            }
            return match run_structured_cmd(
                &octl,
                &command_args,
                Some(&cwd),
                &[("O_LANG_ROOT", root.display().to_string())],
                timeout,
            )
            .await
            {
                Ok((code, stdout, stderr)) => structured_command_result(
                    code,
                    &stdout,
                    &stderr,
                    "selected_node_complete_document",
                    None,
                ),
                Err(error) => structured_runner_error(error, "selected_node_complete_document"),
            };
        }
        if placement != "local" && placement != "project_mesh" {
            return text_err(format!(
                "unsupported placement `{placement}`; expected `local`, `node`, or `project_mesh`"
            ));
        }
        if args.node_id.is_some() {
            return text_err("node_id requires placement=node");
        }
        if !backends.is_dir() {
            return text_err(format!("backends missing: {}", backends.display()));
        }
        let path_text = path.to_string_lossy().into_owned();
        let mut command_args = vec![
            "run".to_string(),
            path_text,
            "--json".to_string(),
            "--include-result".to_string(),
            "--no-record".to_string(),
        ];
        if let Some(route) = args.route.as_deref() {
            command_args.push(format!("--route={route}"));
        }
        let mut mesh_trace_staging = None;
        if placement == "project_mesh" {
            command_args.extend([
                "--mesh=required".to_string(),
                "--mesh-local-fallback=never".to_string(),
            ]);
            let (guard, directory) = match private_staging_directory("mesh-trace").await {
                Ok(staging) => staging,
                Err(error) => return text_err(error),
            };
            let trace_path = directory.join("trace.json");
            command_args.extend([
                "--mesh-trace-out".to_string(),
                trace_path.to_string_lossy().into_owned(),
            ]);
            if let Some(configured) = std::env::var_os("OSTADIX_MCP_MESH_PEER_ROOT") {
                let configured = PathBuf::from(configured);
                if !configured.is_absolute() {
                    return text_err("OSTADIX_MCP_MESH_PEER_ROOT must be absolute");
                }
                let peer_root = match resolve_directory(
                    &root,
                    configured.to_str(),
                    "configured mesh peer root",
                ) {
                    Ok(peer_root) => peer_root,
                    Err(error) => return text_err(error),
                };
                command_args.extend([
                    "--mesh-peer-root".to_string(),
                    peer_root.to_string_lossy().into_owned(),
                    "--mesh-no-lan-discovery".to_string(),
                ]);
            }
            mesh_trace_staging = Some((guard, trace_path));
        }
        let command_arg_refs = command_args.iter().map(String::as_str).collect::<Vec<_>>();
        match run_structured_cmd(
            &o_cli,
            &command_arg_refs,
            Some(&cwd),
            &[
                ("O_LANG_ROOT", root.display().to_string()),
                ("O_BACKENDS_DIR", backends.display().to_string()),
                ("A18_WORK", cwd.display().to_string()),
            ],
            timeout,
        )
        .await
        {
            Ok((code, stdout, stderr)) => {
                let mesh_trace = if let Some((_guard, path)) = mesh_trace_staging {
                    match tokio::fs::read(&path).await {
                        Ok(bytes) => match serde_json::from_slice(&bytes) {
                            Ok(trace) => Some(("mesh_trace", trace)),
                            Err(error) => {
                                return text_err(format!(
                                    "project mesh returned an invalid placement trace ({error})"
                                ));
                            }
                        },
                        Err(error) if code != 0 && error.kind() == std::io::ErrorKind::NotFound => {
                            Some((
                                "mesh_trace_status",
                                serde_json::json!({
                                    "complete": false,
                                    "reason": "execution failed before mesh dispatch produced a trace"
                                }),
                            ))
                        }
                        Err(error) => {
                            return text_err(format!(
                                "project mesh did not produce its required placement trace: {error}"
                            ));
                        }
                    }
                } else {
                    None
                };
                structured_command_result(
                    code,
                    &stdout,
                    &stderr,
                    if placement == "project_mesh" {
                        "authenticated_project_mesh_required"
                    } else {
                        "local_unified_front_door"
                    },
                    mesh_trace,
                )
            }
            Err(error) => structured_runner_error(
                error,
                if placement == "project_mesh" {
                    "authenticated_project_mesh_required"
                } else {
                    "local_unified_front_door"
                },
            ),
        }
    }

    #[tool(
        description = "Analyze a .O program without executing it and issue a bounded, expiring, one-use same-intent handle (not authorization or a capability)"
    )]
    async fn o_analyze_intent(
        &self,
        Parameters(args): Parameters<AnalyzeIntentArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => text_err("request cancelled"),
            result = progress::track(&context, args.timeout_secs, true, self.execute_legacy_o_analyze_intent(args)) => result,
        }
    }

    async fn execute_legacy_o_analyze_intent(
        &self,
        args: AnalyzeIntentArgs,
    ) -> Result<CallToolResult, McpError> {
        let root = self.runtime_search.root.clone();
        let backends = self.runtime_search.backends.clone();
        let olangc = resolve_olangc(&root);
        let (program, cwd) = match resolve_run_target(&root, &args.path, args.cwd.as_deref()) {
            Ok(target) => target,
            Err(error) => return text_err(error),
        };
        if !backends.is_dir() {
            return text_err(format!("backends missing: {}", backends.display()));
        }
        let ttl_secs = args.ttl_secs.unwrap_or(DEFAULT_INTENT_TTL_SECS);
        if !(1..=MAX_INTENT_TTL_SECS).contains(&ttl_secs) {
            return text_err(format!(
                "ttl_secs must be between 1 and {MAX_INTENT_TTL_SECS}"
            ));
        }
        let timeout = args.timeout_secs.unwrap_or_default();
        let handle = match random_intent_handle() {
            Ok(handle) => handle,
            Err(error) => return text_err(error),
        };
        let reservation_now = Instant::now();
        let reservation =
            match IntentReservation::acquire(self.intents.clone(), handle.clone(), reservation_now)
            {
                Ok(reservation) => reservation,
                Err(error) => return text_err(error),
            };
        let argv = [
            program.to_string_lossy().into_owned(),
            "--target".to_string(),
            "ir".to_string(),
            "--shim-dir".to_string(),
            backends.to_string_lossy().into_owned(),
            "--execution-intent-json".to_string(),
        ];
        let refs = argv.iter().map(String::as_str).collect::<Vec<_>>();
        let analysis = run_cmd(
            &olangc,
            &refs,
            Some(&cwd),
            &[
                ("O_LANG_ROOT", root.display().to_string()),
                ("O_BACKENDS_DIR", backends.display().to_string()),
                ("A18_WORK", cwd.display().to_string()),
            ],
            timeout,
        )
        .await;
        let (code, stdout, stderr) = match analysis {
            Ok(output) => output,
            Err(error) => return text_err(error),
        };
        if code != 0 {
            return text_err(format_run(code, &stdout, &stderr));
        }
        let document = match parse_execution_intent(&stdout) {
            Ok(document) => document,
            Err(error) => return text_err(error),
        };
        let now = Instant::now();
        let lease = IntentLease {
            program: program.clone(),
            cwd: cwd.clone(),
            root: root.clone(),
            backends: backends.clone(),
            source_sha256: document.source_sha256.clone(),
            execution_intent_sha256: document.execution_intent_sha256.clone(),
            expires_at: now + Duration::from_secs(ttl_secs),
        };
        if let Err(error) = reservation.commit(lease) {
            return text_err(error);
        }
        text_ok(format!(
            "intent-handle={handle}\nintent-schema={}\nsource-sha256={}\nexecution-intent-sha256={}\nprogram={}\ncwd={}\nroot={}\nbackends={}\nexpires-in-seconds={ttl_secs}\nintent-note=same-intent gate only; not authorization, a capability, runtime health, capacity, or a retained AdmittedExecution\n",
            document.schema,
            document.source_sha256,
            document.execution_intent_sha256,
            program.display(),
            cwd.display(),
            root.display(),
            backends.display(),
        ))
    }

    #[tool(
        description = "Consume a one-use o_analyze_intent handle and ask O to recompute the same stable Intent V1 before fresh V6 admission and dispatch"
    )]
    async fn o_execute_intent(
        &self,
        Parameters(args): Parameters<ExecuteIntentArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => text_err("request cancelled"),
            result = progress::track(&context, args.timeout_secs, true, self.execute_legacy_o_execute_intent(args)) => result,
        }
    }

    async fn execute_legacy_o_execute_intent(
        &self,
        args: ExecuteIntentArgs,
    ) -> Result<CallToolResult, McpError> {
        // Consume first: expiry, mismatched arguments, mutation, admission
        // rejection, timeout, and runtime failure all make the handle unusable.
        let lease = match self
            .intents
            .lock()
            .map_err(|_| "execution-intent store lock is poisoned".to_string())
            .and_then(|mut store| store.take(args.handle.trim(), Instant::now()))
        {
            Ok(lease) => lease,
            Err(error) => return text_err(error),
        };
        let root = self.runtime_search.root.clone();
        let backends = self.runtime_search.backends.clone();
        let o_bin = resolve_o_bin(&root);
        let (program, cwd) = match resolve_run_target(&root, &args.path, args.cwd.as_deref()) {
            Ok(target) => target,
            Err(error) => return text_err(error),
        };
        if let Err(error) = validate_intent_target(&lease, &program, &cwd, &root, &backends) {
            return text_err(error);
        }
        let argv = [
            "--require-source-sha256".to_string(),
            lease.source_sha256,
            "--require-execution-intent-sha256".to_string(),
            lease.execution_intent_sha256,
            program.to_string_lossy().into_owned(),
            backends.to_string_lossy().into_owned(),
        ];
        let refs = argv.iter().map(String::as_str).collect::<Vec<_>>();
        let timeout = args.timeout_secs.unwrap_or_default();
        match run_cmd(
            &o_bin,
            &refs,
            Some(&cwd),
            &[
                ("O_LANG_ROOT", root.display().to_string()),
                ("O_BACKENDS_DIR", backends.display().to_string()),
                ("A18_WORK", cwd.display().to_string()),
            ],
            timeout,
        )
        .await
        {
            Ok((code, stdout, stderr)) => {
                let body = format_run(code, &stdout, &stderr);
                if code == 0 {
                    text_ok(format!("intent-consumed=true\n{body}"))
                } else {
                    text_err(format!("intent-consumed=true\n{body}"))
                }
            }
            Err(error) => text_err(format!("intent-consumed=true\n{error}")),
        }
    }

    #[tool(
        description = "Run olangc on a .O file, or materialize an exact binary/WASM Cargo project without invoking Cargo"
    )]
    async fn o_olangc(
        &self,
        Parameters(args): Parameters<OlangcArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => text_err("request cancelled"),
            result = progress::track(&context, args.timeout_secs, !args.background(), self.execute_legacy_o_olangc(args)) => result,
        }
    }

    async fn execute_legacy_o_olangc(&self, args: OlangcArgs) -> Result<CallToolResult, McpError> {
        let root = self.runtime_search.root.clone();
        let backends = self.runtime_search.backends.clone();
        let olangc = resolve_olangc(&root);
        let path = match resolve_file(&root, &args.path, "program") {
            Ok(path) => path,
            Err(error) => return text_err(error),
        };
        let mut argv: Vec<String> = vec![path.display().to_string()];
        if let Some(t) = &args.target {
            argv.push("--target".into());
            argv.push(t.clone());
        }
        if let Some(o) = &args.output {
            argv.push("-o".into());
            let output = PathBuf::from(o);
            argv.push(
                if output.is_absolute() {
                    output
                } else {
                    root.join(output)
                }
                .display()
                .to_string(),
            );
        }
        if let Some(requested) = &args.materialize_only {
            let target = args.target.as_deref().unwrap_or("binary");
            if !matches!(target, "binary" | "wasm") {
                return text_err(
                    "materialize_only is available only for binary or wasm targets".to_string(),
                );
            }
            let server_cwd = match std::env::current_dir() {
                Ok(path) => path,
                Err(error) => return text_err(format!("resolve MCP server cwd: {error}")),
            };
            let destination = match resolve_new_directory_under(&server_cwd, requested) {
                Ok(path) => path,
                Err(error) => return text_err(error),
            };
            argv.push("--materialize-only".into());
            argv.push(destination.display().to_string());
        }
        argv.push("--shim-dir".into());
        argv.push(backends.display().to_string());
        if args.background() {
            return self
                .execute_cli(CliArgs {
                    command: "olangc".into(),
                    args: argv,
                    cwd: Some(root.display().to_string()),
                    env: BTreeMap::new(),
                    stdin: None,
                    timeout_secs: args.timeout_secs,
                    background: true,
                    pty: false,
                })
                .await;
        }
        let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
        let timeout = args.timeout_secs.unwrap_or_default();
        match run_cmd(
            &olangc,
            &refs,
            Some(&root),
            &[
                ("O_LANG_ROOT", root.display().to_string()),
                ("O_BACKENDS_DIR", backends.display().to_string()),
            ],
            timeout,
        )
        .await
        {
            Ok((code, stdout, stderr)) => {
                let body = format_run(code, &stdout, &stderr);
                if code == 0 {
                    text_ok(body)
                } else {
                    text_err(body)
                }
            }
            Err(e) => text_err(e),
        }
    }

    #[tool(
        description = "Toolchain doctor with exact runtime provenance and client configuration file hashes. Default inventory only; execution_check explicitly runs a fixed Python 1+1 program with a 1..10 second deadline and bounded output. It does not qualify every runtime or native execution.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn o_doctor(
        &self,
        Parameters(args): Parameters<DoctorArgs>,
    ) -> Result<CallToolResult, McpError> {
        let root = self.runtime_search.root.clone();
        let backends = self.runtime_search.backends.clone();
        let o_bin = resolve_o_bin(&root);
        let olangc = resolve_olangc(&root);
        let timeout = args.timeout_secs.unwrap_or(5);
        if !(1..=10).contains(&timeout) {
            return text_err("doctor timeout_secs must be between 1 and 10");
        }
        let mut lines = vec![
            format!("O_LANG_ROOT={} exists={}", root.display(), root.is_dir()),
            format!(
                "O_BACKENDS_DIR={} exists={}",
                backends.display(),
                backends.is_dir()
            ),
            format!("O={} exists={}", o_bin.display(), o_bin.is_file()),
            format!("olangc={} exists={}", olangc.display(), olangc.is_file()),
            format!("python_shim={}", backends.join("python_shim.py").is_file()),
        ];
        // list a few shims
        if let Ok(rd) = std::fs::read_dir(&backends) {
            let mut shims: Vec<_> = rd
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with("_shim.py"))
                .collect();
            shims.sort();
            lines.push(format!("shims({}): {}", shims.len(), shims.join(", ")));
        }
        match resolve_search_corpus(&root, None) {
            Ok((work, corpus, bundled)) => lines.push(format!(
                "search-work={} search-corpus={} bundled={bundled}",
                work.display(),
                corpus.display()
            )),
            Err(error) => lines.push(format!("search-work-error={error}")),
        }
        lines.push(
            discover_runtimes(&self.runtime_search, &root)
                .to_text()
                .trim_end()
                .to_string(),
        );
        let provenance = environment_provenance(
            root,
            backends,
            o_bin,
            olangc,
            args.execution_check.unwrap_or(false),
            timeout,
            self.http_mode,
        )
        .await?;
        text_with_provenance(lines.join("\n") + "\n", provenance)
    }

    #[tool(
        description = "Run a bundled O work program or an explicitly selected a18re search program with correct absolute backends"
    )]
    async fn o_search_run(
        &self,
        Parameters(args): Parameters<SearchRunArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => text_err("request cancelled"),
            result = progress::track(&context, args.timeout_secs, true, self.execute_legacy_o_search_run(args)) => result,
        }
    }

    async fn execute_legacy_o_search_run(
        &self,
        args: SearchRunArgs,
    ) -> Result<CallToolResult, McpError> {
        let root = self.runtime_search.root.clone();
        let backends = self.runtime_search.backends.clone();
        let o_bin = resolve_o_bin(&root);
        let (work, corpus, _) = match resolve_search_corpus(&root, args.work.as_deref()) {
            Ok(paths) => paths,
            Err(error) => return text_err(error),
        };
        let path = match resolve_search_program(&corpus, &args.name) {
            Ok(path) => path,
            Err(error) => {
                return text_err(format!(
                    "not found: {} under {}: {error}",
                    args.name,
                    corpus.display()
                ))
            }
        };
        // Refuse relative backends pitfalls: always pass absolute backends
        let timeout = args.timeout_secs.unwrap_or_default();
        match run_cmd(
            &o_bin,
            &[path.to_str().unwrap_or(""), backends.to_str().unwrap_or("")],
            Some(&work),
            &[
                ("O_LANG_ROOT", root.display().to_string()),
                ("O_BACKENDS_DIR", backends.display().to_string()),
                ("A18_WORK", work.display().to_string()),
            ],
            timeout,
        )
        .await
        {
            Ok((code, stdout, stderr)) => {
                let body = format!(
                    "program={}\nbackends={}\nwork={}\ncorpus={}\n{}",
                    path.display(),
                    backends.display(),
                    work.display(),
                    corpus.display(),
                    format_run(code, &stdout, &stderr)
                );
                if code == 0 {
                    text_ok(body)
                } else {
                    text_err(body)
                }
            }
            Err(e) => text_err(e),
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for OstadixMcp {
    fn supported_protocol_versions(
        &self,
    ) -> std::borrow::Cow<'static, [rmcp::model::ProtocolVersion]> {
        use rmcp::model::ProtocolVersion;
        // HTTP jobs and intent leases require the initialized session lifecycle.
        // Newer sessionless revisions need a separate ownership design.
        std::borrow::Cow::Borrowed(if self.http_mode {
            ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25)
        } else {
            ProtocolVersion::KNOWN_VERSIONS
        })
    }

    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().enable_resources().build())
            .with_server_info(rmcp::model::Implementation::new(
                "ostadix-mcp",
                concat!(env!("CARGO_PKG_VERSION"), "+source-surface.6"),
            )
                .with_title("Ostadix runtime and toolchain")
                .with_website_url("https://github.com/lostadi/OSTADIX"))
            .with_instructions(
                "Ostadix-lang / O-lang MCP. Prefer o_execute with one complete polyglot O source or existing program/project path. Its action defaults to execute; check is parse-only, plan is static inspection, compile explicitly requests an artifact. \
Use mode admitted for an automatic same-source/same-intent gate on ordinary O before fresh native admission. Project placement auto delegates to native mesh-prefer or the marked operation's own planner; mesh-required never silently falls back to local execution. \
Use route for project execute/plan/IR/DOT selection. node sends one complete ordinary document through native octl; it does not partition the graph. Node cwd/env configure the local client; cancellation cannot stop remote effects, and unknown completion is never retried automatically. \
Use o_capabilities(query) and o_guide(topic) to discover expert capabilities without loading every guide. Use topic reports for saved runtime and compiler results. Read topic returns before using O-value capture syntax. \
For formal reasoning, use o_lean_check to type-check a Lean 4 module and o_lean_verify with explicit declaration names to require real kernel acceptance and audit axiom dependencies. Treat rejected or unavailable Lean verification as unproved; never substitute natural-language confidence, syntax checking, or an unexecuted proof sketch. Verification covers only the formal statement under its reported axioms. \
For a non-code conclusion, call o_claim before treating it as established. statement_verified is true only when mode formal succeeds and the statement is exactly Lean's reported proposition. A paraphrase stays unverified. mode citation accepts only an exact excerpt the server reads and does not verify the statement. A bare statement stays unproved. Repeat the returned status and do not upgrade it. \
Humans use o capabilities and o guide from the same source catalog. Use o_operation for marked operation describe/realizations/plan/explain/run/observe/replan; only run dispatches, and observation reads the retained original decision. \
Use o_cli for all canonical CLI arguments, per-call env/cwd/stdin, compiler/linker/project/mesh/node/session/core/live/capacity/device operations. \
Use o_eval for inline polyglot O. binary/wasm builds default to background=true and return a job; set false to wait; use o_job_list/status/read/write/cancel. pty=true supports Unix terminals. \
Authenticated HTTP jobs survive reconnects under the same grant or owner token. A job start is not success. Full logs stay on disk. Jobs end on MCP server shutdown; no restart persistence is claimed. \
Use o_env/o_runtimes/o_doctor to check the environment. Source capability discovery is not installed-version or runtime-health proof; inspect the catalog's safe help invocation when needed. \
Use o_run with source or path for the structured unified front door. o_run.mode=check performs non-executing static planning and graph validation; it never contacts a node or mesh. \
Set o_run.placement=node for whole-document selected-node submission or project_mesh for required authenticated project-route placement with local fallback disabled. \
Use o_analyze_intent then o_execute_intent for explicit inspect-then-execute with a one-use same-intent gate. \
Use o_information_inspect only for bounded descriptive reads of an existing local Information V1 head; it grants no authority. \
Never pass the literal string O_BACKENDS_DIR; never put $VAR inside .O sources (O splices $IDENT)."
            )
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let mut resources = vec![Resource::new(
            "ostadix://capabilities",
            "Ostadix command capability catalog",
        )];
        for topic in capabilities::GUIDE_TOPICS {
            resources.push(Resource::new(
                format!("ostadix://guide/{topic}"),
                format!("Ostadix {topic} guide"),
            ));
        }
        for &(uri, name) in watcher_resources::RESOURCES {
            resources.push(Resource::new(uri, name).with_mime_type("application/json"));
        }
        Ok(ListResourcesResult::with_all_items(resources))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let text = if request.uri == "ostadix://capabilities" {
            capabilities::catalog(&self.runtime_search.root, None).to_string()
        } else if let Some(value) = watcher_resources::read_resource(&request.uri) {
            value.to_string()
        } else if let Some(topic) = request.uri.strip_prefix("ostadix://guide/") {
            capabilities::guide_response(topic)
                .and_then(|reply| reply["guide"].as_str().map(str::to_owned))
                .ok_or_else(|| McpError::invalid_params("unknown Ostadix guide", None))?
        } else {
            return Err(McpError::invalid_params("unknown Ostadix resource", None));
        };
        let watcher = request.uri.starts_with("ostadix://watcher/");
        let contents = ResourceContents::text(text, request.uri);
        let contents = if watcher {
            contents.with_mime_type("application/json")
        } else {
            contents
        };
        Ok(ReadResourceResult::new(vec![contents]).into())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use clap::Parser;
    let options = http::Options::parse();
    // GUI/MCP clients often launch with a system-only PATH. Restore known
    // local runtime locations once so discovery and every child backend see
    // the same executable universe.
    let root = resolve_lang_root()?;
    let runtime_search = runtime_search_path(&root)?;
    std::env::set_var("PATH", &runtime_search.encoded);

    // stderr only — stdout is MCP
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    if options.transport == http::Transport::Http {
        return http::serve(options, runtime_search).await;
    }

    let server = OstadixMcp::new(runtime_search);
    let jobs = server.jobs.clone();
    let service = server.serve(stdio()).await?;
    let outcome = service.waiting().await;
    jobs.shutdown().await.map_err(anyhow::Error::msg)?;
    outcome?;
    Ok(())
}

#[cfg(test)]
mod provenance_contract_tests {
    use super::*;
    use crate::tests::Fixture;

    #[cfg(unix)]
    fn script(path: &Path, source: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, source).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn environment_inventory_does_not_execute_selected_evaluator_and_retains_legacy_text() {
        let fixture = Fixture::new();
        let marker = fixture.0.join("must-not-execute");
        let evaluator = fixture.0.join("O");
        script(
            &evaluator,
            &format!("#!/bin/sh\ntouch '{}'\nexit 9\n", marker.display()),
        );
        let report = environment_provenance(
            fixture.0.clone(),
            fixture.0.join("backends"),
            evaluator.clone(),
            evaluator,
            false,
            5,
            false,
        )
        .await
        .unwrap();
        assert!(!marker.exists());
        assert_eq!(report["schema"], runtime_provenance::SCHEMA);
        assert_eq!(report["executionCheck"]["status"], "not_requested");
        let response =
            text_with_provenance("O_LANG_ROOT=legacy-compatible\n".into(), report).unwrap();
        assert_ne!(response.is_error, Some(true));
        let value = serde_json::to_value(response).unwrap();
        let text = value["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with("O_LANG_ROOT=legacy-compatible\n"));
        assert!(text.contains("runtime-binary="));
        assert!(text.contains("build-source="));
        assert!(text.contains("runtime-source="));
        assert_eq!(
            value["structuredContent"]["executionCheck"]["executed"],
            false
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn explicit_doctor_probe_has_a_bounded_result_and_never_returns_child_diagnostics() {
        let fixture = Fixture::new();
        let evaluator = fixture.0.join("O");
        script(
            &evaluator,
            "#!/bin/sh\nprintf PRIVATE_DOCTOR_DIAGNOSTIC >&2\nsleep 5\n",
        );
        let report = environment_provenance(
            fixture.0.clone(),
            fixture.0.join("backends"),
            evaluator.clone(),
            evaluator,
            true,
            1,
            true,
        )
        .await
        .unwrap();
        assert_eq!(report["executionCheck"]["status"], "timed_out");
        assert_eq!(report["executionCheck"]["timeoutMs"], 1000);
        let response = text_with_provenance("doctor\n".into(), report).unwrap();
        assert_eq!(response.is_error, Some(true));
        let text = serde_json::to_string(&response).unwrap();
        assert!(!text.contains("PRIVATE_DOCTOR_DIAGNOSTIC"));
    }

    #[tokio::test]
    async fn doctor_rejects_unbounded_timeouts_and_arbitrary_source_parameters() {
        assert!(serde_json::from_value::<DoctorArgs>(
            serde_json::json!({"source":"python^(anything)_python"})
        )
        .is_err());
        let server = OstadixMcp::new(
            RuntimeSearchPath::new(Path::new("."), RuntimePathMode::InheritedOnly, vec![]).unwrap(),
        );
        for timeout in [0, 11, u64::MAX] {
            let response = server
                .o_doctor(Parameters(DoctorArgs {
                    execution_check: Some(true),
                    timeout_secs: Some(timeout),
                }))
                .await
                .unwrap();
            assert_eq!(response.is_error, Some(true));
            assert!(response.structured_content.is_none());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        catalog_backends_for, discover_runtimes, is_lang_root, parse_execution_intent,
        python_smoke_succeeded, random_intent_handle, resolve_directory, resolve_file,
        resolve_information_state, resolve_new_directory_under, resolve_o_info_with_override,
        resolve_run_target, resolve_search_corpus, resolve_search_program, run_cmd,
        run_information_inspect_bounded, run_python_smoke, run_structured_cmd,
        runtime_search_path_with_mode, runtime_search_path_with_mode_and_manager_environment,
        sanitize_information_head_output, stage_source, structured_runner_error,
        validate_information_head_name, validate_intent_target, EmptyArgs,
        InformationInspectRunError, IntentLease, IntentReservation, IntentStore, OstadixMcp,
        RuntimePathMode, RuntimeSearchPath, CATALOG_BACKEND_RUNTIMES, CATALOG_LEGACY_SCHEMA_V3,
        CATALOG_LEGACY_SCHEMA_V4, CATALOG_LEGACY_SCHEMA_V5, CATALOG_RUNTIME_REQUIREMENTS,
        CATALOG_SCHEMA, INTENT_SCHEMA_V1, MAX_COMMAND_STDERR_BYTES, MAX_COMMAND_STDOUT_BYTES,
        MAX_LIVE_INTENTS, PYTHON_SMOKE_SOURCE,
    };
    use std::collections::BTreeSet;
    use std::ffi::OsStr;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    pub(super) struct Fixture(pub(super) PathBuf);

    #[test]
    fn job_status_wait_is_optional_bounded_and_exclusive_to_status() {
        use super::{execution::MAX_STATUS_WAIT_MS, JobArgs, JobStatusArgs};
        use serde_json::{from_value, json};
        let schema = schemars::schema_for!(JobStatusArgs);
        let wait = &schema.as_value()["properties"]["wait_ms"];
        assert_eq!(schema.as_value()["required"], json!(["job_id"]));
        assert_eq!(wait["type"], "integer");
        assert_eq!(wait["maximum"].as_f64(), Some(MAX_STATUS_WAIT_MS as f64));
        assert_eq!(wait["default"], 0);
        assert!(schemars::schema_for!(JobArgs).as_value()["properties"]
            .get("wait_ms")
            .is_none());
        let args: JobStatusArgs = from_value(json!({"job_id":"test"})).unwrap();
        assert_eq!(args.wait_ms, 0);
        for n in [0, 1, MAX_STATUS_WAIT_MS] {
            let args: JobStatusArgs = from_value(json!({"job_id":"test","wait_ms": n})).unwrap();
            assert_eq!(args.wait_ms, n);
        }
        for invalid in [json!(-1), json!(1.5), json!(true), json!("10"), json!(null)] {
            assert!(
                from_value::<JobStatusArgs>(json!({"job_id":"test","wait_ms":invalid})).is_err()
            );
        }
        assert!(from_value::<JobStatusArgs>(json!({"job_id":"test","wait_secs":2})).is_err());
    }

    #[test]
    fn job_read_accepts_the_response_limit_name_and_rejects_mistyped_cursors() {
        use super::JobReadArgs;
        use serde_json::{from_value, json};
        let schema = schemars::schema_for!(JobReadArgs);
        assert_eq!(schema.as_value()["additionalProperties"], false);
        for name in ["limit", "limit_bytes"] {
            assert_eq!(
                schema.as_value()["properties"][name]["type"],
                json!(["integer", "null"])
            );
            let args: JobReadArgs = from_value(json!({"job_id":"test", name:16})).unwrap();
            assert_eq!(args.limit, Some(16));
        }
        for invalid in [
            json!({"job_id":"test", "limit":4, "limit_bytes":4}),
            json!({"job_id":"test", "next_offset":17}),
            json!({"job_id":"test", "offset":-1}),
            json!({"job_id":"test", "limit_bytes":"16"}),
            json!({"job_id":"test", "steam":"stderr"}),
        ] {
            assert!(from_value::<JobReadArgs>(invalid).is_err());
        }
    }

    impl Fixture {
        pub(super) fn new() -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock is before Unix epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "ostadix-mcp-path-test-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(path.join("backends")).expect("create backends fixture");
            fs::create_dir_all(path.join("examples/space dir")).expect("create examples fixture");
            fs::write(path.join("Cargo.toml"), "[workspace]\n").expect("write Cargo fixture");
            fs::write(path.join("backends/python_shim.py"), "# fixture\n")
                .expect("write shim fixture");
            fs::write(path.join("examples/hello.O"), "text^(ok)_text\n")
                .expect("write hello fixture");
            fs::write(path.join("examples/space dir/demo.O"), "text^(ok)_text\n")
                .expect("write path fixture");
            Self(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn recognizes_only_complete_language_roots() {
        let fixture = Fixture::new();
        assert!(is_lang_root(&fixture.0));
        fs::remove_file(fixture.0.join("examples/hello.O")).expect("remove hello fixture");
        assert!(!is_lang_root(&fixture.0));
    }

    #[test]
    fn resolves_relative_cwd_then_program_once() {
        let fixture = Fixture::new();
        let cwd = resolve_directory(&fixture.0, Some("examples/space dir"), "cwd")
            .expect("resolve relative cwd");
        let program = resolve_file(&cwd, "demo.O", "program").expect("resolve relative program");
        assert_eq!(
            program,
            fixture
                .0
                .join("examples/space dir/demo.O")
                .canonicalize()
                .expect("canonical fixture program")
        );
    }

    #[test]
    fn search_programs_fall_back_to_search_and_cannot_escape_work() {
        let fixture = Fixture::new();
        let work = fixture.0.canonicalize().expect("canonical work root");
        let corpus = work.join("search");
        fs::create_dir_all(&corpus).expect("create search corpus");
        fs::write(corpus.join("catalog.O"), "text^(ok)_text\n").expect("write search fixture");
        assert_eq!(
            resolve_search_program(&corpus, "catalog").expect("resolve named search program"),
            corpus.join("catalog.O")
        );
        assert_eq!(
            resolve_search_program(&work.join("examples"), "hello.O")
                .expect("resolve bundled named program"),
            work.join("examples/hello.O")
        );
        for rejected in ["../catalog", "/tmp/catalog", "nested/catalog", ".", ""] {
            let error = resolve_search_program(&corpus, rejected)
                .expect_err("search program name must be a bounded leaf token");
            assert!(error.contains("leaf token"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn search_program_symlink_cannot_escape_selected_corpus() {
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new();
        let work = fixture.0.canonicalize().expect("canonical work root");
        let corpus = work.join("search");
        fs::create_dir_all(&corpus).expect("create search corpus");
        let outside = work.join("outside.O");
        fs::write(&outside, "text^(outside)_text\n").expect("write outside fixture");
        symlink(&outside, corpus.join("escape.O")).expect("create escape symlink");
        let error = resolve_search_program(&corpus, "escape")
            .expect_err("canonical search program must remain inside its corpus");
        assert!(error.contains("escapes selected corpus"));
    }

    #[cfg(unix)]
    #[test]
    fn search_corpus_symlink_cannot_escape_selected_work_root() {
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new();
        let work = fixture.0.join("external-work");
        let outside = fixture.0.join("outside-search");
        fs::create_dir_all(&work).expect("create selected work root");
        fs::create_dir_all(&outside).expect("create outside search corpus");
        symlink(&outside, work.join("search")).expect("create escaping corpus symlink");
        let error = resolve_search_corpus(&fixture.0, Some("external-work"))
            .expect_err("canonical search corpus must remain inside selected work root");
        assert!(error.contains("escapes selected work root"));
    }

    #[test]
    fn missing_program_reports_effective_absolute_candidate() {
        let fixture = Fixture::new();
        let error = resolve_file(&fixture.0, "examples/missing.O", "program")
            .expect_err("missing program must fail");
        assert!(error.contains(&fixture.0.display().to_string()));
        assert!(error.contains("examples/missing.O"));
    }

    #[test]
    fn absolute_run_path_without_cwd_uses_program_parent() {
        let fixture = Fixture::new();
        let requested = fixture.0.join("examples/space dir/demo.O");
        let (program, cwd) = resolve_run_target(
            &fixture.0,
            requested.to_str().expect("fixture path is UTF-8"),
            None,
        )
        .expect("resolve absolute run target");
        assert_eq!(
            program,
            requested.canonicalize().expect("canonical program")
        );
        assert_eq!(
            cwd,
            requested
                .parent()
                .expect("program parent")
                .canonicalize()
                .expect("canonical program parent")
        );
    }

    #[test]
    fn runtime_inventory_is_a_complete_catalog_projection() {
        assert_eq!(CATALOG_SCHEMA, "ostadix.backend-catalog/v6");
        assert_eq!(CATALOG_LEGACY_SCHEMA_V5, "ostadix.backend-catalog/v5");
        assert_eq!(CATALOG_LEGACY_SCHEMA_V4, "ostadix.backend-catalog/v4");
        assert_eq!(CATALOG_LEGACY_SCHEMA_V3, "ostadix.backend-catalog/v3");
        let requirement_keys = CATALOG_RUNTIME_REQUIREMENTS
            .iter()
            .map(|requirement| requirement.key)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            requirement_keys.len(),
            CATALOG_RUNTIME_REQUIREMENTS.len(),
            "canonical runtime requirement keys must be unique"
        );

        let backend_names = CATALOG_BACKEND_RUNTIMES
            .iter()
            .map(|backend| backend.name)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            backend_names.len(),
            CATALOG_BACKEND_RUNTIMES.len(),
            "canonical backend names must be unique"
        );

        for backend in CATALOG_BACKEND_RUNTIMES {
            assert!(
                requirement_keys.contains(backend.requirement_key),
                "backend {} references missing runtime requirement {}",
                backend.name,
                backend.requirement_key
            );
        }
        for requirement in CATALOG_RUNTIME_REQUIREMENTS {
            assert!(
                !catalog_backends_for(requirement.key).is_empty(),
                "runtime requirement {} is not referenced by a backend",
                requirement.key
            );
        }

        let stateless = CATALOG_BACKEND_RUNTIMES
            .iter()
            .filter(|backend| backend.state_support == "stateless")
            .count();
        let semantic = CATALOG_BACKEND_RUNTIMES
            .iter()
            .filter(|backend| backend.state_support == "semantic-snapshot")
            .map(|backend| backend.name)
            .collect::<Vec<_>>();
        let external = CATALOG_BACKEND_RUNTIMES
            .iter()
            .filter(|backend| backend.state_support == "external-pinned")
            .map(|backend| backend.name)
            .collect::<Vec<_>>();
        assert_eq!(stateless, 33);
        assert_eq!(semantic, ["sql", "python"]);
        assert_eq!(external, ["ubuntu_vm"]);

        let profiled = CATALOG_BACKEND_RUNTIMES
            .iter()
            .filter_map(|backend| {
                backend
                    .morphism_profile
                    .map(|profile| (backend.name, profile))
            })
            .collect::<Vec<_>>();
        assert_eq!(
            profiled,
            [
                ("python", "python-plain-data"),
                ("rust", "rust-source-constant-stdout"),
                ("javascript", "javascript-binding-stdout"),
            ]
        );
        assert_eq!(
            CATALOG_BACKEND_RUNTIMES
                .iter()
                .filter(|backend| backend.morphism_profile.is_none())
                .count(),
            33
        );
    }

    #[test]
    fn runtime_inventory_projects_value_capabilities() {
        let python = CATALOG_BACKEND_RUNTIMES
            .iter()
            .find(|backend| backend.name == "python")
            .expect("python catalog entry");
        assert_eq!(python.integer_exactness, "arbitrary");
        assert_eq!(python.integer_exactness_bits, None);
        assert_eq!(python.integer_exactness_min, None);
        assert_eq!(python.integer_exactness_max, None);
        assert_eq!(python.rich_numbers, "preserved");
        assert_eq!(python.state_support, "semantic-snapshot");
        assert_eq!(python.state_codec, Some("ostadix.python-graph/v1"));
        assert_eq!(python.state_compatibility, Some("exact-implementation"));
        assert_eq!(python.state_manifest_schema, None);
        assert_eq!(python.morphism_profile, Some("python-plain-data"));

        let sql = CATALOG_BACKEND_RUNTIMES
            .iter()
            .find(|backend| backend.name == "sql")
            .expect("sql catalog entry");
        assert_eq!(sql.state_support, "semantic-snapshot");
        assert_eq!(sql.state_codec, Some("ostadix.sqlite-cli-main/v1"));
        assert_eq!(sql.state_compatibility, Some("exact-implementation"));

        let javascript = CATALOG_BACKEND_RUNTIMES
            .iter()
            .find(|backend| backend.name == "javascript")
            .expect("javascript catalog entry");
        assert_eq!(javascript.integer_exactness, "exact-magnitude-bits");
        assert_eq!(javascript.integer_exactness_bits, Some(53));
        assert_eq!(javascript.integer_exactness_min, None);
        assert_eq!(javascript.integer_exactness_max, None);
        assert_eq!(javascript.rich_numbers, "collapsed");
        assert_eq!(
            javascript.morphism_profile,
            Some("javascript-binding-stdout")
        );

        let java = CATALOG_BACKEND_RUNTIMES
            .iter()
            .find(|backend| backend.name == "java")
            .expect("java catalog entry");
        assert_eq!(java.integer_exactness, "twos-complement-bits");
        assert_eq!(java.integer_exactness_bits, Some(63));
        assert_eq!(java.integer_exactness_min, None);
        assert_eq!(java.integer_exactness_max, None);
        assert_eq!(java.state_support, "stateless");
        assert_eq!(java.morphism_profile, None);

        let ubuntu_vm = CATALOG_BACKEND_RUNTIMES
            .iter()
            .find(|backend| backend.name == "ubuntu_vm")
            .expect("ubuntu_vm catalog entry");
        assert_eq!(ubuntu_vm.state_support, "external-pinned");
        assert_eq!(ubuntu_vm.state_codec, None);
        assert_eq!(ubuntu_vm.state_compatibility, None);
        assert_eq!(
            ubuntu_vm.state_manifest_schema,
            Some("ostadix.multipass-resource/v1")
        );

        let range = catalog_integer_exactness!(ExactRange {
            min: "-10",
            max: "20"
        });
        assert_eq!(range, ("exact-range", None, Some("-10"), Some("20")));
    }

    #[test]
    fn runtime_inventory_output_exposes_profiles_with_an_explicit_nonclaim() {
        let fixture = Fixture::new();
        let search = RuntimeSearchPath::new(&fixture.0, RuntimePathMode::InheritedOnly, Vec::new())
            .expect("empty inherited runtime search path");
        let output = discover_runtimes(&search, &fixture.0).to_text();
        assert!(output.contains("runtime-catalog-schema=ostadix.backend-catalog/v6\n"));
        assert!(output.contains("runtime-catalog-legacy-schema-v5=ostadix.backend-catalog/v5\n"));
        assert!(output.contains("runtime-catalog-legacy-schema-v4=ostadix.backend-catalog/v4\n"));
        assert!(output.contains(
            "runtime-capability backend=python integer-exactness=arbitrary rich-numbers=preserved state-support=semantic-snapshot codec=ostadix.python-graph/v1 compatibility=exact-implementation morphism-profile=python-plain-data provenance=catalog"
        ));
        assert!(output.contains(
            "runtime-capability backend=javascript integer-exactness=exact-magnitude-bits:53 rich-numbers=collapsed state-support=stateless morphism-profile=javascript-binding-stdout provenance=catalog"
        ));
        assert!(output.contains(
            "runtime-capability backend=html integer-exactness=arbitrary rich-numbers=collapsed state-support=stateless morphism-profile=none provenance=catalog"
        ));
        assert!(output.contains(
            "runtime-note morphism profiles are bounded shadow descriptions; they do not authorize execution or claim generic backend crossings"
        ));
    }

    #[test]
    fn runtime_inventory_preserves_catalog_group_and_requirement_order() {
        assert_eq!(
            CATALOG_RUNTIME_REQUIREMENTS
                .iter()
                .map(|requirement| requirement.key)
                .collect::<Vec<_>>(),
            [
                "builtin",
                "python",
                "bash",
                "shell",
                "javascript",
                "ruby",
                "rust",
                "c",
                "cpp",
                "java",
                "nix",
                "nixos_test",
                "sql",
                "haskell",
                "ocaml",
                "racket",
                "common_lisp",
                "csharp",
                "matlab",
                "mathematica",
                "webassembly",
                "ubuntu_vm",
                "voice",
                "go",
                "erlang",
                "kotlin",
                "typescript",
                "lua",
            ]
        );
        assert_eq!(
            catalog_backends_for("builtin"),
            ["O", "quote", "nix_expr", "html", "markdown", "latex", "text"]
        );
        assert_eq!(catalog_backends_for("nix"), ["nix", "nix_store"]);
        assert_eq!(catalog_backends_for("common_lisp"), ["lisp", "common_lisp"]);
        let webassembly = CATALOG_RUNTIME_REQUIREMENTS
            .iter()
            .find(|requirement| requirement.key == "webassembly")
            .expect("canonical WebAssembly runtime requirement");
        assert_eq!(webassembly.precision, "conservative-all-sources");
    }

    #[test]
    fn runtime_path_preserves_client_order_then_adds_local_fallbacks() {
        let fixture = Fixture::new();
        let home = fixture.0.join("home");
        let first = fixture.0.join("client-first");
        let second = fixture.0.join("client-second");
        let explicit = fixture.0.join("explicit-extra");
        for directory in [
            home.join(".local/bin"),
            fixture.0.join("target/release"),
            first.clone(),
            second.clone(),
            explicit.clone(),
        ] {
            fs::create_dir_all(directory).expect("create runtime path fixture");
        }
        let inherited = std::env::join_paths([&first, &second]).expect("join inherited PATH");
        let explicit_path = std::env::join_paths([&explicit]).expect("join explicit PATH");
        let search = runtime_search_path_with_mode(
            &fixture.0,
            &home,
            Some(OsStr::new(&inherited)),
            Some(OsStr::new(&explicit_path)),
            RuntimePathMode::DiscoverLocal,
        )
        .expect("construct discover-local runtime path");
        let paths = search
            .entries
            .iter()
            .map(|entry| entry.directory.clone())
            .collect::<Vec<_>>();

        assert_eq!(&paths[..3], &[first, second, explicit]);
        assert!(paths.contains(&fixture.0.join("target/release")));
        assert!(paths.contains(&home.join(".local/bin")));
        assert_eq!(paths.iter().collect::<BTreeSet<_>>().len(), paths.len());
        assert_eq!(search.mode, RuntimePathMode::DiscoverLocal);
        assert_eq!(search.entries[0].source, "inherited:0");
        assert_eq!(search.entries[2].source, "explicit:0");
        assert_eq!(search.entries[3].source, "repository-release");
    }

    #[test]
    fn runtime_path_modes_have_exact_visibility_and_provenance() {
        let fixture = Fixture::new();
        let home = fixture.0.join("home");
        let inherited_dir = fixture.0.join("inherited");
        let explicit_dir = fixture.0.join("explicit");
        for directory in [
            home.join(".local/bin"),
            fixture.0.join("target/release"),
            inherited_dir.clone(),
            explicit_dir.clone(),
        ] {
            fs::create_dir_all(directory).expect("create runtime path fixture");
        }
        let inherited = std::env::join_paths([&inherited_dir]).expect("join inherited PATH");
        let explicit = std::env::join_paths([&explicit_dir]).expect("join explicit PATH");

        let inherited_only = runtime_search_path_with_mode(
            &fixture.0,
            &home,
            Some(OsStr::new(&inherited)),
            Some(OsStr::new(&explicit)),
            RuntimePathMode::InheritedOnly,
        )
        .expect("construct inherited-only path");
        assert_eq!(
            inherited_only.entries,
            [super::RuntimePathEntry {
                directory: inherited_dir.clone(),
                source: "inherited:0".to_string(),
            }]
        );

        let inherited_plus_explicit = runtime_search_path_with_mode(
            &fixture.0,
            &home,
            Some(OsStr::new(&inherited)),
            Some(OsStr::new(&explicit)),
            RuntimePathMode::InheritedPlusExplicit,
        )
        .expect("construct inherited-plus-explicit path");
        assert_eq!(inherited_plus_explicit.entries.len(), 2);
        assert_eq!(inherited_plus_explicit.entries[1].directory, explicit_dir);
        assert_eq!(inherited_plus_explicit.entries[1].source, "explicit:0");

        let discover_local = runtime_search_path_with_mode(
            &fixture.0,
            &home,
            Some(OsStr::new(&inherited)),
            Some(OsStr::new(&explicit)),
            RuntimePathMode::DiscoverLocal,
        )
        .expect("construct discover-local path");
        assert_eq!(discover_local.entries[0].directory, inherited_dir);
        assert_eq!(discover_local.entries[1].directory, explicit_dir);
        assert!(discover_local
            .entries
            .iter()
            .any(|entry| entry.source == "repository-release"));
        assert!(discover_local
            .entries
            .iter()
            .any(|entry| entry.source == "home-local-bin"));
    }

    #[test]
    fn runtime_path_deduplication_preserves_first_source() {
        let fixture = Fixture::new();
        let shared = fixture.0.join("shared");
        fs::create_dir_all(&shared).expect("create shared runtime directory");
        let inherited = std::env::join_paths([&shared]).expect("join inherited PATH");
        let explicit = std::env::join_paths([&shared]).expect("join explicit PATH");
        let search = runtime_search_path_with_mode(
            &fixture.0,
            &fixture.0.join("home"),
            Some(OsStr::new(&inherited)),
            Some(OsStr::new(&explicit)),
            RuntimePathMode::InheritedPlusExplicit,
        )
        .expect("construct deduplicated runtime path");

        assert_eq!(search.entries.len(), 1);
        assert_eq!(search.entries[0].source, "inherited:0");
        assert_eq!(
            search.source_for_executable(&shared.join("python3")),
            "inherited:0"
        );
    }

    #[test]
    fn runtime_path_finds_termux_prefix_from_home_with_restricted_path() {
        let fixture = Fixture::new();
        let home = fixture.0.join("termux-app/files/home");
        let prefix_bin = fixture.0.join("termux-app/files/usr/bin");
        let restricted = fixture.0.join("android-system-bin");
        fs::create_dir_all(&home).expect("create Termux home fixture");
        fs::create_dir_all(&prefix_bin).expect("create Termux prefix fixture");
        fs::create_dir_all(&restricted).expect("create restricted PATH fixture");
        let inherited = std::env::join_paths([&restricted]).expect("join restricted PATH");

        let search = runtime_search_path_with_mode(
            &fixture.0,
            &home,
            Some(OsStr::new(&inherited)),
            None,
            RuntimePathMode::DiscoverLocal,
        )
        .expect("construct Termux discover-local path");

        assert_eq!(search.entries[0].directory, restricted);
        let termux = search
            .entries
            .iter()
            .find(|entry| entry.directory == prefix_bin)
            .expect("inferred Termux prefix must be searched");
        assert_eq!(termux.source, "termux-home-prefix");
    }

    #[test]
    fn termux_environment_prefix_obeys_mode_and_keeps_inherited_precedence() {
        let fixture = Fixture::new();
        let selected_prefix = fixture.0.join("selected-termux-prefix");
        let selected_bin = selected_prefix.join("bin");
        let inherited_dir = fixture.0.join("inherited");
        fs::create_dir_all(&selected_bin).expect("create selected Termux bin");
        fs::create_dir_all(&inherited_dir).expect("create inherited bin");
        let inherited = std::env::join_paths([&inherited_dir]).expect("join inherited PATH");
        let manager_environment = vec![(
            std::ffi::OsString::from("TERMUX__PREFIX"),
            selected_prefix.as_os_str().to_os_string(),
        )];

        let discover_local = runtime_search_path_with_mode_and_manager_environment(
            &fixture.0,
            &fixture.0.join("ordinary-home"),
            Some(OsStr::new(&inherited)),
            None,
            RuntimePathMode::DiscoverLocal,
            &manager_environment,
        )
        .expect("construct discover-local path with Termux prefix");
        assert_eq!(discover_local.entries[0].directory, inherited_dir);
        let termux = discover_local
            .entries
            .iter()
            .find(|entry| entry.directory == selected_bin)
            .expect("environment Termux prefix must be searched");
        assert_eq!(termux.source, "termux-env:TERMUX__PREFIX");

        let inherited_only = runtime_search_path_with_mode_and_manager_environment(
            &fixture.0,
            &fixture.0.join("ordinary-home"),
            Some(OsStr::new(&inherited)),
            None,
            RuntimePathMode::InheritedOnly,
            &manager_environment,
        )
        .expect("construct inherited-only path with ignored Termux prefix");
        assert_eq!(inherited_only.entries.len(), 1);
        assert!(inherited_only
            .entries
            .iter()
            .all(|entry| entry.directory != selected_bin));
    }

    #[test]
    fn generic_prefix_environment_is_not_treated_as_termux() {
        let fixture = Fixture::new();
        let generic_prefix = fixture.0.join("ordinary-prefix");
        let generic_bin = generic_prefix.join("bin");
        fs::create_dir_all(&generic_bin).expect("create generic prefix bin");
        let manager_environment = vec![(
            std::ffi::OsString::from("PREFIX"),
            generic_prefix.as_os_str().to_os_string(),
        )];

        let search = runtime_search_path_with_mode_and_manager_environment(
            &fixture.0,
            &fixture.0.join("ordinary-home"),
            None,
            None,
            RuntimePathMode::DiscoverLocal,
            &manager_environment,
        )
        .expect("construct discover-local path with generic prefix");

        assert!(search
            .entries
            .iter()
            .all(|entry| entry.directory != generic_bin));
    }

    #[test]
    fn runtime_manager_environment_precedes_generic_system_fallbacks() {
        let fixture = Fixture::new();
        let java_home = fixture.0.join("selected-java");
        fs::create_dir_all(java_home.join("bin")).expect("create selected JAVA_HOME bin");
        let manager_environment = vec![(
            std::ffi::OsString::from("JAVA_HOME"),
            java_home.as_os_str().to_os_string(),
        )];
        let search = runtime_search_path_with_mode_and_manager_environment(
            &fixture.0,
            &fixture.0.join("home"),
            None,
            None,
            RuntimePathMode::DiscoverLocal,
            &manager_environment,
        )
        .expect("construct discover-local path with selected manager root");
        let manager_index = search
            .entries
            .iter()
            .position(|entry| entry.source == "manager-env:JAVA_HOME")
            .expect("JAVA_HOME must be represented");
        let first_system_index = search
            .entries
            .iter()
            .position(|entry| entry.source.starts_with("system-fallback:"))
            .expect("at least one generic system fallback exists on the test host");
        assert!(manager_index < first_system_index);
    }

    #[test]
    fn runtime_path_mode_rejects_unknown_values() {
        let error = "implicit-cloud"
            .parse::<RuntimePathMode>()
            .expect_err("unknown runtime path policy must fail closed");
        assert!(error
            .to_string()
            .contains("invalid OSTADIX_RUNTIME_PATH_MODE"));
    }

    #[test]
    fn empty_tool_args_emit_strict_object_schema() {
        let schema = rmcp::handler::server::tool::schema_for_type::<EmptyArgs>();
        assert_eq!(schema.get("type"), Some(&serde_json::json!("object")));
        assert_eq!(schema.get("properties"), Some(&serde_json::json!({})));
    }

    #[test]
    fn parses_only_well_formed_v1_execution_intents() {
        let digest = "a".repeat(64);
        let document = parse_execution_intent(&format!(
            "{{\"schema\":\"{INTENT_SCHEMA_V1}\",\"source_sha256\":\"{digest}\",\"execution_intent_sha256\":\"{digest}\"}}"
        ))
        .expect("parse valid execution intent");
        assert_eq!(document.schema, INTENT_SCHEMA_V1);

        let wrong_schema = parse_execution_intent(&format!(
            "{{\"schema\":\"oexec.execution-intent/v999\",\"source_sha256\":\"{digest}\",\"execution_intent_sha256\":\"{digest}\"}}"
        ))
        .expect_err("unknown schema must fail closed");
        assert!(wrong_schema.contains("unsupported execution-intent schema"));

        let malformed = parse_execution_intent(&format!(
            "{{\"schema\":\"{INTENT_SCHEMA_V1}\",\"source_sha256\":\"short\",\"execution_intent_sha256\":\"{digest}\"}}"
        ))
        .expect_err("malformed digest must fail closed");
        assert!(malformed.contains("malformed execution-intent digest"));
    }

    #[test]
    fn information_head_output_is_strictly_parsed_and_state_path_is_not_returned() {
        let revision = "a".repeat(64);
        let snapshot = "b".repeat(64);
        let fact = "c".repeat(64);
        let raw = format!(
            "head state=/private/location with spaces name=main revision={revision} snapshot={snapshot} facts=1\nfact={fact}\nauthority=information presence and signatures grant no execution authority\n"
        );
        let sanitized = sanitize_information_head_output(&raw, "main").unwrap();
        assert!(!sanitized.contains("/private/location"));
        assert!(sanitized.contains(&format!("revision={revision}")));
        assert!(sanitized.contains(&format!("fact={fact}")));
        assert!(sanitized.contains("source=local-o-info-read-only"));

        let duplicate = format!(
            "head state=/state name=main revision={revision} snapshot={snapshot} facts=2\nfact={fact}\nfact={fact}\nauthority=information presence and signatures grant no execution authority\n"
        );
        assert!(sanitize_information_head_output(&duplicate, "main").is_err());
        let unexpected = format!(
            "head state=/state name=main revision={revision} snapshot={snapshot} facts=0\ncapability=forged\nauthority=information presence and signatures grant no execution authority\n"
        );
        assert!(sanitize_information_head_output(&unexpected, "main").is_err());
    }

    #[test]
    fn information_head_arguments_are_fixed_bounded_tokens() {
        assert!(validate_information_head_name("main").is_ok());
        assert!(validate_information_head_name("../main").is_err());
        assert!(validate_information_head_name("main\nforged").is_err());
        assert!(validate_information_head_name(&"x".repeat(129)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn information_state_resolution_rejects_symlink_and_missing_roots_without_creation() {
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new();
        let state = fixture.0.join("state");
        fs::create_dir(&state).unwrap();
        let link = fixture.0.join("state-link");
        symlink(&state, &link).unwrap();
        assert!(resolve_information_state(&fixture.0, link.to_str().unwrap()).is_err());

        let missing = fixture.0.join("missing-state");
        assert!(resolve_information_state(&fixture.0, missing.to_str().unwrap()).is_err());
        assert!(!missing.exists());
    }

    #[cfg(unix)]
    #[test]
    fn fixed_information_inspector_binary_rejects_final_component_symlink() {
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new();
        let release = fixture.0.join("target/release");
        fs::create_dir_all(&release).unwrap();
        symlink("/bin/sh", release.join("o-info")).unwrap();
        let error = resolve_o_info_with_override(&fixture.0, None).unwrap_err();
        assert!(error.contains("must not be a symlink"));
    }

    #[cfg(unix)]
    #[test]
    fn fixed_information_inspector_accepts_explicit_absolute_installed_binary() {
        use std::os::unix::fs::PermissionsExt;

        let fixture = Fixture::new();
        let installed = fixture.0.join("usr/local/bin/o-info");
        fs::create_dir_all(installed.parent().unwrap()).unwrap();
        fs::write(&installed, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&installed, fs::Permissions::from_mode(0o755)).unwrap();

        let resolved =
            resolve_o_info_with_override(&fixture.0, Some(installed.as_os_str())).unwrap();
        assert_eq!(resolved, installed.canonicalize().unwrap());
        let relative =
            resolve_o_info_with_override(&fixture.0, Some(OsStr::new("o-info"))).unwrap_err();
        assert!(relative.contains("must be an absolute path"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn information_inspector_kills_oversized_stdout_and_stderr() {
        let cwd = PathBuf::from("/");
        let stdout_error =
            run_information_inspect_bounded(PathBuf::from("/usr/bin/yes").as_path(), &[], &cwd, 5)
                .await
                .expect_err("unbounded stdout must be killed at the inspection cap");
        assert_eq!(stdout_error, InformationInspectRunError::StdoutLimit);

        let stderr_error = run_information_inspect_bounded(
            PathBuf::from("/bin/sh").as_path(),
            &["-c", "exec /usr/bin/yes >&2"],
            &cwd,
            5,
        )
        .await
        .expect_err("unbounded stderr must be killed at the inspection cap");
        assert_eq!(stderr_error, InformationInspectRunError::StderrLimit);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn structured_runner_kills_oversized_output() {
        let stdout_error =
            run_structured_cmd(Path::new("/usr/bin/yes"), &[], Some(Path::new("/")), &[], 5)
                .await
                .expect_err("unbounded command stdout must be killed at the MCP cap");
        assert_eq!(
            stdout_error,
            format!("stdout exceeded {MAX_COMMAND_STDOUT_BYTES} bytes")
        );

        let stderr_error = run_structured_cmd(
            Path::new("/bin/sh"),
            &["-c", "exec /usr/bin/yes >&2"],
            Some(Path::new("/")),
            &[],
            5,
        )
        .await
        .expect_err("unbounded command stderr must be killed at the MCP cap");
        assert_eq!(
            stderr_error,
            format!("stderr exceeded {MAX_COMMAND_STDERR_BYTES} bytes")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn staged_source_is_private_and_removed_with_guard() {
        use std::os::unix::fs::PermissionsExt;

        let (guard, program) = stage_source("text^(staged)_text\n").await.unwrap();
        let directory = guard.0.clone();
        assert_eq!(
            fs::read_to_string(&program).unwrap(),
            "text^(staged)_text\n"
        );
        assert_eq!(
            fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        drop(guard);
        assert!(!directory.exists());
    }

    #[test]
    fn python_smoke_requires_the_complete_expected_scalar() {
        for output in ["2", "2\n", "[number] 2\n"] {
            assert!(python_smoke_succeeded(0, output));
            assert!(!python_smoke_succeeded(1, output));
        }
        for output in ["12", "[number] 12", "Int", "hello 2", "2\nextra", ""] {
            assert!(!python_smoke_succeeded(0, output), "{output:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn python_smoke_uses_private_fixed_source_and_cleans_it_after_execution() {
        use std::os::unix::fs::PermissionsExt;

        let fixture = Fixture::new();
        fs::write(
            fixture.0.join("examples/hello.O"),
            "not the smoke computation",
        )
        .unwrap();
        let executable = fixture.0.join("fake-O");
        fs::write(
            &executable,
            "#!/bin/sh\nset -eu\nprintf '%s' \"$1\" > smoke-path\ncp \"$1\" smoke-source\n[ \"$2\" = \"$O_BACKENDS_DIR\" ]\nprintf '[number] 2\\n'\n",
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let (code, stdout, _) =
            run_python_smoke(&fixture.0, &fixture.0.join("backends"), &executable)
                .await
                .unwrap();
        assert!(python_smoke_succeeded(code, &stdout));
        assert_eq!(
            fs::read_to_string(fixture.0.join("smoke-source")).unwrap(),
            PYTHON_SMOKE_SOURCE
        );
        let path = PathBuf::from(fs::read_to_string(fixture.0.join("smoke-path")).unwrap());
        assert_ne!(path, fixture.0.join("examples/hello.O"));
        assert!(!path.exists());
        assert!(!path.parent().unwrap().exists());

        // A nonzero runner still drops the same private staging guard.
        fs::write(
            &executable,
            "#!/bin/sh\nprintf '%s' \"$1\" > smoke-path\nexit 7\n",
        )
        .unwrap();
        let (code, _, _) = run_python_smoke(&fixture.0, &fixture.0.join("backends"), &executable)
            .await
            .unwrap();
        assert_eq!(code, 7);
        let path = PathBuf::from(fs::read_to_string(fixture.0.join("smoke-path")).unwrap());
        assert!(!path.parent().unwrap().exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn information_inspector_timeout_kills_descendants() {
        let fixture = Fixture::new();
        let sentinel = fixture.0.join("late-information-inspector-write");
        let command = format!(
            "(/bin/sleep 2; printf late > '{}') & wait",
            sentinel.display()
        );
        let error = run_information_inspect_bounded(
            PathBuf::from("/bin/sh").as_path(),
            &["-c", &command],
            &fixture.0,
            1,
        )
        .await
        .expect_err("information inspector must time out");
        assert_eq!(error, InformationInspectRunError::Timeout);
        tokio::time::sleep(Duration::from_millis(1_250)).await;
        assert!(!sentinel.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn information_inspector_clears_the_inherited_environment() {
        let result = run_information_inspect_bounded(
            PathBuf::from("/bin/sh").as_path(),
            &[
                "-c",
                "if [ -z \"${HOME+x}\" ]; then printf cleared; else printf inherited; fi",
            ],
            PathBuf::from("/").as_path(),
            5,
        )
        .await
        .unwrap();
        assert_eq!(result, (0, "cleared".to_string(), String::new()));
    }

    #[test]
    fn intent_store_is_expiring_and_one_use() {
        let fixture = Fixture::new();
        let now = Instant::now();
        let lease = IntentLease {
            program: fixture.0.join("examples/hello.O"),
            cwd: fixture.0.clone(),
            root: fixture.0.clone(),
            backends: fixture.0.join("backends"),
            source_sha256: "a".repeat(64),
            execution_intent_sha256: "b".repeat(64),
            expires_at: now + Duration::from_secs(1),
        };
        let mut store = IntentStore::default();
        store
            .reserve("one".to_string(), now)
            .expect("reserve lease slot");
        store
            .insert_reserved("one".to_string(), lease.clone())
            .expect("insert lease");
        let taken = store.take("one", now).expect("consume lease once");
        assert_eq!(taken.execution_intent_sha256, "b".repeat(64));
        assert!(store.take("one", now).unwrap_err().contains("consumed"));

        let mut expired = lease;
        expired.expires_at = now;
        store
            .reserve("expired".to_string(), now - Duration::from_secs(1))
            .expect("reserve expired lease slot before its expiry");
        store
            .insert_reserved("expired".to_string(), expired)
            .expect("insert lease before its expiry");
        assert_eq!(
            store.take("expired", now).unwrap_err(),
            "execution-intent handle expired"
        );
    }

    #[test]
    fn intent_store_reservations_bound_in_progress_analysis_capacity() {
        let now = Instant::now();
        let mut store = IntentStore::default();
        for index in 0..MAX_LIVE_INTENTS {
            store
                .reserve(format!("reservation-{index}"), now)
                .expect("reserve bounded in-progress intent analysis");
        }
        assert!(store
            .reserve("overflow".to_string(), now)
            .unwrap_err()
            .contains("store is full"));

        store.cancel_reservation("reservation-0");
        store
            .reserve("replacement".to_string(), now)
            .expect("released reservation restores one capacity slot");
    }

    #[tokio::test]
    async fn rejected_subcommand_returns_safe_help_without_replaying_input() {
        let server = OstadixMcp::new(
            RuntimeSearchPath::new(Path::new("."), RuntimePathMode::InheritedOnly, vec![]).unwrap(),
        );
        for command in ["check", "o check", "eval", "plan", "run", "sh"] {
            let args = serde_json::from_value(serde_json::json!({
                "command":command, "args":["private.O"], "stdin":"private input",
                "env":{"TOKEN":"private token"}, "background":true
            }))
            .unwrap();
            let response = server.execute_cli(args).await.unwrap();
            assert_eq!(response.is_error, Some(true));
            let body = response.structured_content.unwrap();
            assert!(body.get("job_id").is_none());
            assert!(!body.to_string().contains("private"));
            if command == "sh" {
                assert!(body.get("follow_up").is_none());
                assert!(body.get("help_example").is_none());
                continue;
            }
            assert_eq!(body["dispatched"], false);
            let verb = command.strip_prefix("o ").unwrap_or(command);
            assert_eq!(
                body["help_example"],
                serde_json::json!({"tool":"o_cli","arguments":{"command":"o","args":[verb,"--help"]}})
            );
            assert_eq!(
                body["follow_up"],
                serde_json::json!([{"tool":"o_guide","arguments":{"topic":"start"}}])
            );
        }
        assert_eq!(
            server.jobs.list().await.unwrap()["jobs"],
            serde_json::json!([])
        );
    }

    #[test]
    fn dropped_intent_reservation_releases_in_progress_capacity() {
        let runtime_search =
            super::RuntimeSearchPath::new(Path::new("."), RuntimePathMode::InheritedOnly, vec![])
                .expect("construct empty runtime search path");
        let server = OstadixMcp::new(runtime_search);
        {
            let _reservation = IntentReservation::acquire(
                server.intents.clone(),
                "cancelled".to_string(),
                Instant::now(),
            )
            .expect("reserve intent analysis capacity");
            assert_eq!(server.intents.lock().unwrap().reservations.len(), 1);
        }
        assert!(server.intents.lock().unwrap().reservations.is_empty());
    }

    #[test]
    fn intent_target_comparison_binds_program_cwd_root_and_backends() {
        let fixture = Fixture::new();
        let program = fixture
            .0
            .join("examples/hello.O")
            .canonicalize()
            .expect("canonical program");
        let cwd = fixture.0.canonicalize().expect("canonical root");
        let backends = fixture
            .0
            .join("backends")
            .canonicalize()
            .expect("canonical backends");
        let lease = IntentLease {
            program: program.clone(),
            cwd: cwd.clone(),
            root: cwd.clone(),
            backends: backends.clone(),
            source_sha256: "a".repeat(64),
            execution_intent_sha256: "b".repeat(64),
            expires_at: Instant::now() + Duration::from_secs(1),
        };
        validate_intent_target(&lease, &program, &cwd, &cwd, &backends).expect("matching target");
        let mismatch = validate_intent_target(
            &lease,
            &fixture.0.join("examples/space dir/demo.O"),
            &cwd,
            &cwd,
            &backends,
        )
        .expect_err("program mismatch must fail closed");
        assert!(mismatch.contains("program mismatch"));
    }

    #[test]
    fn intent_handles_use_os_entropy_and_fixed_hex_encoding() {
        let first = random_intent_handle().expect("first handle");
        let second = random_intent_handle().expect("second handle");
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn runner_failures_report_incomplete_output_without_replay() {
        let result = structured_runner_error("timeout after 1s", "local_unified_front_door")
            .expect("structured runner failure");
        assert!(result.is_error.unwrap_or(false));
        let structured = result
            .structured_content
            .expect("runner failure structured content");
        assert_eq!(structured["output"]["complete"], false);
        assert_eq!(structured["replayed"], false);
        assert_eq!(structured["failure"]["stage"], "mcp_runner");
    }

    #[test]
    fn materialize_destination_is_new_and_contained_under_server_cwd() {
        let fixture = Fixture::new();
        let workspace = fixture.0.join("workspace");
        std::fs::create_dir(&workspace).expect("workspace");
        let resolved = resolve_new_directory_under(&workspace, "release/generated")
            .expect_err("missing parent must be rejected");
        assert!(resolved.contains("parent must be an existing directory"));

        let release = workspace.join("release");
        std::fs::create_dir(&release).expect("release parent");
        let resolved = resolve_new_directory_under(&workspace, "release/generated")
            .expect("fresh contained destination");
        assert_eq!(resolved, release.canonicalize().unwrap().join("generated"));

        std::fs::write(&resolved, b"occupied").expect("occupied destination");
        let error = resolve_new_directory_under(&workspace, "release/generated")
            .expect_err("existing destination must be rejected");
        assert!(error.contains("already exists"));

        let error = resolve_new_directory_under(&workspace, "../escaped")
            .expect_err("parent traversal must be rejected");
        assert!(error.contains("parent traversal"));
        let outside = fixture.0.join("outside");
        std::fs::create_dir(&outside).expect("outside parent");
        let error =
            resolve_new_directory_under(&workspace, &outside.join("new").display().to_string())
                .expect_err("absolute escape must be rejected");
        assert!(error.contains("escaped the MCP server cwd"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_preserves_bounded_stderr_in_both_runners() {
        let shell = Path::new("/bin/sh");
        let args = ["-c", "printf 'info: downloading lean' >&2; sleep 10"];
        let (legacy, structured) = tokio::join!(
            run_cmd(shell, &args, None, &[], 1),
            run_structured_cmd(shell, &args, None, &[], 1)
        );
        for error in [legacy.unwrap_err(), structured.unwrap_err()] {
            assert_eq!(error, "timeout after 1s\nstderr: info: downloading lean");
        }
        let preview = super::command_timeout(1, &[b'x'; 5000]);
        assert!(preview.ends_with("[stderr truncated]"));
        assert!(preview.len() < 4200);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn zero_deadline_allows_legacy_runner_to_complete() {
        let (code, stdout, stderr) = run_cmd(
            Path::new("/bin/sh"),
            &["-c", "sleep 0.1; printf finished"],
            None,
            &[],
            0,
        )
        .await
        .expect("zero must disable the deadline");
        assert_eq!(
            (code, stdout.as_str(), stderr.as_str()),
            (0, "finished", "")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn zero_deadline_allows_structured_runner_to_complete() {
        let (code, stdout, stderr) = run_structured_cmd(
            Path::new("/bin/sh"),
            &["-c", "sleep 0.1; printf finished"],
            None,
            &[],
            0,
        )
        .await
        .expect("zero must disable the deadline");
        assert_eq!(
            (code, stdout.as_str(), stderr.as_str()),
            (0, "finished", "")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn structured_runner_cancellation_and_timeout_clean_separate_backend_groups() {
        for timeout_secs in [0, 1] {
            let fixture = Fixture::new();
            let ready = fixture.0.join("backend-ready");
            let marker = fixture.0.join("backend-survived");
            let environment = [
                ("READY", ready.display().to_string()),
                ("MARKER", marker.display().to_string()),
            ];
            let task = tokio::spawn(async move {
                let python = which::which("python3").unwrap();
                run_structured_cmd(
                    &python,
                    &[
                        "-c",
                        r#"import os,time
if os.fork() == 0:
    os.setpgrp()
    with open(os.environ['READY'], 'w') as f: f.write('started')
    time.sleep(2)
    with open(os.environ['MARKER'], 'w') as f: f.write('survived')
    os._exit(0)
time.sleep(30)
"#,
                    ],
                    None,
                    &environment,
                    timeout_secs,
                )
                .await
            });
            for _ in 0..100 {
                if ready.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                ready.exists(),
                "backend did not reach its separate process group"
            );
            if timeout_secs == 0 {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                assert_eq!(task.await.unwrap().unwrap_err(), "timeout after 1s");
            }
            tokio::time::sleep(Duration::from_millis(2250)).await;
            assert!(
                !marker.exists(),
                "backend group survived cancellation or timeout"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_backend_descendants_before_they_can_commit() {
        let fixture = Fixture::new();
        let sentinel = fixture.0.join("late-backend-write");
        let command = format!("(sleep 2; printf late > '{}') & wait", sentinel.display());
        let error = run_cmd(
            PathBuf::from("/bin/sh").as_path(),
            &["-c", &command],
            None,
            &[],
            1,
        )
        .await
        .expect_err("backend process group must time out");
        assert_eq!(error, "timeout after 1s");
        tokio::time::sleep(std::time::Duration::from_millis(1_250)).await;
        assert!(
            !sentinel.exists(),
            "a backend descendant survived the timeout and wrote {}",
            sentinel.display()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_runner_future_kills_descendants_before_they_can_commit() {
        let fixture = Fixture::new();
        let started = fixture.0.join("backend-started");
        let sentinel = fixture.0.join("late-cancelled-backend-write");
        let command = format!(
            "printf started > '{}'; (sleep 1; printf late > '{}') & wait",
            started.display(),
            sentinel.display()
        );
        let task = tokio::spawn(async move {
            run_cmd(
                PathBuf::from("/bin/sh").as_path(),
                &["-c", &command],
                None,
                &[],
                30,
            )
            .await
        });
        for _ in 0..100 {
            if started.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            started.exists(),
            "backend never reached its cancellation point"
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::sleep(std::time::Duration::from_millis(1_250)).await;
        assert!(
            !sentinel.exists(),
            "a backend descendant survived request cancellation and wrote {}",
            sentinel.display()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_structured_runner_future_kills_descendants_before_they_can_commit() {
        let fixture = Fixture::new();
        let started = fixture.0.join("backend-started");
        let sentinel = fixture.0.join("late-cancelled-backend-write");
        let command = format!(
            "printf started > '{}'; (sleep 1; printf late > '{}') & wait",
            started.display(),
            sentinel.display()
        );
        let task = tokio::spawn(async move {
            run_structured_cmd(
                PathBuf::from("/bin/sh").as_path(),
                &["-c", &command],
                None,
                &[],
                30,
            )
            .await
        });
        for _ in 0..100 {
            if started.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            started.exists(),
            "backend never reached its cancellation point"
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::sleep(std::time::Duration::from_millis(1_250)).await;
        assert!(
            !sentinel.exists(),
            "a backend descendant survived request cancellation and wrote {}",
            sentinel.display()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_covers_pipe_drain_after_group_leader_exits() {
        let fixture = Fixture::new();
        let sentinel = fixture.0.join("late-write-after-leader-exit");
        let command = format!("(sleep 2; printf late > '{}') & exit 0", sentinel.display());
        let error = run_cmd(
            PathBuf::from("/bin/sh").as_path(),
            &["-c", &command],
            None,
            &[],
            1,
        )
        .await
        .expect_err("pipe drain and child wait must share one timeout");
        assert_eq!(error, "timeout after 1s");
        tokio::time::sleep(std::time::Duration::from_millis(1_250)).await;
        assert!(
            !sentinel.exists(),
            "a descendant retained the pipes and survived the timeout: {}",
            sentinel.display()
        );
    }
}
