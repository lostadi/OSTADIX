// ─────────────────────────────────────────────────────────────────────────────
// crates/ostadix-api/src/scheduler.rs
//
// STEP-4: Autonomous scheduler — buffered, concurrent, disk-cached Request
// dispatch for Policy::Autonomous.
//
// Provides:
//   DiskCache            — persistent on-disk cache keyed by fingerprint hex
//   AutonomousScheduler  — concurrent topological dispatch of Nix-family Requests
//
// Architecture:
//   Under Policy::Autonomous, non-Eval Requests are buffered by the Evaluator
//   instead of being executed immediately. At force points (exit of an
//   autonomous(...) block, explicit now(), document end), the Evaluator calls
//   execute_batch() here. The scheduler:
//     1. Collects the full transitive closure of all buffered root Requests.
//     2. Pre-populates results from the two-level cache (L1 memory, L2 disk).
//     3. Builds a dependency graph (fingerprint → dep fingerprints).
//     4. Executes remaining requests in topological waves, dispatching
//        independent nodes as concurrent std::threads (up to `parallelism`
//        at a time per wave).
//
//   RequestKind::Eval is excluded from this path. Eval requests need exclusive
//   `&mut` access to the Evaluator's ProcessRegistry (`Send + !Sync`) via the
//   non-`Send` `eval_fn` callback. They are executed eagerly even under
//   Autonomous policy, bypassing the buffer. Full Eval-level parallelism is a
//   STEP5 goal; an `eval_fn` callback parameter is provided on execute_batch
//   so the wiring can be added later without changing the public API.
//
// Cache layout:
//   {cache_dir}/{cache-key}.json — canonical lowercase SHA-256 fingerprints
//   stay verbatim; other public/wire keys use a domain-separated hash.
//   Writes use atomic rename (tmp → final) to avoid partial-write corruption.
//   The default cache dir is $XDG_CACHE_HOME/o-lang/sched, falling back to
//   ~/.cache/o-lang/sched or $TMPDIR/o-lang-cache/sched.
//
// Parallelism:
//   Defaults to min(available_cpus, 8) to avoid overwhelming the Nix daemon.
//   Can be overridden via AutonomousScheduler::with_parallelism.
// ─────────────────────────────────────────────────────────────────────────────

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use std::thread;

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::nix_ops;
use crate::value::{fingerprint_preview, OValue, RequestKind};

type EvalRequestCallback<'a> = dyn FnMut(&OValue) -> Result<OValue> + 'a;
type SharedNixLease = Arc<Result<crate::runtime_exec::RuntimeCommandLease, String>>;

fn cache_file_stem(fingerprint: &str) -> String {
    let is_canonical = fingerprint.len() == 64
        && fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'));
    if is_canonical {
        return fingerprint.to_string();
    }

    let mut hasher = Sha256::new();
    hasher.update(b"ostadix/scheduler-cache-key/v1\0");
    hasher.update(fingerprint.as_bytes());
    format!("~sha256-{}", hex::encode(hasher.finalize()))
}

fn capture_shared_nix_lease() -> SharedNixLease {
    Arc::new(
        crate::runtime_exec::RuntimeCommandLease::capture("nix")
            .map_err(|error| format!("{error:#}")),
    )
}

fn require_shared_nix_lease(
    shared: Option<&SharedNixLease>,
) -> Result<&crate::runtime_exec::RuntimeCommandLease> {
    match shared.map(|lease| lease.as_ref()) {
        Some(Ok(lease)) => Ok(lease),
        Some(Err(error)) => Err(anyhow!(error.clone())),
        None => bail!("Nix request has no perform-time runtime command authority"),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// DiskCache
// ═════════════════════════════════════════════════════════════════════════════

/// Persistent on-disk cache for Request execution results.
///
/// Layout: `{dir}/{cache-key}.json` — one file per cached result. Canonical
/// lowercase SHA-256 fingerprints retain their historical filename; every
/// other public/wire key is mapped to a bounded domain-separated hash.
/// Serialization: serde_json for readable cache files. Backend IPC uses
/// canonical CBOR frames over the same OValue schema.
///
/// Failure modes are intentionally soft:
///   - A read miss or parse error falls through to re-execution.
///   - A write error is logged to stderr but never propagates to the caller.
///   - Partial writes are avoided by atomic write-then-rename.
pub struct DiskCache {
    dir: PathBuf,
}

impl DiskCache {
    /// Open or create a cache at `dir`. Creates all missing parent directories.
    pub fn new(dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create disk cache dir: {}", dir.display()))?;
        Ok(Self { dir })
    }

    /// The default cache directory:
    ///   $XDG_CACHE_HOME/o-lang/sched   (if XDG_CACHE_HOME is set)
    ///   ~/.cache/o-lang/sched           (if HOME is set)
    ///   $TMPDIR/o-lang-cache/sched      (fallback)
    pub fn default_dir() -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
            return PathBuf::from(xdg).join("o-lang").join("sched");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".cache")
                .join("o-lang")
                .join("sched");
        }
        std::env::temp_dir().join("o-lang-cache").join("sched")
    }

    /// Look up `fingerprint` in the cache. Returns `None` on miss or any error.
    pub fn get(&self, fingerprint: &str) -> Option<OValue> {
        let path = self
            .dir
            .join(format!("{}.json", cache_file_stem(fingerprint)));
        let bytes = fs::read(&path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Write `value` to the cache under `fingerprint`.
    ///
    /// Uses an atomic write-then-rename sequence. Errors are printed to stderr
    /// and silently swallowed — a cache write failure must never abort a build.
    pub fn put(&self, fingerprint: &str, value: &OValue) {
        let fp_short = fingerprint_preview(fingerprint);
        let file_stem = cache_file_stem(fingerprint);
        let path = self.dir.join(format!("{file_stem}.json"));
        let tmp = self.dir.join(format!("{file_stem}.json.tmp"));

        match serde_json::to_vec(value) {
            Err(e) => {
                eprintln!("[o-lang scheduler] cache serialize failed for {fp_short}: {e}");
            }
            Ok(bytes) => {
                if let Err(e) = fs::write(&tmp, &bytes) {
                    eprintln!("[o-lang scheduler] cache write failed for {fp_short}: {e}");
                    return;
                }
                if let Err(e) = fs::rename(&tmp, &path) {
                    eprintln!("[o-lang scheduler] cache rename failed for {fp_short}: {e}");
                    let _ = fs::remove_file(&tmp);
                }
            }
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Dependency graph helpers
// ═════════════════════════════════════════════════════════════════════════════

/// Recursively collect all Request values reachable from `req` through its
/// source chain. Inserts `fingerprint → OValue` into `out`. Deduplicates by
/// fingerprint so visiting a node twice is a no-op.
///
/// Terminates when the source is not a Request (NixExpr, Derivation, etc.).
pub fn collect_transitive_requests(req: &OValue, out: &mut HashMap<String, OValue>) {
    let mut unused_order = Vec::new();
    // Historical inspection API collects the first request for each key.
    let _ = collect_transitive_requests_ordered(req, out, &mut unused_order);
}

/// Follows only direct request dependencies, never values stored in a thunk.
fn request_chain_contains(mut value: &OValue, predicate: fn(&RequestKind) -> bool) -> bool {
    while let OValue::Request { kind, source, .. } = value {
        if predicate(kind) {
            return true;
        }
        value = source;
    }
    false
}

pub(crate) fn contains_eval(value: &OValue) -> bool {
    request_chain_contains(value, |kind| matches!(kind, RequestKind::Eval { .. }))
}

/// Only an unguarded dry run is eligible for a Nix worker. The evaluator
/// owns live activation authority, and Eval callbacks cannot stand in for it.
pub(crate) fn contains_local_activation(value: &OValue) -> bool {
    request_chain_contains(value, |kind| {
        matches!(
            kind,
            RequestKind::Activate { dry_run: false, .. }
                | RequestKind::Activate {
                    authority: Some(_),
                    ..
                }
        )
    })
}

fn check_activation(value: &OValue) -> Result<()> {
    if contains_local_activation(value) {
        bail!("autonomous scheduler cannot perform real or guarded activation");
    }
    Ok(())
}

// collect unique requests in deterministic post-order (dependencies before
// dependents, roots in slice order) so ready waves and serial eval picks never
// depend on HashMap/HashSet hash seeds.
fn collect_transitive_requests_ordered(
    req: &OValue,
    out: &mut HashMap<String, OValue>,
    order: &mut Vec<String>,
) -> Option<String> {
    if let OValue::Request {
        fingerprint,
        source,
        ..
    } = req
    {
        if let Some(first) = out.get(fingerprint) {
            // The public batch result cannot represent two different Eval
            // inputs with one key, including beneath a repeated Nix parent.
            return ((contains_eval(req) || contains_eval(first))
                && req.canonical_bytes() != first.canonical_bytes())
            .then(|| fingerprint.clone());
        }
        out.insert(fingerprint.clone(), req.clone());
        let conflict = collect_transitive_requests_ordered(source, out, order);
        order.push(fingerprint.clone());
        return conflict;
    }
    None
}

/// Build a dependency graph from a fingerprint-indexed request map.
///
/// Returns `HashMap<fp, Vec<dep_fp>>` where each `dep_fp` is the fingerprint
/// of a request that must complete before `fp` can start. A request's only
/// structural dep is its direct source (if the source itself is a Request);
/// deeper nesting is handled by the topological loop iterating to fixpoint.
fn build_dep_graph(all: &HashMap<String, OValue>) -> HashMap<String, Vec<String>> {
    let mut graph: HashMap<String, Vec<String>> = HashMap::new();
    for (fp, req) in all {
        if let OValue::Request { source, .. } = req {
            let dep = if let OValue::Request {
                fingerprint: dep_fp,
                ..
            } = source.as_ref()
            {
                // Only add the dep if it is in our batch (it might be a
                // pre-existing request that's already cached; we don't need
                // to track it as a pending dep in that case).
                if all.contains_key(dep_fp) {
                    vec![dep_fp.clone()]
                } else {
                    vec![]
                }
            } else {
                vec![] // source is a plain value, no request dep
            };
            graph.insert(fp.clone(), dep);
        }
    }
    graph
}

/// Resolve the source value of a request, substituting any Request source
/// with the result already in `resolved`.
///
/// Used just before dispatching a thread: the thread receives the concrete
/// value to act on (NixExpr, Derivation, StorePath, ...) rather than a
/// Request reference.
fn resolve_source(req: &OValue, resolved: &HashMap<String, OValue>) -> Result<OValue> {
    match req {
        OValue::Request { source, .. } => match source.as_ref() {
            OValue::Request { fingerprint, .. } => {
                resolved.get(fingerprint).cloned().ok_or_else(|| {
                    let short = fingerprint_preview(fingerprint);
                    anyhow!("scheduler: dep {short} not yet resolved (BUG: should be ready)")
                })
            }
            other => Ok(other.clone()),
        },
        other => bail!(
            "resolve_source expected a Request, got {}",
            other.type_name()
        ),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// AutonomousScheduler
// ═════════════════════════════════════════════════════════════════════════════

/// STEP-4 autonomous scheduler for concurrent, disk-cached Request dispatch.
///
/// Handles `RequestKind::Instantiate`, `Realise`, and unprivileged dry
/// activation. Eval and real activation requests are not handled here because
/// they need evaluator-local process or authority state.
///
/// Call `execute_batch` at force points (end of an `autonomous(...)` block,
/// explicit `now()`, document end) to flush all buffered roots.
pub struct AutonomousScheduler {
    /// L1 in-memory cache (fingerprint → result). Survives the lifetime of
    /// the Evaluator; wiped when the Evaluator is dropped.
    pub(crate) mem_cache: HashMap<String, OValue>,
    /// Callback results never share the Nix fingerprint or disk namespace.
    eval_results: HashMap<[u8; 32], OValue>,
    /// L2 persistent on-disk cache. `None` if the cache directory could not be
    /// created (read-only filesystem, running in a container without a home
    /// directory, etc.).
    disk_cache: Option<DiskCache>,
    /// Maximum number of concurrent threads per dispatch wave.
    pub(crate) parallelism: usize,
    #[cfg(test)]
    nix_lease_capture: fn() -> SharedNixLease,
}

impl AutonomousScheduler {
    /// Create a scheduler with the default disk cache and auto-detected
    /// parallelism (min(CPU count, 8)).
    pub fn new() -> Self {
        let parallelism = thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(4);
        // No disk cache under wasm: WASI preview1 has no meaningful
        // persistent disk without explicit preopens, and `default_dir()`'s
        // `std::env::temp_dir()` fallback panics (`unreachable`) there. A
        // missing disk cache degrades gracefully to mem-cache-only, same as
        // any other environment where the cache dir can't be created.
        #[cfg(target_family = "wasm")]
        let disk_cache = None;
        #[cfg(not(target_family = "wasm"))]
        let disk_cache = DiskCache::new(DiskCache::default_dir()).ok();
        Self {
            mem_cache: HashMap::new(),
            eval_results: HashMap::new(),
            disk_cache,
            parallelism,
            #[cfg(test)]
            nix_lease_capture: capture_shared_nix_lease,
        }
    }

    /// Create a scheduler that writes its disk cache to a specific directory.
    /// Useful for tests and for cases where the default XDG path is wrong.
    pub fn with_cache_dir(dir: PathBuf) -> Result<Self> {
        let parallelism = thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(4);
        Ok(Self {
            mem_cache: HashMap::new(),
            eval_results: HashMap::new(),
            disk_cache: Some(DiskCache::new(dir)?),
            parallelism,
            #[cfg(test)]
            nix_lease_capture: capture_shared_nix_lease,
        })
    }

    /// Override the parallelism cap. Useful in tests or on machines where
    /// the default 8-thread cap is wrong.
    pub fn with_parallelism(mut self, n: usize) -> Self {
        self.parallelism = n.max(1);
        self
    }

    /// Create a scheduler with no disk cache. For tests and ephemeral runs.
    #[cfg(test)]
    pub fn no_disk() -> Self {
        Self {
            mem_cache: HashMap::new(),
            eval_results: HashMap::new(),
            disk_cache: None,
            parallelism: 2,
            nix_lease_capture: capture_shared_nix_lease,
        }
    }

    // ── Cache access ──────────────────────────────────────────────────────────

    /// Look up a Nix fingerprint in L1 then L2. Eval results are only
    /// returned by `execute_batch` with a supplied callback.
    pub fn cache_get(&mut self, fingerprint: &str) -> Option<OValue> {
        if let Some(v) = self.mem_cache.get(fingerprint) {
            return Some(v.clone());
        }
        if let Some(disk) = &self.disk_cache {
            if let Some(v) = disk.get(fingerprint) {
                self.mem_cache.insert(fingerprint.to_string(), v.clone());
                return Some(v);
            }
        }
        None
    }

    fn cache_put(&mut self, fingerprint: &str, value: OValue) {
        if let Some(disk) = &self.disk_cache {
            disk.put(fingerprint, &value);
        }
        self.mem_cache.insert(fingerprint.to_string(), value);
    }

    // ── Batch execution ───────────────────────────────────────────────────────

    /// Execute a batch of root Requests concurrently, respecting dependencies.
    ///
    /// Step-by-step:
    ///   1. Collect the full transitive closure of all requests from `roots`.
    ///   2. Pre-populate results for cache hits (L1 → L2 lookup).
    ///   3. Build a DAG (fingerprint → dep_fingerprints).
    ///   4. Loop until all requests are resolved:
    ///      a. Find "ready" nodes (all deps already resolved).
    ///      b. Dispatch Instantiate, Realise, and dry Activate concurrently.
    ///      c. Execute Eval through `eval_fn` one at a time.
    ///      d. Collect thread/callback results, update cache.
    ///
    /// Returns a fingerprint → OValue map covering every request in the closure.
    ///
    /// `eval_fn` is `None` in the common case where the batch contains no Eval
    /// requests. If Eval requests are encountered and `eval_fn` is None, the
    /// method returns an error, including on cache hits. The callback owns
    /// dispatch and purity policy. For cacheable values, use the same callback
    /// semantics throughout this scheduler's lifetime. The callback can observe
    /// the entire request, so all its canonical bytes participate in reuse.
    pub fn execute_batch(
        &mut self,
        roots: &[OValue],
        mut eval_fn: Option<&mut EvalRequestCallback<'_>>,
    ) -> Result<HashMap<String, OValue>> {
        // 1. Collect all unique requests in canonical post-order (dependencies
        //    before dependents, roots in slice order).
        let mut all: HashMap<String, OValue> = HashMap::new();
        let mut canonical_order: Vec<String> = Vec::new();
        for root in roots {
            // Check every original chain before conflating repeated IDs.
            check_activation(root)?;
            if let Some(fp) =
                collect_transitive_requests_ordered(root, &mut all, &mut canonical_order)
            {
                bail!(
                    "ambiguous Eval fingerprint in batch: {}",
                    fingerprint_preview(&fp)
                );
            }
        }
        if all.is_empty() {
            return Ok(HashMap::new());
        }

        // 2. Eval requires an explicit callback even when the request is cached.
        // Keep authority-bearing requests and unsafe dependencies on the live
        // callback path. A Nix parent cannot reuse a generic fingerprint hit
        // in place of an Eval dependency's result.
        let mut resolved: HashMap<String, OValue> = HashMap::new();
        let mut eval_keys = HashMap::new();
        for fp in &canonical_order {
            let req = &all[fp];
            let result = if let OValue::Request {
                kind: RequestKind::Eval { .. },
                source,
                ..
            } = req
            {
                if eval_fn.is_none() {
                    bail!("autonomous scheduler: Eval request requires an eval_fn callback");
                }
                if !matches!(source.as_ref(), OValue::Thunk { .. }) {
                    bail!("autonomous scheduler: Eval source must be a Thunk");
                }
                if !req.is_cache_safe() {
                    continue;
                }
                let key: [u8; 32] = Sha256::digest(req.canonical_bytes()).into();
                eval_keys.insert(fp, key);
                self.eval_results.get(&key).cloned()
            } else if contains_eval(req) {
                None
            } else {
                self.cache_get(fp)
            };
            if let Some(value) = result {
                resolved.insert(fp.clone(), value);
            }
        }

        // 3. Build dependency graph for the remaining work.
        let dep_graph = build_dep_graph(&all);

        // 4. Topological dispatch loop.
        let mut pending: HashSet<String> = canonical_order
            .iter()
            .filter(|fp| !resolved.contains_key(*fp))
            .cloned()
            .collect();
        let mut nix_lease: Option<SharedNixLease> = None;
        let mut first_failure: Option<anyhow::Error> = None;

        while !pending.is_empty() {
            // Find nodes whose deps are all resolved, preserving canonical order.
            let ready: Vec<String> = canonical_order
                .iter()
                .filter(|fp| {
                    pending.contains(*fp)
                        && dep_graph
                            .get(*fp)
                            .map(|deps| deps.iter().all(|d| resolved.contains_key(d)))
                            .unwrap_or(true)
                })
                .cloned()
                .collect();

            if ready.is_empty() {
                if let Some(error) = first_failure {
                    return Err(error);
                }
                let sample_pending: Vec<&String> = canonical_order
                    .iter()
                    .filter(|fp| pending.contains(*fp))
                    .take(3)
                    .collect();
                bail!(
                    "autonomous scheduler: dependency stall ({} pending, 0 ready). \
                     Possible cycle. Pending fingerprints: {:?}",
                    pending.len(),
                    sample_pending
                );
            }

            // Classify ready nodes into thread-dispatchable vs serial.
            let mut threadable: Vec<String> = Vec::new();
            let mut serial: Vec<String> = Vec::new();
            for fp in &ready {
                if let Some(OValue::Request { kind, .. }) = all.get(fp) {
                    match kind {
                        RequestKind::Instantiate | RequestKind::Realise => {
                            threadable.push(fp.clone())
                        }
                        RequestKind::Activate {
                            dry_run: true,
                            authority: None,
                            ..
                        } => threadable.push(fp.clone()),
                        RequestKind::Eval { .. } => serial.push(fp.clone()),
                        RequestKind::Activate { .. } => {
                            bail!("activation cannot be dispatched to an Eval callback")
                        }
                    }
                }
            }

            // ── Concurrent dispatch for Nix-family requests ───────────────────
            // Dispatch one wave of up to `parallelism` threadable requests.
            // We use a wave (rather than a streaming work-queue) so the receiver
            // loop drains all spawned worker channels (`drop(tx)` followed by
            // `for (fp, result) in rx`) before the next topological iteration or
            // `eval_fn` callback runs, and settles wave outcomes in canonical
            // wave order rather than thread arrival order.
            let wave: Vec<String> = threadable.into_iter().take(self.parallelism).collect();
            if !wave.is_empty() {
                let (tx, rx) = mpsc::channel::<(String, Result<OValue>)>();

                // Resolve and validate every source before acquiring runtime
                // authority. This matches ImmediateExecutor's source-first
                // semantics: a malformed request must not be masked by a
                // missing `nix` executable.
                let mut prepared = Vec::with_capacity(wave.len());
                for fp in &wave {
                    let req = all[fp].clone();
                    let src = resolve_source(&req, &resolved)?;
                    let kind = match &req {
                        OValue::Request { kind, .. } => kind.clone(),
                        _ => unreachable!(),
                    };
                    match &kind {
                        RequestKind::Instantiate => nix_ops::validate_instantiate_source(&src)?,
                        RequestKind::Realise => nix_ops::validate_realise_source(&src)?,
                        _ => {}
                    }
                    prepared.push((fp.clone(), src, kind));
                }

                if nix_lease.is_none()
                    && prepared.iter().any(|(_, _, kind)| {
                        matches!(kind, RequestKind::Instantiate | RequestKind::Realise)
                    })
                {
                    #[cfg(test)]
                    let capture_nix_lease = self.nix_lease_capture;
                    #[cfg(not(test))]
                    let capture_nix_lease = capture_shared_nix_lease;
                    nix_lease = Some(capture_nix_lease());
                }

                for (fp_c, src, kind) in prepared {
                    let tx_c = tx.clone();
                    let nix_lease = nix_lease.clone();

                    thread::spawn(move || {
                        let result = match kind {
                            RequestKind::Instantiate => {
                                require_shared_nix_lease(nix_lease.as_ref()).and_then(|lease| {
                                    nix_ops::instantiate_nix_with_lease(&src, lease)
                                })
                            }
                            RequestKind::Realise => require_shared_nix_lease(nix_lease.as_ref())
                                .and_then(|lease| nix_ops::realise_nix_with_lease(&src, lease)),
                            RequestKind::Activate {
                                ref profile,
                                dry_run: true,
                                authority: None,
                            } => crate::nixos_ops::activate_nix(&src, profile, true),
                            _ => Err(anyhow!(
                                "unexpected kind in concurrent dispatch: {:?}",
                                kind
                            )),
                        };
                        let _ = tx_c.send((fp_c, result));
                    });
                }
                drop(tx); // close; receiver loop below drains all wave senders

                let mut wave_outcomes: HashMap<String, Result<OValue>> =
                    HashMap::with_capacity(wave.len());
                for (fp, result) in rx {
                    let outcome = result.with_context(|| {
                        format!(
                            "autonomous scheduler: request {} failed",
                            fingerprint_preview(&fp)
                        )
                    });
                    wave_outcomes.insert(fp, outcome);
                }

                for fp in &wave {
                    if let Some(outcome) = wave_outcomes.remove(fp) {
                        match outcome {
                            Ok(value) => {
                                if !contains_eval(&all[fp]) {
                                    self.cache_put(fp, value.clone());
                                }
                                resolved.insert(fp.clone(), value);
                            }
                            Err(error) => {
                                if first_failure.is_none() {
                                    first_failure = Some(error);
                                }
                            }
                        }
                    }
                    pending.remove(fp);
                }
            }

            // ── Serial dispatch for Eval requests ─────────────────────────────
            // Process one Eval request per loop iteration. We process one at a
            // time (rather than all serial-ready nodes at once) so that we
            // re-evaluate the ready set after each completion — a resolved Eval
            // might unblock threadable nodes that can then run concurrently in
            // the next wave.
            //
            // `eval_fn` is an independent mutable reference from the caller and
            // does not borrow from `self`, so it can be reborrowed here while
            // `self` is used for memory cache updates below.
            if let Some(fp) = serial.into_iter().next() {
                let req = all[&fp].clone();
                let result = if let Some(ref mut ef) = eval_fn {
                    ef(&req)?
                } else {
                    bail!(
                        "autonomous scheduler: encountered RequestKind::Eval \
                         but no eval_fn callback was provided (fp: {}). \
                         This is a bug — Eval requests should be excluded from \
                         the autonomous buffer.",
                        fingerprint_preview(&fp)
                    )
                };
                if let Some(key) = eval_keys.get(&fp) {
                    if result.is_cache_safe() {
                        self.eval_results.insert(*key, result.clone());
                    }
                }
                resolved.insert(fp.clone(), result);
                pending.remove(&fp);
            }
        }

        match first_failure {
            Some(error) => Err(error),
            None => Ok(resolved),
        }
    }

    /// Execute a single Request using the full scheduler pipeline.
    ///
    /// Convenience wrapper around `execute_batch` for the common case of a
    /// single root with no Eval requests. Returns the result for `req`.
    pub fn execute(&mut self, req: &OValue) -> Result<OValue> {
        let fp = match req {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            other => bail!(
                "AutonomousScheduler::execute expected a Request, got {}",
                other.type_name()
            ),
        };

        check_activation(req)?;
        // Generic hits cannot satisfy Eval or any of its dependents.
        if !contains_eval(req) {
            if let Some(v) = self.cache_get(&fp) {
                return Ok(v);
            }
        }

        let results = self.execute_batch(std::slice::from_ref(req), None)?;
        results.get(&fp).cloned().ok_or_else(|| {
            anyhow!(
                "scheduler: root request {} not in results",
                fingerprint_preview(&fp)
            )
        })
    }
}

impl Default for AutonomousScheduler {
    fn default() -> Self {
        Self::new()
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Tests
// ═════════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::sync::{Arc, Mutex};

    fn panic_if_nix_lease_is_captured() -> SharedNixLease {
        panic!("Nix authority was captured before request validation")
    }

    // ── DiskCache ──────────────────────────────────────────────────────────────

    fn tmp_cache_dir(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("o-lang-sched-test-{tag}"));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn disk_cache_miss_returns_none() {
        let dir = tmp_cache_dir("miss");
        let cache = DiskCache::new(dir).unwrap();
        assert!(cache.get("nonexistent_fingerprint").is_none());
    }

    #[test]
    fn disk_cache_put_then_get_roundtrips_ovalue() {
        let dir = tmp_cache_dir("put-get");
        let cache = DiskCache::new(dir).unwrap();
        let val = OValue::str_("hello from cache");
        cache.put("abc123", &val);
        let got = cache.get("abc123").expect("cache should have hit");
        assert_eq!(got, val);
    }

    #[test]
    fn disk_cache_accepts_a_unicode_fingerprint() {
        let dir = tmp_cache_dir("unicode-fingerprint");
        let cache = DiskCache::new(dir).unwrap();
        let fingerprint = "aαβγδ";
        let value = OValue::int(42);

        cache.put(fingerprint, &value);

        assert_eq!(cache.get(fingerprint), Some(value));
    }

    #[test]
    fn disk_cache_confines_path_bearing_fingerprints() {
        let dir = tmp_cache_dir("path-bearing-fingerprint");
        let outside = dir
            .parent()
            .unwrap()
            .join("o-lang-sched-test-path-escape.json");
        let _ = fs::remove_file(&outside);
        let cache = DiskCache::new(dir).unwrap();
        let fingerprint = "../o-lang-sched-test-path-escape";
        let value = OValue::int(42);

        cache.put(fingerprint, &value);

        assert_eq!(cache.get(fingerprint), Some(value));
        assert!(!outside.exists());
    }

    #[test]
    fn disk_cache_distinguishes_case_folded_noncanonical_fingerprints() {
        let lower_stem = cache_file_stem("abc");
        let upper_stem = cache_file_stem("ABC");
        assert_ne!(lower_stem, upper_stem);
        assert!(lower_stem.starts_with("~sha256-"));
        assert!(upper_stem.starts_with("~sha256-"));

        let dir = tmp_cache_dir("case-folded-fingerprints");
        let cache = DiskCache::new(dir).unwrap();

        cache.put("abc", &OValue::int(1));
        cache.put("ABC", &OValue::int(2));

        assert_eq!(cache.get("abc"), Some(OValue::int(1)));
        assert_eq!(cache.get("ABC"), Some(OValue::int(2)));
    }

    #[test]
    fn disk_cache_preserves_the_canonical_fingerprint_filename() {
        let dir = tmp_cache_dir("canonical-fingerprint");
        let cache = DiskCache::new(dir.clone()).unwrap();
        let fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        cache.put(fingerprint, &OValue::int(42));

        assert!(dir.join(format!("{fingerprint}.json")).is_file());
        assert_eq!(cache.get(fingerprint), Some(OValue::int(42)));
    }

    #[test]
    fn disk_cache_int_roundtrip() {
        let dir = tmp_cache_dir("int");
        let cache = DiskCache::new(dir).unwrap();
        cache.put("fp_int", &OValue::int(42));
        assert_eq!(cache.get("fp_int").unwrap(), OValue::int(42));
    }

    #[test]
    fn disk_cache_put_is_idempotent() {
        // Writing twice: second write wins, no corruption.
        let dir = tmp_cache_dir("idempotent");
        let cache = DiskCache::new(dir).unwrap();
        cache.put("fp", &OValue::int(1));
        cache.put("fp", &OValue::int(2));
        assert_eq!(cache.get("fp").unwrap(), OValue::int(2));
    }

    #[test]
    fn disk_cache_store_path_roundtrip() {
        let dir = tmp_cache_dir("store-path");
        let cache = DiskCache::new(dir).unwrap();
        let sp = OValue::store_path("/nix/store/abc-hello");
        cache.put("sp_fp", &sp);
        assert_eq!(cache.get("sp_fp").unwrap(), sp);
    }

    // ── collect_transitive_requests ────────────────────────────────────────────

    #[test]
    fn collect_single_request_no_chain() {
        let expr = OValue::nix_expr("pkgs.hello", vec![]);
        let req = OValue::request(RequestKind::Instantiate, expr);
        let mut all = HashMap::new();
        collect_transitive_requests(&req, &mut all);
        assert_eq!(all.len(), 1);
        if let OValue::Request { fingerprint, .. } = &req {
            assert!(all.contains_key(fingerprint));
        } else {
            panic!("expected Request");
        }
    }

    #[test]
    fn collect_two_level_chain() {
        let expr = OValue::nix_expr("pkgs.hello", vec![]);
        let inst_req = OValue::request(RequestKind::Instantiate, expr);
        let real_req = OValue::request(RequestKind::Realise, inst_req.clone());

        let mut all = HashMap::new();
        collect_transitive_requests(&real_req, &mut all);
        // Should contain both the Realise and the nested Instantiate.
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn collect_is_idempotent_on_duplicate_roots() {
        let expr = OValue::nix_expr("pkgs.hello", vec![]);
        let req = OValue::request(RequestKind::Instantiate, expr);
        let mut all = HashMap::new();
        collect_transitive_requests(&req, &mut all);
        collect_transitive_requests(&req, &mut all); // second call is a no-op
        assert_eq!(all.len(), 1);
    }

    // ── build_dep_graph ────────────────────────────────────────────────────────

    #[test]
    fn dep_graph_single_request_has_no_deps() {
        let expr = OValue::nix_expr("pkgs.hello", vec![]);
        let req = OValue::request(RequestKind::Instantiate, expr);
        let fp = match &req {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };
        let mut all = HashMap::new();
        all.insert(fp.clone(), req);
        let graph = build_dep_graph(&all);
        assert!(graph[&fp].is_empty());
    }

    #[test]
    fn dep_graph_realise_depends_on_instantiate() {
        let expr = OValue::nix_expr("pkgs.hello", vec![]);
        let inst_req = OValue::request(RequestKind::Instantiate, expr);
        let real_req = OValue::request(RequestKind::Realise, inst_req.clone());

        let inst_fp = match &inst_req {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };
        let real_fp = match &real_req {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };

        let mut all = HashMap::new();
        all.insert(inst_fp.clone(), inst_req);
        all.insert(real_fp.clone(), real_req);

        let graph = build_dep_graph(&all);
        assert!(graph[&inst_fp].is_empty(), "Instantiate has no Request dep");
        assert_eq!(
            graph[&real_fp],
            vec![inst_fp],
            "Realise depends on Instantiate"
        );
    }

    // ── AutonomousScheduler: cache lookup ─────────────────────────────────────

    #[test]
    fn scheduler_mem_cache_hit_bypasses_execution() {
        let mut sched = AutonomousScheduler::no_disk();
        let expr = OValue::nix_expr("pkgs.hello", vec![]);
        let req = OValue::request(RequestKind::Instantiate, expr);
        let fp = match &req {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };

        // Seed the in-memory cache with a fake result.
        sched
            .mem_cache
            .insert(fp.clone(), OValue::store_path("/nix/store/fake-cached"));

        // execute() should return the cached value without calling nix.
        let got = sched.execute(&req).unwrap();
        assert_eq!(got, OValue::store_path("/nix/store/fake-cached"));
    }

    #[test]
    fn scheduler_disk_cache_hit_bypasses_execution() {
        let dir = tmp_cache_dir("sched-disk-hit");
        let mut sched = AutonomousScheduler::with_cache_dir(dir).unwrap();
        let expr = OValue::nix_expr("pkgs.hello", vec![]);
        let req = OValue::request(RequestKind::Instantiate, expr);
        let fp = match &req {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };

        // Write result to disk cache.
        let cached_val = OValue::store_path("/nix/store/disk-cached-hello");
        sched.disk_cache.as_ref().unwrap().put(&fp, &cached_val);

        // execute() should find the disk hit, promote to L1, and return it.
        let got = sched.execute(&req).unwrap();
        assert_eq!(got, cached_val);

        // Also verify L1 promotion happened.
        assert!(sched.mem_cache.contains_key(&fp));
    }

    #[test]
    fn scheduler_disk_cache_promoted_to_mem_cache() {
        let dir = tmp_cache_dir("sched-promote");
        let mut sched = AutonomousScheduler::with_cache_dir(dir).unwrap();
        let fp = "aaaa1111".to_string();
        sched
            .disk_cache
            .as_ref()
            .unwrap()
            .put(&fp, &OValue::int(99));

        // First cache_get: L2 hit → promotes to L1.
        let v1 = sched.cache_get(&fp).unwrap();
        assert_eq!(v1, OValue::int(99));
        // L1 now populated.
        assert!(sched.mem_cache.contains_key(&fp));
        // Second call: L1 hit.
        let v2 = sched.cache_get(&fp).unwrap();
        assert_eq!(v2, OValue::int(99));
    }

    // ── execute_batch: Eval request with callback ─────────────────────────────

    #[test]
    fn execute_batch_dispatches_eval_via_callback() {
        let mut sched = AutonomousScheduler::no_disk();

        let thunk = OValue::thunk("x = 1 + 1", vec![]);
        let req = OValue::request(
            RequestKind::Eval {
                lang: "python".to_string(),
                env_id: u32::MAX,
                cacheable: false,
                authority: None,
                permissions: vec![],
            },
            thunk,
        );
        let fp = match &req {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };

        let called = Arc::new(Mutex::new(false));
        let called_c = called.clone();
        let mut eval_fn = move |_req: &OValue| -> Result<OValue> {
            *called_c.lock().unwrap() = true;
            Ok(OValue::int(2))
        };

        let results = sched.execute_batch(&[req], Some(&mut eval_fn)).unwrap();
        assert!(*called.lock().unwrap(), "eval_fn should have been called");
        assert_eq!(results[&fp], OValue::int(2));
    }

    #[test]
    fn execute_batch_errors_on_eval_without_callback() {
        let mut sched = AutonomousScheduler::no_disk();
        let thunk = OValue::thunk("x = 1", vec![]);
        let req = OValue::request(
            RequestKind::Eval {
                lang: "python".to_string(),
                env_id: 0,
                cacheable: false,
                authority: None,
                permissions: vec![],
            },
            thunk,
        );
        let err = sched.execute_batch(&[req], None).unwrap_err();
        assert!(err.to_string().contains("eval_fn"));
    }

    #[test]
    fn execute_batch_empty_roots_returns_empty_map() {
        let mut sched = AutonomousScheduler::no_disk();
        let result = sched.execute_batch(&[], None).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn execute_batch_validates_nix_source_before_capturing_lease() {
        let mut sched = AutonomousScheduler::no_disk();
        sched.nix_lease_capture = panic_if_nix_lease_is_captured;
        let malformed = OValue::request(RequestKind::Instantiate, OValue::int(42));

        let error = sched.execute_batch(&[malformed], None).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("instantiate() expected a NixExpr"),
            "{error:#}"
        );
    }

    // ── execute_batch: pre-cached chain ───────────────────────────────────────

    #[test]
    fn execute_batch_skips_cached_requests() {
        let mut sched = AutonomousScheduler::no_disk();

        let expr = OValue::nix_expr("pkgs.hello", vec![]);
        let inst_req = OValue::request(RequestKind::Instantiate, expr);
        let real_req = OValue::request(RequestKind::Realise, inst_req.clone());

        let inst_fp = match &inst_req {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };
        let real_fp = match &real_req {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };

        // Pre-populate both cache slots. execute_batch should NOT try to call nix.
        let fake_drv = OValue::derivation("/nix/store/fake.drv", vec!["out".into()], vec![]);
        let fake_path = OValue::store_path("/nix/store/fake-hello-out");
        sched.mem_cache.insert(inst_fp.clone(), fake_drv);
        sched.mem_cache.insert(real_fp.clone(), fake_path.clone());

        let results = sched.execute_batch(&[real_req], None).unwrap();
        assert_eq!(results[&real_fp], fake_path);
    }

    // ── execute: wrong input type ─────────────────────────────────────────────

    #[test]
    fn execute_errors_on_non_request() {
        let mut sched = AutonomousScheduler::no_disk();
        let err = sched.execute(&OValue::int(42)).unwrap_err();
        assert!(err.to_string().contains("Request"));
    }

    #[test]
    fn real_and_guarded_activation_never_hit_scheduler_caches_or_callbacks() {
        let dir = tempfile::tempdir().unwrap();
        let mut sched = AutonomousScheduler::with_cache_dir(dir.path().to_owned()).unwrap();
        let mut callback = |_: &OValue| -> Result<OValue> { panic!("unexpected dispatch") };
        let ordinary = OValue::request(RequestKind::Instantiate, OValue::nix_expr("1", vec![]));
        let fp = ordinary.content_identity();
        sched.cache_put(&fp, OValue::int(7));
        sched.mem_cache.clear();

        for (dry_run, authority) in [(false, None), (false, Some("guard")), (true, Some("guard"))] {
            let mut req = OValue::Request {
                kind: RequestKind::Activate {
                    profile: "/unused".into(),
                    dry_run,
                    authority: authority.map(String::from),
                },
                source: Box::new(OValue::Null),
                fingerprint: fp.clone(),
            };
            assert!(sched
                .execute(&req)
                .unwrap_err()
                .to_string()
                .contains("activation"));
            assert!(
                sched.mem_cache.is_empty(),
                "disk result must not be promoted"
            );
            for roots in [vec![req.clone()], vec![ordinary.clone(), req.clone()]] {
                let err = sched
                    .execute_batch(&roots, Some(&mut callback))
                    .unwrap_err();
                assert!(err.to_string().contains("activation"));
            }
            let parent = OValue::request(RequestKind::Realise, req.clone());
            sched
                .mem_cache
                .insert(parent.content_identity(), OValue::int(8));
            assert!(sched
                .execute(&parent)
                .unwrap_err()
                .to_string()
                .contains("activation"));
            sched.mem_cache.clear();
            if let OValue::Request { fingerprint, .. } = &mut req {
                *fingerprint = "uncached".into();
            }
            let err = sched
                .execute_batch(&[req], Some(&mut callback))
                .unwrap_err();
            assert!(err.to_string().contains("activation"));
        }
        assert_eq!(sched.execute(&ordinary).unwrap(), OValue::int(7));
        assert!(sched.eval_results.is_empty());
    }

    #[test]
    fn ordinary_dry_activation_still_reaches_the_nix_worker() {
        let mut sched = AutonomousScheduler::no_disk();
        let req = OValue::request(
            RequestKind::Activate {
                profile: "/unused".into(),
                dry_run: true,
                authority: None,
            },
            OValue::Null,
        );
        let mut callback = |_: &OValue| -> Result<OValue> { panic!("unexpected dispatch") };
        let err = sched
            .execute_batch(&[req], Some(&mut callback))
            .unwrap_err();
        assert!(format!("{err:#}").contains("activate() expected a StorePath"));
    }

    fn callback_request(body: &str) -> OValue {
        OValue::Request {
            kind: RequestKind::Eval {
                lang: "python".into(),
                env_id: 0,
                cacheable: true,
                authority: None,
                permissions: vec![],
            },
            source: Box::new(OValue::Thunk {
                body: body.into(),
                deps: vec![],
                fingerprint: "source".into(),
            }),
            fingerprint: "request".into(),
        }
    }

    #[test]
    fn eval_callback_keys_do_not_alias_other_batches_or_the_nix_cache() {
        let dir = tempfile::tempdir().unwrap();
        let mut sched = AutonomousScheduler::with_cache_dir(dir.path().to_owned()).unwrap();
        let first = callback_request("first");
        let second = callback_request("second");
        sched.cache_put("request", OValue::int(7));
        sched.mem_cache.clear();

        let mut calls = 0;
        let mut callback = |_: &OValue| {
            calls += 1;
            Ok(OValue::int(calls))
        };
        for (request, value) in [(&first, 1), (&second, 2), (&first, 1)] {
            let results = sched
                .execute_batch(std::slice::from_ref(request), Some(&mut callback))
                .unwrap();
            assert_eq!(results["request"], OValue::int(value));
        }
        assert_eq!(calls, 2);
        assert_eq!(sched.cache_get("request"), Some(OValue::int(7)));
        for result in [
            sched.execute(&first),
            sched.execute_batch(&[first], None).map(|_| OValue::Null),
        ] {
            assert!(result.unwrap_err().to_string().contains("eval_fn"));
        }
    }

    #[test]
    fn eval_callback_requires_valid_unambiguous_inputs_before_dispatch() {
        let mut sched = AutonomousScheduler::no_disk();
        let first = callback_request("first");
        let second = callback_request("second");
        let mut malformed = first.clone();
        if let OValue::Request { source, .. } = &mut malformed {
            **source = OValue::Null;
        }
        let mut callback = |_: &OValue| -> Result<OValue> { panic!("must not dispatch") };
        let err = sched
            .execute_batch(&[malformed], Some(&mut callback))
            .unwrap_err();
        assert!(err.to_string().contains("Thunk"));

        let outer = |source| OValue::request(RequestKind::Instantiate, source);
        for batch in [
            vec![first.clone(), second.clone()],
            vec![outer(first.clone()), outer(second.clone())],
        ] {
            let err = sched
                .execute_batch(&batch, Some(&mut callback))
                .unwrap_err();
            assert!(err.to_string().contains("ambiguous Eval fingerprint"));
        }
        let nested = outer(first);
        let OValue::Request { fingerprint, .. } = &nested else {
            unreachable!()
        };
        sched.cache_put(fingerprint, OValue::int(7));
        assert!(sched
            .execute(&nested)
            .unwrap_err()
            .to_string()
            .contains("eval_fn"));
    }

    #[test]
    fn eval_callback_rechecks_live_inputs_and_results() {
        use crate::value::GroupMode;

        let dir = tempfile::tempdir().unwrap();
        let mut sched = AutonomousScheduler::with_cache_dir(dir.path().to_owned()).unwrap();
        let live = OValue::group(GroupMode::Batch, vec![OValue::system("/live")]);
        let mut authority_request = callback_request("value");
        if let OValue::Request {
            kind: RequestKind::Eval { authority, .. },
            ..
        } = &mut authority_request
        {
            *authority = Some("explicit".into());
        }
        let mut dependent = callback_request("value");
        if let OValue::Request { source, .. } = &mut dependent {
            **source = OValue::thunk("value", vec![live.clone()]);
        }
        for request in [authority_request, dependent, callback_request("value")] {
            let mut calls = 0;
            let mut callback = |_: &OValue| {
                calls += 1;
                Ok(if request.is_cache_safe() {
                    live.clone()
                } else {
                    OValue::int(calls)
                })
            };
            for _ in 0..2 {
                sched
                    .execute_batch(std::slice::from_ref(&request), Some(&mut callback))
                    .unwrap();
            }
            assert_eq!(calls, 2);
            assert!(sched.eval_results.is_empty());
            assert!(sched.mem_cache.is_empty());
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn execute_batch_only_caches_safe_eval_in_private_memory() {
        let mut sched = AutonomousScheduler::no_disk();

        let impure_req = OValue::request(
            RequestKind::Eval {
                lang: "python".to_string(),
                env_id: u32::MAX,
                cacheable: false,
                authority: None,
                permissions: vec![],
            },
            OValue::thunk("impure()", vec![]),
        );
        let impure_fp = match &impure_req {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };

        let mut impure_calls = 0usize;
        {
            let mut eval_fn = |_req: &OValue| -> Result<OValue> {
                impure_calls += 1;
                Ok(OValue::int(impure_calls as i64))
            };
            let first = sched
                .execute_batch(std::slice::from_ref(&impure_req), Some(&mut eval_fn))
                .unwrap();
            assert_eq!(first[&impure_fp], OValue::int(1));
            assert!(sched.eval_results.is_empty());
            assert!(
                !sched.mem_cache.contains_key(&impure_fp),
                "non-cacheable Eval must not populate mem_cache"
            );

            let second = sched
                .execute_batch(std::slice::from_ref(&impure_req), Some(&mut eval_fn))
                .unwrap();
            assert_eq!(second[&impure_fp], OValue::int(2));
        }
        assert_eq!(impure_calls, 2);

        let cacheable_req = OValue::request(
            RequestKind::Eval {
                lang: "python".to_string(),
                env_id: u32::MAX,
                cacheable: true,
                authority: None,
                permissions: vec![],
            },
            OValue::thunk("pure()", vec![]),
        );
        let cacheable_fp = match &cacheable_req {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };

        let mut cacheable_calls = 0usize;
        {
            let mut eval_fn = |_req: &OValue| -> Result<OValue> {
                cacheable_calls += 1;
                Ok(OValue::int(99))
            };
            let first = sched
                .execute_batch(std::slice::from_ref(&cacheable_req), Some(&mut eval_fn))
                .unwrap();
            assert_eq!(first[&cacheable_fp], OValue::int(99));
            assert_eq!(sched.eval_results.len(), 1);
            assert!(
                !sched.mem_cache.contains_key(&cacheable_fp),
                "Eval must never populate the generic Nix cache"
            );

            let second = sched
                .execute_batch(std::slice::from_ref(&cacheable_req), Some(&mut eval_fn))
                .unwrap();
            assert_eq!(second[&cacheable_fp], OValue::int(99));
        }
        assert_eq!(cacheable_calls, 1);
    }

    #[test]
    fn execute_batch_dispatches_serial_eval_in_canonical_root_order() {
        let mut sched = AutonomousScheduler::no_disk();
        let roots: Vec<OValue> = (0..8)
            .map(|i| {
                OValue::request(
                    RequestKind::Eval {
                        lang: "python".to_string(),
                        env_id: i,
                        cacheable: false,
                        authority: None,
                        permissions: vec![],
                    },
                    OValue::thunk(format!("step_{i}"), vec![]),
                )
            })
            .collect();
        let expected_fps: Vec<String> = roots
            .iter()
            .map(|r| match r {
                OValue::Request { fingerprint, .. } => fingerprint.clone(),
                _ => panic!(),
            })
            .collect();

        let mut seen_fps: Vec<String> = Vec::new();
        {
            let mut eval_fn = |req: &OValue| -> Result<OValue> {
                if let OValue::Request { fingerprint, .. } = req {
                    seen_fps.push(fingerprint.clone());
                }
                Ok(OValue::int(1))
            };
            sched.execute_batch(&roots, Some(&mut eval_fn)).unwrap();
        }
        assert_eq!(seen_fps, expected_fps);
    }

    #[test]
    fn execute_batch_selects_first_wave_failure_in_canonical_order() {
        let mut sched = AutonomousScheduler::no_disk().with_parallelism(4);
        sched.nix_lease_capture = || Arc::new(Err("synthetic nix lease failure".to_string()));

        let req_a = OValue::request(
            RequestKind::Instantiate,
            OValue::nix_expr("pkgs.alpha", vec![]),
        );
        let req_b = OValue::request(
            RequestKind::Instantiate,
            OValue::nix_expr("pkgs.beta", vec![]),
        );
        let fp_a = match &req_a {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };
        let fp_b = match &req_b {
            OValue::Request { fingerprint, .. } => fingerprint.clone(),
            _ => panic!(),
        };

        let err_ab = sched
            .execute_batch(&[req_a.clone(), req_b.clone()], None)
            .unwrap_err();
        assert!(
            err_ab.to_string().contains(fingerprint_preview(&fp_a)),
            "expected first root fp {} in error: {err_ab:#}",
            fingerprint_preview(&fp_a)
        );

        let err_ba = sched.execute_batch(&[req_b, req_a], None).unwrap_err();
        assert!(
            err_ba.to_string().contains(fingerprint_preview(&fp_b)),
            "expected first root fp {} in error: {err_ba:#}",
            fingerprint_preview(&fp_b)
        );
    }
}
