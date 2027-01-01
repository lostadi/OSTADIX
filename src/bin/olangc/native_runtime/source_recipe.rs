//! Original-source recipe orchestration through the existing capture protocol.
//!
//! Build products are reference/capture evidence. Only the subsequent verified
//! O-core importer produces the native module set; neither stage qualifies a
//! complete runtime, dependency closure, or OSTADIX execution environment.

use super::*;
use std::path::Component;

#[path = "frontend_saved_stage.rs"]
mod frontend_saved_stage;

pub(super) const RECIPE_FORMAT: &str = "ocore-runtime-recipe-v1";
pub(super) const FRONTEND_DIAGNOSTIC: &str = "frontend-diagnostic";
const RECEIPT_SCHEMA: &str = "ocore-native-source-recipe-v1";
const CAPTURE_WORKER: &str = include_str!("../../../../scripts/ocore_runtime_capture.py");
const PRODUCER_REGISTRY: &str = include_str!("../../../../scripts/ocore_producer_registry.json");

// The order consumer uses the same actual compiled producer contract.
pub(super) fn order_producer_registry() -> &'static str {
    PRODUCER_REGISTRY
}
const RUST_PAYLOAD: &str =
    include_str!("../../../../tools/ocore-runtime/rust/payload_inventory.py");

#[derive(Default)]
pub(crate) struct NativeSourceOptions<'a> {
    pub(crate) source: Option<&'a Path>,
    pub(crate) provider_plan: Option<&'a Path>,
    pub(crate) cc: Option<&'a Path>,
    pub(crate) cxx: Option<&'a Path>,
    pub(crate) rustc: Option<&'a Path>,
    pub(crate) cargo: Option<&'a Path>,
    pub(crate) llvm_nm: Option<&'a Path>,
    pub(crate) llvm_dis: Option<&'a Path>,
    pub(crate) unit_inventory: Option<&'a Path>,
    pub(crate) jobs: Option<usize>,
}

impl NativeSourceOptions<'_> {
    pub(super) fn requested(&self) -> bool {
        self.provider_plan.is_some()
            || self.source.is_some()
            || self.cc.is_some()
            || self.cxx.is_some()
            || self.rustc.is_some()
            || self.cargo.is_some()
            || self.llvm_nm.is_some()
            || self.llvm_dis.is_some()
            || self.unit_inventory.is_some()
            || self.jobs.is_some()
    }
}

/// Resolve an as-yet nonexistent output against its real existing parent.
/// In particular, never create missing ancestors before detecting source aliases.
pub(super) fn new_output(path: &Path, source: &Path, recipe: &Path) -> Result<PathBuf> {
    // Compare filesystem identities on both sides. A source path may use a
    // symlinked ancestor (including macOS /var -> /private/var) even when the
    // output's parent has already been resolved to its physical location.
    let source = source
        .canonicalize()
        .context("resolve original source checkout")?;
    let recipe = recipe.canonicalize().context("resolve source recipe")?;
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let name = absolute
        .file_name()
        .context("source recipe output requires a new directory name")?;
    let parent = absolute
        .parent()
        .context("source recipe output has no parent")?
        .canonicalize()
        .context("source recipe output parent must already exist")?;
    let output = parent.join(name);
    if output.starts_with(&source)
        || source.starts_with(&output)
        || recipe.starts_with(&output)
        || output.starts_with(&recipe)
    {
        bail!("source recipe output must be separate from the source checkout and input recipe");
    }
    match fs::symlink_metadata(&output) {
        Ok(_) => bail!(
            "source recipe output must be a new directory: {}",
            output.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect source recipe output"),
    }
    Ok(output)
}

fn inventory_path(build: &Path, requested: Option<&Path>) -> Result<PathBuf> {
    let requested = requested.unwrap_or_else(|| Path::new("unit-inventory.json"));
    let joined = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        build.join(requested)
    };
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    bail!("source recipe unit inventory escapes its build directory");
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    if normalized == build || !normalized.starts_with(build) {
        bail!(
            "source recipe unit inventory must be a generated file inside the new build directory"
        );
    }
    Ok(normalized)
}

fn artifact_record(path: &Path) -> Result<Value> {
    let bytes = fs::read(path).with_context(|| format!("read artifact {}", path.display()))?;
    Ok(json!({"path":path,"sha256":digest(&bytes),"bytes":bytes.len()}))
}

fn write_receipt(output: &Path, receipt: &Value) -> Result<()> {
    fs::write(
        output.join("source-recipe.json"),
        serde_json::to_vec_pretty(receipt)?,
    )
    .context("write original-source orchestration receipt")
}

fn immutable_driver(
    recipe: &Path,
    bytes: &[u8],
    worker: &Path,
    helper: &Path,
    registry: &Path,
) -> Result<()> {
    if fs::read(recipe)? != bytes
        || fs::read(worker)? != CAPTURE_WORKER.as_bytes()
        || fs::read(helper)? != RUST_PAYLOAD.as_bytes()
        || fs::read(registry)? != PRODUCER_REGISTRY.as_bytes()
    {
        bail!("source recipe or embedded capture implementation changed during orchestration");
    }
    Ok(())
}

/// An implementation input held by the compiler-owned producer invocation.
/// All pins are checked before and after a local dispatch. The worker entry
/// additionally executes the exact buffer checked by the selected Python.
/// These pins do not admit remote captures or qualify the interpreter, its
/// libraries, or the worker's later file/helper reads and source/tool checks.
struct SourceCaptureInputPin {
    role: &'static str,
    path: PathBuf,
    sha256: String,
    bytes: usize,
}

impl SourceCaptureInputPin {
    fn new(role: &'static str, path: &Path, bytes: &[u8]) -> Self {
        Self {
            role,
            path: path.to_owned(),
            sha256: digest(bytes),
            bytes: bytes.len(),
        }
    }

    fn check(&self) -> Result<()> {
        let bytes =
            fs::read(&self.path).with_context(|| format!("read source capture {}", self.role))?;
        if bytes.len() != self.bytes || digest(&bytes) != self.sha256 {
            bail!(
                "source capture input changed before dispatch: {}",
                self.role
            );
        }
        Ok(())
    }
}

// This is an execution guard, not a replacement capture implementation. -I
// remains selected, so -c does not add cwd to the isolated interpreter's import
// path. Production worker paths are absolute children of new_output().
// Imports and temporary values stay in a function: the worker executes in the
// actual __main__ module without launcher globals leaking into its namespace.
// SystemExit and uncaught worker exceptions propagate to Python unchanged.
const CAPTURE_WORKER_DRIVER: &str = r#"
def _ostadix_capture_entry():
    import hashlib
    import importlib.machinery
    import sys
    script, expected_bytes, expected_sha256 = sys.argv[1:4]
    expected_bytes = int(expected_bytes)
    with open(script, "rb") as source:
        raw = source.read(expected_bytes + 1)
    if len(raw) != expected_bytes or hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise SystemExit("source capture worker bytes differ before consumption")
    code = compile(raw, script, "exec", dont_inherit=True)
    logical_argv = [script, *sys.argv[4:]]
    namespace = sys.modules["__main__"].__dict__
    del namespace["_ostadix_capture_entry"]
    namespace.update({
        "__name__": "__main__",
        "__file__": script,
        "__package__": None,
        "__spec__": None,
        "__cached__": None,
        "__loader__": importlib.machinery.SourceFileLoader("__main__", script),
    })
    sys.argv = logical_argv
    exec(code, namespace, namespace)
_ostadix_capture_entry()
"#;

struct SourceCapturePaths<'a> {
    recipe: &'a Path,
    source: &'a Path,
    build: &'a Path,
    capture: &'a Path,
    inventory: &'a Path,
    worker: &'a Path,
    helper: &'a Path,
    registry: &'a Path,
}

/// One registered source-production invocation, shared by ordinary recipes and
/// provider staging. Its private fields are deliberately not deserializable:
/// this is an execution request, not a transferable AdmittedCapture.
///
/// Future node transport must supply the complete original source/tool closure
/// and an explicit location/context binding. The descriptive record below does
/// not authorize executing a shell command or trusting a remote report path.
struct SourceCaptureInvocation {
    program: PathBuf,
    argv: Vec<String>,
    logical_worker_argv: Vec<String>,
    inputs: Vec<SourceCaptureInputPin>,
    source: PathBuf,
    original_source: Value,
    toolchain: Value,
    requested_target: String,
    requested_output_kind: String,
}

impl SourceCaptureInvocation {
    fn new(
        paths: SourceCapturePaths<'_>,
        recipe_bytes: &[u8],
        recipe: &Value,
        options: &NativeSourceOptions<'_>,
        jobs: usize,
        selected_python: Option<&Path>,
        requested: (&str, &str),
    ) -> Result<Self> {
        let program = selected_python
            .unwrap_or_else(|| Path::new("python3"))
            .to_owned();
        let mut command = Command::new(&program);
        command
            .arg("-I")
            .arg(paths.worker)
            .arg("capture")
            .arg(paths.recipe)
            .arg("--source")
            .arg(paths.source)
            .arg("--build")
            .arg(paths.build)
            .arg("--output")
            .arg(paths.capture)
            .arg("--jobs")
            .arg(jobs.to_string())
            .arg("--unit-inventory")
            .arg(paths.inventory);
        for (flag, value, default) in [
            ("--cc", options.cc, "clang"),
            ("--cxx", options.cxx, "clang++"),
            ("--rustc", options.rustc, "rustc"),
            ("--cargo", options.cargo, "cargo"),
            ("--llvm-nm", options.llvm_nm, "llvm-nm"),
            ("--llvm-dis", options.llvm_dis, "llvm-dis"),
        ] {
            command
                .arg(flag)
                .arg(value.unwrap_or_else(|| Path::new(default)));
        }
        let argv = command
            .get_args()
            .map(|arg| {
                arg.to_str()
                    .map(str::to_owned)
                    .context("source capture arguments must be UTF-8")
            })
            .collect::<Result<Vec<_>>>()?;
        // Keep every worker argument from the original invocation. Only its
        // interpreter entry changes; receipt argv must show the real launcher.
        let logical_worker_argv = argv[1..].to_vec();
        let worker_input =
            SourceCaptureInputPin::new("capture_worker", paths.worker, CAPTURE_WORKER.as_bytes());
        let mut launcher_argv = vec![
            "-I".to_owned(),
            "-c".to_owned(),
            CAPTURE_WORKER_DRIVER.to_owned(),
            logical_worker_argv[0].clone(),
            worker_input.bytes.to_string(),
            worker_input.sha256.clone(),
        ];
        launcher_argv.extend_from_slice(&logical_worker_argv[1..]);
        Ok(Self {
            program,
            argv: launcher_argv,
            logical_worker_argv,
            inputs: vec![
                SourceCaptureInputPin::new("recipe", paths.recipe, recipe_bytes),
                worker_input,
                SourceCaptureInputPin::new(
                    "producer_registry",
                    paths.registry,
                    PRODUCER_REGISTRY.as_bytes(),
                ),
                SourceCaptureInputPin::new(
                    "rust_payload_helper",
                    paths.helper,
                    RUST_PAYLOAD.as_bytes(),
                ),
            ],
            source: paths.source.to_owned(),
            original_source: recipe["source"].clone(),
            toolchain: recipe["toolchain"].clone(),
            requested_target: requested.0.to_owned(),
            requested_output_kind: requested.1.to_owned(),
        })
    }

    fn required_input_pins(&self) -> &[SourceCaptureInputPin] {
        &self.inputs
    }

    fn description(&self) -> Value {
        let inputs: Vec<_> = self.required_input_pins().iter().map(|input| {
            json!({"role":input.role,"path":input.path,"sha256":input.sha256,"bytes":input.bytes})
        }).collect();
        json!({"schema":"ocore-source-capture-invocation-v1",
            "program":self.program,"argv":self.argv,
            "logical_worker_argv":self.logical_worker_argv,
            "worker_execution":{"mode":"hash-bound-consumed-buffer-v1",
                "launcher_sha256":digest(CAPTURE_WORKER_DRIVER.as_bytes()),
                "scope":"worker entry buffer only; later self/helper reads and interpreter closure remain separate"},
            "implementation_inputs":inputs,
            "source_root":self.source,"original_source_declaration":self.original_source,
            "toolchain_declaration":self.toolchain,
            "requested_target":self.requested_target,"requested_output_kind":self.requested_output_kind,
            "process_context":"inherit-current-process-cwd-and-environment",
            "scope":"compiler-owned local source-production request; declared source/tool identities remain the capture worker's checks; no remote capture admission"})
    }

    fn execute_local(
        &self,
        log: &fs::File,
        process_receipt: &mut Value,
    ) -> Result<std::process::ExitStatus> {
        for input in self.required_input_pins() {
            input.check()?;
        }
        // Inherit stdin/cwd/environment and preserve the existing log routing.
        // No shell, execution deadline, or replay adapter is introduced.
        let execution = (|| -> Result<std::process::ExitStatus> {
            Command::new(&self.program)
                .args(&self.argv)
                .stdout(log.try_clone()?)
                .stderr(log.try_clone()?)
                .status()
                .context("execute hash-bound original-source capture worker")
        })();
        // Record a genuinely returned status before checking custody. A failed
        // postguard must not erase the observed exit or relabel it unknown.
        if let Ok(status) = &execution {
            process_receipt["exit_code"] = json!(status.code());
            process_receipt["success"] = json!(status.success());
        }
        // Check every held input even after a spawn/wait/log-clone error or a
        // nonzero worker exit, before any capture report can be consumed.
        let postguard_errors: Vec<_> = self
            .required_input_pins()
            .iter()
            .filter_map(|input| {
                input
                    .check()
                    .err()
                    .map(|error| format!("{} post-dispatch check: {error:#}", input.role))
            })
            .collect();
        process_receipt["input_postguards"] = json!({
            "success":postguard_errors.is_empty(),"errors":postguard_errors,
        });
        if !postguard_errors.is_empty() {
            let detail = postguard_errors.join("; ");
            return match execution {
                Ok(status) => Err(anyhow::anyhow!(
                    "source capture input postguards failed after worker {status}: {detail}"
                )),
                Err(error) => Err(error.context(format!(
                    "source capture input postguards also failed: {detail}"
                ))),
            };
        }
        execution
    }
}

// Explicit materialized origin tags route receipts, never authenticity or admission.
fn materialized_source_origin_kind(source: &Value) -> Option<&str> {
    match source.get("kind").and_then(Value::as_str) {
        Some(kind @ ("debian-source-v1" | "original-archive-v1")) => Some(kind),
        _ => None,
    }
}

// A failed build can have gigabytes of repeated command lines and diagnostics.
// Read the summary and its byte identity in one pass. Admission below still
// checks the full pinned report and independently replays the capture journal.
#[derive(serde::Deserialize)]
struct CaptureSummary {
    #[serde(default)]
    capture_complete: bool,
    #[serde(default)]
    source: Value,
    #[serde(default)]
    units: Vec<CapturedUnit>,
}

#[derive(serde::Deserialize)]
struct CapturedUnit {
    ir: Option<FrontendProfile>,
}

#[derive(serde::Deserialize)]
struct FrontendProfile {
    target_triple: Option<String>,
    data_layout: Option<String>,
}

fn read_capture_summary(report: &Path, record: &mut Value) -> Result<CaptureSummary> {
    use std::io::{BufReader, Read};

    struct ReportReader {
        file: fs::File,
        hash: Sha256,
        bytes: u64,
    }
    impl Read for ReportReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.file.read(buf)?;
            self.hash.update(&buf[..n]);
            self.bytes += n as u64;
            Ok(n)
        }
    }
    let mut reader = ReportReader {
        file: fs::File::open(report)?,
        hash: Sha256::new(),
        bytes: 0,
    };
    let summary = serde_json::from_reader(BufReader::new(&mut reader));
    // A malformed report is still evidence. Include any unread tail before
    // recording its identity, even when the parser stopped at the first byte.
    if summary.is_err() {
        std::io::copy(&mut reader, &mut std::io::sink())?;
    }
    *record =
        json!({"path":report,"sha256":hex::encode(reader.hash.finalize()),"bytes":reader.bytes});
    summary.with_context(|| format!("read capture summary {}", report.display()))
}

fn frontend_summary(units: &[CapturedUnit], target: &str) -> Value {
    let mut profiles = BTreeMap::new();
    let mut missing = 0usize;
    for unit in units {
        let profile = unit
            .ir
            .as_ref()
            .and_then(|ir| ir.target_triple.as_deref().zip(ir.data_layout.as_deref()));
        match profile {
            Some((triple, layout)) if !triple.is_empty() && !layout.is_empty() => {
                *profiles.entry((triple, layout)).or_insert(0usize) += 1;
            }
            _ => missing += 1,
        }
    }
    let consistent =
        missing == 0 && profiles.len() == 1 && profiles.keys().all(|(triple, _)| *triple == target);
    let observations = profiles.into_iter().map(|((triple, layout), count)| {
        json!({"target_triple":triple, "data_layout":layout, "units":count})
    }).collect::<Vec<_>>();
    json!({"profiles":observations, "captured_units":units.len(), "missing_profiles":missing,
        "matches_requested_target":consistent})
}

// Keep source bytes, output contract, both option sets, and compiler identity
// explicit at the shared native-runtime orchestration boundary.
#[allow(clippy::too_many_arguments)]
pub(super) fn compile_impl(
    recipe_input: &Path,
    recipe_bytes: &[u8],
    target: &str,
    output_kind: &str,
    requested_output: &Path,
    import_options: NativeImportOptions<'_>,
    options: NativeSourceOptions<'_>,
    compiler: &Path,
    stage_only: bool,
    selected_python: Option<&Path>,
) -> Result<Option<StagedComponent>> {
    // Reject configuration/path mistakes before creating any output or running
    // the user-selected original build. Pins remain the capture worker's check.
    let frontend_only = output_kind == FRONTEND_DIAGNOSTIC;
    if frontend_only {
        if stage_only
            || options.provider_plan.is_some()
            || import_options.llvm_library.is_some()
            || import_options.llvm_sha256.is_some()
            || import_options.tls_profile.is_some()
            || import_options.atomic_profile.is_some()
            || import_options.wide_volatile_profile.is_some()
            || import_options.linux_syscall_profile.is_some()
            || !import_options.dependencies.is_empty()
        {
            bail!("frontend-diagnostic does not accept provider plans, dependencies or import options");
        }
        if target.split('-').any(|s| {
            s.is_empty()
                || !s
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.'))
        }) {
            bail!("frontend-diagnostic requires the exact emitted LLVM target string");
        }
    } else {
        architecture(target)?;
        if !matches!(output_kind, "ir" | "obj") {
            bail!("native runtime output must be ir or obj");
        }
    }
    if import_options.llvm_library.is_some() != import_options.llvm_sha256.is_some() {
        bail!("explicit LLVM parser library and SHA-256 must be supplied together");
    }
    let jobs = options.jobs.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
    });
    if jobs == 0 {
        bail!("--native-runtime-jobs must be positive");
    }
    let source = options
        .source
        .context("original-source recipe requires --native-runtime-source CHECKOUT")?
        .canonicalize()
        .context("resolve original source checkout")?;
    if !source.is_dir() {
        bail!("original source checkout must be a directory");
    }
    let recipe = recipe_input
        .canonicalize()
        .context("resolve source recipe")?;
    if !recipe.is_file() || fs::read(&recipe)? != recipe_bytes {
        bail!("input source recipe changed before capture");
    }
    let output = new_output(requested_output, &source, &recipe)?;
    let build = output.join("build");
    let capture = output.join("capture");
    let lowered = output.join("lowered");
    let inventory = inventory_path(&build, options.unit_inventory)?;
    fs::create_dir(&output).context("create new original-source output directory")?;

    // Preserve the registered helper's script-relative lookup without relying
    // on a repository checkout next to the installed olangc executable.
    let worker = output.join("driver/scripts/ocore_runtime_capture.py");
    let registry = output.join("driver/scripts/ocore_producer_registry.json");
    let helper = output.join("driver/tools/ocore-runtime/rust/payload_inventory.py");
    let mut receipt = json!({"schema":RECEIPT_SCHEMA,"stage":"capture","success":false,
        "recipe":{"path":recipe,"sha256":digest(recipe_bytes),"bytes":recipe_bytes.len()},
        "source":source,"build":build,"capture_directory":capture,"lowered_directory":lowered,
        "requested_target":target,"output_kind":output_kind,"unit_inventory":inventory,
        "capture_worker":{"path":worker,"sha256":digest(CAPTURE_WORKER.as_bytes()),"bytes":CAPTURE_WORKER.len()},
        "producer_registry":{"path":registry,"sha256":digest(PRODUCER_REGISTRY.as_bytes()),"bytes":PRODUCER_REGISTRY.len()},
        "rust_payload_helper":{"path":helper,"sha256":digest(RUST_PAYLOAD.as_bytes()),"bytes":RUST_PAYLOAD.len()},
        "capture_process":null,"capture_report":null,"lowering_receipt":null,
        "worker_capture_complete":false,"capture_complete":false,"lowering_complete":false,
        "dependency_closure_complete":false,"artifact_complete":false,"link_performed":false,
        "native_execution_qualified":false,"runtime_complete":false,
        "scope":"original source build capture followed by independently verified O-core unit lowering; reference build products do not qualify owned native runtime execution"});
    if frontend_only {
        receipt["schema"] = json!("ocore-source-frontend-diagnostic-v1");
        receipt["scope"] = json!("Original build and capture evidence only. The original build may link reference products. link_performed applies only to owned output. No O-core import, backend registration, runtime qualification or owned artifact.");
        receipt["lowered_directory"] = Value::Null;
        receipt["frontend"] = Value::Null;
    }
    let source_recipe: Value = serde_json::from_slice(recipe_bytes)?;
    if let Some(kind) = materialized_source_origin_kind(&source_recipe["source"]) {
        receipt["source_input_root"] = json!(source);
        receipt["source_origin_kind"] = json!(kind);
        receipt["source"] = Value::Null;
    }
    write_receipt(&output, &receipt)?;
    let mut staged_component = None;
    let result = (|| -> Result<()> {
        fs::create_dir_all(worker.parent().unwrap())?;
        fs::create_dir_all(helper.parent().unwrap())?;
        fs::write(&worker, CAPTURE_WORKER.as_bytes())?;
        fs::write(&registry, PRODUCER_REGISTRY.as_bytes())?;
        fs::write(&helper, RUST_PAYLOAD.as_bytes())?;
        let log = output.join("capture.log");
        let log_file = fs::File::create(&log)?;
        let paired = frontend_only
            && source_recipe["capture_profile"] == "paired-capture-diagnostic-worker-only";
        let plan = if paired {
            receipt["schema"] = json!("ocore-source-frontend-saved-stage-diagnostic-v1");
            receipt["scoped_capture_complete"] = json!(false);
            receipt["scope"] = json!("Declared Clang assembly actions only. Comparison of saved and independently preprocessed bytes confers no source consumption, O-core import, ABI, native artifact or runtime authority.");
            Some(frontend_saved_stage::Plan::hold(
                recipe_bytes,
                &source,
                target,
                selected_python,
            )?)
        } else {
            None
        };
        let invocation = SourceCaptureInvocation::new(
            SourceCapturePaths {
                recipe: &recipe,
                source: &source,
                build: &build,
                capture: &capture,
                inventory: &inventory,
                worker: &worker,
                helper: &helper,
                registry: &registry,
            },
            recipe_bytes,
            &source_recipe,
            &options,
            jobs,
            plan.as_ref()
                .map(|held| held.python.as_path())
                .or(selected_python),
            (target, output_kind),
        )?;
        receipt["capture_process"] = json!({"program":invocation.program,
            "argv":invocation.argv,"log":log,
            "exit_code":null,"success":false});
        receipt["capture_invocation"] = invocation.description();
        write_receipt(&output, &receipt)?;
        let status = invocation.execute_local(&log_file, &mut receipt["capture_process"])?;
        let report = capture.join("report.json");
        if report.is_file() {
            let captured = read_capture_summary(&report, &mut receipt["capture_report"])?;
            receipt["worker_capture_complete"] = json!(captured.capture_complete);
            if frontend_only && plan.is_none() {
                receipt["frontend"] = frontend_summary(&captured.units, target);
            }
            if materialized_source_origin_kind(&captured.source).is_some() {
                receipt["source"] = captured.source["path"].clone();
                receipt["source_input_root"] = captured.source["input_root"].clone();
                receipt["source_origin"] = captured.source;
            }
        }
        immutable_driver(&recipe, recipe_bytes, &worker, &helper, &registry)?;
        if !status.success() {
            bail!(
                "original-source capture failed ({status}); see {}",
                log.display()
            );
        }
        if receipt["worker_capture_complete"] != true {
            bail!("capture worker did not produce a complete source-build report");
        }
        // An inventory locator must not become an ambient/prebuilt file through
        // a symlink introduced by a build step. The worker still verifies its
        // actual unit/producer/build ownership independently.
        if !inventory.canonicalize()?.starts_with(build.canonicalize()?) {
            bail!("generated unit inventory resolved outside the new build directory");
        }
        // Keep the exact report identity recorded immediately after capture.
        // Even a valid JSON replacement must not silently rebind this receipt.
        let report_bytes = checked_evidence(&receipt["capture_report"])
            .context("captured source-build report changed before native lowering")?;
        if frontend_only {
            receipt["stage"] = json!("capture_verification");
            write_receipt(&output, &receipt)?;
            if let Some(held) = plan {
                held.verify(&report_bytes, &output, &mut receipt)?;
            } else {
                let captured: Value = serde_json::from_slice(&report_bytes)?;
                capture_admission(&captured)?;
                if receipt["frontend"]["matches_requested_target"] != true {
                    bail!("captured LLVM units must all match the exact requested triple and one data layout");
                }
                reverify_capture_with_python(&report, &report_bytes, &output, &invocation.program)?;
                receipt["capture_verification"] =
                    artifact_record(&output.join("capture-reverification.json"))?;
            }
            immutable_driver(&recipe, recipe_bytes, &worker, &helper, &registry)?;
            if artifact_record(&report)? != receipt["capture_report"] {
                bail!("capture report changed during verification");
            }
            if paired {
                receipt["scoped_capture_complete"] = json!(true);
                receipt["stage"] = json!("saved_stages_verified");
            } else {
                receipt["capture_complete"] = json!(true);
                receipt["stage"] = json!("capture_verified");
            }
            receipt["success"] = json!(true);
            return Ok(());
        }
        receipt["stage"] = json!("lowering");
        write_receipt(&output, &receipt)?;
        let lowering = lower_held_capture_with_compiler(
            &report,
            Some(&report_bytes),
            target,
            output_kind,
            &lowered,
            import_options,
            compiler,
            stage_only,
            selected_python,
        )
        .map(|component| {
            if stage_only {
                staged_component = Some(component);
            }
        });
        let coverage = lowered.join("coverage.json");
        if coverage.is_file() {
            receipt["lowering_receipt"] = artifact_record(&coverage)?;
            let coverage_value: Value = serde_json::from_slice(&fs::read(&coverage)?)?;
            if coverage_value["required_platform_interfaces"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
            {
                receipt["required_platform_interfaces"] =
                    coverage_value["required_platform_interfaces"].clone();
                receipt["platform_resource_closure_complete"] = json!(false);
            }
        }
        let replay = lowered.join("capture-reverification.json");
        if replay.is_file() {
            let verified: Value = serde_json::from_slice(&fs::read(&replay)?)?;
            receipt["capture_complete"] = json!(
                verified["schema"] == "ocore-runtime-capture-verification-v1"
                    && verified["verified"] == true
                    && verified["admitted_report"]["sha256"] == digest(&report_bytes)
            );
            receipt["capture_reverification"] = artifact_record(&replay)?;
        }
        immutable_driver(&recipe, recipe_bytes, &worker, &helper, &registry)?;
        if fs::read(&report)? != report_bytes {
            bail!("captured source-build report changed during native lowering");
        }
        lowering?;
        if stage_only {
            let component = staged_component
                .as_ref()
                .context("provider group has no actual staging result")?;
            receipt["source_units_staged_complete"] =
                json!(component.source_capture_complete && component.unit_lowering_complete);
            receipt["provider_group_finalization_deferred"] = json!(true);
            receipt["stage"] = json!("source_units_staged");
            // A private stage handoff is not success of the complete source route.
            // In particular lowering_complete/success remain false here.
        } else {
            if receipt["capture_complete"] != true {
                bail!("native lowering did not independently verify the source capture");
            }
            receipt["lowering_complete"] = json!(true);
            receipt["stage"] = json!("complete");
            receipt["success"] = json!(true);
        }
        Ok(())
    })();
    if let Err(error) = &result {
        receipt["error"] = json!(format!("{error:#}"));
    }
    write_receipt(&output, &receipt)?;
    if frontend_only {
        result.with_context(|| {
            format!(
                "frontend diagnostic failed. See {}",
                output.join("source-recipe.json").display()
            )
        })?;
    } else {
        result?;
    }
    if receipt["stage"] == "saved_stages_verified" {
        eprintln!(
            "olangc: paired saved assembly stages verified for diagnostics only. Receipt {}",
            output.join("source-recipe.json").display()
        );
    } else if frontend_only {
        eprintln!(
            "olangc: frontend capture verified without lowering. Receipt {}",
            output.join("source-recipe.json").display()
        );
    } else if !stage_only {
        eprintln!(
            "olangc: original-source recipe completed verified unit lowering; receipt {}",
            output.join("source-recipe.json").display()
        );
    }
    Ok(staged_component)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compile(
    recipe_input: &Path,
    recipe_bytes: &[u8],
    target: &str,
    output_kind: &str,
    output: &Path,
    import_options: NativeImportOptions<'_>,
    options: NativeSourceOptions<'_>,
    compiler: &Path,
) -> Result<()> {
    compile_impl(
        recipe_input,
        recipe_bytes,
        target,
        output_kind,
        output,
        import_options,
        options,
        compiler,
        false,
        None,
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn stage_for_group(
    recipe_input: &Path,
    recipe_bytes: &[u8],
    target: &str,
    output: &Path,
    import_options: NativeImportOptions<'_>,
    options: NativeSourceOptions<'_>,
    compiler: &Path,
    python: &Path,
) -> Result<StagedComponent> {
    compile_impl(
        recipe_input,
        recipe_bytes,
        target,
        "ir",
        output,
        import_options,
        options,
        compiler,
        true,
        Some(python),
    )?
    .context("provider source recipe returned no actual staged component")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_summary_binds_every_byte_including_malformed_reports() {
        let directory = tempfile::tempdir().unwrap();
        let report = directory.path().join("report.json");
        for (prefix, valid) in [("{}", true), ("!", false), ("{} trailing", false)] {
            let raw = format!("{prefix}{}", " ".repeat(128 * 1024));
            fs::write(&report, raw).unwrap();
            let mut record = Value::Null;
            assert_eq!(read_capture_summary(&report, &mut record).is_ok(), valid);
            assert_eq!(record, artifact_record(&report).unwrap());
        }
    }

    #[test]
    fn frontend_profiles_require_all_units_and_one_exact_layout() {
        let target = "i686-unknown-linux-musl";
        let good = json!({"ir":{"target_triple": target, "data_layout":"e-p:32:32"}});
        let other = json!({"ir":{"target_triple": target, "data_layout":"e-p:64:64"}});
        let profile = |units: Value| {
            let captured: CaptureSummary = serde_json::from_value(json!({"units":units})).unwrap();
            frontend_summary(&captured.units, target)
        };
        let pair = profile(json!([good, good]));
        assert_eq!(pair["matches_requested_target"], true);
        assert_eq!(pair["profiles"][0]["units"], 2);
        let mixed = profile(json!([good, other]));
        assert_eq!(mixed["matches_requested_target"], false);
        assert_eq!(mixed["profiles"].as_array().unwrap().len(), 2);
        assert_eq!(profile(json!([]))["matches_requested_target"], false);
        for bad in [
            json!({}),
            json!({"ir":null}),
            json!({"ir":{"target_triple":target}}),
            json!({"ir":{"data_layout":"e"}}),
            json!({"ir":{"data_layout":"","target_triple":target}}),
        ] {
            let missing = profile(json!([good, bad]));
            assert_eq!(missing["matches_requested_target"], false);
            assert_eq!(missing["missing_profiles"], 1);
        }
    }

    #[test]
    fn materialized_origin_receipt_tags_are_explicit_and_typed() {
        for kind in ["debian-source-v1", "original-archive-v1"] {
            assert_eq!(
                materialized_source_origin_kind(&json!({"kind": kind})),
                Some(kind)
            );
        }
        for source in [
            json!({}),
            json!({"kind": false}),
            json!({"kind": null}),
            json!({"kind": "legacy-git"}),
            json!({"kind": "unregistered-origin"}),
        ] {
            assert_eq!(materialized_source_origin_kind(&source), None);
        }
    }

    #[test]
    fn immutable_driver_rejects_changed_recipe_and_embedded_implementations() {
        let directory = tempfile::tempdir().unwrap();
        let recipe = directory.path().join("recipe.json");
        let worker = directory.path().join("capture.py");
        let helper = directory.path().join("payload.py");
        let registry = directory.path().join("registry.json");
        let recipe_bytes = b"{\"schema\":\"ocore-runtime-recipe-v1\"}\n";
        let originals: [(&Path, &[u8]); 4] = [
            (&recipe, recipe_bytes),
            (&worker, CAPTURE_WORKER.as_bytes()),
            (&helper, RUST_PAYLOAD.as_bytes()),
            (&registry, PRODUCER_REGISTRY.as_bytes()),
        ];
        for (path, bytes) in originals {
            fs::write(path, bytes).unwrap();
        }
        assert!(immutable_driver(&recipe, recipe_bytes, &worker, &helper, &registry).is_ok());
        for (path, bytes) in originals {
            let mut changed = bytes.to_vec();
            changed.extend_from_slice(b"\n# changed after capture\n");
            fs::write(path, changed).unwrap();
            let error = immutable_driver(&recipe, recipe_bytes, &worker, &helper, &registry)
                .expect_err("a changed source implementation must be rejected");
            assert!(error.to_string().contains("changed during orchestration"));
            fs::write(path, bytes).unwrap();
            assert!(immutable_driver(&recipe, recipe_bytes, &worker, &helper, &registry).is_ok());
        }
    }

    #[test]
    fn provider_staging_keeps_source_recipe_preflight_before_output_or_execution() {
        // No producer/engine is replaced by a fixture. These invalid requests
        // must fail before the selected Python/compiler paths could be used.
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        fs::create_dir(&source).unwrap();
        let recipe = directory.path().join("recipe.json");
        let recipe_bytes = b"{\"schema\":\"ocore-runtime-recipe-v1\"}\n";
        fs::write(&recipe, recipe_bytes).unwrap();
        for stage_only in [false, true] {
            for scenario in 0..3 {
                let output = directory
                    .path()
                    .join(format!("output-{stage_only}-{scenario}"));
                let mut import = NativeImportOptions {
                    llvm_library: None,
                    llvm_sha256: None,
                    tls_profile: None,
                    atomic_profile: None,
                    wide_volatile_profile: None,
                    linux_syscall_profile: None,
                    dependencies: &[],
                };
                let mut options = NativeSourceOptions {
                    source: Some(&source),
                    ..Default::default()
                };
                let expected = match scenario {
                    0 => {
                        options.jobs = Some(0);
                        "jobs must be positive"
                    }
                    1 => {
                        import.llvm_library = Some(Path::new("never-used-llvm"));
                        "must be supplied together"
                    }
                    _ => {
                        fs::write(&recipe, b"changed recipe").unwrap();
                        "recipe changed before capture"
                    }
                };
                let error = compile_impl(
                    &recipe,
                    recipe_bytes,
                    "x86_64-unknown-none",
                    "ir",
                    &output,
                    import,
                    options,
                    Path::new("never-executed-compiler"),
                    stage_only,
                    Some(Path::new("never-executed-python")),
                )
                .err()
                .expect("invalid source options must not enter a staging or compiler path");
                assert!(error.to_string().contains(expected), "{error:#}");
                assert!(!output.exists());
                fs::write(&recipe, recipe_bytes).unwrap();
                assert_eq!(fs::read_dir(&source).unwrap().count(), 0);
            }
        }
    }

    #[test]
    fn source_output_aliases_and_inventory_escapes_fail_before_mutation() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        fs::create_dir(&source).unwrap();
        let recipe = directory.path().join("recipe.json");
        fs::write(&recipe, b"{}").unwrap();
        for output in [source.join("output"), source.join("../source/output")] {
            assert!(new_output(&output, &source, &recipe).is_err());
            assert!(!source.join("output").exists());
        }
        let output = directory.path().join("output");
        let build = output.join("build");
        for inventory in [Path::new("../outside.json"), Path::new("/tmp/outside.json")] {
            assert!(inventory_path(&build, Some(inventory)).is_err());
        }
        assert_eq!(
            inventory_path(&build, None).unwrap(),
            build.join("unit-inventory.json")
        );
        assert!(!output.exists());
        #[cfg(unix)]
        {
            let link = directory.path().join("source-alias");
            std::os::unix::fs::symlink(&source, &link).unwrap();
            assert!(new_output(&link.join("output"), &source, &recipe).is_err());
            assert!(!source.join("output").exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn source_output_checks_resolve_symlinked_input_ancestors() {
        let directory = tempfile::tempdir().unwrap();
        let physical = directory.path().canonicalize().unwrap();
        let source = physical.join("source");
        fs::create_dir(&source).unwrap();
        let recipe = physical.join("recipe.json");
        fs::write(&recipe, b"{}").unwrap();
        let alias = physical.join("alias");
        std::os::unix::fs::symlink(&physical, &alias).unwrap();

        let aliased_source = alias.join("source");
        let aliased_recipe = alias.join("recipe.json");
        for output in [source.join("output"), aliased_source.join("output")] {
            assert!(new_output(&output, &aliased_source, &aliased_recipe).is_err());
            assert!(!source.join("output").exists());
        }

        // Resolving inputs must still allow a genuinely separate new output,
        // without creating it or accepting a missing parent directory.
        assert_eq!(
            new_output(&alias.join("output"), &aliased_source, &aliased_recipe).unwrap(),
            physical.join("output")
        );
        assert!(!physical.join("output").exists());
        assert!(new_output(
            &alias.join("missing/output"),
            &aliased_source,
            &aliased_recipe
        )
        .is_err());
        assert!(!physical.join("missing").exists());
    }
}
