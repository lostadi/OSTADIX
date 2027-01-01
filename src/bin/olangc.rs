// ─────────────────────────────────────────────────────────────────────────────
// olangc — the Ostadix-lang compiler
//
// Compiles a .O source file to a hosted native or WASI binary, executes its
// OIR directly in-process, prints that same executable OIR and plan, or emits
// the program's execution hypergraph as Graphviz DOT.
//
// Usage:
//   olangc <input.O>                              # binary target (default)
//   olangc <input.O> -o myprogram                 # explicit output name
//   olangc <input.O> --target wasm                # wasm32-wasip1
//   olangc <input.O> --target wasm --browser-bundle ./web
//   olangc <input.O> --target wasm --materialize-only ./generated
//   olangc <input.O> --target wasm --wasm-runtime-image IMAGE --wasm-builder-image IMAGE
//   olangc <input.O> --target script              # run in-process
//   olangc <input.O> --target ir                  # dump the lowered OIR
//   olangc <input.O> --target ir --execution-intent-json
//   olangc <input.O> --target ir --explain-schedule --format json
//   olangc <input.O> --target ir --why P3         # explain one admitted operation
//   olangc <input.O> --target dot                 # Graphviz DOT hypergraph
//   olangc <input.O> --shim-dir ./backends        # custom shim directory
//   olangc <input.O> --runtime-bundle ./runtimes  # embed supplied runtime tree
//
// Target A ("binary"):
//   1. Reads the .O source file.
//   2. Resolves compatibility backend adapters: starts from adapters that are
//      bundled into olangc itself at olangc's compile time (so olangc works
//      from any cwd with no adjacent backends/ directory), then optionally
//      overlays files from --shim-dir if the user passed one. Rust-native
//      backends do not need shim files.
//   3. Creates a temporary Cargo project that bundles:
//        - All Ostadix-lang runtime source files (embedded in olangc at its own
//          compile time via include_str!, so olangc is self-contained).
//        - The .O source file (copied as "program.O" in the generated src/).
//        - Compatibility adapter scripts (copied into crates/ostadix-api/src/shims/).
//        - A generated main.rs that references them via include_str!/include_bytes!.
//        - A Cargo.toml mirroring the runtime's dependencies.
//        - A Cargo.lock projected deterministically from the workspace lock to
//          the generated package's exact direct dependency set.
//        - The authoritative rust-toolchain.toml used to build this olangc.
//   4. Runs `cargo build --release --locked` in the temp project.
//   5. Copies the resulting binary to the requested output path.
//
//   The output binary is fully self-contained at the Rust level: it has no
//   dependency on the .O source file, the backends/ directory, or the olangc
//   tool itself. By default it needs the language runtimes that the .O program
//   uses. --runtime-bundle embeds an explicit relocatable tree and confines
//   command lookup to its bin/. OS/library/service closure needs separate
//   qualification; payload embedding alone is not hermetic execution.
//
// Target B ("wasm"):
//   Standalone wasm32-wasip1 requires a local-only execution plan. With
//   --browser-bundle, it first parses and classifies the execution plan, then
//   emits a no-clobber browser payload with a strict manifest and local WASI
//   host. Plans needing shims or effectful requests require an explicitly
//   supplied whole-program provider at run time.
//   --wasm-runtime-image instead compiles the native evaluator in a declared
//   Linux image and packages that image into an emulated Linux WASI module
//   with Docker/container2wasm. This experimental profile supplies foreign
//   runtimes from the image. Combined with --browser-bundle it selects the
//   separate embedded-Linux Worker host, not the direct-WASI provider contract.
//
// Target C ("script"):
//   Parses, lowers to OIR, validates ExecutionPlan, and executes the plan
//   directly inside the olangc process. No intermediate project or output
//   binary is produced.
//
// Target D ("ir"):
//   Parses the .O program, lowers the ONode forest to the OIR intermediate
//   representation (crates/ostadix-api/src/ir.rs), builds the canonical ExecutionPlan dependency
//   graph from that OIR, and prints both to stdout. This is the same OIR the
//   script and generated-binary runtimes execute.
//
// Target E ("dot"):
//   Parses and lowers to OIR, then builds the full hypergraph (crates/ostadix-api/src/hgraph/)
//   from that OIR, runs the type solver over it, and serialises the result as
//   a Graphviz DOT digraph on stdout. Ordinary values, resource/actor state,
//   and completion/control tokens use distinct node styles. Each directed
//   hyperedge is rendered as its own vertex, with arrows from every input port
//   into the vertex and arrows from the vertex to every output port. Execute
//   and constraint/type hyperedges are visually distinct. Pipe to
//   `dot -Tpng -o out.png` or any other Graphviz renderer.
// ─────────────────────────────────────────────────────────────────────────────

use anyhow::{bail, Context, Result};
use clap::{Parser as ClapParser, ValueEnum};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use o_lang::api::aot_source::*;

// Presentation belongs to the native CLI shell. Embed that same formatter in
// generated runtimes without adding compiler/UI modules to the engine closure.
const CLI_DIAGNOSTICS_RS: &str = include_str!("../cli_diagnostics.rs");
const RUN_SIGNALS_RS: &str = include_str!("../run_signals.rs");
#[path = "../run_signals.rs"]
mod run_signals;
use o_lang::eval::Evaluator;
use o_lang::evidence::{
    admit_execution, analyze_execution, runtime_binding_from_adapter_bytes, ExecutionIntentV1,
};
use o_lang::execution_contract::Policy;
use o_lang::ir::{ExecutionMode, OIrProgram, PlanNodeId, PlanNodeKind};
use o_lang::parser::Parser;
use o_lang::value::OValue;
use o_lang::world::{GroundingReport, WorldEpoch, WorldId, WorldIdentity};

#[path = "olangc/boundary_retention.rs"]
mod boundary_retention;
#[path = "olangc/browser_guix.rs"]
mod browser_guix;
#[path = "olangc/inference_retention.rs"]
mod inference_retention;
#[path = "olangc/native_runtime.rs"]
mod native_runtime;
#[path = "olangc/runtime_bundle.rs"]
mod runtime_bundle;
#[path = "olangc/tensor_retention.rs"]
mod tensor_retention;
#[path = "olangc/wasm_cache.rs"]
mod wasm_cache;
#[path = "olangc/wasm_container.rs"]
mod wasm_container;

// Cargo.lock from the workspace — embedded so the temp project gets identical
// resolved dependency versions (Cargo may still download an absent crate).
// The generated root package entry is projected to a fixed non-colliding
// package name and the generated runtime's smaller dependency set before the
// lock is written.
const WORKSPACE_CARGO_LOCK: &[u8] = include_bytes!("../../Cargo.lock");
const WORKSPACE_RUST_TOOLCHAIN_TOML: &[u8] = include_bytes!("../../rust-toolchain.toml");
const GENERATED_PACKAGE_NAME: &str = "ostadix-generated-runtime";
const GENERATED_PACKAGE_VERSION: &str = "0.1.0";
const BROWSER_BUNDLE_SCHEMA: &str = "ostadix.olang-browser-bundle/v1";
const LINUX_BROWSER_BUNDLE_SCHEMA: &str = "ostadix.olang-linux-browser-bundle/v1";
const BROWSER_PROVIDER_SCHEMA: &str = "ostadix.olang-browser-provider/v1";
const BROWSER_WASI_ABI: &str = "wasi_snapshot_preview1";
const BROWSER_WASI_HOST_MJS: &str =
    include_str!("../../apps/olang-browser-wasi/wasi-preview1-host.mjs");
const BROWSER_RUNNER_MJS: &str = include_str!("../../apps/olang-browser-wasi/runner.mjs");
const BROWSER_MAIN_MJS: &str = include_str!("../../apps/olang-browser-wasi/browser-main.mjs");
const BROWSER_INDEX_HTML: &str = include_str!("../../apps/olang-browser-wasi/index.html");
const LINUX_BROWSER_MAIN_MJS: &str =
    include_str!("../../apps/olang-browser-wasi/linux-browser-main.mjs");
const LINUX_BROWSER_RUNNER_MJS: &str =
    include_str!("../../apps/olang-browser-wasi/linux-runner.mjs");
const LINUX_BROWSER_WORKER_MJS: &str =
    include_str!("../../apps/olang-browser-wasi/linux-worker.mjs");
const LINUX_BROWSER_WASI_HOST_MJS: &str =
    include_str!("../../apps/olang-browser-wasi/linux-wasi-host.mjs");
const LINUX_BROWSER_WASI_IMPORTS: &[&str] = &[
    "args_get",
    "args_sizes_get",
    "clock_time_get",
    "environ_get",
    "environ_sizes_get",
    "fd_close",
    "fd_fdstat_get",
    "fd_fdstat_set_flags",
    "fd_filestat_get",
    "fd_filestat_set_size",
    "fd_pread",
    "fd_prestat_dir_name",
    "fd_prestat_get",
    "fd_pwrite",
    "fd_read",
    "fd_readdir",
    "fd_seek",
    "fd_write",
    "path_create_directory",
    "path_filestat_get",
    "path_filestat_set_times",
    "path_link",
    "path_open",
    "path_readlink",
    "path_remove_directory",
    "path_rename",
    "path_symlink",
    "path_unlink_file",
    "poll_oneoff",
    "proc_exit",
    "sock_accept",
    "sock_recv",
    "sock_send",
];
const BROWSER_WASI_IMPORTS: &[&str] = &[
    "args_get",
    "args_sizes_get",
    "clock_time_get",
    "environ_get",
    "environ_sizes_get",
    "fd_close",
    "fd_fdstat_get",
    "fd_filestat_get",
    "fd_prestat_dir_name",
    "fd_prestat_get",
    "fd_read",
    "fd_readdir",
    "fd_seek",
    "fd_write",
    "path_create_directory",
    "path_filestat_get",
    "path_open",
    "path_readlink",
    "path_remove_directory",
    "path_rename",
    "path_unlink_file",
    "poll_oneoff",
    "proc_exit",
    "random_get",
    "sched_yield",
];
const GENERATED_RUNTIME_DEPENDENCY_NAMES: &[&str] = &[
    "anyhow",
    "base64",
    "bitflags",
    "clap",
    "ed25519-dalek",
    "getrandom",
    "hex",
    "libc",
    "num-bigint",
    "num-traits",
    "semver",
    "serde",
    "serde_json",
    "sha2",
    "signal-hook",
    "thiserror",
    "toml",
    "which",
];

// Cargo.lock records the workspace-wide union of optional dependency edges.
// The emitted AOT runtime excludes hosted_remote, test RNGs, and TOML editing.
// It therefore omits their optional PAKE, RNG, and parser acceleration features.
// Strip these edges before pruning so --locked receives the smaller feature graph.
const GENERATED_RUNTIME_UNUSED_FEATURE_EDGES: &[(&str, &str)] = &[
    ("curve25519-dalek", "rand_core"),
    ("digest", "subtle"),
    ("getrandom", "rand_core"),
    ("winnow", "memchr"),
];

// SHA2 0.11 and Ed25519 3 share digest 0.11.3. SHA2's default oid feature
// requires const-oid, so retain that edge in generated runtimes. The workspace
// HKDF/HMAC union additionally enables the MAC-only ctutils edge, which the
// generated runtime does not use. A new digest version requires a fresh audit;
// do not drop this edge for arbitrary digest builds.
const GENERATED_RUNTIME_UNUSED_VERSIONED_FEATURE_EDGES: &[(&str, &str, &str)] =
    &[("digest", "0.11.3", "ctutils")];

// ─────────────────────────────────────────────────────────────────────────────
// CLI
// ─────────────────────────────────────────────────────────────────────────────

/// Compilation target: the small internal CompileTarget abstraction.
/// Each variant selects one end-to-end pipeline over the shared front end
/// (read source → parse → OIR): native codegen via Cargo, in-process OIR
/// execution, or an executable OIR dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CompileTarget {
    /// Compile to a self-contained native binary on disk (ELF/Mach-O).
    Binary,
    /// Compile to WebAssembly (WASI). Standalone output requires an inline-only
    /// plan. Use the image flags or a browser provider for hosted operations.
    Wasm,
    /// Execute the lowered and planned OIR inside the olangc process.
    Script,
    /// Print a non-executing logical plan: OIR/ExecutionPlan/HGraph for `.O`,
    /// or ProjectExecutionPlan/HGraph for a directory or lifted project.
    Ir,
    /// Lower the parsed program to OIR, build its HGraph, solve types, and
    /// emit a Graphviz DOT digraph to stdout. Pipe to `dot -Tpng` for a PNG.
    Dot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ScheduleExplanationFormat {
    /// Preserve the historical OIR, HGraph, and human admission explanation.
    Text,
    /// Emit one versioned schedule-explanation JSON document.
    Json,
}

#[derive(ClapParser, Debug)]
#[command(
    name = "olangc",
    about = "Compile or run a .O program",
    long_about = "\
Compiles a .O source file into a native binary (--target binary, the default), \
a wasm32-wasip1 module (--target wasm), packages a browser payload \
(--target wasm --browser-bundle DIR), executes in-process (--target script), \
prints the lowered OIR/ExecutionPlan/HGraph or project plan/HGraph (--target ir), \
or emits the execution hypergraph as Graphviz DOT (--target dot). Binary \
outputs embed the program source, compatibility adapters, and the Ostadix-lang \
runtime. --wasm-runtime-image with --wasm-builder-image selects experimental \
Linux-image-to-WASI packaging through Docker and container2wasm. \
--materialize-only writes the exact generated Cargo project for an \
ordinary .O binary or wasm target without invoking Cargo. Project IR/DOT \
planning constructs route operations without running commands. In dot mode \
the HGraph is serialised as a digraph; pipe to \
`dot -Tpng` for a rendered image."
)]
struct Cli {
    /// A .O source/lifted bundle, project directory, or --native-runtime input.
    input: PathBuf,

    /// Build a pinned original-source recipe, or lower a source-build capture
    /// or self-contained native module-set through
    /// verified O-core. Output is a new directory with IR, optional objects,
    /// and coverage evidence. This does not yet qualify a complete runtime.
    #[arg(long, conflicts_with_all = ["target", "materialize_only", "browser_bundle", "runtime_bundle"])]
    native_runtime: bool,

    /// ISA of the captured frontend units. For frontend-diagnostic supply the
    /// exact target string emitted in the LLVM IR.
    #[arg(long, requires = "native_runtime")]
    native_isa: Option<String>,

    /// Output kind (default ir). frontend-diagnostic runs a trusted
    /// original build, including any configured link commands, and verifies
    /// capture. No O-core lowering, owned linking or backend registration.
    /// machine-unit reconstructs one pinned assembly input
    /// for structural verification. A GNU RV64 recipe can also compare a pinned
    /// restore or save object. Pending transfers remain unresolved.
    /// transfer-objects builds paired register transfer leaves
    /// from a pinned assembly recipe. It cannot admit a runtime or execute code.
    #[arg(long, requires = "native_runtime", value_parser = ["ir", "obj", "mixed-diagnostic", "transfer-objects", "machine-unit", "frontend-diagnostic"])]
    native_runtime_output: Option<String>,

    /// Include a self-contained verified native module-set for a declared
    /// source dependency. Repeat for each direct dependency.
    #[arg(long, requires = "native_runtime")]
    native_runtime_dependency: Vec<PathBuf>,

    /// Clean pinned checkout, or the held selection directory for machine-unit.
    /// Original-source recipes create build and capture under -o NEWDIR.
    /// Only lowering modes also create a lowered directory.
    #[arg(long, requires = "native_runtime")]
    native_runtime_source: Option<PathBuf>,

    /// Pinned original source-library group plan. Every component is built and
    /// verified through olangc; complete runtime/resource gates remain separate.
    #[arg(long, requires = "native_runtime")]
    native_runtime_provider_plan: Option<PathBuf>,

    /// C frontend for source capture (default clang on PATH). Pass an explicit Clang path for transfer-objects.
    #[arg(long, requires = "native_runtime_source")]
    native_runtime_cc: Option<PathBuf>,

    /// C++ frontend used by the source capture (default: clang++ on PATH).
    #[arg(long, requires = "native_runtime_source")]
    native_runtime_cxx: Option<PathBuf>,

    /// Rust frontend used by the source capture (default: rustc on PATH).
    #[arg(long, requires = "native_runtime_source")]
    native_runtime_rustc: Option<PathBuf>,

    /// Cargo used by the source capture (default: cargo on PATH).
    #[arg(long, requires = "native_runtime_source")]
    native_runtime_cargo: Option<PathBuf>,

    /// Pinned symbol reader used by source capture (default: llvm-nm on PATH).
    #[arg(long, requires = "native_runtime_source")]
    native_runtime_llvm_nm: Option<PathBuf>,

    /// Pinned decoder for embedded Rust bitcode (default: llvm-dis on PATH).
    #[arg(long, requires = "native_runtime_source")]
    native_runtime_llvm_dis: Option<PathBuf>,

    /// Build-generated full unit inventory, relative to the new build directory
    /// (default: unit-inventory.json). Absolute paths must remain in that build.
    #[arg(long, requires = "native_runtime_source")]
    native_runtime_unit_inventory: Option<PathBuf>,

    /// Held external inputs for the mixed LLVM diagnostic operation, not a complete artifact.
    #[arg(long, value_name = "FILE", requires = "native_runtime")]
    native_runtime_mixed_inputs: Option<PathBuf>,

    /// Parallel jobs forwarded to the original source build (default: host CPUs).
    #[arg(long, requires = "native_runtime_source")]
    native_runtime_jobs: Option<usize>,

    /// Digest-pinned LLVM parser worker library for native runtime import.
    #[arg(long, requires = "native_runtime")]
    llvm_library: Option<PathBuf>,

    /// SHA-256 of an explicitly selected LLVM parser library.
    #[arg(long, requires = "llvm_library")]
    llvm_sha256: Option<String>,

    /// Explicit TLS realization for native runtime units in one static Linux
    /// ELF image. This does not qualify its loader or thread/provider closure.
    #[arg(long, requires = "native_runtime", value_parser = ["linux-elf-static-nonpreemptive-v1"])]
    tls_profile: Option<String>,

    /// Native atomic realization in ordinary coherent RAM; device memory is
    /// excluded. RV masked subword operations require an accessible coherent
    /// containing word and the execution environment's LR/SC eventuality property.
    #[arg(long, value_parser = ["coherent-ram-v1"], requires = "native_runtime")]
    atomic_profile: Option<String>,

    /// Explicit native wide volatile ordinary-RAM realization. MMIO and
    /// indivisibility/atomicity are excluded; dependencies remain separate.
    #[arg(long, requires = "native_runtime", value_parser = ["ordinary-ram-split-v1"])]
    wide_volatile_profile: Option<String>,

    /// Explicit Linux userspace raw-syscall platform effect; provider remains external.
    #[arg(long, requires = "native_runtime", value_parser = ["linux-user-raw-v1"])]
    linux_syscall_profile: Option<String>,

    /// Compile a closed greedy inference function into guarded backend plans.
    /// Probe metadata must come from the exact tokenizer and worker being used.
    #[arg(long, value_name = "PROBE.json", conflicts_with_all = [
        "tensor_retention", "native_runtime", "target", "output", "materialize_only",
        "browser_bundle", "browser_guix", "wasm_runtime_image", "wasm_builder_image",
        "shim_dir", "runtime_bundle", "keep_build_dir", "backend_grants", "route",
        "routes_policy", "project_trace_out", "grounding", "explain_schedule",
        "format", "execution_intent_json", "why", "workers", "world_id", "world_epoch"
    ])]
    inference_retention: Option<PathBuf>,

    /// Emit an import-free, device-resident mapping pass for the verified consumer.
    #[arg(long, requires = "mapping_retention")]
    emit_mapping_pass: bool,

    /// Lower synchronous GGUF transfers to last-use advice for whole pages.
    #[arg(long, value_name="FACTS.json", conflicts_with_all=[
       "inference_retention", "tensor_retention", "native_runtime", "target", "output", "materialize_only",
       "browser_bundle","browser_guix","wasm_runtime_image","wasm_builder_image","shim_dir","runtime_bundle",
       "keep_build_dir","backend_grants","route","routes_policy","project_trace_out","grounding",
       "explain_schedule","format","execution_intent_json","why","workers","world_id","world_epoch"
    ])]
    mapping_retention: Option<PathBuf>,

    /// Emit an optimized .O kernel on stdout and a tensor retention report
    /// on stderr. Requires one straight-line NumPy function, Python >=3.10.
    #[arg(long, conflicts_with_all = [
        "native_runtime", "target", "output", "materialize_only", "browser_bundle",
        "browser_guix", "wasm_runtime_image", "wasm_builder_image", "shim_dir",
        "runtime_bundle", "keep_build_dir", "backend_grants", "route", "routes_policy",
        "project_trace_out", "grounding", "explain_schedule", "format",
        "execution_intent_json", "why", "workers", "world_id", "world_epoch"
    ])]
    tensor_retention: bool,

    /// Derive packed byte crossings for closed HGraph paths and fan-out. Emit an
    /// ordinary .O program and the corresponding JSON plan on stderr.
    #[arg(long, conflicts_with_all = [
        "tensor_retention", "native_runtime", "target", "output", "materialize_only", "browser_bundle",
        "browser_guix", "wasm_runtime_image", "wasm_builder_image", "shim_dir",
        "runtime_bundle", "keep_build_dir", "backend_grants", "route", "routes_policy",
        "project_trace_out", "grounding", "explain_schedule", "format",
        "execution_intent_json", "why", "workers", "world_id", "world_epoch"
    ])]
    boundary_retention: bool,

    /// Compilation target
    #[arg(long, value_enum, default_value_t = CompileTarget::Binary)]
    target: CompileTarget,

    /// Output binary path (default: input file stem in the current directory).
    /// With --materialize-only, its basename names the generated Cargo binary,
    /// but no output artifact is created. Ignored for script, ir, and dot.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Write the exact generated Cargo project to a newly created directory
    /// without invoking Cargo or creating the output artifact. This is
    /// available only for ordinary .O binary and wasm targets.
    #[arg(long, value_name = "DIR")]
    materialize_only: Option<PathBuf>,

    /// Compile a wasm32-wasip1 module and package it with the dependency-free
    /// browser WASI host, runner, source, compatibility manifest, and demo UI.
    /// DIR must not already exist. Direct-WASI hosted/effectful plans require
    /// an explicit whole-program provider. With --wasm-runtime-image, package
    /// the Linux guest with a separate noninteractive Worker host profile;
    /// the caller must supply the guest runtime closure.
    #[arg(long, value_name = "DIR")]
    browser_bundle: Option<PathBuf>,

    /// Experimental browser-only interactive Guix profile: bounded terminal,
    /// signed substitutes through a fixed CORS mirror, and an origin-owned disk.
    /// Requires the pinned Linux image route and --browser-bundle (or
    /// --materialize-only). This does not certify runtime compatibility.
    #[arg(long)]
    browser_guix: bool,

    /// Embed a Linux/amd64 runtime image and the compiled O program into a
    /// standalone WASI Linux-emulator module using Docker and container2wasm.
    /// Requires --target wasm and --wasm-builder-image. Image references must
    /// be digest-pinned (IMAGE@sha256:DIGEST). Runtime dependencies are supplied
    /// by this image, not inferred or installed by olangc. Experimental.
    #[arg(long, value_name = "IMAGE")]
    wasm_runtime_image: Option<String>,

    /// Digest-pinned Linux/amd64 Rust builder image for --wasm-runtime-image.
    /// Must provide Cargo, the pinned Rust toolchain, and a native linker.
    /// Builder/runtime images are trusted executable build inputs.
    #[arg(long, value_name = "IMAGE")]
    wasm_builder_image: Option<String>,

    /// Override or extend the bundled compatibility adapters with files from
    /// this directory. Files with names matching a bundled adapter replace it;
    /// files with new names are added. If omitted, olangc uses only its
    /// built-in adapters, so it works from any working directory.
    #[arg(long)]
    shim_dir: Option<PathBuf>,

    /// Embed a supplied relocatable runtime tree (runtime.json and bin/).
    /// Native ordinary .O binaries only. Runtime command lookup uses bundled
    /// bin/ exclusively; OS/dynamic-library/service closure is not inferred.
    #[arg(long, value_name = "DIR")]
    runtime_bundle: Option<PathBuf>,

    /// Keep the intermediate build directory after compilation (useful for
    /// debugging; relevant for binary and wasm targets)
    #[arg(long)]
    keep_build_dir: bool,

    /// Compatibility hook: mint a live backend capability at startup and bind
    /// it in O scope. Normal hosted backends already have default host authority.
    /// Format: `NAME=LANG[:fs_read,fs_write,network,process]`.
    #[arg(long = "backend-grant")]
    backend_grants: Vec<String>,

    /// Select one project route or route set for project script/IR/DOT modes.
    #[arg(long)]
    route: Option<String>,

    /// Override the selected project's route policy. Requires --route.
    #[arg(long = "routes-policy")]
    routes_policy: Option<String>,

    /// Write the unsigned Project HGraph attempt trace as JSON. This is
    /// available only for hosted project execution with --target script and
    /// uses the default Project HGraph executor (legacy opt-out is incompatible).
    #[arg(long = "project-trace-out", value_name = "PATH")]
    project_trace_out: Option<PathBuf>,

    /// Append the governed/ambient grounding report to `--target ir` output.
    /// This is a planner inspection view and does not perform placement.
    #[arg(long)]
    grounding: bool,

    /// Append the evidence-bound admission, per-operation provenance and
    /// blockers, retained source-order reasons, and legal static ready waves.
    /// This is non-executing and is currently available for ordinary .O IR.
    #[arg(long)]
    explain_schedule: bool,

    /// Select the schedule-explanation rendering. This option is valid only
    /// with --target ir --explain-schedule; omitting it preserves text output.
    #[arg(long, value_enum, value_name = "FORMAT")]
    format: Option<ScheduleExplanationFormat>,

    /// Emit one authority-free, stable JSON identity for the exact source,
    /// lowered OIR, plan, solved graph, canonical backend-catalog projection,
    /// analyzer, and base policy. This does not inspect runtime availability,
    /// authorize execution, or replace fresh AdmittedExecution validation.
    #[arg(long)]
    execution_intent_json: bool,

    /// Explain why one canonical plan operation is statically admitted or
    /// blocked. Accepts an exact plan identity such as P3. This is a focused,
    /// non-executing ordinary-.O admission view and requires --target ir.
    #[arg(long, value_name = "PLAN_NODE", value_parser = parse_plan_node_selector)]
    why: Option<PlanNodeId>,

    /// Override the local-worker count used by the non-executing schedule
    /// realizability marker. Requires --target ir --explain-schedule.
    #[arg(long, value_name = "N")]
    workers: Option<usize>,

    /// Bind grounding output to one logical World. Requires --world-epoch.
    #[arg(long)]
    world_id: Option<String>,

    /// Bind grounding output to one exact, nonzero World epoch.
    #[arg(long)]
    world_epoch: Option<u64>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Entry point
// ─────────────────────────────────────────────────────────────────────────────

fn read_shims(override_dir: Option<&Path>) -> Result<Vec<(String, Vec<u8>)>> {
    let configured = o_lang::cli_paths::configured_shim_dir();
    o_lang::shims::read_shims(override_dir.or(configured.as_deref()))
}

fn main() -> Result<()> {
    if o_lang::backend::run_backend_from_env_args()? {
        return Ok(());
    }

    if let Err(error) = run_cli() {
        eprintln!(
            "{}",
            o_lang::cli_diagnostics::render_error("olangc", &error)
        );
        std::process::exit(1);
    }
    Ok(())
}

fn run_cli() -> Result<()> {
    let cli = Cli::parse();
    if cli.native_runtime {
        let target = cli
            .native_isa
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--native-runtime requires --native-isa"))?;
        let output = cli
            .output
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--native-runtime requires -o NEWDIR"))?;
        if let Some(mixed_inputs) = cli.native_runtime_mixed_inputs.as_deref() {
            return native_runtime::compile_runtime_mixed_diagnostic(
                &cli.input,
                mixed_inputs,
                target,
                cli.native_runtime_output.as_deref().unwrap_or("ir"),
                output,
                native_runtime::NativeImportOptions {
                    llvm_library: cli.llvm_library.as_deref(),
                    llvm_sha256: cli.llvm_sha256.as_deref(),
                    tls_profile: cli.tls_profile.as_deref(),
                    atomic_profile: cli.atomic_profile.as_deref(),
                    wide_volatile_profile: cli.wide_volatile_profile.as_deref(),
                    linux_syscall_profile: cli.linux_syscall_profile.as_deref(),
                    dependencies: &cli.native_runtime_dependency,
                },
                native_runtime::NativeSourceOptions {
                    source: cli.native_runtime_source.as_deref(),
                    provider_plan: cli.native_runtime_provider_plan.as_deref(),
                    cc: cli.native_runtime_cc.as_deref(),
                    cxx: cli.native_runtime_cxx.as_deref(),
                    rustc: cli.native_runtime_rustc.as_deref(),
                    cargo: cli.native_runtime_cargo.as_deref(),
                    llvm_nm: cli.native_runtime_llvm_nm.as_deref(),
                    llvm_dis: cli.native_runtime_llvm_dis.as_deref(),
                    unit_inventory: cli.native_runtime_unit_inventory.as_deref(),
                    jobs: cli.native_runtime_jobs,
                },
            );
        }
        if cli.native_runtime_output.as_deref() == Some("mixed-diagnostic") {
            bail!("mixed-diagnostic requires --native-runtime-mixed-inputs with prior held report, context, membership, order-policy and tool identities");
        }
        return native_runtime::compile_runtime(
            &cli.input,
            target,
            cli.native_runtime_output.as_deref().unwrap_or("ir"),
            output,
            native_runtime::NativeImportOptions {
                llvm_library: cli.llvm_library.as_deref(),
                llvm_sha256: cli.llvm_sha256.as_deref(),
                tls_profile: cli.tls_profile.as_deref(),
                atomic_profile: cli.atomic_profile.as_deref(),
                wide_volatile_profile: cli.wide_volatile_profile.as_deref(),
                linux_syscall_profile: cli.linux_syscall_profile.as_deref(),
                dependencies: &cli.native_runtime_dependency,
            },
            native_runtime::NativeSourceOptions {
                source: cli.native_runtime_source.as_deref(),
                provider_plan: cli.native_runtime_provider_plan.as_deref(),
                cc: cli.native_runtime_cc.as_deref(),
                cxx: cli.native_runtime_cxx.as_deref(),
                rustc: cli.native_runtime_rustc.as_deref(),
                cargo: cli.native_runtime_cargo.as_deref(),
                llvm_nm: cli.native_runtime_llvm_nm.as_deref(),
                llvm_dis: cli.native_runtime_llvm_dis.as_deref(),
                unit_inventory: cli.native_runtime_unit_inventory.as_deref(),
                jobs: cli.native_runtime_jobs,
            },
        );
    }
    if cli.runtime_bundle.is_some() && cli.target != CompileTarget::Binary {
        bail!("--runtime-bundle requires --target binary");
    }
    validate_admission_inspection(&cli)?;
    let container_options = wasm_container_options(&cli)?;
    let grounding_world = parse_grounding_world(&cli)?;

    let input_is_dir = cli.input.is_dir();
    let source = if input_is_dir {
        String::new()
    } else {
        fs::read_to_string(&cli.input)
            .with_context(|| format!("failed to read {}", cli.input.display()))?
    };

    if let Some(path) = &cli.mapping_retention {
        let facts = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let plan = inference_retention::compile_mapping(&source, &facts, cli.emit_mapping_pass)?;
        println!("{}", serde_json::to_string_pretty(&plan)?);
        return Ok(());
    }

    if let Some(path) = &cli.inference_retention {
        let facts = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let plan = inference_retention::compile(&source, &facts)?;
        println!("{}", serde_json::to_string_pretty(&plan)?);
        return Ok(());
    }

    if cli.tensor_retention {
        let (generated, report) = tensor_retention::compile(&source)?;
        eprintln!("{report}");
        print!("{generated}");
        return Ok(());
    }

    if cli.boundary_retention {
        let (generated, report) = boundary_retention::compile(&source)?;
        eprintln!("{report}");
        print!("{generated}");
        return Ok(());
    }

    // A project input is either a directory or a lifted .O file carrying an
    // embedded project bundle. Projects compile into a native binary that
    // lists and runs the same routes.
    let is_project = input_is_dir || o_lang::project::lower::has_embedded_bundle(&source);
    if is_project {
        if container_options.is_some() {
            bail!("--wasm-runtime-image currently requires an ordinary .O input");
        }
        if cli.runtime_bundle.is_some() {
            bail!("--runtime-bundle currently requires an ordinary .O input");
        }
        if cli.explain_schedule || cli.why.is_some() {
            bail!(
                "--explain-schedule and --why currently admit ordinary .O HGraphs only; project HGraph admission is deferred"
            );
        }
        if cli.execution_intent_json {
            bail!(
                "--execution-intent-json currently identifies ordinary .O HGraphs only; project HGraph intent is deferred"
            );
        }
        return compile_or_run_project(&cli, input_is_dir, &source);
    }
    if cli.route.is_some() || cli.routes_policy.is_some() || cli.project_trace_out.is_some() {
        bail!(
            "--route, --routes-policy, and --project-trace-out are available only for project inputs"
        );
    }

    let diagnostic_input = cli.input.display().to_string();
    let result = (|| match cli.target {
        CompileTarget::Binary | CompileTarget::Wasm => {
            if let Some(options) = container_options.as_ref() {
                let shims = read_shims(cli.shim_dir.as_deref())?;
                return compile_container_wasm(&cli, &source, &shims, options);
            }
            if let Some(bundle_dir) = cli.browser_bundle.as_deref() {
                let shims = read_shims(cli.shim_dir.as_deref())?;
                return compile_browser_bundle(
                    &cli.input,
                    &source,
                    &shims,
                    bundle_dir,
                    &cli.backend_grants,
                );
            }

            // Raw WASI has neither the browser's provider contract nor the
            // image route's guest. Check before reading shims or writing files.
            if cli.target == CompileTarget::Wasm {
                admit_standalone_wasm(&source)?;
            }

            // Resolve output path: default to <input stem> in cwd.
            let mut output = match cli.output {
                Some(p) => p,
                None => {
                    let stem = cli
                        .input
                        .file_stem()
                        .with_context(|| {
                            format!("input path has no file stem: {}", cli.input.display())
                        })?
                        .to_string_lossy();
                    PathBuf::from(stem.as_ref())
                }
            };

            if cli.target == CompileTarget::Wasm {
                output.set_extension("wasm");
            }

            let shims = read_shims(cli.shim_dir.as_deref())?;

            if let Some(materialize_dir) = cli.materialize_only.as_deref() {
                create_materialization_dir(materialize_dir)?;
                eprintln!(
                    "olangc: materializing generated Cargo project in {}",
                    materialize_dir.display()
                );
                eprintln!("olangc: embedding {} shim script(s)", shims.len());
                write_binary_cargo_project(
                    &cli.input,
                    &source,
                    &shims,
                    materialize_dir,
                    &output,
                    &cli.backend_grants,
                )?;
                if let Some(bundle) = &cli.runtime_bundle {
                    runtime_bundle::embed(bundle, materialize_dir)?;
                }
                let (materialized_target, rust_target) = match cli.target {
                    CompileTarget::Binary => ("binary", "native"),
                    CompileTarget::Wasm => ("wasm", "wasm32-wasip1"),
                    _ => unreachable!("materialization target was validated"),
                };
                eprintln!(
                    "olangc: materialize-only target={} rust-target={} cargo-invoked=false dir={}",
                    materialized_target,
                    rust_target,
                    materialize_dir.display()
                );
                Ok(())
            } else {
                let build_dir = create_build_dir()?;
                eprintln!("olangc: building in {}", build_dir.display());
                eprintln!("olangc: embedding {} shim script(s)", shims.len());

                let result = compile_to_binary(
                    &cli.input,
                    &source,
                    &shims,
                    &build_dir,
                    &output,
                    if cli.target == CompileTarget::Wasm {
                        BinaryTarget::Wasm
                    } else {
                        BinaryTarget::Native {
                            runtime_bundle: cli.runtime_bundle.as_deref(),
                        }
                    },
                    &cli.backend_grants,
                );

                if !cli.keep_build_dir {
                    let _ = fs::remove_dir_all(&build_dir);
                } else {
                    eprintln!("olangc: keeping build directory: {}", build_dir.display());
                }

                result
            }
        }
        CompileTarget::Script => run_as_script(
            &cli.input,
            &source,
            cli.shim_dir.as_deref(),
            &cli.backend_grants,
        ),
        CompileTarget::Ir if cli.execution_intent_json => dump_execution_intent_json(&source),
        CompileTarget::Ir if cli.why.is_some() => dump_schedule_why(
            &cli.input,
            &source,
            cli.shim_dir.as_deref(),
            cli.why
                .expect("IR why branch requires a validated selector"),
        ),
        CompileTarget::Ir if cli.explain_schedule => dump_ir_with_admission(
            &source,
            cli.shim_dir.as_deref(),
            cli.grounding,
            grounding_world,
            cli.workers,
            cli.format.unwrap_or(ScheduleExplanationFormat::Text),
        ),
        CompileTarget::Ir if cli.grounding => dump_ir_with_grounding(&source, grounding_world),
        CompileTarget::Ir => dump_ir(&source),
        CompileTarget::Dot => dump_dot(&source),
    })();
    result.map_err(|error| {
        let report = o_lang::cli_diagnostics::render_o_error(
            "olangc",
            &error,
            &diagnostic_input,
            &source,
            "compile / inspect",
            None,
        );
        o_lang::cli_diagnostics::with_human_diagnostic(error, report)
    })
}

fn wasm_container_options(cli: &Cli) -> Result<Option<wasm_container::Options>> {
    if cli.browser_guix
        && (cli.wasm_runtime_image.is_none()
            || (cli.browser_bundle.is_none() && cli.materialize_only.is_none()))
    {
        bail!("--browser-guix requires the pinned Linux image route and --browser-bundle or --materialize-only");
    }
    let options = match (&cli.wasm_runtime_image, &cli.wasm_builder_image) {
        (None, None) => return Ok(None),
        (Some(runtime_image), Some(builder_image)) => wasm_container::Options {
            runtime_image: runtime_image.clone(),
            builder_image: builder_image.clone(),
            browser_guix: cli.browser_guix,
        },
        _ => bail!("--wasm-runtime-image and --wasm-builder-image must be supplied together"),
    };
    if cli.target != CompileTarget::Wasm {
        bail!("--wasm-runtime-image requires --target wasm");
    }
    if cli.runtime_bundle.is_some() {
        bail!("--wasm-runtime-image uses its declared Linux image, not --runtime-bundle");
    }
    wasm_container::validate_images(&options)?;
    Ok(Some(options))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Keep the ordinary generated native evaluator and its process/admission
/// semantics intact inside a Linux guest. The outer artifact is WASI, not a
/// replacement evaluator or a captured result of running the source at build time.
fn compile_container_wasm(
    cli: &Cli,
    source: &str,
    shims: &[(String, Vec<u8>)],
    options: &wasm_container::Options,
) -> Result<()> {
    if let Some(bundle_dir) = cli.browser_bundle.as_deref() {
        preflight_browser_bundle_dir(bundle_dir)?;
    }
    let mut output = cli
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from(cli.input.file_stem().unwrap_or_default()));
    output.set_extension("wasm");
    // Validate the real plan without executing any backend. Its direct-WASI
    // blockers remain informative; the caller supplies their Linux closure.
    let (compatibility, plan_text) = inspect_browser_compatibility(source)?;
    let build_dir = if let Some(dir) = cli.materialize_only.as_deref() {
        create_materialization_dir(dir)?;
        dir.to_path_buf()
    } else {
        create_build_dir()?
    };
    if cli.browser_bundle.is_some() {
        output = build_dir.join("program.wasm");
    }
    let result = (|| {
        eprintln!(
            "olangc: preparing embedded Linux WASI build in {}",
            build_dir.display()
        );
        write_binary_cargo_project(
            &cli.input,
            source,
            shims,
            &build_dir.join("cargo"),
            Path::new("o-program"),
            &cli.backend_grants,
        )?;
        wasm_container::write_recipe(&build_dir, options)?;
        fs::write(build_dir.join("plan.txt"), &plan_text)?;
        // This describes build inputs. It does not certify the caller's image
        // closure, reproducibility, the artifact's ABI, or successful execution.
        let manifest = serde_json::json!({
            "schema": "ostadix.olang-wasm-container-build/v1",
            "profile": "embedded-linux-amd64-wasi-experimental",
            "source_sha256": sha256_hex(source.as_bytes()),
            "plan_sha256": sha256_hex(plan_text.as_bytes()),
            "runtime_image": options.runtime_image,
            "builder_image": options.builder_image,
            "dockerfile_sha256": sha256_hex(&fs::read(build_dir.join("Dockerfile.wasm-container"))?),
            "converter": wasm_container::converter_manifest(&build_dir, options)?,
            "browser_guix_state": if options.browser_guix { Some(browser_guix::state_profile(&options.runtime_image)) } else { None },
            "cargo_lock_sha256": sha256_hex(&fs::read(build_dir.join("cargo/Cargo.lock"))?),
            "backend_grants": cli.backend_grants,
            "adapters": shims.iter().map(|(name, bytes)| serde_json::json!({
                "name": name, "sha256": sha256_hex(bytes)
            })).collect::<Vec<_>>(),
            "runtime_closure_verified": false,
            "execution_verified": false,
            "browser_bundle_host_qualified": false
        });
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        fs::write(build_dir.join("wasm-build.json"), &manifest_bytes)?;
        if cli.materialize_only.is_some() {
            eprintln!("olangc: materialize-only target=wasm profile=embedded-linux-amd64 cargo-invoked=false container-builder-invoked=false dir={}", build_dir.display());
            Ok(())
        } else {
            if options.browser_guix {
                browser_guix::build_assets(&build_dir, &options.runtime_image)?;
            }
            wasm_container::build(&build_dir, &output, options)?;
            if let Some(bundle_dir) = cli.browser_bundle.as_deref() {
                let wasm = fs::read(&output).with_context(|| {
                    format!(
                        "failed to read embedded Linux artifact {}",
                        output.display()
                    )
                })?;
                write_linux_browser_bundle(
                    bundle_dir,
                    source,
                    &wasm,
                    &plan_text,
                    shims,
                    &cli.backend_grants,
                    &manifest_bytes,
                )?;
                if options.browser_guix {
                    // This directory was just created by this invocation. The
                    // upgrade never accepts or overwrites a caller's bundle.
                    if let Err(error) =
                        browser_guix::finish_bundle(bundle_dir, &build_dir, &options.runtime_image)
                    {
                        let _ = fs::remove_dir_all(bundle_dir);
                        return Err(error);
                    }
                }
                eprintln!(
                    "olangc: linux-browser-bundle direct-wasi-blockers={} runtime-closure-verified=false dir={}",
                    compatibility.blockers.len(),
                    bundle_dir.display()
                );
            }
            Ok(())
        }
    })();
    if cli.materialize_only.is_some() || cli.keep_build_dir {
        eprintln!("olangc: keeping build directory: {}", build_dir.display());
    } else {
        let _ = fs::remove_dir_all(&build_dir);
    }
    result
}

fn validate_admission_inspection(cli: &Cli) -> Result<()> {
    if cli.browser_bundle.is_some() && cli.target != CompileTarget::Wasm {
        bail!("--browser-bundle is available only with --target wasm");
    }
    if cli.browser_bundle.is_some() && cli.output.is_some() {
        bail!(
            "--output cannot be combined with --browser-bundle; the artifact is DIR/program.wasm"
        );
    }
    if cli.browser_bundle.is_some() && cli.materialize_only.is_some() {
        bail!("--materialize-only cannot be combined with --browser-bundle");
    }
    if cli.browser_bundle.is_some() && cli.keep_build_dir {
        bail!("--keep-build-dir cannot be combined with --browser-bundle");
    }
    if cli.materialize_only.is_some()
        && !matches!(cli.target, CompileTarget::Binary | CompileTarget::Wasm)
    {
        bail!("--materialize-only is available only with --target binary or --target wasm");
    }
    if cli.materialize_only.is_some() && cli.keep_build_dir {
        bail!("--keep-build-dir cannot be combined with --materialize-only; the materialized directory is always retained");
    }
    if cli.explain_schedule && cli.target != CompileTarget::Ir {
        bail!("--explain-schedule is available only with --target ir");
    }
    if cli.workers == Some(0) {
        bail!("--workers must be at least 1");
    }
    if cli.workers.is_some() && !cli.explain_schedule {
        bail!("--workers requires --explain-schedule --target ir");
    }
    if cli.format.is_some() && !cli.explain_schedule {
        bail!("--format requires --explain-schedule --target ir");
    }
    if cli.format == Some(ScheduleExplanationFormat::Json)
        && (cli.grounding || cli.world_id.is_some() || cli.world_epoch.is_some())
    {
        bail!(
            "--format json is a standalone schedule view and cannot be combined with grounding or World inspection options"
        );
    }
    if cli.why.is_some() && cli.target != CompileTarget::Ir {
        bail!("--why is available only with --target ir");
    }
    if cli.why.is_some() && cli.explain_schedule {
        bail!("--why and --explain-schedule are distinct inspection views and cannot be combined");
    }
    if cli.execution_intent_json && cli.target != CompileTarget::Ir {
        bail!("--execution-intent-json is available only with --target ir");
    }
    if cli.execution_intent_json
        && (cli.explain_schedule
            || cli.why.is_some()
            || cli.grounding
            || cli.workers.is_some()
            || cli.world_id.is_some()
            || cli.world_epoch.is_some())
    {
        bail!(
            "--execution-intent-json is a standalone JSON inspection view and cannot be combined with schedule, why, grounding, worker, or World inspection options"
        );
    }
    if cli.why.is_some() && (cli.grounding || cli.world_id.is_some() || cli.world_epoch.is_some()) {
        bail!("--why cannot be combined with --grounding, --world-id, or --world-epoch");
    }
    Ok(())
}

fn parse_plan_node_selector(value: &str) -> std::result::Result<PlanNodeId, String> {
    let digits = value
        .strip_prefix('P')
        .ok_or_else(|| "expected a canonical plan node such as P3".to_string())?;
    if digits.is_empty()
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return Err("expected a canonical plan node such as P3".to_string());
    }
    digits
        .parse::<usize>()
        .map(PlanNodeId)
        .map_err(|_| format!("plan node `{value}` is outside this platform's supported range"))
}

fn parse_grounding_world(cli: &Cli) -> Result<Option<WorldIdentity>> {
    if cli.grounding && cli.target != CompileTarget::Ir {
        bail!("--grounding is available only with --target ir");
    }
    if !cli.grounding && (cli.world_id.is_some() || cli.world_epoch.is_some()) {
        bail!("--world-id and --world-epoch require --grounding --target ir");
    }
    match (&cli.world_id, cli.world_epoch) {
        (None, None) => Ok(None),
        (Some(world), Some(epoch)) => Ok(Some(WorldIdentity::new(
            WorldId::new(world.clone())?,
            WorldEpoch::new(epoch)?,
        ))),
        (Some(_), None) => bail!("--world-id requires --world-epoch"),
        (None, Some(_)) => bail!("--world-epoch requires --world-id"),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Project compilation
// ─────────────────────────────────────────────────────────────────────────────

/// Build the `ProjectBundle` for a project input (a directory or a lifted
/// `.O` file with an embedded bundle).
fn load_project_bundle(
    input: &Path,
    input_is_dir: bool,
    source: &str,
    exclusions: &[PathBuf],
) -> Result<o_lang::project::ProjectBundle> {
    if input_is_dir {
        let name = o_lang::project::name_from_path(input);
        o_lang::project::assemble_excluding(input, &name, &[], exclusions)
    } else {
        o_lang::project::lower::extract_bundle_from_o(source)
    }
}

/// Dispatch a project input to the right pipeline based on the compile target.
fn compile_or_run_project(cli: &Cli, input_is_dir: bool, source: &str) -> Result<()> {
    use o_lang::project::RoutePolicy;

    if cli.materialize_only.is_some() {
        bail!("--materialize-only currently supports ordinary .O inputs only");
    }
    if cli.browser_bundle.is_some() {
        bail!("--browser-bundle currently supports ordinary .O inputs only");
    }
    if cli.project_trace_out.is_some() && cli.target != CompileTarget::Script {
        bail!(
            "--project-trace-out requires hosted project execution with --target script; compiled project binaries accept this option at runtime"
        );
    }
    let exclusions = cli
        .project_trace_out
        .iter()
        .cloned()
        .collect::<Vec<PathBuf>>();
    let bundle = load_project_bundle(&cli.input, input_is_dir, source, &exclusions)?;
    let policy_override = cli
        .routes_policy
        .as_deref()
        .map(RoutePolicy::parse_checked)
        .transpose()
        .map_err(anyhow::Error::msg)?;
    if policy_override.is_some() && cli.route.is_none() {
        bail!("--routes-policy requires --route to name a project route or route set");
    }
    match cli.target {
        // All project routes use spawn_route, including O evaluator routes.
        CompileTarget::Wasm => bail!(
            "standalone --target wasm has no admitted host provider for project route processes; use --target binary or an inline-only .O input"
        ),
        CompileTarget::Binary => {
            if cli.route.is_some() || policy_override.is_some() {
                bail!(
                    "--route and --routes-policy select project script/IR/DOT plans; compiled project binaries accept them at runtime"
                );
            }

            let output = match cli.output.clone() {
                Some(p) => p,
                None => {
                    let stem = if input_is_dir {
                        o_lang::project::name_from_path(&cli.input)
                    } else {
                        cli.input
                            .file_stem()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| "project".to_string())
                    };
                    PathBuf::from(stem)
                }
            };

            let shims = read_shims(cli.shim_dir.as_deref())?;
            let build_dir = create_build_dir()?;
            eprintln!("olangc: building project in {}", build_dir.display());
            eprintln!(
                "olangc: project '{}' — {} file(s), {} route(s)",
                bundle.name,
                bundle.files.len(),
                bundle.routes.len()
            );

            let result = compile_project_to_binary(&bundle, &shims, &build_dir, &output);

            if !cli.keep_build_dir {
                let _ = fs::remove_dir_all(&build_dir);
            } else {
                eprintln!("olangc: keeping build directory: {}", build_dir.display());
            }
            result
        }
        CompileTarget::Script => run_project_script(
            &bundle,
            cli.route.as_deref(),
            policy_override,
            cli.project_trace_out.as_deref(),
        ),
        CompileTarget::Ir => {
            if cli.grounding {
                if cli.world_id.is_some() {
                    bail!(
                        "project --grounding reports the hosted-unbound DeploymentPlanV1; --world-id and --world-epoch require a snapshot-bound placement view"
                    );
                }
                let rendered =
                    render_project_grounding(&bundle, cli.route.as_deref(), policy_override)?;
                print!("{rendered}");
                return Ok(());
            }
            let rendered = o_lang::intent::render_project_static_plan(
                &bundle,
                cli.route.as_deref(),
                policy_override,
            )
            .context("failed to render static project plan")?;
            print!("{rendered}");
            Ok(())
        }
        CompileTarget::Dot => {
            let project = o_lang::project::build_project_hgraph_with_contract(
                &bundle,
                cli.route.as_deref(),
                policy_override,
                o_lang::project::ProjectExecutionContract::configured()
                    .map_err(anyhow::Error::msg)?,
            )
            .map_err(anyhow::Error::msg)
            .context("failed to build logical project HGraph")?;
            print!("{}", hgraph_to_dot(&project.graph));
            Ok(())
        }
    }
}

/// Build one exact project HGraph and delegate its bounded grounding report to
/// the shared library contract used by every front door.
fn render_project_grounding(
    bundle: &o_lang::project::ProjectBundle,
    route: Option<&str>,
    policy: Option<o_lang::project::RoutePolicy>,
) -> Result<String> {
    let contract =
        o_lang::project::ProjectExecutionContract::configured().map_err(anyhow::Error::msg)?;
    let project =
        o_lang::project::build_project_hgraph_with_contract(bundle, route, policy, contract)
            .map_err(anyhow::Error::msg)
            .context("failed to build logical project HGraph")?;
    o_lang::project::ProjectGroundingReport::from_trusted_project(&project)?.to_text()
}

/// Run a project's default route in-process (script mode).
fn run_project_script(
    bundle: &o_lang::project::ProjectBundle,
    route: Option<&str>,
    policy: Option<o_lang::project::RoutePolicy>,
    trace_out: Option<&Path>,
) -> Result<()> {
    run_script_with_cancellation(|cancellation| {
        use o_lang::project::runtime::RunOptions;
        eprintln!("olangc: project script mode — running resolved route selection");
        let results = execute_project_selection(
            bundle,
            route,
            policy,
            &RunOptions::default(),
            trace_out,
            cancellation,
        )?;
        for result in &results {
            print!("{}", result.summary());
        }
        if !results.iter().any(|r| r.succeeded()) {
            bail!("no route succeeded");
        }
        Ok(())
    })
}

/// Execute through the configured project runtime and, when requested, retain
/// the unsigned HGraph diagnostic trace on both successful and failed attempts.
fn execute_project_selection(
    bundle: &o_lang::project::ProjectBundle,
    route: Option<&str>,
    policy: Option<o_lang::project::RoutePolicy>,
    opts: &o_lang::project::runtime::RunOptions,
    trace_out: Option<&Path>,
    cancellation: o_lang::cancellation::CancellationToken,
) -> Result<Vec<o_lang::project::OExecutionResult>> {
    use o_lang::project::executor::{
        execute_selection_with_configured_executor_controlled, write_project_attempt_trace,
        ProjectExecutionError, PROJECT_EXECUTOR_ENV,
    };

    if trace_out.is_some()
        && std::env::var_os(PROJECT_EXECUTOR_ENV).as_deref() == Some(std::ffi::OsStr::new("legacy"))
    {
        bail!(
            "--project-trace-out is incompatible with {PROJECT_EXECUTOR_ENV}=legacy; use the default executor or hgraph"
        );
    }

    let execution = match execute_selection_with_configured_executor_controlled(
        bundle,
        route,
        policy,
        opts,
        cancellation,
    ) {
        Ok(execution) => execution,
        Err(error) => {
            if let (Some(path), Some(project_error)) =
                (trace_out, error.downcast_ref::<ProjectExecutionError>())
            {
                if let Err(trace_error) = write_project_attempt_trace(path, &project_error.trace) {
                    return Err(error.context(format!(
                        "additionally failed to retain the Project HGraph attempt trace: {trace_error:#}"
                    )));
                }
            }
            return Err(error);
        }
    };

    if let Some(path) = trace_out {
        let trace = execution
            .trace
            .as_ref()
            .context("HGraph project execution returned no Project HGraph attempt trace")?;
        write_project_attempt_trace(path, trace)?;
    }

    Ok(execution.results)
}

/// Generate a hosted Cargo project that embeds the serialized bundle and, at
/// runtime, lists/materializes/runs the same routes via the project runtime.
fn compile_project_to_binary(
    bundle: &o_lang::project::ProjectBundle,
    shims: &[(String, Vec<u8>)],
    build_dir: &Path,
    output: &Path,
) -> Result<()> {
    let bin_name = derive_bin_name(output);
    write_project_cargo_project(bundle, shims, build_dir, &bin_name)?;

    eprintln!("olangc: running cargo build --release --locked ...");
    let status = generated_cargo_command(build_dir)?
        .args(["build", "--release", "--locked"])
        .status()
        .context("failed to spawn cargo — is Rust/Cargo installed?")?;
    if !status.success() {
        bail!("cargo build --release failed (see output above)");
    }

    let built = built_binary_path(build_dir, &bin_name, false);
    let dest = canonicalize_output(output)?;
    fs::copy(&built, &dest)
        .with_context(|| format!("failed to copy {} → {}", built.display(), dest.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
    }

    eprintln!("olangc: compiled project → {}", dest.display());
    Ok(())
}

/// Materialize the complete Cargo source tree used for a compiled project.
///
/// Keeping this separate from the Cargo invocation lets the closure regression
/// compile exactly the same generated crate that production builds.
fn write_project_cargo_project(
    bundle: &o_lang::project::ProjectBundle,
    shims: &[(String, Vec<u8>)],
    build_dir: &Path,
    bin_name: &str,
) -> Result<()> {
    let src_dir = build_dir.join("src");
    let shim_dir = src_dir.join("shims");
    fs::create_dir_all(&shim_dir)?;

    write_runtime_sources(&src_dir)?;
    write_project_sources(&src_dir)?;

    // Embed the serialized bundle as bytes.
    let bundle_bytes = o_lang::project::bundle::serialize(bundle)?;
    fs::write(src_dir.join("project_bundle.json"), &bundle_bytes)?;

    // Shim scripts.
    let mut shim_include_lines = Vec::new();
    for (name, content) in shims {
        fs::write(shim_dir.join(name), content)?;
        shim_include_lines.push(format!(
            "    ({name:?}, include_bytes!({path:?})),",
            name = name,
            path = format!("shims/{name}"),
        ));
    }

    let lib_rs = generate_lib_rs(true);
    fs::write(src_dir.join("lib.rs"), &lib_rs)?;
    let main_rs = generate_project_main_rs(bin_name, &shim_include_lines);
    fs::write(src_dir.join("main.rs"), &main_rs)?;

    write_generated_cargo_contract(build_dir, bin_name, true)?;
    Ok(())
}

/// Write the embedded `project` module tree into the generated `src/`.
fn write_project_sources(src_dir: &Path) -> Result<()> {
    // the materializer makes its workspace root through `crate::shims`, so the
    // project runtime carries the engine's private directory helper verbatim.
    fs::create_dir_all(src_dir)?;
    fs::write(src_dir.join("private_dir.inc.rs"), RUNTIME_PRIVATE_DIR_RS)?;
    let project_dir = src_dir.join("project");
    for &(relative_path, source) in RUNTIME_PROJECT_SOURCES {
        let destination = project_dir.join(relative_path);
        let parent = destination
            .parent()
            .with_context(|| format!("generated project source has no parent: {relative_path}"))?;
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create generated project source directory {}",
                parent.display()
            )
        })?;
        fs::write(&destination, source).with_context(|| {
            format!(
                "failed to write generated project source {}",
                destination.display()
            )
        })?;
    }
    Ok(())
}

/// Generate the `main.rs` for a compiled project binary. It embeds the bundle
/// and supports `--list-routes`, `--route <ID>`, `--routes-policy <POLICY>`,
/// `--project-trace-out <PATH>`, and default-route execution.
fn generated_lib_name(bin_name: &str) -> String {
    // Cargo exposes both the package library and every direct dependency to
    // the generated binary. A user output such as `serde` would otherwise
    // create two crates with the same extern name. Keep the target dynamic,
    // but reserve an Ostadix namespace distinct from this runtime's direct
    // dependency names.
    format!("ostadix_generated_{}", bin_name.replace('-', "_"))
}

fn generate_run_signals_module(lib_name: &str) -> String {
    let source = RUN_SIGNALS_RS.replace(
        "use o_lang::cancellation::CancellationToken;",
        &format!("use ::{lib_name}::cancellation::CancellationToken;"),
    );
    format!("#[cfg(not(target_family = \"wasm\"))]\nmod run_signals {{\n{source}\n}}\n")
}

fn generate_project_main_rs(bin_name: &str, shim_include_lines: &[String]) -> String {
    let lib_name = generated_lib_name(bin_name);
    let run_signals_module = generate_run_signals_module(&lib_name);
    let shim_entries = if shim_include_lines.is_empty() {
        "    // no shims bundled".to_string()
    } else {
        shim_include_lines.join("\n")
    };

    format!(
        r###"// AUTO-GENERATED by olangc. DO NOT EDIT.

{run_signals_module}
use ::{lib_name}::project::RoutePolicy;
use ::{lib_name}::project::executor::{{
    execute_selection_with_configured_executor_controlled, write_project_attempt_trace,
    ProjectExecutionError, PROJECT_EXECUTOR_ENV,
}};
use ::{lib_name}::project::runtime::RunOptions;

/// The serialized project bundle, embedded at compile time.
const PROJECT_BUNDLE: &[u8] = include_bytes!("project_bundle.json");

#[cfg(not(target_family = "wasm"))]
const EMBEDDED_SHIMS: &[(&str, &[u8])] = &[
{shim_entries}
];

fn main() -> anyhow::Result<()> {{
    if ::{lib_name}::backend::run_backend_from_env_args()? {{
        return Ok(());
    }}
    #[cfg(not(target_family = "wasm"))]
    let signals = run_signals::RunSignals::new()?;
    #[cfg(not(target_family = "wasm"))]
    let cancellation = signals.cancellation().clone();
    #[cfg(target_family = "wasm")]
    let cancellation = ::{lib_name}::cancellation::CancellationToken::new();
    let execution = run_project(cancellation);
    #[cfg(not(target_family = "wasm"))]
    if let Some(signal) = signals.finish() {{
        use std::io::Write as _;
        if let Err(error) = &execution {{
            eprintln!("{{}}", ::{lib_name}::cli_diagnostics::render_error({bin_name:?}, error));
        }}
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        run_signals::terminate(signal);
    }}
    if let Err(error) = execution {{
        eprintln!("{{}}", ::{lib_name}::cli_diagnostics::render_error({bin_name:?}, &error));
        std::process::exit(1);
    }}
    Ok(())
}}

fn run_project(cancellation: ::{lib_name}::cancellation::CancellationToken) -> anyhow::Result<()> {{
    #[cfg(not(target_family = "wasm"))]
    let _ = EMBEDDED_SHIMS;

    let bundle = ::{lib_name}::project::bundle::deserialize(PROJECT_BUNDLE)?;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut list_routes = false;
    let mut route: Option<String> = None;
    let mut policy: Option<String> = None;
    let mut trace_out: Option<std::path::PathBuf> = None;
    let mut i = 0;
    while i < args.len() {{
        match args[i].as_str() {{
            "--list-routes" => list_routes = true,
            "--route" => {{
                i += 1;
                route = Some(
                    args.get(i)
                        .filter(|value| !value.starts_with("--"))
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("--route requires a value"))?,
                );
            }}
            "--routes-policy" => {{
                i += 1;
                policy = Some(
                    args.get(i)
                        .filter(|value| !value.starts_with("--"))
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("--routes-policy requires a value"))?,
                );
            }}
            "--project-trace-out" => {{
                i += 1;
                trace_out = Some(std::path::PathBuf::from(
                    args.get(i)
                        .filter(|value| !value.starts_with("--"))
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("--project-trace-out requires a path"))?,
                ));
            }}
            other => return Err(anyhow::anyhow!("unknown argument: {{other}}")),
        }}
        i += 1;
    }}

    if list_routes {{
        if trace_out.is_some() {{
            return Err(anyhow::anyhow!(
                "--project-trace-out requires project execution and cannot be combined with --list-routes"
            ));
        }}
        print!("{{}}", bundle.route_table());
        return Ok(());
    }}

    if trace_out.is_some()
        && std::env::var_os(PROJECT_EXECUTOR_ENV).as_deref()
            == Some(std::ffi::OsStr::new("legacy"))
    {{
        return Err(anyhow::anyhow!(
            "--project-trace-out is incompatible with {{PROJECT_EXECUTOR_ENV}}=legacy; use the default executor or hgraph"
        ));
    }}

    let policy = policy
        .as_deref()
        .map(RoutePolicy::parse_checked)
        .transpose()
        .map_err(anyhow::Error::msg)?;
    let opts = RunOptions::default();
    let execution = match execute_selection_with_configured_executor_controlled(
        &bundle,
        route.as_deref(),
        policy,
        &opts,
        cancellation,
    ) {{
        Ok(execution) => execution,
        Err(error) => {{
            if let (Some(path), Some(project_error)) = (
                trace_out.as_deref(),
                error.downcast_ref::<ProjectExecutionError>(),
            ) {{
                if let Err(trace_error) = write_project_attempt_trace(path, &project_error.trace) {{
                    return Err(error.context(format!(
                        "additionally failed to retain the Project HGraph attempt trace: {{trace_error:#}}"
                    )));
                }}
            }}
            return Err(error);
        }}
    }};
    if let Some(path) = trace_out.as_deref() {{
        let trace = execution.trace.as_ref().ok_or_else(|| anyhow::anyhow!(
            "HGraph project execution returned no Project HGraph attempt trace"
        ))?;
        write_project_attempt_trace(path, trace)?;
    }}
    let results = execution.results;
    for result in &results {{
        print!("{{}}", result.summary());
    }}
    if !results.iter().any(|r| r.succeeded()) {{
        return Err(anyhow::anyhow!("no route succeeded"));
    }}
    Ok(())
}}
"###,
        lib_name = lib_name,
        run_signals_module = run_signals_module,
        shim_entries = shim_entries,
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Target A — compile to a native binary on disk
// ─────────────────────────────────────────────────────────────────────────────

/// Write the exact generated Cargo source/build contract shared by native and
/// WASM compilation. This function deliberately performs no Cargo invocation
/// and creates no output artifact.
fn write_binary_cargo_project(
    input_path: &Path,
    source: &str,
    shims: &[(String, Vec<u8>)],
    build_dir: &Path,
    output: &Path,
    backend_grants: &[String],
) -> Result<String> {
    let bin_name = derive_bin_name(output);
    let src_dir = build_dir.join("src");
    let shim_dir = src_dir.join("shims");
    fs::create_dir_all(&shim_dir)?;

    // ── Runtime source files ─────────────────────────────────────────────────
    write_runtime_sources(&src_dir)?;

    // ── Program source ───────────────────────────────────────────────────────
    // Always stored as "program.O" so the generated main.rs can reference it
    // with a known fixed name regardless of the original filename.
    let program_filename = sanitize_program_filename(input_path);
    fs::write(src_dir.join(&program_filename), source)?;

    // ── Shim scripts ─────────────────────────────────────────────────────────
    let mut shim_include_lines = Vec::new();
    for (name, content) in shims {
        fs::write(shim_dir.join(name), content)?;
        // include_bytes! path is relative to the src/ directory.
        shim_include_lines.push(format!(
            "    ({name:?}, include_bytes!({path:?})),",
            name = name,
            path = format!("shims/{name}"),
        ));
    }

    // ── Generated lib.rs and main.rs ────────────────────────────────────────
    let lib_rs = generate_lib_rs(false);
    fs::write(src_dir.join("lib.rs"), &lib_rs)?;
    let main_rs = generate_main_rs(
        &bin_name,
        &program_filename,
        &shim_include_lines,
        backend_grants,
    );
    fs::write(src_dir.join("main.rs"), &main_rs)?;

    // ── Cargo build contract — manifest, exact lock, pinned toolchain ─────────
    write_generated_cargo_contract(build_dir, &bin_name, false)?;
    Ok(bin_name)
}

enum BinaryTarget<'a> {
    Native { runtime_bundle: Option<&'a Path> },
    Wasm,
}

fn compile_to_binary(
    input_path: &Path,
    source: &str,
    shims: &[(String, Vec<u8>)],
    build_dir: &Path,
    output: &Path,
    target: BinaryTarget<'_>,
    backend_grants: &[String],
) -> Result<()> {
    let bin_name =
        write_binary_cargo_project(input_path, source, shims, build_dir, output, backend_grants)?;
    if let BinaryTarget::Native {
        runtime_bundle: Some(bundle),
    } = target
    {
        runtime_bundle::embed(bundle, build_dir)?;
    }
    let is_wasm = matches!(target, BinaryTarget::Wasm);

    // ── Build ────────────────────────────────────────────────────────────────
    let mut cargo = generated_cargo_command(build_dir)?;
    if is_wasm {
        wasm_cache::configure(&mut cargo, build_dir, &bin_name)?;
        eprintln!("olangc: building --release --locked --target wasm32-wasip1 ...");
    } else {
        cargo.args(["build", "--release", "--locked"]);
        eprintln!("olangc: running cargo build --release --locked ...");
    }

    let status = cargo
        .status()
        .context("failed to spawn cargo — is Rust/Cargo installed?")?;

    if !status.success() {
        bail!("cargo build --release failed (see output above)");
    }

    // ── Copy binary to output ────────────────────────────────────────────────
    let built = built_binary_path(build_dir, &bin_name, is_wasm);
    let dest = canonicalize_output(output)?;

    fs::copy(&built, &dest)
        .with_context(|| format!("failed to copy {} → {}", built.display(), dest.display()))?;

    // Make the output binary executable on Unix.
    #[cfg(unix)]
    if !is_wasm {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
    }

    eprintln!("olangc: compiled → {}", dest.display());
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Browser WASI bundle
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct BrowserCompatibilityBlocker {
    plan_node: usize,
    code: String,
    operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    backend: Option<String>,
    required_authorities: Vec<String>,
    diagnostic: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct BrowserCompatibilityAssessment {
    local_execution: bool,
    class: String,
    blockers: Vec<BrowserCompatibilityBlocker>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct BrowserBundleFile {
    path: String,
    bytes: u64,
    sha256: String,
}

#[derive(Debug, serde::Serialize)]
struct BrowserBundlePlan {
    path: String,
    bytes: u64,
    sha256: String,
    nodes: usize,
}

#[derive(Debug, serde::Serialize)]
struct BrowserBundleAbi {
    module: String,
    imports: Vec<String>,
    required_exports: Vec<String>,
    local_capabilities: Vec<String>,
    denied_capabilities: Vec<String>,
}

#[derive(Debug, serde::Serialize)]
struct BrowserBundleProvider {
    schema: String,
    mode: String,
    required: bool,
}

#[derive(Debug, serde::Serialize)]
struct BrowserBundleAdapter {
    name: String,
    file: BrowserBundleFile,
}

#[derive(Debug, serde::Serialize)]
struct BrowserBundleManifest {
    schema: String,
    source: BrowserBundleFile,
    artifact: BrowserBundleFile,
    assets: Vec<BrowserBundleFile>,
    adapters: Vec<BrowserBundleAdapter>,
    plan: BrowserBundlePlan,
    compatibility: BrowserCompatibilityAssessment,
    provider: BrowserBundleProvider,
    backend_grants: Vec<String>,
    abi: BrowserBundleAbi,
    #[serde(skip_serializing_if = "Option::is_none")]
    build: Option<BrowserBundleFile>,
}

/// Parse and lower the exact source before Cargo is invoked, then classify the
/// canonical plan. Inline O/text/HTML/Markdown/LaTeX/quote work stays local.
/// A shim backend or an O request crosses a host authority boundary and must
/// be delegated as a whole program; the synchronous evaluator cannot honestly
/// pause and resume one operation through a browser callback.
fn inspect_browser_compatibility(source: &str) -> Result<(BrowserCompatibilityAssessment, String)> {
    let src = strip_shebang(source);
    let registered = registered_backends();
    let mut parser = Parser::new(&src, &registered);
    let nodes = parser
        .parse()
        .context("failed to parse .O source for WASI compatibility")?;
    let program = OIrProgram::lower(&nodes);
    let plan = program.plan();
    plan.validate(program.nodes.len())
        .map_err(anyhow::Error::msg)
        .context("failed to validate .O execution plan for WASI compatibility")?;

    let mut blockers = Vec::new();
    for node in &plan.nodes {
        match &node.kind {
            PlanNodeKind::NativeI64 { .. } => blockers.push(BrowserCompatibilityBlocker {
                plan_node: node.id.0,
                code: "linux-native-leaf".to_string(),
                operation: "native-i64".to_string(),
                backend: Some("ocore".to_string()),
                required_authorities: Vec::new(),
                diagnostic: format!(
                    "P{} requires the local Linux ELF native scalar profile",
                    node.id.0
                ),
            }),
            PlanNodeKind::Exec { lang, backend, .. }
                if backend.execution == ExecutionMode::Shim =>
            {
                let backend_name = if backend.canonical.is_empty() {
                    lang.clone()
                } else {
                    backend.canonical.clone()
                };
                let required_authorities = backend
                    .required_authorities
                    .iter()
                    .map(|authority| authority.name().to_string())
                    .collect::<Vec<_>>();
                blockers.push(BrowserCompatibilityBlocker {
                    plan_node: node.id.0,
                    code: "shim-backend".to_string(),
                    operation: "exec".to_string(),
                    backend: Some(backend_name.clone()),
                    required_authorities,
                    diagnostic: format!(
                        "P{} shim-backend backend={} operation=exec",
                        node.id.0, backend_name
                    ),
                });
            }
            PlanNodeKind::Request { kind, .. } => {
                let operation = kind.label().to_string();
                blockers.push(BrowserCompatibilityBlocker {
                    plan_node: node.id.0,
                    code: "effectful-request".to_string(),
                    operation: operation.clone(),
                    backend: None,
                    required_authorities: Vec::new(),
                    diagnostic: format!("P{} effectful-request operation={operation}", node.id.0),
                });
            }
            _ => {}
        }
    }

    let local_execution = blockers.is_empty();
    Ok((
        BrowserCompatibilityAssessment {
            local_execution,
            class: if local_execution {
                "browser-local-wasi-preview1"
            } else {
                "requires-whole-program-provider"
            }
            .to_string(),
            blockers,
        },
        plan.to_text(),
    ))
}

fn admit_standalone_wasm(source: &str) -> Result<()> {
    let (assessment, _) = inspect_browser_compatibility(source)?;
    if let Some(blocker) = assessment.blockers.first() {
        bail!(
            "standalone --target wasm requires an inline-only plan: {} needs an admitted host provider. Use --wasm-runtime-image with --wasm-builder-image, or --browser-bundle with a whole-program provider",
            blocker.diagnostic
        );
    }
    Ok(())
}

fn compile_browser_bundle(
    input_path: &Path,
    source: &str,
    shims: &[(String, Vec<u8>)],
    bundle_dir: &Path,
    backend_grants: &[String],
) -> Result<()> {
    preflight_browser_bundle_dir(bundle_dir)?;

    let (compatibility, plan_text) = inspect_browser_compatibility(source)?;
    let build_dir = create_build_dir()?;
    let temporary_wasm = build_dir.join("program.wasm");
    eprintln!(
        "olangc: building browser WASI payload in {}",
        build_dir.display()
    );
    eprintln!("olangc: embedding {} shim script(s)", shims.len());

    let build_result = compile_to_binary(
        input_path,
        source,
        shims,
        &build_dir,
        &temporary_wasm,
        BinaryTarget::Wasm,
        backend_grants,
    );
    if let Err(error) = build_result {
        let _ = fs::remove_dir_all(&build_dir);
        return Err(error);
    }

    let wasm = fs::read(&temporary_wasm).with_context(|| {
        format!(
            "failed to read compiled browser WASI artifact {}",
            temporary_wasm.display()
        )
    });
    let result = wasm.and_then(|wasm| {
        write_browser_bundle(
            bundle_dir,
            source,
            &wasm,
            &plan_text,
            compatibility.clone(),
            shims,
            backend_grants,
        )
    });
    let _ = fs::remove_dir_all(&build_dir);
    result?;

    eprintln!(
        "olangc: browser-bundle local-execution={} blockers={} dir={}",
        if compatibility.local_execution {
            "compatible"
        } else {
            "provider-required"
        },
        compatibility.blockers.len(),
        bundle_dir.display()
    );
    for blocker in &compatibility.blockers {
        eprintln!("olangc: browser blocker: {}", blocker.diagnostic);
    }
    Ok(())
}

fn browser_bundle_file(path: &str, bytes: &[u8]) -> BrowserBundleFile {
    BrowserBundleFile {
        path: path.to_string(),
        bytes: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(bytes)),
    }
}

fn write_new_browser_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("failed to create browser bundle file {}", path.display()))?;
    output
        .write_all(bytes)
        .with_context(|| format!("failed to write browser bundle file {}", path.display()))
}

/// Recognize only the historical direct ABI, never infer arbitrary authority
/// from a module. This bounded reader selects manifest names, not execution:
/// the browser still validates the complete module and exact WASI signatures.
/// Non-Wasm writer fixtures and unrecognized input retain the current profile.
fn uses_legacy_browser_wasi_imports(wasm: &[u8]) -> bool {
    fn u32_leb(bytes: &[u8], cursor: &mut usize) -> Option<u32> {
        let mut value = 0u32;
        for index in 0..5 {
            let byte = *bytes.get(*cursor)?;
            *cursor += 1;
            if index == 4 && byte > 0x0f {
                return None;
            }
            value |= u32::from(byte & 0x7f) << (index * 7);
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }
    fn name<'a>(bytes: &'a [u8], cursor: &mut usize) -> Option<&'a str> {
        let length = u32_leb(bytes, cursor)? as usize;
        if length > 128 {
            return None;
        }
        let end = cursor.checked_add(length)?;
        let value = std::str::from_utf8(bytes.get(*cursor..end)?).ok()?;
        *cursor = end;
        Some(value)
    }
    let recognized = (|| -> Option<bool> {
        if wasm.get(..8)? != b"\0asm\x01\0\0\0" {
            return None;
        }
        let expected: Vec<_> = BROWSER_WASI_IMPORTS
            .iter()
            .copied()
            .filter(|name| *name != "path_create_directory")
            .collect();
        let mut cursor = 8;
        let mut sections = 0;
        let mut type_count = None;
        let mut imports = None;
        while cursor < wasm.len() {
            sections += 1;
            if sections > 4096 {
                return None;
            }
            let id = *wasm.get(cursor)?;
            cursor += 1;
            if id > 12 {
                return None;
            }
            let length = u32_leb(wasm, &mut cursor)? as usize;
            let end = cursor.checked_add(length)?;
            let section = wasm.get(cursor..end)?;
            cursor = end;
            let mut at = 0;
            if id == 1 {
                if type_count.is_some() || imports.is_some() || length > 1024 * 1024 {
                    return None;
                }
                let count = u32_leb(section, &mut at)?;
                if count > 65536 {
                    return None;
                }
                for _ in 0..count {
                    if *section.get(at)? != 0x60 {
                        return None;
                    }
                    at += 1;
                    for _ in 0..2 {
                        let values = u32_leb(section, &mut at)? as usize;
                        if values > 1024 {
                            return None;
                        }
                        let next = at.checked_add(values)?;
                        if section.get(at..next)?.iter().any(|value| {
                            !matches!(*value, 0x7f | 0x7e | 0x7d | 0x7c | 0x7b | 0x70 | 0x6f)
                        }) {
                            return None;
                        }
                        at = next;
                    }
                }
                if at != section.len() {
                    return None;
                }
                type_count = Some(count);
            } else if id == 2 {
                if imports.is_some() || length > 65536 {
                    return None;
                }
                let types = type_count?;
                if u32_leb(section, &mut at)? as usize != expected.len() {
                    return None;
                }
                let mut found = Vec::with_capacity(expected.len());
                for _ in 0..expected.len() {
                    if name(section, &mut at)? != BROWSER_WASI_ABI {
                        return None;
                    }
                    found.push(name(section, &mut at)?);
                    if *section.get(at)? != 0 {
                        return None;
                    }
                    at += 1;
                    if u32_leb(section, &mut at)? >= types {
                        return None;
                    }
                }
                if at != section.len() {
                    return None;
                }
                found.sort_unstable();
                if found != expected {
                    return None;
                }
                imports = Some(found);
            }
        }
        Some(imports.is_some())
    })();
    recognized == Some(true)
}

fn write_browser_bundle(
    bundle_dir: &Path,
    source: &str,
    wasm: &[u8],
    plan_text: &str,
    compatibility: BrowserCompatibilityAssessment,
    shims: &[(String, Vec<u8>)],
    backend_grants: &[String],
) -> Result<()> {
    if shims.is_empty()
        || shims
            .iter()
            .any(|(name, _)| name.is_empty() || name.contains('\0'))
        || shims.windows(2).any(|pair| pair[0].0 >= pair[1].0)
    {
        bail!("browser bundle adapters must be non-empty, uniquely name-sorted bytes");
    }
    create_browser_bundle_dir(bundle_dir)?;
    let legacy_imports = uses_legacy_browser_wasi_imports(wasm);

    let files: [(&str, &[u8]); 7] = [
        ("program.wasm", wasm),
        ("program.O", source.as_bytes()),
        ("program.plan.txt", plan_text.as_bytes()),
        ("wasi-preview1-host.mjs", BROWSER_WASI_HOST_MJS.as_bytes()),
        ("runner.mjs", BROWSER_RUNNER_MJS.as_bytes()),
        ("browser-main.mjs", BROWSER_MAIN_MJS.as_bytes()),
        ("index.html", BROWSER_INDEX_HTML.as_bytes()),
    ];

    let write_result = (|| -> Result<()> {
        fs::create_dir(bundle_dir.join("adapters")).with_context(|| {
            format!(
                "failed to create browser adapter directory {}",
                bundle_dir.join("adapters").display()
            )
        })?;
        for (path, bytes) in files {
            write_new_browser_file(&bundle_dir.join(path), bytes)?;
        }

        let source_record = browser_bundle_file("program.O", source.as_bytes());
        let artifact_record = browser_bundle_file("program.wasm", wasm);
        let assets = [
            ("browser-main.mjs", BROWSER_MAIN_MJS.as_bytes()),
            ("index.html", BROWSER_INDEX_HTML.as_bytes()),
            ("runner.mjs", BROWSER_RUNNER_MJS.as_bytes()),
            ("wasi-preview1-host.mjs", BROWSER_WASI_HOST_MJS.as_bytes()),
        ]
        .into_iter()
        .map(|(path, bytes)| browser_bundle_file(path, bytes))
        .collect();
        let mut adapters = Vec::with_capacity(shims.len());
        for (index, (name, bytes)) in shims.iter().enumerate() {
            let path = format!("adapters/{index:04}.shim");
            write_new_browser_file(&bundle_dir.join(&path), bytes)?;
            adapters.push(BrowserBundleAdapter {
                name: name.clone(),
                file: browser_bundle_file(&path, bytes),
            });
        }
        let provider_required = !compatibility.local_execution;
        let manifest = BrowserBundleManifest {
            schema: BROWSER_BUNDLE_SCHEMA.to_string(),
            source: source_record,
            artifact: artifact_record,
            assets,
            adapters,
            plan: BrowserBundlePlan {
                path: "program.plan.txt".to_string(),
                bytes: plan_text.len() as u64,
                sha256: hex::encode(Sha256::digest(plan_text.as_bytes())),
                nodes: plan_text
                    .lines()
                    .filter(|line| line.starts_with("node "))
                    .count(),
            },
            compatibility,
            provider: BrowserBundleProvider {
                schema: BROWSER_PROVIDER_SCHEMA.to_string(),
                mode: "whole-program".to_string(),
                required: provider_required,
            },
            backend_grants: backend_grants.to_vec(),
            abi: BrowserBundleAbi {
                module: BROWSER_WASI_ABI.to_string(),
                imports: BROWSER_WASI_IMPORTS
                    .iter()
                    .filter(|name| !legacy_imports || **name != "path_create_directory")
                    .map(|name| (*name).to_string())
                    .collect(),
                required_exports: vec!["memory".to_string(), "_start".to_string()],
                local_capabilities: vec![
                    "args".to_string(),
                    "environment".to_string(),
                    "clock-realtime".to_string(),
                    "clock-monotonic".to_string(),
                    "crypto-random".to_string(),
                    "stdin-eof".to_string(),
                    "stdout-capture".to_string(),
                    "stderr-capture".to_string(),
                ],
                denied_capabilities: vec![
                    "filesystem-paths".to_string(),
                    "preopened-directories".to_string(),
                    "process-spawn".to_string(),
                ],
            },
            build: None,
        };
        let mut json = serde_json::to_vec_pretty(&manifest)
            .context("failed to serialize browser bundle manifest")?;
        json.push(b'\n');
        write_new_browser_file(&bundle_dir.join("manifest.json"), &json)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_dir_all(bundle_dir);
    }
    write_result
}

/// The direct-WASI assessment is retained unchanged. The distinct schema names
/// the Linux host boundary; it does not grant browser authority to shim nodes.
fn write_linux_browser_bundle(
    bundle_dir: &Path,
    source: &str,
    wasm: &[u8],
    plan_text: &str,
    shims: &[(String, Vec<u8>)],
    backend_grants: &[String],
    build_bytes: &[u8],
) -> Result<()> {
    preflight_browser_bundle_dir(bundle_dir)?;
    if shims.is_empty()
        || shims
            .iter()
            .any(|(name, _)| name.is_empty() || name.contains('\0'))
        || shims.windows(2).any(|pair| pair[0].0 >= pair[1].0)
    {
        bail!("browser bundle adapters must be non-empty, uniquely name-sorted bytes");
    }
    let (compatibility, canonical_plan) = inspect_browser_compatibility(source)?;
    if canonical_plan != plan_text {
        bail!("Linux browser bundle plan does not match its source");
    }
    let build: serde_json::Value = serde_json::from_slice(build_bytes)
        .context("failed to parse Linux browser bundle build manifest")?;
    let expected_adapters = shims
        .iter()
        .map(|(name, bytes)| {
            serde_json::json!({
                "name": name, "sha256": sha256_hex(bytes)
            })
        })
        .collect::<Vec<_>>();
    if build["schema"] != "ostadix.olang-wasm-container-build/v1"
        || build["profile"] != "embedded-linux-amd64-wasi-experimental"
        || build["source_sha256"] != sha256_hex(source.as_bytes())
        || build["plan_sha256"] != sha256_hex(plan_text.as_bytes())
        || build["adapters"] != serde_json::json!(expected_adapters)
        || build["backend_grants"] != serde_json::json!(backend_grants)
        || build["runtime_closure_verified"] != false
        || build["execution_verified"] != false
        || build["browser_bundle_host_qualified"] != false
    {
        bail!("Linux browser bundle build manifest does not match its unqualified source, plan, adapters, and grants");
    }
    let image = |key: &str| -> Result<String> {
        build[key]
            .as_str()
            .map(str::to_string)
            .with_context(|| format!("Linux browser bundle build manifest lacks {key}"))
    };
    wasm_container::validate_images(&wasm_container::Options {
        runtime_image: image("runtime_image")?,
        builder_image: image("builder_image")?,
        browser_guix: false,
    })?;

    // Only this successful create reserves ownership for error cleanup. A
    // caller-owned path appearing after preflight must never be removed.
    create_browser_bundle_dir(bundle_dir)?;
    let assets: [(&str, &[u8]); 7] = [
        ("browser-main.mjs", LINUX_BROWSER_MAIN_MJS.as_bytes()),
        ("index.html", BROWSER_INDEX_HTML.as_bytes()),
        ("linux-runner.mjs", LINUX_BROWSER_RUNNER_MJS.as_bytes()),
        (
            "linux-wasi-host.mjs",
            LINUX_BROWSER_WASI_HOST_MJS.as_bytes(),
        ),
        ("linux-worker.mjs", LINUX_BROWSER_WORKER_MJS.as_bytes()),
        ("runner.mjs", BROWSER_RUNNER_MJS.as_bytes()),
        ("wasi-preview1-host.mjs", BROWSER_WASI_HOST_MJS.as_bytes()),
    ];
    let result = (|| -> Result<()> {
        fs::create_dir(bundle_dir.join("adapters"))?;
        for (path, bytes) in [
            ("program.O", source.as_bytes()),
            ("program.wasm", wasm),
            ("program.plan.txt", plan_text.as_bytes()),
            ("wasm-build.json", build_bytes),
        ]
        .into_iter()
        .chain(assets)
        {
            write_new_browser_file(&bundle_dir.join(path), bytes)?;
        }
        let mut adapters = Vec::with_capacity(shims.len());
        for (index, (name, bytes)) in shims.iter().enumerate() {
            let path = format!("adapters/{index:04}.shim");
            write_new_browser_file(&bundle_dir.join(&path), bytes)?;
            adapters.push(BrowserBundleAdapter {
                name: name.clone(),
                file: browser_bundle_file(&path, bytes),
            });
        }
        let provider_required = !compatibility.local_execution;
        let manifest = BrowserBundleManifest {
            schema: LINUX_BROWSER_BUNDLE_SCHEMA.to_string(),
            source: browser_bundle_file("program.O", source.as_bytes()),
            artifact: browser_bundle_file("program.wasm", wasm),
            assets: assets
                .iter()
                .map(|(path, bytes)| browser_bundle_file(path, bytes))
                .collect(),
            adapters,
            plan: BrowserBundlePlan {
                path: "program.plan.txt".to_string(),
                bytes: plan_text.len() as u64,
                sha256: sha256_hex(plan_text.as_bytes()),
                nodes: plan_text
                    .lines()
                    .filter(|line| line.starts_with("node "))
                    .count(),
            },
            compatibility,
            provider: BrowserBundleProvider {
                schema: BROWSER_PROVIDER_SCHEMA.to_string(),
                mode: "whole-program".to_string(),
                required: provider_required,
            },
            backend_grants: backend_grants.to_vec(),
            abi: BrowserBundleAbi {
                module: BROWSER_WASI_ABI.to_string(),
                imports: LINUX_BROWSER_WASI_IMPORTS
                    .iter()
                    .map(|name| (*name).to_string())
                    .collect(),
                required_exports: vec!["memory".to_string(), "_start".to_string()],
                local_capabilities: [
                    "args",
                    "environment",
                    "clock-realtime",
                    "clock-monotonic",
                    "stdin-eof",
                    "stdout-capture",
                    "stderr-capture",
                    "embedded-linux-filesystem",
                    "embedded-linux-processes",
                ]
                .map(str::to_string)
                .to_vec(),
                denied_capabilities: [
                    "host-filesystem-paths",
                    "preopened-directories",
                    "host-process-spawn",
                    "network-sockets",
                ]
                .map(str::to_string)
                .to_vec(),
            },
            build: Some(browser_bundle_file("wasm-build.json", build_bytes)),
        };
        let mut json = serde_json::to_vec_pretty(&manifest)?;
        json.push(b'\n');
        write_new_browser_file(&bundle_dir.join("manifest.json"), &json)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(bundle_dir);
    }
    result
}

fn write_runtime_sources(src_dir: &Path) -> Result<()> {
    fs::create_dir_all(src_dir)?;
    fs::write(src_dir.join("cli_diagnostics.rs"), CLI_DIAGNOSTICS_RS)?;
    fs::write(
        src_dir.join("computation_core.rs"),
        RUNTIME_COMPUTATION_CORE_RS,
    )?;
    let computation_dir = src_dir.join("computation");
    fs::create_dir_all(&computation_dir)?;
    fs::write(
        computation_dir.join("realization_plan.rs"),
        RUNTIME_REALIZATION_PLAN_RS,
    )?;
    fs::write(
        computation_dir.join("graph_realization_plan.rs"),
        RUNTIME_GRAPH_REALIZATION_PLAN_RS,
    )?;
    fs::write(
        computation_dir.join("oir_physical_execution.rs"),
        RUNTIME_OIR_PHYSICAL_EXECUTION_RS,
    )?;
    fs::write(computation_dir.join("mod.rs"),
        "pub mod realization_plan;\npub mod graph_realization_plan;\npub mod oir_physical_execution;\npub use realization_plan::*;\npub use graph_realization_plan::*;\npub use oir_physical_execution::*;\n")?;
    fs::write(src_dir.join("value.rs"), RUNTIME_VALUE_RS)?;
    fs::write(src_dir.join("cancellation.rs"), RUNTIME_CANCELLATION_RS)?;
    fs::write(src_dir.join("progress.rs"), RUNTIME_PROGRESS_RS)?;
    fs::write(src_dir.join("step_knobs.rs"), RUNTIME_STEP_KNOBS_RS)?;
    fs::write(src_dir.join("capability.rs"), RUNTIME_CAPABILITY_RS)?;
    fs::write(src_dir.join("environment.rs"), RUNTIME_ENVIRONMENT_RS)?;
    fs::write(src_dir.join("parser.rs"), RUNTIME_PARSER_RS)?;
    fs::create_dir_all(src_dir.join("parser"))?;
    fs::write(src_dir.join("parser/returns.rs"), RUNTIME_PARSER_RETURNS_RS)?;
    fs::write(src_dir.join("ir.rs"), RUNTIME_IR_RS)?;
    fs::write(src_dir.join("native_leaf.rs"), RUNTIME_NATIVE_LEAF_RS)?;
    fs::write(
        src_dir.join("native_leaf_identity.rs"),
        RUNTIME_NATIVE_LEAF_IDENTITY_RS,
    )?;
    fs::write(
        src_dir.join("lifecycle_trace.rs"),
        RUNTIME_LIFECYCLE_TRACE_RS,
    )?;
    fs::create_dir_all(src_dir.join("native_leaf"))?;
    fs::write(
        src_dir.join("native_leaf").join("child_watch.rs"),
        RUNTIME_NATIVE_LEAF_CHILD_WATCH_RS,
    )?;
    let ocore_dir = src_dir.join("ocore");
    fs::create_dir_all(&ocore_dir)?;
    for &(relative_path, source) in RUNTIME_OCORE_NATIVE_SOURCES {
        let destination = ocore_dir.join(relative_path);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(destination, source)?;
    }
    fs::write(
        src_dir.join("backend_catalog.rs"),
        RUNTIME_BACKEND_CATALOG_MODULE_RS,
    )?;
    fs::write(
        src_dir.join("backend_catalog.inc.rs"),
        RUNTIME_BACKEND_CATALOG_DATA_RS,
    )?;
    fs::write(
        src_dir.join("execution_contract.rs"),
        RUNTIME_EXECUTION_CONTRACT_RS,
    )?;
    fs::write(src_dir.join("foreign_splice.rs"), RUNTIME_FOREIGN_SPLICE_RS)?;
    let execution_fabric_dir = src_dir.join("execution_fabric");
    fs::create_dir_all(&execution_fabric_dir)?;
    for &(relative_path, source) in RUNTIME_EXECUTION_FABRIC_SOURCES {
        fs::write(execution_fabric_dir.join(relative_path), source)?;
    }
    let execution_fabric_authority_dir = src_dir.join("execution_fabric_authority");
    fs::create_dir_all(&execution_fabric_authority_dir)?;
    for &(relative_path, source) in RUNTIME_EXECUTION_FABRIC_AUTHORITY_SOURCES {
        fs::write(execution_fabric_authority_dir.join(relative_path), source)?;
    }
    // Provider sources are copied as exact source-closure assets, including
    // the realizer source that participates in implementation identity. The
    // generated runtime deliberately does not declare or compile
    // `hosted_remote`, so this does not add a network listener to AOT output.
    let hosted_remote_fabric_dir = src_dir.join("hosted_remote/fabric");
    fs::create_dir_all(&hosted_remote_fabric_dir)?;
    for &(relative_path, source) in RUNTIME_HOSTED_REMOTE_FABRIC_SOURCES {
        fs::write(hosted_remote_fabric_dir.join(relative_path), source)?;
    }
    fs::write(src_dir.join("eval_core.rs"), RUNTIME_EVAL_CORE_RS)?;
    fs::write(src_dir.join("eval.rs"), RUNTIME_EVAL_RS)?;
    fs::create_dir_all(src_dir.join("eval"))?;
    fs::write(src_dir.join("eval/migration.rs"), RUNTIME_MIGRATION_RS)?;
    fs::write(src_dir.join("process.rs"), RUNTIME_PROCESS_RS)?;
    fs::write(src_dir.join("backend.rs"), RUNTIME_BACKEND_RS)?;
    fs::write(
        src_dir.join("backend_morphism.rs"),
        RUNTIME_BACKEND_MORPHISM_RS,
    )?;
    fs::write(src_dir.join("backend_state.rs"), RUNTIME_BACKEND_STATE_RS)?;
    fs::write(src_dir.join("nix_ops.rs"), RUNTIME_NIX_OPS_RS)?;
    fs::write(src_dir.join("nixos_ops.rs"), RUNTIME_NIXOS_OPS_RS)?;
    fs::write(src_dir.join("scheduler.rs"), RUNTIME_SCHEDULER_RS)?;
    fs::write(src_dir.join("canonical_cbor.rs"), RUNTIME_CANONICAL_CBOR_RS)?;
    fs::write(src_dir.join("dispatch_model.rs"), RUNTIME_DISPATCH_MODEL_RS)?;
    fs::write(src_dir.join("syntax_dialect.rs"), RUNTIME_SYNTAX_DIALECT_RS)?;
    fs::write(src_dir.join("wire.rs"), RUNTIME_WIRE_RS)?;
    fs::write(src_dir.join("effects.rs"), RUNTIME_EFFECTS_RS)?;
    fs::write(src_dir.join("runtime_exec.rs"), RUNTIME_RUNTIME_EXEC_RS)?;
    fs::create_dir_all(src_dir.join("runtime_exec"))?;
    fs::write(
        src_dir.join("runtime_exec/digest_cache.rs"),
        RUNTIME_EXECUTABLE_DIGEST_CACHE_RS,
    )?;

    // ── placement/catalog — shared semantic identity and capabilities ──────
    let placement_dir = src_dir.join("placement");
    for &(relative_path, source) in RUNTIME_PLACEMENT_SOURCES {
        let destination = placement_dir.join(relative_path);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(destination, source)?;
    }
    let registry_bundle_dir = src_dir.join("registry").join("bundle");
    fs::create_dir_all(&registry_bundle_dir)?;
    fs::write(
        src_dir.join("registry/mod.rs"),
        "pub mod bundle;\nmod placement_compat;\n",
    )?;
    fs::write(
        registry_bundle_dir.join("mod.rs"),
        RUNTIME_REGISTRY_BUNDLE_RS,
    )?;
    fs::write(
        src_dir.join("registry/placement_compat.rs"),
        RUNTIME_REGISTRY_PLACEMENT_COMPAT_RS,
    )?;

    // ── evidence — evidence-bound execution admission ──────────────────────
    let evidence_dir = src_dir.join("evidence");
    fs::create_dir_all(&evidence_dir)?;
    fs::write(evidence_dir.join("mod.rs"), RUNTIME_EVIDENCE_MOD_RS)?;
    fs::write(evidence_dir.join("fact.rs"), RUNTIME_EVIDENCE_FACT_RS)?;
    fs::write(evidence_dir.join("analyze.rs"), RUNTIME_EVIDENCE_ANALYZE_RS)?;
    fs::write(evidence_dir.join("admit.rs"), RUNTIME_EVIDENCE_ADMIT_RS)?;
    fs::write(evidence_dir.join("intent.rs"), RUNTIME_EVIDENCE_INTENT_RS)?;
    fs::write(evidence_dir.join("profile.rs"), RUNTIME_EVIDENCE_PROFILE_RS)?;

    // ── world — governed identity/effect vocabulary ────────────────────────
    let world_dir = src_dir.join("world");
    fs::create_dir_all(&world_dir)?;
    fs::write(world_dir.join("mod.rs"), RUNTIME_WORLD_MOD_RS)?;
    fs::write(world_dir.join("codec.rs"), RUNTIME_WORLD_CODEC_RS)?;
    fs::write(world_dir.join("identity.rs"), RUNTIME_WORLD_IDENTITY_RS)?;
    fs::write(
        world_dir.join("identity_wire.rs"),
        RUNTIME_WORLD_IDENTITY_WIRE_RS,
    )?;
    fs::write(world_dir.join("grounding.rs"), RUNTIME_WORLD_GROUNDING_RS)?;
    fs::write(world_dir.join("protocol.rs"), RUNTIME_WORLD_PROTOCOL_RS)?;
    fs::write(world_dir.join("receipt.rs"), RUNTIME_WORLD_RECEIPT_RS)?;
    fs::write(
        world_dir.join("receipt_codec.rs"),
        RUNTIME_WORLD_RECEIPT_CODEC_RS,
    )?;
    fs::write(world_dir.join("value.rs"), RUNTIME_WORLD_VALUE_RS)?;
    fs::write(
        world_dir.join("value_codec.rs"),
        RUNTIME_WORLD_VALUE_CODEC_RS,
    )?;

    // ── hgraph — hypergraph substrate (used by ir.rs and eval.rs) ───────────
    let hgraph_dir = src_dir.join("hgraph");
    fs::create_dir_all(&hgraph_dir)?;
    fs::write(hgraph_dir.join("mod.rs"), RUNTIME_HGRAPH_MOD_RS)?;
    fs::write(hgraph_dir.join("graph.rs"), RUNTIME_HGRAPH_GRAPH_RS)?;
    fs::write(hgraph_dir.join("kinds.rs"), RUNTIME_HGRAPH_KINDS_RS)?;
    fs::write(hgraph_dir.join("finite.rs"), RUNTIME_HGRAPH_FINITE_RS)?;
    fs::write(hgraph_dir.join("from_oir.rs"), RUNTIME_HGRAPH_FROM_OIR_RS)?;
    fs::write(hgraph_dir.join("reuse.rs"), RUNTIME_HGRAPH_REUSE_RS)?;
    fs::write(hgraph_dir.join("schedule.rs"), RUNTIME_HGRAPH_SCHEDULE_RS)?;
    fs::write(hgraph_dir.join("semantics.rs"), RUNTIME_HGRAPH_SEMANTICS_RS)?;
    fs::create_dir_all(hgraph_dir.join("semantics"))?;
    fs::write(
        hgraph_dir.join("semantics/retention.rs"),
        RUNTIME_HGRAPH_RETENTION_RS,
    )?;
    fs::write(
        hgraph_dir.join("semantics/boundary.rs"),
        RUNTIME_HGRAPH_BOUNDARY_RS,
    )?;
    fs::write(hgraph_dir.join("residency.rs"), RUNTIME_HGRAPH_RESIDENCY_RS)?;
    fs::write(hgraph_dir.join("solve.rs"), RUNTIME_HGRAPH_SOLVE_RS)?;
    fs::write(
        hgraph_dir.join("weight_windows.rs"),
        RUNTIME_HGRAPH_WEIGHT_WINDOWS_RS,
    )?;
    fs::create_dir_all(hgraph_dir.join("weight_windows"))?;
    fs::write(
        hgraph_dir.join("weight_windows/retention.rs"),
        RUNTIME_HGRAPH_WEIGHT_RETENTION_RS,
    )?;

    // ── executor: state-complete graph coordinator ──────────────────────────
    let executor_dir = src_dir.join("executor");
    fs::create_dir_all(&executor_dir)?;
    fs::write(executor_dir.join("mod.rs"), RUNTIME_EXECUTOR_MOD_RS)?;
    fs::write(executor_dir.join("actor.rs"), RUNTIME_EXECUTOR_ACTOR_RS)?;
    fs::write(
        executor_dir.join("cancellation.rs"),
        RUNTIME_EXECUTOR_CANCELLATION_RS,
    )?;
    fs::write(
        executor_dir.join("coordinator.rs"),
        RUNTIME_EXECUTOR_COORDINATOR_RS,
    )?;
    fs::write(executor_dir.join("driver.rs"), RUNTIME_EXECUTOR_DRIVER_RS)?;
    fs::write(executor_dir.join("effects.rs"), RUNTIME_EXECUTOR_EFFECTS_RS)?;
    fs::write(
        executor_dir.join("parallel.rs"),
        RUNTIME_EXECUTOR_PARALLEL_RS,
    )?;
    fs::create_dir_all(executor_dir.join("coordinator"))?;
    fs::write(
        executor_dir.join("coordinator/priority.rs"),
        RUNTIME_EXECUTOR_PRIORITY_RS,
    )?;
    fs::write(executor_dir.join("pool.rs"), RUNTIME_EXECUTOR_POOL_RS)?;
    fs::write(executor_dir.join("task.rs"), RUNTIME_EXECUTOR_TASK_RS)?;
    fs::write(executor_dir.join("trace.rs"), RUNTIME_EXECUTOR_TRACE_RS)?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Target B — execute in-process (script mode)
//
// The Ostadix-lang runtime (parser, evaluator, value system) is already compiled
// into the olangc binary.  Script mode invokes that code directly: the
// machine code sitting in the .text section of the running olangc process
// is the "executable memory buffer" — loaded and mapped by the OS at
// program start.  We cast a function pointer to the evaluator entry point
// and call it, which is semantically identical to emitting code into an
// mmap'd RWX buffer and jumping to it, but without the complexity of
// relocations, dynamic linking, or ELF/Mach-O parsing.
// ─────────────────────────────────────────────────────────────────────────────

/// Let every evaluator, route and shim owner drop before restoring the signal's
/// default action. The library itself never installs process signal handlers.
fn run_script_with_cancellation(
    execute: impl FnOnce(o_lang::cancellation::CancellationToken) -> Result<()>,
) -> Result<()> {
    let signals = run_signals::RunSignals::new().context("install script cancellation signals")?;
    let execution = execute(signals.cancellation().clone());
    if let Some(signal) = signals.finish() {
        if let Err(error) = &execution {
            eprintln!("{}", o_lang::cli_diagnostics::render_error("olangc", error));
        }
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        run_signals::terminate(signal);
    }
    execution
}

fn run_as_script(
    input: &Path,
    source: &str,
    override_shim_dir: Option<&Path>,
    backend_grants: &[String],
) -> Result<()> {
    run_script_with_cancellation(|cancellation| {
        run_as_script_controlled(
            input,
            source,
            override_shim_dir,
            backend_grants,
            cancellation,
        )
    })
}

fn run_as_script_controlled(
    input: &Path,
    source: &str,
    override_shim_dir: Option<&Path>,
    backend_grants: &[String],
    cancellation: o_lang::cancellation::CancellationToken,
) -> Result<()> {
    // ── Extract shims to a temp directory ────────────────────────────────────
    // Script mode extracts compatibility adapters for backends that still need
    // them, while Rust-native backends run through the current executable.
    let shims = read_shims(override_shim_dir)?;
    // a private 0700 directory with a random name, removed when the guard drops.
    let extracted = o_lang::shims::extract_shims("o_shims", &shims)?;
    let shim_dir = extracted.path().to_path_buf();

    eprintln!("olangc: script mode — executing in-process");
    eprintln!("olangc: using {} shim script(s)", shims.len());

    // ── Strip shebang ────────────────────────────────────────────────────────
    let src = strip_shebang(source);

    // ── Registered backends (same set as the O interpreter) ──────────────────
    let registered_backends = registered_backends();

    // ── Parse ────────────────────────────────────────────────────────────────
    let mut parser = Parser::new(&src, &registered_backends);
    let nodes = parser.parse().context("failed to parse .O source")?;

    // ── Evaluate via the already-compiled runtime (the "JIT" path) ───────────
    // The evaluator entry point is a regular Rust function whose machine code
    // lives in the executable pages of this process.  Calling it is equivalent
    // to casting a function pointer to mmap'd code and invoking it.
    let eval_fn = |shim_path: &Path,
                   backends: HashSet<String>,
                   nodes: Vec<o_lang::parser::ONode>,
                   grants: &[String]|
     -> Result<OValue> {
        let mut evaluator =
            Evaluator::new(shim_path.to_path_buf()).with_registered_backends(backends);
        let mut scope = std::collections::HashMap::new();
        for grant in grants {
            evaluator.install_backend_grant(grant, &mut scope)?;
        }
        evaluator
            .eval_document_with_scope_controlled(nodes, &mut scope, cancellation, None)
            .context("failed to evaluate program")
            .map_err(|error| {
                let report = o_lang::cli_diagnostics::render_o_error(
                    "olangc",
                    &error,
                    &input.display().to_string(),
                    source,
                    "execute script",
                    Some(&evaluator),
                );
                o_lang::cli_diagnostics::with_human_diagnostic(error, report)
            })
    };

    let result = eval_fn(&shim_dir, registered_backends, nodes, backend_grants)?;

    // ── Print result ─────────────────────────────────────────────────────────
    match result {
        OValue::Html { v } => print!("{v}"),
        OValue::Text { v } => print!("{}", v.utf8),
        other => println!("{other}"),
    }

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Target C — dump the OIR intermediate representation
//
// Parses the program with the same front end as the other targets, lowers
// the ONode forest to OIR (see crates/ostadix-api/src/ir.rs), then prints the lowered program,
// ExecutionPlan, and directed executable HGraph.
// Purely an inspection/debugging surface: nothing is executed and no output
// file is produced.
// ─────────────────────────────────────────────────────────────────────────────

fn dump_ir(source: &str) -> Result<()> {
    print!("{}", o_lang::intent::render_ordinary_static_plan(source)?);
    Ok(())
}

/// Emit a process-stable identity of the analyzed computation without
/// inspecting adapters or compiling execution authority. The O runtime may
/// compare this identity before dispatch, but it must still create and verify
/// a fresh live `AdmittedExecution` in that execution process.
fn dump_execution_intent_json(source: &str) -> Result<()> {
    let (program, plan, graph) = inspect_ir(source)?;
    let graph = solve_ir_admission_graph(graph)?;
    let intent =
        ExecutionIntentV1::compile(source.as_bytes(), &program, &plan, &graph, Policy::Eager)?;
    println!(
        "{}",
        serde_json::to_string(&intent).context("failed to serialize execution intent")?
    );
    Ok(())
}

fn dump_ir_with_grounding(source: &str, world: Option<WorldIdentity>) -> Result<()> {
    let (program, plan, graph) = inspect_ir(source)?;
    let grounding = GroundingReport::analyze(&plan, &graph, world)
        .context("failed to validate grounding plan/HGraph")?;
    print!(
        "{}\n{}\n{}",
        program.to_text(),
        graph.to_execution_text(),
        grounding.to_text()
    );
    Ok(())
}

/// Compile and explain the exact pre-execution admission without dispatching
/// any operation. Grounding is computed before evidence inputs are attached,
/// because it validates the analyzed graph rather than the admitted graph.
fn dump_ir_with_admission(
    source: &str,
    shim_dir: Option<&Path>,
    include_grounding: bool,
    world: Option<WorldIdentity>,
    worker_override: Option<usize>,
    format: ScheduleExplanationFormat,
) -> Result<()> {
    let (program, plan, graph) = inspect_ir(source)?;
    let graph = solve_ir_admission_graph(graph)?;
    let grounding = include_grounding
        .then(|| GroundingReport::analyze(&plan, &graph, world))
        .transpose()
        .context("failed to validate grounding plan/HGraph")?;
    let admitted = admit_ir_for_inspection(&program, &plan, graph, shim_dir)?;

    match format {
        ScheduleExplanationFormat::Text => {
            print!(
                "{}\n{}\n{}",
                program.to_text(),
                admitted.graph().to_execution_text(),
                admitted
                    .admission()
                    .to_explanation_text_with_worker_override(worker_override)
            );
            if let Some(grounding) = grounding {
                print!("\n{}", grounding.to_text());
            }
        }
        ScheduleExplanationFormat::Json => println!(
            "{}",
            admitted
                .admission()
                .to_explanation_json_with_worker_override(worker_override)
                .context("failed to serialize schedule explanation")?
        ),
    }
    Ok(())
}

/// Explain one canonical plan operation from the exact admitted HGraph. This
/// path performs parsing, lowering, solving, evidence analysis, and admission,
/// but deliberately never constructs a coordinator or dispatches an operation.
fn dump_schedule_why(
    input: &Path,
    source: &str,
    shim_dir: Option<&Path>,
    target: PlanNodeId,
) -> Result<()> {
    let (program, plan, graph, origins) = inspect_ir_with_origins(source)?;
    if origins.len() != plan.nodes.len() {
        bail!(
            "source-origin sidecar has {} entries but the canonical ExecutionPlan has {} nodes",
            origins.len(),
            plan.nodes.len()
        );
    }
    let graph = solve_ir_admission_graph(graph)?;
    let admitted = admit_ir_for_inspection(&program, &plan, graph, shim_dir)?;
    let why = admitted.schedule_why(target)?;

    print!("{}", why.to_text());
    print_schedule_why_origins(input, source, &why, &origins)?;
    let footprint =
        o_lang::placement::requirement_footprint_for_program_node(&program, &plan, target)
            .context("failed to derive Hosted Placement V6 requirement footprint")?;
    println!(
        "\n; Hosted Placement V6 requirement footprint (descriptive; not authority)\n{}",
        serde_json::to_string_pretty(&footprint)
            .context("failed to serialize placement requirement footprint")?
    );
    Ok(())
}

fn solve_ir_admission_graph(mut graph: o_lang::hgraph::HGraph) -> Result<o_lang::hgraph::HGraph> {
    o_lang::hgraph::solve::solve_types(&mut graph)
        .context("failed to solve HGraph type and fidelity constraints for admission")?;
    Ok(graph)
}

fn admit_ir_for_inspection<'a>(
    program: &'a OIrProgram,
    plan: &'a o_lang::ir::ExecutionPlan,
    graph: o_lang::hgraph::HGraph,
    shim_dir: Option<&Path>,
) -> Result<o_lang::evidence::AdmittedExecution<'a>> {
    let adapters = read_shims(shim_dir)?;
    let runtime = runtime_binding_from_adapter_bytes(
        plan,
        &adapters,
        // Both whole-admission and focused-why renderers are lenses over this
        // same inspection admission. Selecting a view must not alter its digest.
        &[("inspection-surface", "olangc-ir-explain")],
    );
    let evidence = analyze_execution(program, plan, &graph, runtime.clone())
        .context("failed to establish pre-execution evidence")?;
    admit_execution(program, plan, graph, Policy::Eager, runtime, evidence)
        .context("failed to compile execution admission")
}

fn print_schedule_why_origins(
    input: &Path,
    source: &str,
    why: &o_lang::evidence::ScheduleWhyViewV2,
    origins: &[o_lang::parser::SourceSpanV1],
) -> Result<()> {
    use std::collections::BTreeSet;

    let mut referenced = BTreeSet::from([why.operation.plan_node]);
    referenced.extend(
        why.blocker_witnesses
            .iter()
            .map(|witness| witness.predecessor),
    );
    referenced.extend(why.dependents.iter().map(|dependent| dependent.operation));
    referenced.extend(
        why.retained_sequences
            .iter()
            .flat_map(|sequence| [sequence.predecessor, sequence.successor]),
    );

    let source_sha256 = hex::encode(Sha256::digest(source.as_bytes()));
    let path_json = serde_json::to_string(&input.display().to_string())
        .context("failed to render source path for schedule explanation")?;
    println!("; SourceOrigin oexec.source-origin/v1");
    println!(
        "source-binding sha256={} bytes={} path={}",
        source_sha256,
        source.len(),
        path_json
    );
    for plan_node in referenced {
        let origin = origins.get(plan_node.0).with_context(|| {
            format!(
                "source-origin sidecar omits referenced plan operation P{}",
                plan_node.0
            )
        })?;
        println!(
            "source-origin operation=P{} bytes={}..{} start={}:{} end={}:{}",
            plan_node.0,
            origin.start_byte,
            origin.end_byte,
            origin.start_line,
            origin.start_column,
            origin.end_line,
            origin.end_column
        );
    }
    println!(
        "source-origin-note coordinates and source SHA-256 are descriptive sidecar provenance; they are not admission authority and do not alter OIR, plan, graph, or admission digests"
    );
    Ok(())
}

fn inspect_ir(
    source: &str,
) -> Result<(
    OIrProgram,
    o_lang::ir::ExecutionPlan,
    o_lang::hgraph::HGraph,
)> {
    let src = strip_shebang(source);
    let registered_backends = registered_backends();

    let mut parser = Parser::new(&src, &registered_backends);
    let nodes = parser.parse().context("failed to parse .O source")?;

    let program = OIrProgram::lower(&nodes);
    let plan = program.plan();
    let graph = program
        .hgraph_for_plan(&plan)
        .map_err(anyhow::Error::msg)
        .context("failed to build HGraph for IR target")?;
    Ok((program, plan, graph))
}

fn inspect_ir_with_origins(
    source: &str,
) -> Result<(
    OIrProgram,
    o_lang::ir::ExecutionPlan,
    o_lang::hgraph::HGraph,
    Vec<o_lang::parser::SourceSpanV1>,
)> {
    let registered_backends = registered_backends();
    let mut parser = Parser::new(source, &registered_backends);
    let parsed = parser
        .parse_with_origins()
        .context("failed to parse .O source with source origins")?;
    let origins = parsed.plan_origins().to_vec();
    let program = OIrProgram::lower(parsed.nodes());
    let plan = program.plan();
    let graph = program
        .hgraph_for_plan(&plan)
        .map_err(anyhow::Error::msg)
        .context("failed to build HGraph for IR target")?;
    Ok((program, plan, graph, origins))
}

// ─────────────────────────────────────────────────────────────────────────────
// Target E — emit a Graphviz DOT digraph from the HGraph
//
// Builds the same HGraph that eval.rs uses at runtime, runs the type solver,
// then renders nodes and directed hyperedge ports without flattening away the
// operation boundary. Pipe the output to `dot -Tpng -o out.png` for an image.
// ─────────────────────────────────────────────────────────────────────────────

fn dump_dot(source: &str) -> Result<()> {
    use o_lang::hgraph::solve;

    let src = strip_shebang(source);
    let registered = registered_backends();
    let mut parser = Parser::new(&src, &registered);
    let nodes = parser.parse().context("failed to parse .O source")?;
    let program = OIrProgram::lower(&nodes);
    let plan = program.plan();
    let mut graph = program
        .hgraph_for_plan(&plan)
        .map_err(anyhow::Error::msg)
        .context("failed to build HGraph for DOT target")?;
    solve::solve_types(&mut graph)
        .context("failed to solve HGraph type and fidelity constraints for DOT target")?;
    print!("{}", hgraph_to_dot(&graph));
    Ok(())
}

/// Render the HGraph as Graphviz DOT while preserving hyperedge port direction.
///
/// Every HNode is a DOT vertex whose style identifies whether it carries an
/// ordinary OValue, resource state, persistent actor state, completion, or
/// branch control. Every hyperedge is also a DOT vertex. Input/InOut ports
/// point into that vertex; Output/InOut ports point out. Execute edges use
/// `ExecInfo` so every ordinary and synthetic output is rendered explicitly.
fn hgraph_to_dot(hgraph: &o_lang::hgraph::HGraph) -> String {
    use o_lang::hgraph::{HEdgeKind, PortRole};

    let mut out = String::from(
        "digraph hgraph {\n\
         \x20   graph [bgcolor = \"#11111b\", rankdir = \"LR\"];\n\
         \x20   node [fontname = \"FiraCode\", fontcolor = \"#cdd6f4\"];\n\
         \x20   edge [fontname = \"FiraCode\", fontcolor = \"#bac2de\", color = \"#bac2de\"];\n",
    );

    // Semantic values and state/control tokens.
    for id in hgraph.node_ids() {
        let Some(node) = hgraph.node(id) else {
            continue;
        };
        let (label, style) = hnode_dot_appearance(id, node);
        push_dot_vertex(&mut out, &format!("n{}", id.0), &label, style);
    }

    // Constraint/type relations remain explicit hyperedge vertices. InOut
    // ports receive one arrow in each direction, exactly matching their role.
    for eid in hgraph.edge_ids() {
        let Some(edge) = hgraph.edge(eid) else {
            continue;
        };
        let constraint_id = format!("constraint{}", eid.0);
        let label = format!("Constraint E{}\n{}", eid.0, op_kind_label(&edge.kind));
        push_dot_vertex(&mut out, &constraint_id, &label, DOT_CONSTRAINT_STYLE);

        for port in &edge.ports {
            let node_id = format!("n{}", port.node.0);
            if matches!(port.role, PortRole::Input | PortRole::InOut) {
                push_dot_arrow(&mut out, &node_id, &constraint_id, "in", "constraint");
            }
            if matches!(port.role, PortRole::Output | PortRole::InOut) {
                push_dot_arrow(&mut out, &constraint_id, &node_id, "out", "constraint");
            }
        }
    }

    // Executable hyperedges expose all dependency inputs and every result,
    // successor-state, completion, and control output.
    for info in hgraph.exec_ops_ordered() {
        let Some(edge) = hgraph.exec_edge(info.edge) else {
            continue;
        };
        let HEdgeKind::Execute(op) = &edge.op else {
            continue;
        };
        let exec_id = format!("execute{}", info.edge.0);
        let label = format!(
            "Execute E{}\nP{} ordinal {}\n{}",
            info.edge.0,
            info.plan_node.0,
            info.ordinal,
            executable_op_label(op, info.ready_input_policy(hgraph))
        );
        push_dot_vertex(&mut out, &exec_id, &label, DOT_EXECUTE_STYLE);

        for input in &info.inputs {
            push_dot_arrow(
                &mut out,
                &format!("n{}", input.0),
                &exec_id,
                &format!("input:{}", hnode_port_label(hgraph.node(*input))),
                "execute",
            );
        }
        for output in &info.outputs {
            let role = if *output == info.value_output {
                "result"
            } else {
                hnode_port_label(hgraph.node(*output))
            };
            push_dot_arrow(
                &mut out,
                &exec_id,
                &format!("n{}", output.0),
                role,
                "execute",
            );
        }
    }

    out.push_str("}\n");
    out
}

#[derive(Clone, Copy)]
struct DotVertexStyle {
    shape: &'static str,
    style: &'static str,
    fillcolor: &'static str,
    color: &'static str,
    penwidth: u8,
}

const DOT_VALUE_STYLE: DotVertexStyle = DotVertexStyle {
    shape: "ellipse",
    style: "filled",
    fillcolor: "#1e1e2e",
    color: "#89b4fa",
    penwidth: 1,
};
const DOT_RESOURCE_STYLE: DotVertexStyle = DotVertexStyle {
    shape: "hexagon",
    style: "filled",
    fillcolor: "#243447",
    color: "#74c7ec",
    penwidth: 1,
};
const DOT_ACTOR_STATE_STYLE: DotVertexStyle = DotVertexStyle {
    shape: "doubleoctagon",
    style: "filled,bold",
    fillcolor: "#3b3154",
    color: "#cba6f7",
    penwidth: 2,
};
const DOT_COMPLETION_STYLE: DotVertexStyle = DotVertexStyle {
    shape: "diamond",
    style: "filled",
    fillcolor: "#24352d",
    color: "#a6e3a1",
    penwidth: 1,
};
const DOT_CONTROL_STYLE: DotVertexStyle = DotVertexStyle {
    shape: "octagon",
    style: "filled",
    fillcolor: "#403827",
    color: "#f9e2af",
    penwidth: 1,
};
const DOT_EXECUTE_STYLE: DotVertexStyle = DotVertexStyle {
    shape: "box",
    style: "rounded,filled,bold",
    fillcolor: "#452f3b",
    color: "#f38ba8",
    penwidth: 2,
};
const DOT_CONSTRAINT_STYLE: DotVertexStyle = DotVertexStyle {
    shape: "diamond",
    style: "filled,dashed",
    fillcolor: "#313244",
    color: "#6c7086",
    penwidth: 1,
};

fn hnode_dot_appearance(
    id: o_lang::hgraph::NodeId,
    node: &o_lang::hgraph::HNode,
) -> (String, DotVertexStyle) {
    use o_lang::effects::ResourceKey;
    use o_lang::hgraph::HNodeKind;

    match &node.kind {
        HNodeKind::Value => {
            let mut label = format!("Value N{}", id.0);
            if let Some(value) = &node.value {
                label.push('\n');
                label.push_str(&abbreviate_dot_value(&format!("{value}"), 40));
            }
            if let Some(actor) = node.actor {
                label.push_str(&format!("\nactor({}/{})", actor.lang, actor.env));
            }
            (label, DOT_VALUE_STYLE)
        }
        HNodeKind::ResourceState {
            resource: ResourceKey::ActorState(actor),
            version,
        } => (
            format!("ActorState({actor})@{version}\nN{}", id.0),
            DOT_ACTOR_STATE_STYLE,
        ),
        HNodeKind::ResourceState { resource, version } => (
            format!("{resource}@{version}\nResource N{}", id.0),
            DOT_RESOURCE_STYLE,
        ),
        HNodeKind::Completion { plan_node } => (
            format!("Completion(P{})\nN{}", plan_node.0, id.0),
            DOT_COMPLETION_STYLE,
        ),
        HNodeKind::BranchControl { label, version } => (
            format!("Control({label})@{version}\nN{}", id.0),
            DOT_CONTROL_STYLE,
        ),
        HNodeKind::AdmissionEvidence { plan_node, fact } => (
            format!("Evidence({}:P{})\nN{}", fact.name(), plan_node.0, id.0),
            DOT_CONTROL_STYLE,
        ),
    }
}

fn abbreviate_dot_value(value: &str, max_chars: usize) -> String {
    if value.chars().count() > max_chars {
        format!("{}…", value.chars().take(max_chars).collect::<String>())
    } else {
        value.to_string()
    }
}

fn hnode_port_label(node: Option<&o_lang::hgraph::HNode>) -> &'static str {
    use o_lang::effects::ResourceKey;
    use o_lang::hgraph::HNodeKind;

    match node.map(|node| &node.kind) {
        Some(HNodeKind::Value) => "value",
        Some(HNodeKind::ResourceState {
            resource: ResourceKey::ActorState(_),
            ..
        }) => "actor-state",
        Some(HNodeKind::ResourceState { .. }) => "resource-state",
        Some(HNodeKind::Completion { .. }) => "completion",
        Some(HNodeKind::BranchControl { .. }) => "control",
        Some(HNodeKind::AdmissionEvidence { .. }) => "admission-evidence",
        None => "missing-node",
    }
}

fn push_dot_vertex(out: &mut String, id: &str, label: &str, style: DotVertexStyle) {
    out.push_str(&format!(
        "    {id} [label = \"{}\", shape = \"{}\", style = \"{}\", fillcolor = \"{}\", color = \"{}\", penwidth = \"{}\"];\n",
        dot_escape(label),
        style.shape,
        style.style,
        style.fillcolor,
        style.color,
        style.penwidth,
    ));
}

fn push_dot_arrow(out: &mut String, from: &str, to: &str, label: &str, class: &str) {
    let (color, style) = if class == "constraint" {
        ("#6c7086", "dashed")
    } else {
        ("#f38ba8", "solid")
    };
    out.push_str(&format!(
        "    {from} -> {to} [label = \"{}\", color = \"{color}\", style = \"{style}\"];\n",
        dot_escape(label),
    ));
}

/// Escape a string for use as a DOT label value (inside double quotes).
fn dot_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn executable_op_label(
    op: &o_lang::hgraph::ExecutableOp,
    input_policy: Result<o_lang::hgraph::ReadyInputPolicy, String>,
) -> String {
    use o_lang::hgraph::{ExecutableOp, ReadyInputPolicy};

    match (op, input_policy) {
        (ExecutableOp::NativeI64 { .. }, _) => "native i64".into(),
        (ExecutableOp::Store, _) => "store".into(),
        (ExecutableOp::LoadBinding, _) => "load binding".into(),
        (ExecutableOp::Invoke { fn_name, mode }, _) => {
            format!("invoke:{fn_name} ({mode:?})")
        }
        (ExecutableOp::EvalBackend { lang, env }, _) => {
            match o_lang::environment::EnvironmentRefV2::from_encoded(*env) {
                o_lang::environment::EnvironmentRefV2::Ephemeral => format!("eval:{lang}"),
                o_lang::environment::EnvironmentRefV2::LinkerIsolated => format!("eval:{lang}[*]"),
                o_lang::environment::EnvironmentRefV2::Persistent(id) => {
                    format!("eval:{lang}[{id}]")
                }
            }
        }
        (ExecutableOp::InlineBackend { lang }, _) => format!("inline:{lang}"),
        (ExecutableOp::ForceRequest { kind }, _) => format!("force-request:{kind}"),
        (ExecutableOp::Request { kind }, _) => format!("request:{kind}"),
        (ExecutableOp::Group { mode }, _) => format!("group:{mode:?}"),
        (ExecutableOp::Schedule { kind }, _) => format!("schedule:{kind}"),
        (ExecutableOp::MaterializeProject, _) => "materialize-project".into(),
        (ExecutableOp::BuildRoute { route_id }, _) => format!("build-route:{route_id}"),
        (ExecutableOp::RunRoute { route_id }, _) => format!("run-route:{route_id}"),
        (ExecutableOp::SelectRoute { policy }, Ok(ReadyInputPolicy::OrderedFirstSuccess)) => {
            format!("select-route:{policy}\ninputs:ordered-first-success")
        }
        (ExecutableOp::SelectRoute { policy }, Err(_))
            if matches!(policy.as_str(), "fallback" | "any_success") =>
        {
            format!("select-route:{policy}\ninputs:invalid")
        }
        (ExecutableOp::SelectRoute { policy }, _) => format!("select-route:{policy}"),
        (ExecutableOp::CompareRouteResults, _) => "compare-route-results".into(),
    }
}

fn op_kind_label(kind: &o_lang::hgraph::kinds::OpKind) -> String {
    use o_lang::hgraph::kinds::OpKind;
    match kind {
        OpKind::Additive => "additive".into(),
        OpKind::Multiplicative => "multiplicative".into(),
        OpKind::Bitwise => "bitwise".into(),
        OpKind::Ordered => "ordered".into(),
        OpKind::Bounded { .. } => "bounded".into(),
        OpKind::AbiFixed { .. } => "abi_fixed".into(),
        OpKind::Dereferenceable => "deref".into(),
        OpKind::FieldAccess { field } => format!("field:{field}"),
        OpKind::DataFlow => "dataflow".into(),
        OpKind::StructuralBarrier => "structural".into(),
        OpKind::Sequence => "sequence".into(),
        OpKind::ActorSerial { actor } => format!("actor_serial({}/{})", actor.lang, actor.env),
        OpKind::Batch => "batch".into(),
        OpKind::All => "all".into(),
        OpKind::Any => "any".into(),
        OpKind::Race => "race".into(),
        OpKind::Request { kind } => format!("request:{kind}"),
        OpKind::Schedule { kind } => format!("schedule:{kind}"),
        OpKind::CacheMemo { cacheable } => {
            format!("cache:{}", if *cacheable { "memo" } else { "bypass" })
        }
        OpKind::BackendCrossing { from_lang, to_lang } => {
            format!("crossing:{from_lang}→{to_lang}")
        }
        OpKind::X86 { mnemonic } => format!("x86:{mnemonic}"),
        OpKind::OcoreOp { kind } => format!("ocore:{kind:?}"),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared front-end helpers
// ─────────────────────────────────────────────────────────────────────────────

/// The backend names accepted in language tags — same set as the O interpreter.
fn registered_backends() -> HashSet<String> {
    // Single source of truth: the central BackendRegistry owns the set of
    // accepted parser tags (canonical names plus aliases).
    o_lang::ir::BackendRegistry::global().registered_backend_tags()
}

/// Drop a leading `#!...` shebang line, if present.
fn strip_shebang(source: &str) -> String {
    if source.starts_with("#!") {
        match source.find('\n') {
            Some(newline) => source[newline + 1..].to_string(),
            None => String::new(),
        }
    } else {
        source.to_string()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Code generation
// ─────────────────────────────────────────────────────────────────────────────

fn generate_lib_rs(include_project: bool) -> String {
    let project_mod = if include_project {
        "pub mod project;\n"
    } else {
        ""
    };
    // only the project materializer uses the private directory helper, so an
    // ordinary runtime leaves it out rather than carry dead code.
    let private_dir_include = if include_project {
        "    include!(\"private_dir.inc.rs\");\n"
    } else {
        ""
    };
    format!(
        "\
// AUTO-GENERATED by olangc. DO NOT EDIT.
//
// Runtime library crate — all pub items are part of the public API surface,
// so the compiler treats them as reachable regardless of whether the binary
// calls them directly.

pub mod value;
pub mod native_leaf;
mod native_leaf_identity;
mod lifecycle_trace;
pub mod ocore;
pub mod cli_diagnostics;
pub(crate) mod shims {{
    pub(crate) const BUNDLED_SHIM_SUPPORT_NAMES: &[&str] = &{RUNTIME_SHIM_SUPPORT_NAMES:?};
{private_dir_include}}}
pub mod computation_core;
pub mod computation;
pub mod cancellation;
pub mod progress;
pub(crate) mod step_knobs;
mod capability;
pub mod environment;
pub mod backend;
pub(crate) mod backend_catalog;
pub mod backend_morphism;
pub mod backend_state;
pub mod parser;
#[path = \"placement/protocol/mod.rs\"]
pub(crate) mod placement_protocol;
pub mod placement;
pub mod registry;
pub mod ir;
pub mod effects;
pub mod execution_contract;
mod foreign_splice;
pub mod execution_fabric;
pub mod execution_fabric_authority;
pub(crate) mod eval_core;
pub mod evidence;
pub mod hgraph;
pub mod executor;
pub mod eval;
pub mod process;
pub mod nix_ops;
pub mod nixos_ops;
pub mod runtime_exec;
pub mod scheduler;
#[path = \"world/identity.rs\"]
pub mod resource_identity;
pub mod world;
{project_mod}mod canonical_cbor;
mod dispatch_model;
pub mod syntax_dialect;
pub mod wire;
"
    )
}

fn generate_main_rs(
    bin_name: &str,
    program_filename: &str,
    shim_include_lines: &[String],
    backend_grants: &[String],
) -> String {
    let lib_name = generated_lib_name(bin_name);
    let run_signals_module = generate_run_signals_module(&lib_name);
    let program_label = format!("<embedded {program_filename}>");
    let shim_entries = if shim_include_lines.is_empty() {
        "    // no shims bundled".to_string()
    } else {
        shim_include_lines.join("\n")
    };
    let backend_grants = backend_grants
        .iter()
        .map(|grant| format!("    {grant:?},"))
        .collect::<Vec<_>>()
        .join("\n");

    // NOTE: `{{` / `}}` are literal `{` / `}` in a format! string.
    // We use r###"..."### (three hashes) so that `"#` sequences inside the
    // generated code (e.g., `starts_with("#!")`) don't prematurely end the
    // raw-string delimiter.
    format!(
        r###"// AUTO-GENERATED by olangc. DO NOT EDIT.

{run_signals_module}
use {lib_name}::eval::Evaluator;
use {lib_name}::parser::Parser;
use {lib_name}::value::OValue;
use std::collections::HashSet;

/// The compiled .O program source, embedded at compile time.
const PROGRAM_SOURCE: &str = include_str!({program_filename:?});
const BACKEND_GRANTS: &[&str] = &[
{backend_grants}
];

#[cfg(not(target_family = "wasm"))]
/// Backend shim scripts, embedded as raw bytes at compile time.
/// Extracted to a per-invocation temp directory at startup and cleaned up on exit.
const EMBEDDED_SHIMS: &[(&str, &[u8])] = &[
{shim_entries}
];

#[cfg(not(target_family = "wasm"))]
struct ShimGuard(std::path::PathBuf);

// ### private shim dir ###
// shims used to land in $CWD, which fails in read-only dirs (e.g. `/`) and
// leaves files where the user works. temp_dir honors $TMPDIR and falls back
// to /tmp; a random name plus create (not create_dir_all) refuses to reuse a
// planted path, and 0700 keeps other users from reading or swapping adapters.
#[cfg(not(target_family = "wasm"))]
fn create_private_shim_dir() -> std::io::Result<std::path::PathBuf> {{
    let base = std::env::temp_dir();
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {{
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }}
    for _ in 0..16 {{
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(std::io::Error::other)?;
        let dir = base.join(format!(".o_shims_{{}}_{{}}", std::process::id(), hex::encode(random)));
        match builder.create(&dir) {{
            Ok(()) => return Ok(dir),
            // a collision is only possible on reuse or a planted name; try another
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }}
    }}
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "no free private shim directory name"))
}}

#[cfg(not(target_family = "wasm"))]
impl Drop for ShimGuard {{
    fn drop(&mut self) {{
        let _ = std::fs::remove_dir_all(&self.0);
    }}
}}

fn main() -> anyhow::Result<()> {{
    if {lib_name}::backend::run_backend_from_env_args()? {{
        return Ok(());
    }}
    #[cfg(not(target_family = "wasm"))]
    let signals = run_signals::RunSignals::new()?;
    #[cfg(not(target_family = "wasm"))]
    let cancellation = signals.cancellation().clone();
    #[cfg(target_family = "wasm")]
    let cancellation = {lib_name}::cancellation::CancellationToken::new();
    let execution = run_program(cancellation);
    #[cfg(not(target_family = "wasm"))]
    if let Some(signal) = signals.finish() {{
        use std::io::Write as _;
        if let Err(error) = &execution {{
            eprintln!("{{}}", {lib_name}::cli_diagnostics::render_error({bin_name:?}, error));
        }}
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        run_signals::terminate(signal);
    }}
    if let Err(error) = execution {{
        eprintln!("{{}}", {lib_name}::cli_diagnostics::render_error({bin_name:?}, &error));
        std::process::exit(1);
    }}
    Ok(())
}}

fn source_error(error: anyhow::Error, phase: &str, evaluator: Option<&Evaluator>) -> anyhow::Error {{
    let report = {lib_name}::cli_diagnostics::render_o_error(
        {bin_name:?}, &error, {program_label:?}, PROGRAM_SOURCE, phase, evaluator,
    );
    {lib_name}::cli_diagnostics::with_human_diagnostic(error, report)
}}

fn run_program(cancellation: {lib_name}::cancellation::CancellationToken) -> anyhow::Result<()> {{
    use anyhow::Context as _;

    // runtime_bundle::embed splices its bootstrap before this exact
    // `let shim_dir =` line, so keep the binding shape when editing here.
    #[cfg(not(target_family = "wasm"))]
    let shim_dir = create_private_shim_dir().context("failed to create private shim directory")?;
    // guard before extraction so a failed write still removes the dir
    #[cfg(not(target_family = "wasm"))]
    let _guard = ShimGuard(shim_dir.clone());
    #[cfg(not(target_family = "wasm"))]
    for (name, content) in EMBEDDED_SHIMS {{
        // Extract embedded shims to the private temp directory for this invocation.
        let dest = shim_dir.join(name);
        std::fs::write(&dest, content)
            .with_context(|| format!("failed to extract shim {{name}}"))?;
        #[cfg(unix)]
        {{
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755))?;
        }}
    }}
    #[cfg(target_family = "wasm")]
    let shim_dir = std::path::PathBuf::from(".");

    let registered_backends: HashSet<String> =
        {lib_name}::ir::BackendRegistry::global().registered_backend_tags();

    let mut source = PROGRAM_SOURCE.to_string();
    if source.starts_with("#!") {{
        if let Some(newline) = source.find('\n') {{
            source = source[newline + 1..].to_string();
        }} else {{
            source.clear();
        }}
    }}

    let mut parser = Parser::new(&source, &registered_backends);
    let nodes = parser.parse().context("failed to parse embedded program")
        .map_err(|error| source_error(error, "parse embedded program", None))?;

    let mut evaluator = Evaluator::new(shim_dir)
        .with_registered_backends(registered_backends);
    let mut scope = std::collections::HashMap::new();
    for grant in BACKEND_GRANTS {{
        evaluator.install_backend_grant(grant, &mut scope)
            .map_err(|error| source_error(error, "install backend grant", None))?;
    }}

    #[cfg(target_family = "wasm")]
    let program = {lib_name}::ir::OIrProgram::lower(&nodes);
    #[cfg(target_family = "wasm")]
    let _ = cancellation;

    // WASI Preview 1 does not provide std::thread worker creation. Keep the
    // complete OIR/evidence/admission path, then use its serial reference
    // executor for this target. Native generated binaries remain graph-first.
    #[cfg(target_family = "wasm")]
    let result = evaluator
        .eval_ir_program_serial_with_scope(&program, &mut scope)
        .context("failed to evaluate program");

    #[cfg(not(target_family = "wasm"))]
    let result = evaluator
        .eval_document_with_scope_controlled(nodes, &mut scope, cancellation, None)
        .context("failed to evaluate program");

    let result = result.map_err(|error| source_error(error, "execute embedded program", Some(&evaluator)))?;

    match result {{
        OValue::Html {{ v }} => print!("{{v}}"),
        OValue::Text {{ v }} => print!("{{}}", v.utf8),
        other => println!("{{other}}"),
    }}

    Ok(())
}}
"###,
        lib_name = lib_name,
        run_signals_module = run_signals_module,
        program_filename = program_filename,
        shim_entries = shim_entries,
        backend_grants = backend_grants,
    )
}

fn write_generated_cargo_contract(
    build_dir: &Path,
    bin_name: &str,
    include_project: bool,
) -> Result<()> {
    fs::write(
        build_dir.join("Cargo.toml"),
        generate_cargo_toml(bin_name, include_project),
    )?;
    fs::write(
        build_dir.join("Cargo.lock"),
        generate_cargo_lock(include_project)?,
    )?;
    fs::write(
        build_dir.join("rust-toolchain.toml"),
        WORKSPACE_RUST_TOOLCHAIN_TOML,
    )?;
    Ok(())
}

fn generate_cargo_lock(include_project: bool) -> Result<String> {
    let workspace_lock = std::str::from_utf8(WORKSPACE_CARGO_LOCK)
        .context("workspace Cargo.lock embedded in olangc is not UTF-8")?;
    generate_cargo_lock_from(workspace_lock, include_project)
}

fn generated_dependency_requirement(
    manifest: &toml::Value,
    dependency_name: &str,
) -> Result<(String, semver::VersionReq)> {
    let mut declarations = Vec::new();
    if let Some(dependency) = manifest
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .and_then(|dependencies| dependencies.get(dependency_name))
    {
        declarations.push(dependency);
    }
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            if let Some(dependency) = target
                .get("dependencies")
                .and_then(toml::Value::as_table)
                .and_then(|dependencies| dependencies.get(dependency_name))
            {
                declarations.push(dependency);
            }
        }
    }
    let [declaration] = declarations.as_slice() else {
        bail!("generated Cargo.toml must declare exactly one `{dependency_name}` requirement");
    };
    let (package_name, version_requirement) = if let Some(version) = declaration.as_str() {
        (dependency_name, version)
    } else {
        let table = declaration
            .as_table()
            .with_context(|| format!("generated `{dependency_name}` dependency is not a table"))?;
        let package_name = table
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(dependency_name);
        let version = table
            .get("version")
            .and_then(toml::Value::as_str)
            .with_context(|| {
                format!("generated `{dependency_name}` dependency has no version requirement")
            })?;
        (package_name, version)
    };
    let requirement = semver::VersionReq::parse(version_requirement).with_context(|| {
        format!("generated `{dependency_name}` dependency has an invalid version requirement")
    })?;
    Ok((package_name.to_owned(), requirement))
}

fn generate_cargo_lock_from(workspace_lock: &str, include_project: bool) -> Result<String> {
    let mut lock: toml::Value =
        toml::from_str(workspace_lock).context("workspace Cargo.lock is not valid TOML")?;
    let generated_manifest: toml::Value =
        toml::from_str(&generate_cargo_toml("generated-runtime", include_project))
            .context("generated Cargo.toml is not valid TOML")?;

    let (package_index, workspace_dependencies) = {
        let packages = lock
            .get("package")
            .and_then(toml::Value::as_array)
            .context("workspace Cargo.lock has no package array")?;
        let package_index = |name: &str, require_local: bool| -> Result<usize> {
            let matches = packages
                .iter()
                .enumerate()
                .filter_map(|(index, package)| {
                    let table = package.as_table()?;
                    (table.get("name")?.as_str()? == name
                        && table.get("version")?.as_str()? == env!("CARGO_PKG_VERSION")
                        && (!require_local || !table.contains_key("source")))
                    .then_some(index)
                })
                .collect::<Vec<_>>();
            match matches.as_slice() {
                [index] => Ok(*index),
                _ => bail!(
                    "workspace Cargo.lock must contain exactly one {}{name} {} package entry",
                    if require_local { "local " } else { "" },
                    env!("CARGO_PKG_VERSION")
                ),
            }
        };

        let shell_index = package_index(env!("CARGO_PKG_NAME"), true)?;
        // A workspace lock records this package without a source, while a
        // published o-lang shell resolves it from the registry. Both describe
        // the same exact-version engine dependency and are valid AOT inputs.
        let engine_index = package_index("ostadix-api", false)?;
        let mut dependencies = Vec::new();
        for index in [engine_index, shell_index] {
            let package = packages[index]
                .as_table()
                .context("workspace Cargo.lock local package entry is not a table")?;
            if let Some(entries) = package.get("dependencies") {
                dependencies.extend(
                    entries
                        .as_array()
                        .context(
                            "workspace Cargo.lock local package dependencies are not an array",
                        )?
                        .iter()
                        .map(|dependency| {
                            dependency.as_str().map(str::to_owned).context(
                                "workspace Cargo.lock contains a non-string dependency coordinate",
                            )
                        })
                        .collect::<Result<Vec<_>>>()?,
                );
            }
        }
        dependencies.sort();
        dependencies.dedup();
        (engine_index, dependencies)
    };

    {
        let packages = lock
            .get_mut("package")
            .and_then(toml::Value::as_array_mut)
            .context("workspace Cargo.lock has no mutable package array")?;
        let mut dependency_names = GENERATED_RUNTIME_DEPENDENCY_NAMES.to_vec();
        if include_project {
            dependency_names.push("ignore");
        }
        dependency_names.sort_unstable();
        dependency_names.dedup();

        let mut generated_dependencies = Vec::with_capacity(dependency_names.len());
        for name in dependency_names {
            let (package_name, requirement) =
                generated_dependency_requirement(&generated_manifest, name)?;
            let mut matches = Vec::new();
            for coordinate in &workspace_dependencies {
                let mut parts = coordinate.split_whitespace();
                if parts.next() != Some(package_name.as_str()) {
                    continue;
                }
                let coordinate_version = parts.next();
                if parts.next().is_some() {
                    bail!(
                        "workspace Cargo.lock dependency coordinate `{coordinate}` has an unsupported source qualifier"
                    );
                }
                for candidate in packages.iter().filter_map(toml::Value::as_table) {
                    if candidate.get("name").and_then(toml::Value::as_str)
                        != Some(package_name.as_str())
                    {
                        continue;
                    }
                    let version_text = candidate
                        .get("version")
                        .and_then(toml::Value::as_str)
                        .with_context(|| {
                            format!("workspace Cargo.lock `{package_name}` package has no version")
                        })?;
                    if coordinate_version.is_some_and(|version| version != version_text) {
                        continue;
                    }
                    let version = semver::Version::parse(version_text).with_context(|| {
                        format!(
                            "workspace Cargo.lock `{package_name}` package has an invalid version"
                        )
                    })?;
                    if requirement.matches(&version) {
                        matches.push(coordinate.clone());
                    }
                }
            }
            match matches.as_slice() {
                [coordinate] => generated_dependencies.push(coordinate.clone()),
                _ => bail!(
                    "workspace Cargo.lock must contain exactly one direct `{name}` coordinate/package matching `{requirement}` for generated runtimes; found {}",
                    matches.len()
                ),
            }
        }
        generated_dependencies.sort();

        let package = packages[package_index]
            .as_table_mut()
            .context("workspace Cargo.lock local package entry is not a table")?;
        package.insert(
            "name".to_owned(),
            toml::Value::String(GENERATED_PACKAGE_NAME.to_owned()),
        );
        package.insert(
            "version".to_owned(),
            toml::Value::String(GENERATED_PACKAGE_VERSION.to_owned()),
        );
        package.insert(
            "dependencies".to_owned(),
            toml::Value::Array(
                generated_dependencies
                    .into_iter()
                    .map(toml::Value::String)
                    .collect(),
            ),
        );
        let _ = package.remove("source");
        let _ = package.remove("checksum");
    }

    strip_unused_workspace_feature_edges(&mut lock)?;
    prune_generated_cargo_lock(&mut lock, package_index)?;

    let serialized = toml::to_string(&lock).context("failed to serialize generated Cargo.lock")?;
    Ok(format!(
        "# This file is @generated by olangc from the Ostadix workspace lock.\n# It is not intended for manual editing.\n{serialized}"
    ))
}

fn strip_unused_workspace_feature_edges(lock: &mut toml::Value) -> Result<()> {
    let packages = lock
        .get_mut("package")
        .and_then(toml::Value::as_array_mut)
        .context("workspace Cargo.lock has no mutable package array")?;
    for package in packages.iter_mut().filter_map(toml::Value::as_table_mut) {
        let Some(package_name) = package
            .get("name")
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
        else {
            continue;
        };
        let package_version = package
            .get("version")
            .and_then(toml::Value::as_str)
            .map(str::to_owned);
        let Some(dependencies) = package
            .get_mut("dependencies")
            .and_then(toml::Value::as_array_mut)
        else {
            continue;
        };
        for &(target_package, excluded_dependency) in GENERATED_RUNTIME_UNUSED_FEATURE_EDGES {
            if package_name != target_package {
                continue;
            }
            dependencies.retain(|dependency| {
                dependency
                    .as_str()
                    .and_then(|coordinate| coordinate.split(' ').next())
                    != Some(excluded_dependency)
            });
        }
        for &(target_package, version, excluded_dependency) in
            GENERATED_RUNTIME_UNUSED_VERSIONED_FEATURE_EDGES
        {
            if package_name != target_package || package_version.as_deref() != Some(version) {
                continue;
            }
            dependencies.retain(|dependency| {
                dependency
                    .as_str()
                    .and_then(|coordinate| coordinate.split(' ').next())
                    != Some(excluded_dependency)
            });
        }
    }
    Ok(())
}

/// Retain the exact transitive package graph reachable from the projected
/// generated root. Cargo treats a copied workspace lock with now-unreachable
/// packages as stale, so root-entry replacement alone is insufficient for a
/// real `--locked` build.
fn prune_generated_cargo_lock(lock: &mut toml::Value, root_index: usize) -> Result<()> {
    let packages = lock
        .get("package")
        .and_then(toml::Value::as_array)
        .context("generated Cargo.lock has no package array")?;
    let mut reachable = HashSet::new();
    let mut pending = vec![root_index];

    while let Some(index) = pending.pop() {
        if !reachable.insert(index) {
            continue;
        }
        let package = packages
            .get(index)
            .and_then(toml::Value::as_table)
            .context("generated Cargo.lock contains a non-table package")?;
        let dependencies = match package.get("dependencies") {
            Some(value) => value
                .as_array()
                .context("generated Cargo.lock package dependencies are not an array")?,
            None => continue,
        };

        for dependency in dependencies {
            let coordinate = dependency
                .as_str()
                .context("generated Cargo.lock contains a non-string dependency coordinate")?;
            let mut parts = coordinate.split_whitespace();
            let name = parts
                .next()
                .context("generated Cargo.lock contains an empty dependency coordinate")?;
            let version = parts.next();
            if parts.next().is_some() {
                bail!(
                    "generated Cargo.lock dependency coordinate `{coordinate}` has an unsupported source qualifier"
                );
            }

            let matches = packages
                .iter()
                .enumerate()
                .filter_map(|(candidate_index, candidate)| {
                    let candidate = candidate.as_table()?;
                    (candidate.get("name")?.as_str()? == name
                        && version.is_none_or(|expected| {
                            candidate.get("version").and_then(toml::Value::as_str) == Some(expected)
                        }))
                    .then_some(candidate_index)
                })
                .collect::<Vec<_>>();
            match matches.as_slice() {
                [dependency_index] => pending.push(*dependency_index),
                _ => bail!(
                    "generated Cargo.lock dependency `{coordinate}` resolves to {} package entries",
                    matches.len()
                ),
            }
        }
    }

    let packages = lock
        .get_mut("package")
        .and_then(toml::Value::as_array_mut)
        .context("generated Cargo.lock has no mutable package array")?;
    let mut index = 0usize;
    packages.retain(|_| {
        let keep = reachable.contains(&index);
        index += 1;
        keep
    });
    Ok(())
}

fn generate_cargo_toml(bin_name: &str, include_project: bool) -> String {
    // Keep dependency versions in sync with the workspace Cargo.toml.
    // The Cargo.lock (embedded above) pins exact versions, so this just
    // needs to be a compatible range — which the workspace lock already satisfies.
    let ignore_dep = if include_project {
        "ignore     = \"0.4\"\n"
    } else {
        ""
    };
    format!(
        r#"[package]
name    = "{generated_package_name}"
version = "{generated_version}"
edition = "2021"
rust-version = "{package_rust_version}"
publish = false

[package.metadata.ostadix]
embedded-runtime-license = "{package_license}"
embedded-input-license-policy = "retained-by-source"

[lib]
name = "{lib_name}"
path = "src/lib.rs"

[[bin]]
name = "{bin_name}"
path = "src/main.rs"

[dependencies]
serde      = {{ version = "1", features = ["derive"] }}
serde_json = {{ version = "1", features = ["preserve_order"] }}
base64     = "0.23"
toml       = "1.1"
which      = "8"
semver     = {{ version = "1", features = ["serde"] }}
sha2       = "0.11"
hex        = "0.4"
ed25519-dalek = "3"
num-bigint = {{ version = "0.5", features = ["serde"] }}
num-traits = "0.2"
bitflags   = "2"
getrandom  = "0.4.3"
thiserror  = "2"
anyhow     = "1"
clap       = {{ version = "4", features = ["derive"] }}
{ignore_dep}
[target.'cfg(unix)'.dependencies]
libc       = "0.2"
signal-hook = "0.4"

[profile.release]
opt-level     = 3
lto           = "fat"
codegen-units = 1
panic         = "abort"
strip         = "symbols"

[profile.dev.package.sha2]
opt-level = 3
"#,
        bin_name = bin_name,
        lib_name = generated_lib_name(bin_name),
        generated_package_name = GENERATED_PACKAGE_NAME,
        generated_version = GENERATED_PACKAGE_VERSION,
        package_rust_version = env!("CARGO_PKG_RUST_VERSION"),
        package_license = env!("CARGO_PKG_LICENSE"),
        ignore_dep = ignore_dep,
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Create a fresh temporary build directory with a unique name.
fn create_build_dir() -> Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    for _ in 0..64 {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "olang_build_{}_{}_{}",
            std::process::id(),
            timestamp,
            sequence
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    bail!("could not allocate a unique olangc build directory")
}

/// Reserve the caller-selected materialization directory without ever reusing
/// or overwriting an existing filesystem object.
fn create_materialization_dir(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!(
                "--materialize-only directory already exists: {}",
                path.display()
            )
        }
        Err(error) => Err(error).with_context(|| {
            format!(
                "failed to create --materialize-only directory {}",
                path.display()
            )
        }),
    }
}

/// Reserve a caller-selected browser payload directory without reusing or
/// overwriting any existing file, directory, or symlink.
fn preflight_browser_bundle_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => bail!(
            "--browser-bundle directory already exists: {}",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to inspect --browser-bundle directory {}",
                    path.display()
                )
            });
        }
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    if !parent.unwrap_or_else(|| Path::new(".")).is_dir() {
        bail!(
            "--browser-bundle parent directory does not exist: {}",
            path.display()
        );
    }
    Ok(())
}

fn create_browser_bundle_dir(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!(
                "--browser-bundle directory already exists: {}",
                path.display()
            )
        }
        Err(error) => Err(error).with_context(|| {
            format!(
                "failed to create --browser-bundle directory {}",
                path.display()
            )
        }),
    }
}

/// Derive a Cargo-compatible binary name from the output path.
///
/// Cargo allows alphanumerics, hyphens, and underscores in binary names.
/// We replace anything else with `_` and ensure the name doesn't start with
/// a digit (which Cargo rejects as a package name).
fn derive_bin_name(output: &Path) -> String {
    let stem = output
        .file_stem()
        .unwrap_or_else(|| std::ffi::OsStr::new("program"))
        .to_string_lossy()
        .to_string();

    // Sanitize to [a-zA-Z0-9_-]+, starting with a letter or _.
    let sanitized: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();

    if sanitized.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{sanitized}")
    } else if sanitized.is_empty() {
        "program".to_string()
    } else {
        sanitized
    }
}

/// Produce a safe fixed filename for the .O source inside the build directory.
///
/// We always use "program.O" regardless of the original filename so the
/// generated main.rs can reference it with a stable literal path.
fn sanitize_program_filename(input_path: &Path) -> String {
    // Keep the extension if it's ".O" (the canonical extension), otherwise
    // use ".O" unconditionally so the name is always predictable.
    let _ = input_path; // original path is accepted for future use
    "program.O".to_string()
}

/// Create a generated-project Cargo invocation whose artifact location cannot
/// be redirected by the caller's ambient `CARGO_TARGET_DIR`.
fn pinned_toolchain_channel() -> Result<String> {
    let toolchain: toml::Value =
        toml::from_str(std::str::from_utf8(WORKSPACE_RUST_TOOLCHAIN_TOML)?)
            .context("embedded rust-toolchain.toml is invalid")?;
    toolchain
        .get("toolchain")
        .and_then(|value| value.get("channel"))
        .and_then(toml::Value::as_str)
        .filter(|channel| !channel.is_empty())
        .map(str::to_string)
        .context("embedded rust-toolchain.toml lacks a pinned channel")
}

fn rustup_tool_for_pinned_channel(tool: &str, channel: &str) -> Option<PathBuf> {
    let rustup = which::which("rustup").ok()?;
    let output = Command::new(rustup)
        .args(["which", tool, "--toolchain", channel])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let selected = PathBuf::from(String::from_utf8(output.stdout).ok()?.trim());
    selected.is_file().then_some(selected)
}

fn selected_generated_tool(environment: &str, tool: &str, channel: &str) -> Result<PathBuf> {
    std::env::var_os(environment)
        .map(PathBuf::from)
        .or_else(|| rustup_tool_for_pinned_channel(tool, channel))
        .or_else(|| which::which(tool).ok())
        .with_context(|| format!("cannot locate {tool} for pinned Rust {channel}"))
}

fn generated_tool_version(tool: &Path, arguments: &[&str], channel: &str) -> Result<String> {
    let output = Command::new(tool)
        .args(arguments)
        .env("RUSTUP_TOOLCHAIN", channel)
        .output()
        .with_context(|| format!("failed to run generated-build tool {}", tool.display()))?;
    if !output.status.success() {
        bail!(
            "generated-build tool {} failed version check for pinned Rust {}",
            tool.display(),
            channel
        );
    }
    String::from_utf8(output.stdout).with_context(|| {
        format!(
            "generated-build tool {} emitted non-UTF-8 version",
            tool.display()
        )
    })
}

fn validate_generated_tool_versions(
    channel: &str,
    cargo_version: &str,
    rustc_verbose: &str,
) -> Result<()> {
    let cargo_release = cargo_version.split_whitespace().nth(1);
    let rustc_release = rustc_verbose
        .lines()
        .find_map(|line| line.strip_prefix("release: "));
    if cargo_release != Some(channel) || rustc_release != Some(channel) {
        bail!(
            "generated build requires pinned Rust {channel}, selected cargo={} rustc={}",
            cargo_version.trim(),
            rustc_release.unwrap_or("<missing release>")
        );
    }
    Ok(())
}

fn selected_generated_tools() -> Result<(PathBuf, PathBuf, String)> {
    let channel = pinned_toolchain_channel()?;
    let cargo = selected_generated_tool("CARGO", "cargo", &channel)?;
    let rustc = selected_generated_tool("RUSTC", "rustc", &channel)?;
    let cargo_version = generated_tool_version(&cargo, &["--version"], &channel)?;
    let rustc_verbose = generated_tool_version(&rustc, &["-vV"], &channel)?;
    validate_generated_tool_versions(&channel, &cargo_version, &rustc_verbose)?;
    Ok((cargo, rustc, channel))
}

fn generated_cargo_command(build_dir: &Path) -> Result<Command> {
    // Resolve both tools once from the caller's declared environment. Some
    // package-manager Cargo builds prefer a sibling rustc even when a rustup
    // proxy appears earlier on PATH; that can silently select a sysroot which
    // lacks the pinned WASI standard library. An explicit RUSTC still wins.
    let (cargo, rustc, channel) = selected_generated_tools()?;
    eprintln!(
        "olangc: generated build tools cargo={} rustc={}",
        cargo.display(),
        rustc.display()
    );
    let mut command = Command::new(cargo);
    command
        .current_dir(build_dir)
        // A caller-level target directory would put the artifact somewhere
        // `built_binary_path` cannot safely identify and can also make
        // independent AOT builds collide. Keep final artifacts private even
        // when sharing Cargo intermediates for an admitted WASI build.
        .env("CARGO_TARGET_DIR", build_dir.join("target"))
        .env("CARGO_BUILD_BUILD_DIR", build_dir.join("target"))
        .env("RUSTUP_TOOLCHAIN", channel)
        // Incremental state is tied to one disposable generated project and
        // cannot help a later AOT build. Disabling it also makes rustc output
        // eligible for a shared compiler cache.
        .env("CARGO_INCREMENTAL", "0")
        .env("RUSTC", rustc);

    Ok(command)
}

/// Platform-aware path to the binary produced by `cargo build --release`.
fn built_binary_path(build_dir: &Path, bin_name: &str, is_wasm: bool) -> PathBuf {
    if is_wasm {
        build_dir
            .join("target")
            .join("wasm32-wasip1")
            .join("release")
            .join(format!("{}.wasm", bin_name))
    } else {
        let name = if cfg!(windows) {
            format!("{bin_name}.exe")
        } else {
            bin_name.to_string()
        };
        build_dir.join("target").join("release").join(name)
    }
}

/// Resolve the output path to an absolute path in the current directory.
fn canonicalize_output(output: &Path) -> Result<PathBuf> {
    if output.is_absolute() {
        Ok(output.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("failed to get current directory")?
            .join(output))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn container_cli(extra: &[&str]) -> Cli {
        let runtime = format!("example/runtime@sha256:{}", "a".repeat(64));
        let builder = format!("example/rust@sha256:{}", "b".repeat(64));
        let mut args = vec![
            "olangc",
            "demo.O",
            "--target",
            "wasm",
            "--wasm-runtime-image",
            &runtime,
            "--wasm-builder-image",
            &builder,
        ];
        args.extend_from_slice(extra);
        Cli::try_parse_from(args).unwrap()
    }

    #[test]
    fn wasm_container_cli_requires_explicit_paired_pinned_images() {
        let ordinary = Cli::try_parse_from(["olangc", "demo.O", "--target", "wasm"]).unwrap();
        assert!(wasm_container_options(&ordinary).unwrap().is_none());
        let mut cli = container_cli(&[]);
        assert!(wasm_container_options(&cli).unwrap().is_some());
        cli.wasm_builder_image = None;
        assert!(wasm_container_options(&cli)
            .unwrap_err()
            .to_string()
            .contains("supplied together"));
        cli.wasm_builder_image = Some("rust:latest".into());
        assert!(wasm_container_options(&cli).is_err());
        cli.wasm_runtime_image = None;
        assert!(wasm_container_options(&cli).is_err());
    }

    #[test]
    fn wasm_container_cli_preserves_browser_and_native_profile_boundaries() {
        let mut cli = container_cli(&[]);
        cli.target = CompileTarget::Binary;
        assert!(wasm_container_options(&cli)
            .unwrap_err()
            .to_string()
            .contains("requires --target wasm"));
        cli.target = CompileTarget::Wasm;
        cli.browser_bundle = Some("web".into());
        assert!(wasm_container_options(&cli).unwrap().is_some());
        validate_admission_inspection(&cli).unwrap();
        cli.runtime_bundle = Some("runtimes".into());
        assert!(wasm_container_options(&cli).is_err());
    }

    #[test]
    fn linux_browser_bundle_keeps_output_and_materialization_exclusions() {
        for extra in [
            vec!["--browser-bundle", "web", "--output", "elsewhere.wasm"],
            vec!["--browser-bundle", "web", "--materialize-only", "cargo"],
            vec!["--browser-bundle", "web", "--keep-build-dir"],
        ] {
            let cli = container_cli(&extra);
            assert!(wasm_container_options(&cli).unwrap().is_some());
            assert!(validate_admission_inspection(&cli).is_err());
        }
    }

    #[test]
    fn linux_browser_bundle_rejects_existing_output_before_build_or_parsing() {
        let root = tempfile::tempdir().unwrap();
        let bundle = root.path().join("existing");
        fs::create_dir(&bundle).unwrap();
        fs::write(bundle.join("sentinel"), b"keep").unwrap();
        let mut cli = container_cli(&[]);
        cli.browser_bundle = Some(bundle.clone());
        let options = wasm_container_options(&cli).unwrap().unwrap();
        let error =
            compile_container_wasm(&cli, "python^(unterminated", &[], &options).unwrap_err();
        assert!(error.to_string().contains("already exists"));
        assert_eq!(fs::read(bundle.join("sentinel")).unwrap(), b"keep");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);

        cli.browser_bundle = Some(root.path().join("missing-parent/web"));
        assert!(
            compile_container_wasm(&cli, "python^(unterminated", &[], &options)
                .unwrap_err()
                .to_string()
                .contains("parent directory does not exist")
        );
    }

    #[test]
    fn wasm_container_materializes_the_real_source_bound_native_runtime_without_building() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("container-build");
        let mut cli = container_cli(&[]);
        cli.materialize_only = Some(dir.clone());
        cli.output = Some(root.path().join("result.wasm"));
        let source = "python^(__oval_result__ = 6 * 7)_python";
        let shims = vec![("python".into(), b"fixture adapter".to_vec())];
        let options = wasm_container_options(&cli).unwrap().unwrap();
        compile_container_wasm(&cli, source, &shims, &options).unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("cargo/src/program.O")).unwrap(),
            source
        );
        let main = fs::read_to_string(dir.join("cargo/src/main.rs")).unwrap();
        assert!(main.contains("OIrProgram::lower"));
        assert!(main.contains("eval_document_with_scope_controlled"));
        assert!(main.contains("include_bytes!(\"shims/python\")"));
        assert!(dir.join("cargo/Cargo.lock").is_file());
        assert!(dir.join("Dockerfile.wasm-container").is_file());
        assert!(dir.join("wasm-exit/Dockerfile").is_file());
        assert!(!dir.join("cargo/target").exists());
        assert!(!cli.output.as_ref().unwrap().exists());
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("wasm-build.json")).unwrap()).unwrap();
        assert_eq!(manifest["source_sha256"], sha256_hex(source.as_bytes()));
        assert_eq!(
            manifest["plan_sha256"],
            sha256_hex(&fs::read(dir.join("plan.txt")).unwrap())
        );
        assert_eq!(manifest["runtime_image"], options.runtime_image);
        assert_eq!(
            manifest["converter"]["profile"],
            "amd64-bochs-cold-boot-exit-status-v1"
        );
        assert_eq!(
            manifest["converter"]["dockerfile_sha256"],
            sha256_hex(&fs::read(dir.join("wasm-exit/Dockerfile")).unwrap())
        );
        assert_eq!(manifest["execution_verified"], false);
        assert_eq!(manifest["browser_bundle_host_qualified"], false);
        assert_eq!(
            manifest["adapters"][0]["sha256"],
            sha256_hex(b"fixture adapter")
        );
        assert!(compile_container_wasm(&cli, source, &shims, &options)
            .unwrap_err()
            .to_string()
            .contains("already exists"));
        assert_eq!(
            fs::read_to_string(dir.join("cargo/src/program.O")).unwrap(),
            source
        );
    }

    #[test]
    fn browser_bundle_cli_is_wasm_only_and_does_not_accept_output_aliases() {
        let valid = Cli::try_parse_from([
            "olangc",
            "demo.O",
            "--target",
            "wasm",
            "--browser-bundle",
            "browser-out",
        ])
        .unwrap();
        validate_admission_inspection(&valid).unwrap();

        let wrong_target =
            Cli::try_parse_from(["olangc", "demo.O", "--browser-bundle", "browser-out"]).unwrap();
        assert!(validate_admission_inspection(&wrong_target)
            .unwrap_err()
            .to_string()
            .contains("available only with --target wasm"));

        let output_conflict = Cli::try_parse_from([
            "olangc",
            "demo.O",
            "--target",
            "wasm",
            "--browser-bundle",
            "browser-out",
            "--output",
            "other.wasm",
        ])
        .unwrap();
        assert!(validate_admission_inspection(&output_conflict)
            .unwrap_err()
            .to_string()
            .contains("--output cannot be combined"));
    }

    #[test]
    fn standalone_wasm_checks_all_plan_nodes_before_building() {
        admit_standalone_wasm("#!/usr/bin/env O\nO^(text^(ok)_text)_O").unwrap();
        for source in [
            "python^(print(1))_python",
            "O^(text^(ok)_text\npython^(print(2))_python)_O",
        ] {
            let error = admit_standalone_wasm(source).unwrap_err().to_string();
            assert!(error.contains("shim-backend backend=python"), "{error}");
            assert!(error.contains("admitted host provider"));
        }
        let error = admit_standalone_wasm("instantiate(nix_expr^(pkgs.hello)_nix_expr)")
            .unwrap_err()
            .to_string();
        assert!(error.contains("effectful-request"));
        assert!(admit_standalone_wasm("python^(unfinished").is_err());
    }

    #[test]
    fn browser_compatibility_uses_the_parsed_plan_and_fails_closed_on_effects() {
        let (inline, _) =
            inspect_browser_compatibility("text^(OSTADIX OLANGC WASM EXECUTION PASS)_text")
                .unwrap();
        assert!(inline.local_execution);
        assert!(inline.blockers.is_empty());

        let (shim, _) = inspect_browser_compatibility("python^(print('hosted'))_python").unwrap();
        assert!(!shim.local_execution);
        assert_eq!(shim.blockers.len(), 1);
        assert_eq!(shim.blockers[0].code, "shim-backend");
        assert_eq!(shim.blockers[0].backend.as_deref(), Some("python"));
        assert_eq!(
            shim.blockers[0].diagnostic,
            "P0 shim-backend backend=python operation=exec"
        );

        let (request, _) =
            inspect_browser_compatibility("instantiate(nix_expr^(pkgs.hello)_nix_expr)").unwrap();
        assert!(!request.local_execution);
        assert!(request.blockers.iter().any(
            |blocker| blocker.code == "effectful-request" && blocker.operation == "instantiate"
        ));
    }

    #[test]
    fn browser_legacy_import_recognition_is_exact_and_bounded() {
        fn leb(mut value: usize) -> Vec<u8> {
            let mut bytes = Vec::new();
            loop {
                let byte = (value & 0x7f) as u8;
                value >>= 7;
                bytes.push(byte | if value == 0 { 0 } else { 0x80 });
                if value == 0 {
                    return bytes;
                }
            }
        }
        fn fixture(names: &[&str], module: &str, kind: u8, type_index: u8) -> Vec<u8> {
            let mut section = leb(names.len());
            for name in names {
                section.extend(leb(module.len()));
                section.extend_from_slice(module.as_bytes());
                section.extend(leb(name.len()));
                section.extend_from_slice(name.as_bytes());
                section.extend([kind, type_index]);
            }
            // A structural import-section fixture, not an execution witness.
            let mut wasm = b"\0asm\x01\0\0\0\x01\x04\x01\x60\x00\x00".to_vec();
            wasm.push(2);
            wasm.extend(leb(section.len()));
            wasm.extend(section);
            wasm
        }
        let legacy: Vec<_> = BROWSER_WASI_IMPORTS
            .iter()
            .copied()
            .filter(|name| *name != "path_create_directory")
            .collect();
        assert_eq!(legacy.len(), 24);
        let valid = fixture(&legacy, BROWSER_WASI_ABI, 0, 0);
        assert!(uses_legacy_browser_wasi_imports(&valid));
        let mut reordered = legacy.clone();
        reordered.reverse();
        assert!(uses_legacy_browser_wasi_imports(&fixture(
            &reordered,
            BROWSER_WASI_ABI,
            0,
            0
        )));
        let mut duplicate = legacy.clone();
        duplicate[1] = duplicate[0];
        for malformed in [
            fixture(BROWSER_WASI_IMPORTS, BROWSER_WASI_ABI, 0, 0),
            fixture(&legacy[1..], BROWSER_WASI_ABI, 0, 0),
            fixture(&duplicate, BROWSER_WASI_ABI, 0, 0),
            fixture(&legacy, "other", 0, 0),
            fixture(&legacy, BROWSER_WASI_ABI, 1, 0),
            fixture(&legacy, BROWSER_WASI_ABI, 0, 1),
            valid[..valid.len() - 1].to_vec(),
            [valid.as_slice(), &[2, 0]].concat(),
            [valid.as_slice(), &[0, 0xff, 0xff, 0xff, 0xff, 0x10]].concat(),
            b"\0asm\x01\0\0\0".to_vec(),
            b"not-a-real-wasm".to_vec(),
        ] {
            assert!(!uses_legacy_browser_wasi_imports(&malformed));
        }
    }

    #[test]
    fn browser_bundle_writer_is_manifest_bound_deterministic_and_no_clobber() {
        let root = tempfile::tempdir().unwrap();
        let bundle = root.path().join("browser");
        let source = "text^(bundle-pass)_text\n";
        let wasm = b"not-a-real-wasm";
        let shims = vec![("python_shim.py".to_string(), b"fixture shim\n".to_vec())];
        let (compatibility, plan) = inspect_browser_compatibility(source).unwrap();
        write_browser_bundle(&bundle, source, wasm, &plan, compatibility, &shims, &[]).unwrap();

        for path in [
            "program.wasm",
            "program.O",
            "program.plan.txt",
            "wasi-preview1-host.mjs",
            "runner.mjs",
            "browser-main.mjs",
            "index.html",
            "adapters/0000.shim",
            "manifest.json",
        ] {
            assert!(bundle.join(path).is_file(), "missing bundle file {path}");
        }

        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(bundle.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["schema"], BROWSER_BUNDLE_SCHEMA);
        assert_eq!(manifest.as_object().unwrap().len(), 10);
        assert!(manifest.get("build").is_none());
        assert_eq!(manifest["source"]["bytes"], source.len());
        assert_eq!(
            manifest["source"]["sha256"],
            hex::encode(Sha256::digest(source.as_bytes()))
        );
        assert_eq!(manifest["artifact"]["bytes"], wasm.len());
        assert_eq!(
            manifest["artifact"]["sha256"],
            hex::encode(Sha256::digest(wasm))
        );
        assert_eq!(manifest["plan"]["path"], "program.plan.txt");
        assert_eq!(manifest["plan"]["bytes"], plan.len());
        assert_eq!(
            manifest["plan"]["sha256"],
            hex::encode(Sha256::digest(plan.as_bytes()))
        );
        assert_eq!(manifest["compatibility"]["local_execution"], true);
        assert_eq!(manifest["provider"]["required"], false);
        assert_eq!(manifest["adapters"][0]["name"], "python_shim.py");
        assert_eq!(
            manifest["adapters"][0]["file"]["sha256"],
            hex::encode(Sha256::digest(b"fixture shim\n"))
        );
        assert_eq!(manifest["abi"]["imports"].as_array().unwrap().len(), 25);
        assert_eq!(
            manifest["abi"]["imports"],
            serde_json::json!(BROWSER_WASI_IMPORTS)
        );
        assert_eq!(
            manifest["abi"]["denied_capabilities"],
            serde_json::json!(["filesystem-paths", "preopened-directories", "process-spawn"])
        );
        assert_eq!(
            manifest["abi"]["required_exports"],
            serde_json::json!(["memory", "_start"])
        );

        let error = write_browser_bundle(
            &bundle,
            source,
            b"replacement",
            &plan,
            BrowserCompatibilityAssessment {
                local_execution: true,
                class: "browser-local-wasi-preview1".to_string(),
                blockers: Vec::new(),
            },
            &shims,
            &[],
        )
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("--browser-bundle directory already exists"));
        assert_eq!(fs::read(bundle.join("program.wasm")).unwrap(), wasm);
    }

    fn linux_browser_build_fixture(
        source: &str,
        plan: &str,
        shims: &[(String, Vec<u8>)],
        grants: &[String],
    ) -> serde_json::Value {
        serde_json::json!({
            "schema": "ostadix.olang-wasm-container-build/v1",
            "profile": "embedded-linux-amd64-wasi-experimental",
            "source_sha256": sha256_hex(source.as_bytes()),
            "plan_sha256": sha256_hex(plan.as_bytes()),
            "runtime_image": format!("example/runtime@sha256:{}", "a".repeat(64)),
            "builder_image": format!("example/builder@sha256:{}", "b".repeat(64)),
            "adapters": shims.iter().map(|(name, bytes)| serde_json::json!({
                "name": name, "sha256": sha256_hex(bytes)
            })).collect::<Vec<_>>(),
            "backend_grants": grants,
            "runtime_closure_verified": false,
            "execution_verified": false,
            "browser_bundle_host_qualified": false
        })
    }

    #[test]
    fn linux_browser_bundle_writer_binds_build_and_preserves_direct_wasi_blockers() {
        let root = tempfile::tempdir().unwrap();
        let bundle = root.path().join("linux-browser");
        let source = "python^(__oval_result__ = 6 * 7)_python\n";
        let wasm = b"unit-test-artifact-not-execution-evidence";
        let shims = vec![("python_shim.py".into(), b"test shim".to_vec())];
        let grants = vec!["python".into()];
        let (compatibility, plan) = inspect_browser_compatibility(source).unwrap();
        let mut build =
            serde_json::to_vec_pretty(&linux_browser_build_fixture(source, &plan, &shims, &grants))
                .unwrap();
        // Whitespace is significant to the build-file binding: do not reencode.
        build.extend_from_slice(b"\n\n");
        write_linux_browser_bundle(&bundle, source, wasm, &plan, &shims, &grants, &build).unwrap();
        let manifest_bytes = fs::read(bundle.join("manifest.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
        assert_eq!(manifest.as_object().unwrap().len(), 11);
        assert_eq!(manifest["schema"], LINUX_BROWSER_BUNDLE_SCHEMA);
        assert_eq!(
            manifest["compatibility"],
            serde_json::to_value(compatibility).unwrap()
        );
        assert_eq!(manifest["compatibility"]["local_execution"], false);
        assert_eq!(manifest["provider"]["required"], true);
        assert_eq!(manifest["provider"]["mode"], "whole-program");
        assert_eq!(manifest["backend_grants"], serde_json::json!(grants));
        assert_eq!(fs::read(bundle.join("wasm-build.json")).unwrap(), build);
        for (field, path, bytes) in [
            ("source", "program.O", source.as_bytes()),
            ("artifact", "program.wasm", wasm.as_slice()),
            ("plan", "program.plan.txt", plan.as_bytes()),
            ("build", "wasm-build.json", build.as_slice()),
        ] {
            assert_eq!(manifest[field]["path"], path);
            assert_eq!(manifest[field]["bytes"], bytes.len());
            assert_eq!(manifest[field]["sha256"], sha256_hex(bytes));
        }
        let assets = manifest["assets"].as_array().unwrap();
        assert_eq!(
            assets
                .iter()
                .map(|record| record["path"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "browser-main.mjs",
                "index.html",
                "linux-runner.mjs",
                "linux-wasi-host.mjs",
                "linux-worker.mjs",
                "runner.mjs",
                "wasi-preview1-host.mjs"
            ]
        );
        for record in assets {
            let bytes = fs::read(bundle.join(record["path"].as_str().unwrap())).unwrap();
            assert_eq!(record["bytes"], bytes.len());
            assert_eq!(record["sha256"], sha256_hex(&bytes));
        }
        assert_eq!(
            fs::read(bundle.join("runner.mjs")).unwrap(),
            BROWSER_RUNNER_MJS.as_bytes()
        );
        assert_eq!(
            manifest["abi"]["imports"],
            serde_json::json!(LINUX_BROWSER_WASI_IMPORTS)
        );
        assert_eq!(
            manifest["abi"]["local_capabilities"],
            serde_json::json!([
                "args",
                "environment",
                "clock-realtime",
                "clock-monotonic",
                "stdin-eof",
                "stdout-capture",
                "stderr-capture",
                "embedded-linux-filesystem",
                "embedded-linux-processes"
            ])
        );
        assert_eq!(
            manifest["abi"]["denied_capabilities"],
            serde_json::json!([
                "host-filesystem-paths",
                "preopened-directories",
                "host-process-spawn",
                "network-sockets"
            ])
        );
        let again = root.path().join("again");
        write_linux_browser_bundle(&again, source, wasm, &plan, &shims, &grants, &build).unwrap();
        assert_eq!(
            fs::read(again.join("manifest.json")).unwrap(),
            manifest_bytes
        );
        assert!(write_linux_browser_bundle(
            &bundle,
            source,
            b"replacement",
            &plan,
            &shims,
            &grants,
            &build
        )
        .unwrap_err()
        .to_string()
        .contains("already exists"));
        assert_eq!(fs::read(bundle.join("program.wasm")).unwrap(), wasm);
    }

    #[test]
    fn linux_browser_bundle_rejects_mismatched_inputs_without_output() {
        let root = tempfile::tempdir().unwrap();
        let source = "text^(fixture)_text";
        let (_, plan) = inspect_browser_compatibility(source).unwrap();
        let shims = vec![("python_shim.py".into(), b"test shim".to_vec())];
        let original = linux_browser_build_fixture(source, &plan, &shims, &[]);
        for (index, (field, replacement)) in [
            ("source_sha256", serde_json::json!("0".repeat(64))),
            ("plan_sha256", serde_json::json!("0".repeat(64))),
            ("adapters", serde_json::json!([])),
            ("backend_grants", serde_json::json!(["unexpected"])),
            ("runtime_closure_verified", serde_json::json!(true)),
            ("execution_verified", serde_json::json!(true)),
            ("browser_bundle_host_qualified", serde_json::json!(true)),
            ("profile", serde_json::json!("direct-wasi")),
            ("runtime_image", serde_json::json!("runtime:latest")),
        ]
        .into_iter()
        .enumerate()
        {
            let mut changed = original.clone();
            changed[field] = replacement;
            let bundle = root.path().join(format!("invalid-{index}"));
            assert!(
                write_linux_browser_bundle(
                    &bundle,
                    source,
                    b"test",
                    &plan,
                    &shims,
                    &[],
                    &serde_json::to_vec(&changed).unwrap()
                )
                .is_err(),
                "accepted changed {field}"
            );
            assert!(!bundle.exists());
        }
        let bundle = root.path().join("bad-plan");
        assert!(write_linux_browser_bundle(
            &bundle,
            source,
            b"test",
            "different plan",
            &shims,
            &[],
            &serde_json::to_vec(&original).unwrap()
        )
        .is_err());
        assert!(!bundle.exists());
    }

    #[test]
    fn browser_bundle_import_profile_matches_embedded_host() {
        let declaration = BROWSER_WASI_HOST_MJS
            .split("export const WASI_PREVIEW1_IMPORTS = Object.freeze([")
            .nth(1)
            .unwrap()
            .split("]);")
            .next()
            .unwrap();
        let names = declaration
            .split('"')
            .enumerate()
            .filter_map(|(index, value)| (index % 2 == 1).then_some(value))
            .collect::<Vec<_>>();
        assert_eq!(names, BROWSER_WASI_IMPORTS);
        assert_eq!(names.len(), 25);
        assert!(names.contains(&"path_create_directory"));
    }

    #[test]
    fn linux_browser_bundle_import_profile_matches_embedded_host() {
        let declaration = LINUX_BROWSER_WASI_HOST_MJS
            .split("export const LINUX_WASI_PREVIEW1_IMPORTS = Object.freeze([")
            .nth(1)
            .unwrap()
            .split("]);")
            .next()
            .unwrap();
        let names = declaration
            .split('"')
            .enumerate()
            .filter_map(|(index, value)| (index % 2 == 1).then_some(value))
            .collect::<Vec<_>>();
        assert_eq!(names, LINUX_BROWSER_WASI_IMPORTS);
        assert_eq!(names.len(), 33);
    }

    /// Optional packaging hook for a retained real artifact. This does not run
    /// the artifact or turn its input recipe into execution qualification.
    #[test]
    #[ignore = "requires explicit retained-artifact paths; not an execution test"]
    fn linux_browser_bundle_from_qualified_fixture() {
        let keys = [
            "OLANGC_LINUX_BROWSER_TEST_WASM",
            "OLANGC_LINUX_BROWSER_TEST_SOURCE",
            "OLANGC_LINUX_BROWSER_TEST_BUILD_MANIFEST",
            "OLANGC_LINUX_BROWSER_TEST_OUT",
        ];
        let values = keys.map(std::env::var_os);
        let paths: Vec<PathBuf> = values
            .into_iter()
            .zip(keys)
            .map(|(value, key)| PathBuf::from(value.unwrap_or_else(|| panic!("missing {key}"))))
            .collect();
        let source = fs::read_to_string(&paths[1]).unwrap();
        let build_bytes = fs::read(&paths[2]).unwrap();
        let build: serde_json::Value = serde_json::from_slice(&build_bytes).unwrap();
        let grants: Vec<String> = serde_json::from_value(build["backend_grants"].clone()).unwrap();
        let shims = read_shims(None).unwrap();
        let (_, plan) = inspect_browser_compatibility(&source).unwrap();
        write_linux_browser_bundle(
            &paths[3],
            &source,
            &fs::read(&paths[0]).unwrap(),
            &plan,
            &shims,
            &grants,
            &build_bytes,
        )
        .unwrap();
        eprintln!("Linux browser retained-fixture bundle written: {}; execution not performed by this test", paths[3].display());
    }

    #[test]
    fn dot_reports_invalid_effect_declarations_without_panicking() {
        for (source, evidence) in [
            (
                "python{effects=bogus}^(1)_python{effects=bogus}",
                "invalid effect classification `bogus`",
            ),
            (
                "python{effects=pure}^(1)_python{effects=pure}",
                "cannot upgrade an unverified",
            ),
        ] {
            let error = dump_dot(source).unwrap_err();
            let diagnostic = format!("{error:#}");
            assert!(diagnostic.contains("failed to build HGraph for DOT target"));
            assert!(diagnostic.contains(evidence), "{diagnostic}");
        }
    }

    #[test]
    fn ir_reports_unsafe_purity_upgrade_without_panicking() {
        let error = dump_ir("python{effects=pure}^(1)_python{effects=pure}").unwrap_err();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("failed to build HGraph for IR target"));
        assert!(diagnostic.contains("cannot upgrade an unverified"));
    }

    #[test]
    fn grounding_cli_binds_an_exact_nonzero_world_epoch() {
        let cli = Cli::try_parse_from([
            "olangc",
            "demo.O",
            "--target",
            "ir",
            "--grounding",
            "--world-id",
            "desk",
            "--world-epoch",
            "4",
        ])
        .unwrap();
        assert_eq!(
            parse_grounding_world(&cli).unwrap().unwrap().to_string(),
            "desk@4"
        );

        let zero = Cli::try_parse_from([
            "olangc",
            "demo.O",
            "--target",
            "ir",
            "--grounding",
            "--world-id",
            "desk",
            "--world-epoch",
            "0",
        ])
        .unwrap();
        assert!(parse_grounding_world(&zero).is_err());
    }

    #[test]
    fn project_trace_cli_accepts_an_explicit_output_path() {
        let cli = Cli::try_parse_from([
            "olangc",
            "project",
            "--target",
            "script",
            "--project-trace-out",
            "attempt.json",
        ])
        .unwrap();
        assert_eq!(
            cli.project_trace_out.as_deref(),
            Some(Path::new("attempt.json"))
        );
    }

    #[test]
    fn explain_schedule_cli_is_an_ir_only_inspection_surface() {
        let ir = Cli::try_parse_from([
            "olangc",
            "example.O",
            "--target",
            "ir",
            "--explain-schedule",
        ])
        .unwrap();
        assert!(ir.explain_schedule);
        assert_eq!(ir.workers, None);
        validate_admission_inspection(&ir).unwrap();

        let overridden = Cli::try_parse_from([
            "olangc",
            "example.O",
            "--target",
            "ir",
            "--explain-schedule",
            "--workers",
            "3",
        ])
        .unwrap();
        assert_eq!(overridden.workers, Some(3));
        validate_admission_inspection(&overridden).unwrap();

        let zero = Cli::try_parse_from([
            "olangc",
            "example.O",
            "--target",
            "ir",
            "--explain-schedule",
            "--workers",
            "0",
        ])
        .unwrap();
        assert!(validate_admission_inspection(&zero).is_err());

        let without_explanation =
            Cli::try_parse_from(["olangc", "example.O", "--target", "ir", "--workers", "3"])
                .unwrap();
        assert!(validate_admission_inspection(&without_explanation).is_err());

        let script = Cli::try_parse_from([
            "olangc",
            "example.O",
            "--target",
            "script",
            "--explain-schedule",
        ])
        .unwrap();
        assert!(validate_admission_inspection(&script).is_err());
    }

    #[test]
    fn execution_intent_json_cli_is_a_standalone_ir_view() {
        let intent = Cli::try_parse_from([
            "olangc",
            "example.O",
            "--target",
            "ir",
            "--execution-intent-json",
        ])
        .unwrap();
        validate_admission_inspection(&intent).unwrap();

        for args in [
            vec![
                "olangc",
                "example.O",
                "--target",
                "script",
                "--execution-intent-json",
            ],
            vec![
                "olangc",
                "example.O",
                "--target",
                "ir",
                "--execution-intent-json",
                "--explain-schedule",
            ],
            vec![
                "olangc",
                "example.O",
                "--target",
                "ir",
                "--execution-intent-json",
                "--grounding",
            ],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(validate_admission_inspection(&cli).is_err());
        }
    }

    #[test]
    fn why_cli_requires_a_canonical_plan_id_and_ir_only_flags() {
        for (text, expected) in [("P0", 0), ("P7", 7), ("P184", 184)] {
            assert_eq!(
                parse_plan_node_selector(text).unwrap(),
                PlanNodeId(expected)
            );
        }
        for malformed in ["", "P", "p1", "N1", "1", "P01", "P-1", "P 1"] {
            assert!(
                parse_plan_node_selector(malformed).is_err(),
                "accepted malformed selector {malformed:?}"
            );
        }

        let why =
            Cli::try_parse_from(["olangc", "example.O", "--target", "ir", "--why", "P7"]).unwrap();
        assert_eq!(why.why, Some(PlanNodeId(7)));
        validate_admission_inspection(&why).unwrap();

        for args in [
            vec!["olangc", "example.O", "--target", "script", "--why", "P1"],
            vec![
                "olangc",
                "example.O",
                "--target",
                "ir",
                "--why",
                "P1",
                "--explain-schedule",
            ],
            vec![
                "olangc",
                "example.O",
                "--target",
                "ir",
                "--why",
                "P1",
                "--grounding",
            ],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(validate_admission_inspection(&cli).is_err());
        }

        assert!(
            Cli::try_parse_from(["olangc", "example.O", "--target", "ir", "--why", "p1"]).is_err()
        );
    }

    #[test]
    fn why_source_origins_keep_original_shebang_coordinates() {
        let source = "#!/usr/bin/env O\npython^(\n40 + 2\n)_python\n";
        let (program, plan, _graph, origins) = inspect_ir_with_origins(source).unwrap();

        assert_eq!(origins.len(), plan.nodes.len());
        assert_eq!(origins.len(), program.flatten_for_plan().len());
        assert_eq!(
            &source[origins[0].byte_range()],
            "python^(\n40 + 2\n)_python"
        );
        assert_eq!(origins[0].start_line, 2);
        assert_eq!(origins[0].start_column, 1);
    }

    #[test]
    fn generated_runtime_includes_hgraph_modules() {
        let build_dir = create_build_dir().unwrap();
        let src_dir = build_dir.join("src");

        write_runtime_sources(&src_dir).unwrap();
        fs::write(src_dir.join("lib.rs"), generate_lib_rs(false)).unwrap();

        let lib_rs = fs::read_to_string(src_dir.join("lib.rs")).unwrap();
        assert!(lib_rs.contains("pub mod cli_diagnostics;"));
        assert_eq!(
            fs::read_to_string(src_dir.join("cli_diagnostics.rs")).unwrap(),
            CLI_DIAGNOSTICS_RS,
        );
        // A new parser submodule must be embedded in standalone builds.
        for module in RUNTIME_PARSER_RS
            .lines()
            .filter_map(|line| line.strip_prefix("mod ")?.strip_suffix(';'))
        {
            let path = src_dir.join("parser").join(format!("{module}.rs"));
            assert!(
                path.is_file(),
                "missing generated parser module {}",
                path.display()
            );
        }
        assert_eq!(
            fs::read_to_string(src_dir.join("parser/returns.rs")).unwrap(),
            RUNTIME_PARSER_RETURNS_RS,
            "generated parser must preserve authored return syntax"
        );
        // A new public HGraph submodule must also be embedded in standalone builds.
        for module in RUNTIME_HGRAPH_MOD_RS
            .lines()
            .filter_map(|line| line.strip_prefix("pub mod ")?.strip_suffix(';'))
        {
            let path = src_dir.join("hgraph").join(format!("{module}.rs"));
            assert!(
                path.is_file(),
                "missing generated module {}",
                path.display()
            );
        }
        // WASI compiles the same complete backend/process source as native
        // output. Platform support belongs in those sources' cfg boundaries.
        for (name, embedded) in [
            ("backend", RUNTIME_BACKEND_RS),
            ("process", RUNTIME_PROCESS_RS),
        ] {
            assert!(lib_rs.contains(&format!("pub mod {name};")));
            assert_eq!(
                fs::read_to_string(src_dir.join(format!("{name}.rs"))).unwrap(),
                embedded,
                "generated {name} source must match the engine-owned source",
            );
        }
        assert!(lib_rs.contains("pub mod ocore;"));
        assert!(lib_rs.contains("pub mod native_leaf;"));
        assert_eq!(
            fs::read_to_string(src_dir.join("native_leaf.rs")).unwrap(),
            RUNTIME_NATIVE_LEAF_RS,
        );
        for (name, embedded) in [
            ("native_leaf_identity", RUNTIME_NATIVE_LEAF_IDENTITY_RS),
            ("lifecycle_trace", RUNTIME_LIFECYCLE_TRACE_RS),
        ] {
            assert!(lib_rs.contains(&format!("mod {name};")));
            assert_eq!(
                fs::read_to_string(src_dir.join(format!("{name}.rs"))).unwrap(),
                embedded,
            );
        }
        for &(relative_path, embedded) in RUNTIME_OCORE_NATIVE_SOURCES {
            assert_eq!(
                fs::read_to_string(src_dir.join("ocore").join(relative_path)).unwrap(),
                embedded,
                "generated native core source {relative_path} must match the engine-owned source"
            );
        }
        assert!(lib_rs.contains("pub mod computation_core;"));
        assert!(lib_rs.contains("pub mod computation;"));
        assert_eq!(
            fs::read_to_string(src_dir.join("computation_core.rs")).unwrap(),
            RUNTIME_COMPUTATION_CORE_RS
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("computation/realization_plan.rs")).unwrap(),
            RUNTIME_REALIZATION_PLAN_RS
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("computation/graph_realization_plan.rs")).unwrap(),
            RUNTIME_GRAPH_REALIZATION_PLAN_RS
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("computation/oir_physical_execution.rs")).unwrap(),
            RUNTIME_OIR_PHYSICAL_EXECUTION_RS
        );
        assert!(lib_rs.contains("pub mod effects;"));
        assert!(lib_rs.contains("pub mod execution_contract;"));
        assert!(lib_rs.contains("mod foreign_splice;"));
        assert!(lib_rs.contains("pub(crate) mod eval_core;"));
        assert_eq!(
            lib_rs.matches("mod eval_core;").count(),
            1,
            "generated runtimes must compile the evaluator core exactly once"
        );
        assert!(lib_rs.contains("pub mod cancellation;"));
        assert_eq!(
            fs::read_to_string(src_dir.join("cancellation.rs")).unwrap(),
            RUNTIME_CANCELLATION_RS,
            "generated runtimes must preserve the shared cancellation implementation"
        );
        assert!(lib_rs.contains("pub mod progress;"));
        assert_eq!(
            fs::read_to_string(src_dir.join("progress.rs")).unwrap(),
            RUNTIME_PROGRESS_RS,
            "generated runtimes must share the one stderr status writer"
        );
        assert!(lib_rs.contains("pub(crate) mod step_knobs;"));
        assert_eq!(
            fs::read_to_string(src_dir.join("native_leaf").join("child_watch.rs")).unwrap(),
            RUNTIME_NATIVE_LEAF_CHILD_WATCH_RS,
            "generated runtimes must watch native leaf children the same way"
        );
        assert!(lib_rs.contains("pub mod environment;"));
        assert!(lib_rs.contains("pub(crate) mod backend_catalog;"));
        assert!(lib_rs.contains("pub mod backend_morphism;"));
        assert!(lib_rs.contains("pub mod backend_state;"));
        assert_eq!(
            lib_rs.matches("mod backend_state;").count(),
            1,
            "generated runtimes must compile the backend-state protocol exactly once"
        );
        assert!(lib_rs.contains("#[path = \"placement/protocol/mod.rs\"]"));
        assert!(lib_rs.contains("pub(crate) mod placement_protocol;"));
        assert!(lib_rs.contains("pub mod placement;"));
        assert!(lib_rs.contains("pub mod registry;"));
        assert!(lib_rs.contains("pub mod evidence;"));
        assert!(lib_rs.contains("pub mod hgraph;"));
        assert!(lib_rs.contains("pub mod executor;"));
        assert!(lib_rs.contains("pub mod execution_fabric;"));
        assert!(lib_rs.contains("pub mod execution_fabric_authority;"));
        assert!(lib_rs.contains("pub mod runtime_exec;"));
        assert!(lib_rs.contains("pub mod resource_identity;"));
        assert!(lib_rs.contains("pub mod world;"));
        assert!(lib_rs.contains("mod canonical_cbor;"));
        assert!(lib_rs.contains("mod dispatch_model;"));
        assert!(lib_rs.contains("pub mod syntax_dialect;"));
        assert!(!lib_rs.contains("mod information;"));
        assert!(!lib_rs.contains("mod information_bridge;"));
        assert!(!src_dir.join("information").exists());
        assert!(!src_dir.join("information_bridge").exists());

        for path in [
            "backend_catalog.rs",
            "backend_catalog.inc.rs",
            "backend_morphism.rs",
            "backend_state.rs",
            "cancellation.rs",
            "canonical_cbor.rs",
            "dispatch_model.rs",
            "syntax_dialect.rs",
            "environment.rs",
            "effects.rs",
            "execution_contract.rs",
            "foreign_splice.rs",
            "execution_fabric/mod.rs",
            "execution_fabric/codec.rs",
            "execution_fabric/protocol.rs",
            "execution_fabric_authority/mod.rs",
            "execution_fabric_authority/codec.rs",
            "execution_fabric_authority/crypto.rs",
            "execution_fabric_authority/protocol.rs",
            "execution_fabric_authority/tests.rs",
            "hosted_remote/fabric/mod.rs",
            "hosted_remote/fabric/client.rs",
            "hosted_remote/fabric/automatic.rs",
            "hosted_remote/fabric/capacity.rs",
            "hosted_remote/fabric/operation_control.rs",
            "hosted_remote/fabric/coordinator.rs",
            "hosted_remote/fabric/keys.rs",
            "hosted_remote/fabric/ledger.rs",
            "hosted_remote/fabric/profile.rs",
            "hosted_remote/fabric/provider.rs",
            "hosted_remote/fabric/realizer.rs",
            "hosted_remote/fabric/wire.rs",
            "eval_core.rs",
            "runtime_exec.rs",
            "placement/mod.rs",
            "placement/projection.rs",
            "placement/protocol/mod.rs",
            "placement/protocol/candidate.rs",
            "placement/protocol/catalog.rs",
            "placement/protocol/digest.rs",
            "placement/protocol/error.rs",
            "placement/protocol/records.rs",
            "placement/protocol/requirement.rs",
            "placement/protocol/state.rs",
            "placement/protocol/target.rs",
            "placement/protocol/warrant.rs",
            "registry/mod.rs",
            "registry/bundle/mod.rs",
            "registry/placement_compat.rs",
            "evidence/mod.rs",
            "evidence/fact.rs",
            "evidence/analyze.rs",
            "evidence/admit.rs",
            "evidence/intent.rs",
            "evidence/profile.rs",
            "world/mod.rs",
            "world/codec.rs",
            "world/identity.rs",
            "world/identity_wire.rs",
            "world/grounding.rs",
            "world/protocol.rs",
            "world/receipt.rs",
            "world/receipt_codec.rs",
            "world/value.rs",
            "world/value_codec.rs",
            "hgraph/mod.rs",
            "hgraph/graph.rs",
            "hgraph/kinds.rs",
            "hgraph/from_oir.rs",
            "hgraph/reuse.rs",
            "hgraph/schedule.rs",
            "hgraph/semantics/boundary.rs",
            "hgraph/solve.rs",
            "executor/mod.rs",
            "executor/actor.rs",
            "executor/cancellation.rs",
            "executor/coordinator.rs",
            "executor/driver.rs",
            "executor/effects.rs",
            "executor/parallel.rs",
            "executor/coordinator/priority.rs",
            "executor/pool.rs",
            "executor/task.rs",
            "executor/trace.rs",
        ] {
            let content = fs::read_to_string(src_dir.join(path)).unwrap();
            assert!(
                !content.trim().is_empty(),
                "generated runtime file {path} must not be empty"
            );
        }
        assert_eq!(
            fs::read_to_string(src_dir.join("backend_catalog.rs")).unwrap(),
            RUNTIME_BACKEND_CATALOG_MODULE_RS,
            "generated runtimes must receive the canonical backend catalog implementation verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("backend_catalog.inc.rs")).unwrap(),
            RUNTIME_BACKEND_CATALOG_DATA_RS,
            "generated runtimes must receive the canonical backend catalog data verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("backend_morphism.rs")).unwrap(),
            RUNTIME_BACKEND_MORPHISM_RS,
            "generated runtimes must receive the bounded backend morphism kernel verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("backend_state.rs")).unwrap(),
            RUNTIME_BACKEND_STATE_RS,
            "generated runtimes must receive the state wire protocol verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("registry/bundle/mod.rs")).unwrap(),
            RUNTIME_REGISTRY_BUNDLE_RS,
            "generated runtimes must receive the canonical backend bundle verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("registry/placement_compat.rs")).unwrap(),
            RUNTIME_REGISTRY_PLACEMENT_COMPAT_RS,
            "generated runtimes must receive catalog/placement integration verbatim"
        );
        let placement_facade = fs::read_to_string(src_dir.join("placement/mod.rs")).unwrap();
        assert!(!placement_facade.contains("pub mod protocol;"));
        assert!(placement_facade.contains("pub mod protocol {"));
        assert!(placement_facade.contains("pub use crate::placement_protocol::*;"));
        for &(relative_path, embedded) in RUNTIME_PLACEMENT_SOURCES {
            assert_eq!(
                fs::read_to_string(src_dir.join("placement").join(relative_path)).unwrap(),
                embedded,
                "generated placement source {relative_path} must match its embedded source"
            );
        }
        assert_eq!(
            fs::read_to_string(src_dir.join("effects.rs")).unwrap(),
            RUNTIME_EFFECTS_RS,
            "generated runtimes must receive the shared semantic effect model verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("runtime_exec/digest_cache.rs")).unwrap(),
            RUNTIME_EXECUTABLE_DIGEST_CACHE_RS,
            "generated runtimes must receive the executable digest cache verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("execution_contract.rs")).unwrap(),
            RUNTIME_EXECUTION_CONTRACT_RS,
            "generated runtimes must receive the canonical execution contract verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("foreign_splice.rs")).unwrap(),
            RUNTIME_FOREIGN_SPLICE_RS,
            "generated runtimes must receive the literal-hole lexical guard verbatim"
        );
        for &(relative_path, source) in RUNTIME_EXECUTION_FABRIC_SOURCES {
            assert_eq!(
                fs::read_to_string(src_dir.join("execution_fabric").join(relative_path)).unwrap(),
                source,
                "generated runtimes must receive execution-fabric source {relative_path} verbatim"
            );
        }
        for &(relative_path, source) in RUNTIME_EXECUTION_FABRIC_AUTHORITY_SOURCES {
            assert_eq!(
                fs::read_to_string(
                    src_dir
                        .join("execution_fabric_authority")
                        .join(relative_path)
                )
                .unwrap(),
                source,
                "generated runtimes must receive execution-fabric authority source {relative_path} verbatim"
            );
        }
        for &(relative_path, source) in RUNTIME_HOSTED_REMOTE_FABRIC_SOURCES {
            assert_eq!(
                fs::read_to_string(src_dir.join("hosted_remote/fabric").join(relative_path))
                    .unwrap(),
                source,
                "generated runtimes must receive hosted Fabric source {relative_path} verbatim"
            );
        }
        assert_eq!(
            fs::read_to_string(src_dir.join("eval_core.rs")).unwrap(),
            RUNTIME_EVAL_CORE_RS,
            "generated runtimes must receive the evaluator-independent graph contract verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("dispatch_model.rs")).unwrap(),
            RUNTIME_DISPATCH_MODEL_RS,
            "generated runtimes must receive the shared dispatch classification verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("evidence/admit.rs")).unwrap(),
            RUNTIME_EVIDENCE_ADMIT_RS,
            "generated runtimes must receive the admission compiler verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("executor/coordinator/priority.rs")).unwrap(),
            RUNTIME_EXECUTOR_PRIORITY_RS,
            "generated runtimes must receive the worker priority policy verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("executor/pool.rs")).unwrap(),
            RUNTIME_EXECUTOR_POOL_RS,
            "generated runtimes must receive the persistent worker pool verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("executor/driver.rs")).unwrap(),
            RUNTIME_EXECUTOR_DRIVER_RS,
            "generated runtimes must receive the attempt-driver boundary verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("executor/task.rs")).unwrap(),
            RUNTIME_EXECUTOR_TASK_RS,
            "generated runtimes must receive the prepared-task contract verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("world/identity.rs")).unwrap(),
            RUNTIME_WORLD_IDENTITY_RS,
            "generated runtimes must receive governed identity types verbatim"
        );
        assert_eq!(
            fs::read_to_string(src_dir.join("world/receipt_codec.rs")).unwrap(),
            RUNTIME_WORLD_RECEIPT_CODEC_RS,
            "generated runtimes must receive the signed receipt codec verbatim"
        );
        fs::remove_dir_all(build_dir).unwrap();
    }

    #[test]
    fn generated_runtime_dependencies_match_current_canonical_manifests_and_lock() {
        let api: toml::Value = toml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/ostadix-api/Cargo.toml"
        )))
        .unwrap();
        let root: toml::Value = toml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/Cargo.toml"
        )))
        .unwrap();
        for include_project in [false, true] {
            let generated: toml::Value =
                toml::from_str(&generate_cargo_toml("dependency-contract", include_project))
                    .unwrap();
            let mut names = GENERATED_RUNTIME_DEPENDENCY_NAMES.to_vec();
            if include_project {
                names.push("ignore");
            }
            for name in names {
                let api_declares = api
                    .get("dependencies")
                    .and_then(toml::Value::as_table)
                    .is_some_and(|table| table.contains_key(name))
                    || api
                        .get("target")
                        .and_then(toml::Value::as_table)
                        .is_some_and(|targets| {
                            targets.values().any(|target| {
                                target
                                    .get("dependencies")
                                    .and_then(toml::Value::as_table)
                                    .is_some_and(|table| table.contains_key(name))
                            })
                        });
                let current =
                    generated_dependency_requirement(if api_declares { &api } else { &root }, name)
                        .unwrap_or_else(|error| panic!("canonical dependency {name}: {error:#}"));
                let selected = generated_dependency_requirement(&generated, name).unwrap();
                assert_eq!(selected, current,
                    "generated {name} must follow the authoritative current dependency contract, including major-version changes");
            }
            // Presence of an old transitive version cannot excuse a stale
            // generated direct requirement. The unchanged resolver must also
            // project this exact workspace lock without missing/ambiguous
            // direct coordinates or package substitution.
            generate_cargo_lock(include_project).unwrap();
        }
    }

    #[test]
    fn generated_runtime_versioned_feature_policy_preserves_required_and_other_versions() {
        let mut lock = toml::from_str::<toml::Value>(
            r#"
[[package]]
name = "digest"
version = "0.11.3"
dependencies = ["block-buffer 0.12.1", "const-oid", "crypto-common 0.2.2", "ctutils"]
[[package]]
name = "digest"
version = "0.11.4"
dependencies = ["const-oid", "ctutils", "required-future-feature"]
[[package]]
name = "digest"
version = "0.10.7"
dependencies = ["const-oid", "ctutils"]
[[package]]
name = "other-provider"
version = "0.11.3"
dependencies = ["const-oid", "ctutils"]
"#,
        )
        .unwrap();
        let before = lock.clone();
        strip_unused_workspace_feature_edges(&mut lock).unwrap();
        let packages = lock["package"].as_array().unwrap();
        assert_eq!(
            packages[0]["dependencies"].as_array().unwrap(),
            &[
                toml::Value::String("block-buffer 0.12.1".into()),
                toml::Value::String("const-oid".into()),
                toml::Value::String("crypto-common 0.2.2".into())
            ]
        );
        assert_eq!(&packages[1..], &before["package"].as_array().unwrap()[1..],
            "required edges, other owners and future/old digest versions need their own feature proof");
    }

    #[test]
    fn generated_runtime_manifests_inherit_root_license_policy() {
        for include_project in [false, true] {
            let generated = generate_cargo_toml("generated-runtime", include_project);
            let manifest = toml::from_str::<toml::Value>(&generated)
                .expect("generated Cargo.toml must remain structurally valid");
            let package = manifest
                .get("package")
                .and_then(toml::Value::as_table)
                .expect("generated Cargo.toml must contain a package table");

            assert_eq!(
                package.get("publish").and_then(toml::Value::as_bool),
                Some(false),
                "generated runtimes are build artifacts, not publishable crates"
            );
            assert_eq!(
                package.get("rust-version").and_then(toml::Value::as_str),
                Some(env!("CARGO_PKG_RUST_VERSION")),
                "generated runtimes must retain the package MSRV"
            );
            assert!(
                package.get("license").is_none(),
                "a mixed generated package must not relicense embedded input source"
            );
            let policy = package
                .get("metadata")
                .and_then(toml::Value::as_table)
                .and_then(|metadata| metadata.get("ostadix"))
                .and_then(toml::Value::as_table)
                .expect("generated Cargo.toml must declare component license policy");
            assert_eq!(
                policy
                    .get("embedded-runtime-license")
                    .and_then(toml::Value::as_str),
                Some(env!("CARGO_PKG_LICENSE")),
                "generated runtimes must identify the embedded runtime license"
            );
            assert_eq!(
                policy
                    .get("embedded-input-license-policy")
                    .and_then(toml::Value::as_str),
                Some("retained-by-source"),
                "generated runtimes must preserve the input source's license policy"
            );
        }
    }

    #[test]
    fn generated_cargo_command_pins_a_project_local_target_directory() {
        let build_dir = tempfile::tempdir().unwrap();
        let command = generated_cargo_command(build_dir.path()).unwrap();
        let target_dir = command
            .get_envs()
            .find(|(key, _)| *key == "CARGO_TARGET_DIR")
            .and_then(|(_, value)| value)
            .expect("generated Cargo command must override the ambient target directory");
        let expected = build_dir.path().join("target");

        assert_eq!(command.get_current_dir(), Some(build_dir.path()));
        assert_eq!(Path::new(target_dir), expected);
        assert!(
            command
                .get_envs()
                .any(|(key, value)| key == "RUSTC" && value.is_some()),
            "generated Cargo commands must bind the selected rustc"
        );
        assert_eq!(
            command
                .get_envs()
                .find(|(key, _)| *key == "CARGO_INCREMENTAL")
                .and_then(|(_, value)| value),
            Some(std::ffi::OsStr::new("0")),
            "disposable generated builds must not retain incremental state"
        );
    }

    #[test]
    fn generated_tool_versions_must_match_the_embedded_pin() {
        validate_generated_tool_versions(
            "1.97.1",
            "cargo 1.97.1 (fixture 2026-01-01)",
            "rustc 1.97.1 (fixture)\nrelease: 1.97.1\nhost: fixture\n",
        )
        .unwrap();

        let error = validate_generated_tool_versions(
            "1.97.1",
            "cargo 1.96.0 (fixture)",
            "rustc 1.97.1 (fixture)\nrelease: 1.97.1\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("requires pinned Rust 1.97.1"));
    }

    #[test]
    fn generated_main_selects_serial_only_for_wasm_without_mutating_environment() {
        let main = generate_main_rs("demo", "program.O", &[], &[]);

        assert!(
            main.contains("let program = ostadix_generated_demo::ir::OIrProgram::lower(&nodes);")
        );
        assert!(main.contains(
            "#[cfg(target_family = \"wasm\")]\n    let result = evaluator\n        .eval_ir_program_serial_with_scope(&program, &mut scope)"
        ));
        assert!(main.contains(
            "#[cfg(not(target_family = \"wasm\"))]\n    let result = evaluator\n        .eval_document_with_scope_controlled(nodes, &mut scope, cancellation, None)"
        ));
        assert!(main.contains("#[cfg(not(target_family = \"wasm\"))]\nmod run_signals {"));
        assert!(main.contains("use ::ostadix_generated_demo::cancellation::CancellationToken;"));
        assert!(!main.contains("use o_lang::cancellation::CancellationToken;"));
        assert!(main.contains("#[cfg(not(target_family = \"wasm\"))]\n    let signals = run_signals::RunSignals::new()?;"));
        let cargo: toml::Value = toml::from_str(&generate_cargo_toml("demo", false)).unwrap();
        let canonical: toml::Value = toml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/Cargo.toml"
        )))
        .unwrap();
        assert!(cargo["dependencies"].get("signal-hook").is_none());
        assert_eq!(
            cargo["target"]["cfg(unix)"]["dependencies"]["signal-hook"],
            canonical["target"]["cfg(unix)"]["dependencies"]["signal-hook"]
        );
        assert!(!main.contains("set_var(\"O_EXECUTOR\""));
    }

    #[test]
    fn materialize_only_is_binary_or_wasm_only() {
        for target in ["binary", "wasm"] {
            let cli = Cli::try_parse_from([
                "olangc",
                "example.O",
                "--target",
                target,
                "--materialize-only",
                "generated",
            ])
            .unwrap();
            validate_admission_inspection(&cli).unwrap();
        }

        for target in ["script", "ir", "dot"] {
            let cli = Cli::try_parse_from([
                "olangc",
                "example.O",
                "--target",
                target,
                "--materialize-only",
                "generated",
            ])
            .unwrap();
            assert!(validate_admission_inspection(&cli).is_err());
        }

        let keep = Cli::try_parse_from([
            "olangc",
            "example.O",
            "--materialize-only",
            "generated",
            "--keep-build-dir",
        ])
        .unwrap();
        assert!(validate_admission_inspection(&keep).is_err());

        let project =
            Cli::try_parse_from(["olangc", "project", "--materialize-only", "generated"]).unwrap();
        let error = compile_or_run_project(&project, true, "").unwrap_err();
        assert!(format!("{error:#}").contains("ordinary .O inputs only"));
    }

    #[test]
    fn materialize_only_writes_a_deterministic_unbuilt_project() {
        let root = tempfile::tempdir().unwrap();
        let output = root.path().join("artifact.wasm");
        fs::write(&output, b"existing-output-must-not-change").unwrap();
        let first = root.path().join("first");
        let second = root.path().join("second");
        let source = "python^(40 + 2)_python\n";

        for materialized in [&first, &second] {
            create_materialization_dir(materialized).unwrap();
            let bin_name = write_binary_cargo_project(
                Path::new("example.O"),
                source,
                &[],
                materialized,
                &output,
                &[],
            )
            .unwrap();

            assert_eq!(bin_name, "artifact");
            assert_eq!(
                fs::read_to_string(materialized.join("src/program.O")).unwrap(),
                source
            );
            for relative in [
                "Cargo.toml",
                "Cargo.lock",
                "rust-toolchain.toml",
                "src/lib.rs",
                "src/main.rs",
            ] {
                assert!(materialized.join(relative).is_file(), "missing {relative}");
            }
            assert!(!materialized.join("target").exists());
            assert_eq!(
                fs::read(&output).unwrap(),
                b"existing-output-must-not-change"
            );
        }

        for relative in [
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "src/program.O",
            "src/lib.rs",
            "src/main.rs",
        ] {
            assert_eq!(
                fs::read(first.join(relative)).unwrap(),
                fs::read(second.join(relative)).unwrap(),
                "materialized file differs: {relative}"
            );
        }
    }

    #[test]
    fn materialize_only_refuses_to_reuse_an_existing_directory() {
        let root = tempfile::tempdir().unwrap();
        let materialized = root.path().join("generated");
        create_materialization_dir(&materialized).unwrap();
        let existing_file = root.path().join("existing-file");
        fs::write(&existing_file, b"sentinel").unwrap();

        for existing in [&materialized, &existing_file] {
            let error = create_materialization_dir(existing).unwrap_err();
            assert!(format!("{error:#}").contains("directory already exists"));
        }
    }

    #[test]
    fn generated_runtime_build_contract_projects_lock_and_toolchain() {
        for include_project in [false, true] {
            for bin_name in ["generated-runtime", "serde"] {
                let build_dir = tempfile::tempdir().unwrap();
                write_generated_cargo_contract(build_dir.path(), bin_name, include_project)
                    .unwrap();

                assert_eq!(
                    fs::read(build_dir.path().join("rust-toolchain.toml")).unwrap(),
                    WORKSPACE_RUST_TOOLCHAIN_TOML,
                    "generated builds must inherit the authoritative compiler pin"
                );

                let manifest = fs::read_to_string(build_dir.path().join("Cargo.toml")).unwrap();
                let manifest = toml::from_str::<toml::Value>(&manifest).unwrap();
                let package = manifest
                    .get("package")
                    .and_then(toml::Value::as_table)
                    .unwrap();
                let expected_lib_name = generated_lib_name(bin_name);
                assert_eq!(
                    package.get("name").and_then(toml::Value::as_str),
                    Some(GENERATED_PACKAGE_NAME)
                );
                assert_eq!(
                    manifest
                        .get("lib")
                        .and_then(toml::Value::as_table)
                        .and_then(|lib| lib.get("name"))
                        .and_then(toml::Value::as_str),
                    Some(expected_lib_name.as_str())
                );

                let lock_text = fs::read_to_string(build_dir.path().join("Cargo.lock")).unwrap();
                assert_eq!(
                    lock_text,
                    generate_cargo_lock(include_project).unwrap(),
                    "generated lock projection must be deterministic and output-name independent"
                );
                let lock = toml::from_str::<toml::Value>(&lock_text).unwrap();
                let packages = lock.get("package").and_then(toml::Value::as_array).unwrap();
                let generated = packages
                    .iter()
                    .filter_map(toml::Value::as_table)
                    .filter(|package| {
                        package.get("name").and_then(toml::Value::as_str)
                            == Some(GENERATED_PACKAGE_NAME)
                            && package.get("source").is_none()
                    })
                    .collect::<Vec<_>>();
                assert_eq!(generated.len(), 1);
                assert_eq!(
                    generated[0].get("version").and_then(toml::Value::as_str),
                    Some(GENERATED_PACKAGE_VERSION)
                );

                let actual_dependencies = generated[0]
                    .get("dependencies")
                    .and_then(toml::Value::as_array)
                    .unwrap()
                    .iter()
                    .map(|dependency| dependency.as_str().unwrap().split(' ').next().unwrap())
                    .collect::<HashSet<_>>();
                let mut expected_dependencies = GENERATED_RUNTIME_DEPENDENCY_NAMES
                    .iter()
                    .copied()
                    .collect::<HashSet<_>>();
                if include_project {
                    expected_dependencies.insert("ignore");
                }
                assert_eq!(actual_dependencies, expected_dependencies);
                assert_eq!(
                    packages
                        .iter()
                        .filter_map(toml::Value::as_table)
                        .filter(|package| {
                            package.get("name").and_then(toml::Value::as_str) == Some("ostadix-api")
                        })
                        .count(),
                    0,
                    "the engine package must be projected out of generated-runtime locks"
                );
                for &(package_name, excluded_dependency) in GENERATED_RUNTIME_UNUSED_FEATURE_EDGES {
                    let package = packages
                        .iter()
                        .filter_map(toml::Value::as_table)
                        .find(|package| {
                            package.get("name").and_then(toml::Value::as_str) == Some(package_name)
                        })
                        .unwrap_or_else(|| panic!("missing projected package {package_name}"));
                    let dependencies = package
                        .get("dependencies")
                        .and_then(toml::Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(toml::Value::as_str)
                        .map(|coordinate| coordinate.split(' ').next().unwrap())
                        .collect::<HashSet<_>>();
                    assert!(
                        !dependencies.contains(excluded_dependency),
                        "generated lock retained workspace-only feature edge {package_name} -> {excluded_dependency}"
                    );
                }
                assert!(!packages
                    .iter()
                    .filter_map(toml::Value::as_table)
                    .any(|package| package.get("name").and_then(toml::Value::as_str)
                        == Some("spake2")));
            }
        }
    }

    #[test]
    fn generated_runtime_lock_selects_versions_for_its_manifest_without_hkdf_alias() {
        let workspace_lock =
            toml::from_str::<toml::Value>(std::str::from_utf8(WORKSPACE_CARGO_LOCK).unwrap())
                .unwrap();
        assert_eq!(
            workspace_lock["package"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|package| package["name"].as_str() == Some("sha2"))
                .count(),
            2,
            "the workspace fixture must include current SHA2 and SPAKE2's older transitive SHA2"
        );
        for include_project in [false, true] {
            let manifest =
                toml::from_str::<toml::Value>(&generate_cargo_toml("demo", include_project))
                    .unwrap();
            let projected =
                toml::from_str::<toml::Value>(&generate_cargo_lock(include_project).unwrap())
                    .unwrap();
            let packages = projected["package"].as_array().unwrap();
            for name in ["base64", "toml", "which", "num-bigint", "sha2"] {
                let (package_name, requirement) =
                    generated_dependency_requirement(&manifest, name).unwrap();
                let selected = packages
                    .iter()
                    .filter(|package| {
                        package["name"].as_str() == Some(package_name.as_str())
                            && requirement.matches(
                                &semver::Version::parse(package["version"].as_str().unwrap())
                                    .unwrap(),
                            )
                    })
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1, "ambiguous generated {name} dependency");
                let version =
                    semver::Version::parse(selected[0]["version"].as_str().unwrap()).unwrap();
                assert!(
                    requirement.matches(&version),
                    "incompatible generated {name}"
                );
            }
            assert!(packages.iter().all(|package| !matches!(
                package["name"].as_str().unwrap(),
                "hkdf" | "hmac" | "spake2"
            )));
            // A transitive dependency may legitimately need a second SHA2 or
            // RNG generation (e.g. Ed25519's provider). It must be an exact
            // current locked package, never a fabricated or upgraded record.
            for package in packages
                .iter()
                .filter(|package| package["name"].as_str() != Some(GENERATED_PACKAGE_NAME))
            {
                let matches = workspace_lock["package"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|original| {
                        original["name"] == package["name"]
                            && original["version"] == package["version"]
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    matches.len(),
                    1,
                    "projected package identity must be unique"
                );
                let mut expected = matches[0].clone();
                let expected_table = expected.as_table_mut().unwrap();
                let name = expected_table["name"].as_str().unwrap().to_owned();
                let version = expected_table["version"].as_str().unwrap().to_owned();
                if let Some(dependencies) = expected_table
                    .get_mut("dependencies")
                    .and_then(toml::Value::as_array_mut)
                {
                    dependencies.retain(|dependency| {
                        let edge = dependency.as_str().unwrap().split(' ').next();
                        !GENERATED_RUNTIME_UNUSED_FEATURE_EDGES
                            .iter()
                            .any(|(owner, unused)| *owner == name && edge == Some(*unused))
                            && !GENERATED_RUNTIME_UNUSED_VERSIONED_FEATURE_EDGES.iter().any(
                                |(owner, pin, unused)| {
                                    *owner == name && *pin == version && edge == Some(*unused)
                                },
                            )
                    });
                }
                assert_eq!(
                    *package, expected,
                    "projected package bytes/edges must preserve the current workspace record"
                );
            }
        }
    }

    #[test]
    fn generated_runtime_lock_rejects_missing_or_ambiguous_compatible_versions() {
        let original =
            toml::from_str::<toml::Value>(std::str::from_utf8(WORKSPACE_CARGO_LOCK).unwrap())
                .unwrap();
        let generated =
            toml::from_str::<toml::Value>(&generate_cargo_toml("dependency-negative", false))
                .unwrap();
        let (_, requirement) = generated_dependency_requirement(&generated, "sha2").unwrap();
        let incompatible_version = original["package"]
            .as_array()
            .unwrap()
            .iter()
            .find(|package| {
                package["name"].as_str() == Some("sha2")
                    && !requirement.matches(
                        &semver::Version::parse(package["version"].as_str().unwrap()).unwrap(),
                    )
            })
            .expect("workspace must retain an incompatible transitive SHA2 for this negative")
            ["version"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut missing = original.clone();
        for package in missing["package"].as_array_mut().unwrap() {
            if matches!(package["name"].as_str(), Some("o-lang" | "ostadix-api")) {
                let dependencies = package["dependencies"].as_array_mut().unwrap();
                dependencies.retain(|dependency| {
                    dependency.as_str().unwrap().split_whitespace().next() != Some("sha2")
                });
                dependencies.push(toml::Value::String(format!("sha2 {incompatible_version}")));
            }
        }
        let error =
            generate_cargo_lock_from(&toml::to_string(&missing).unwrap(), false).unwrap_err();
        assert!(error
            .to_string()
            .contains("direct `sha2` coordinate/package"));
        assert!(error.to_string().contains("found 0"));

        let mut ambiguous = original;
        let packages = ambiguous["package"].as_array_mut().unwrap();
        let mut duplicate = packages
            .iter()
            .find(|package| {
                package["name"].as_str() == Some("sha2")
                    && requirement.matches(
                        &semver::Version::parse(package["version"].as_str().unwrap()).unwrap(),
                    )
            })
            .unwrap()
            .clone();
        let mut duplicate_version =
            semver::Version::parse(duplicate["version"].as_str().unwrap()).unwrap();
        loop {
            duplicate_version.patch += 1;
            if packages.iter().all(|package| {
                package["name"].as_str() != Some("sha2")
                    || package["version"].as_str() != Some(duplicate_version.to_string().as_str())
            }) {
                break;
            }
        }
        assert!(requirement.matches(&duplicate_version));
        let duplicate_coordinate = format!("sha2 {duplicate_version}");
        duplicate["version"] = toml::Value::String(duplicate_version.to_string());
        packages.push(duplicate);
        packages
            .iter_mut()
            .find(|package| package["name"].as_str() == Some("o-lang"))
            .unwrap()["dependencies"]
            .as_array_mut()
            .unwrap()
            .push(toml::Value::String(duplicate_coordinate));
        let error =
            generate_cargo_lock_from(&toml::to_string(&ambiguous).unwrap(), false).unwrap_err();
        assert!(error
            .to_string()
            .contains("direct `sha2` coordinate/package"));
        assert!(error.to_string().contains("found 2"));
    }

    #[test]
    fn generated_runtime_lock_accepts_a_registry_sourced_engine_package() {
        let workspace_lock = std::str::from_utf8(WORKSPACE_CARGO_LOCK).unwrap();
        let mut lock = toml::from_str::<toml::Value>(workspace_lock).unwrap();
        let engine = lock
            .get_mut("package")
            .and_then(toml::Value::as_array_mut)
            .unwrap()
            .iter_mut()
            .filter_map(toml::Value::as_table_mut)
            .find(|package| {
                package.get("name").and_then(toml::Value::as_str) == Some("ostadix-api")
                    && package.get("version").and_then(toml::Value::as_str)
                        == Some(env!("CARGO_PKG_VERSION"))
            })
            .unwrap();
        engine.insert(
            "source".to_owned(),
            toml::Value::String("registry+https://github.com/rust-lang/crates.io-index".to_owned()),
        );
        engine.insert("checksum".to_owned(), toml::Value::String("0".repeat(64)));

        let projected = generate_cargo_lock_from(&toml::to_string(&lock).unwrap(), true).unwrap();
        let projected = toml::from_str::<toml::Value>(&projected).unwrap();
        let packages = projected
            .get("package")
            .and_then(toml::Value::as_array)
            .unwrap();
        assert_eq!(
            packages
                .iter()
                .filter_map(toml::Value::as_table)
                .filter(|package| {
                    package.get("name").and_then(toml::Value::as_str)
                        == Some(GENERATED_PACKAGE_NAME)
                        && package.get("source").is_none()
                        && package.get("checksum").is_none()
                })
                .count(),
            1
        );
        assert!(!packages
            .iter()
            .filter_map(toml::Value::as_table)
            .any(|package| {
                package.get("name").and_then(toml::Value::as_str) == Some("ostadix-api")
            }));
    }

    #[test]
    fn generated_project_runtime_emits_every_embedded_source() {
        let build_dir = tempfile::tempdir().unwrap();
        let src_dir = build_dir.path().join("src");
        write_project_sources(&src_dir).unwrap();
        let lib_rs = generate_lib_rs(true);
        // the materializer's private workspace root needs the engine helper.
        assert!(lib_rs.contains("include!(\"private_dir.inc.rs\");"));
        assert!(!generate_lib_rs(false).contains("private_dir.inc.rs"));
        assert_eq!(
            fs::read_to_string(src_dir.join("private_dir.inc.rs")).unwrap(),
            RUNTIME_PRIVATE_DIR_RS
        );
        assert!(!lib_rs.contains("mod information;"));
        assert!(!lib_rs.contains("mod information_bridge;"));
        assert!(!src_dir.join("information").exists());
        assert!(!src_dir.join("information_bridge").exists());
        for &(relative_path, embedded) in RUNTIME_PROJECT_SOURCES {
            let emitted = fs::read_to_string(src_dir.join("project").join(relative_path))
                .unwrap_or_else(|error| panic!("missing generated {relative_path}: {error}"));
            assert_eq!(
                emitted, embedded,
                "generated project source {relative_path} must match its embedded source"
            );
        }

        let embedded_paths = RUNTIME_PROJECT_SOURCES
            .iter()
            .map(|(relative_path, _)| *relative_path)
            .collect::<std::collections::BTreeSet<_>>();
        let project_module = RUNTIME_PROJECT_SOURCES
            .iter()
            .find_map(|(relative_path, source)| (*relative_path == "mod.rs").then_some(*source))
            .expect("generated project runtime must embed its module root");
        for line in project_module.lines() {
            let Some(module) = line
                .trim()
                .strip_prefix("pub mod ")
                .and_then(|module| module.strip_suffix(';'))
            else {
                continue;
            };
            let source_path = format!("{module}.rs");
            let nested_source_path = format!("{module}/mod.rs");
            assert!(
                embedded_paths.contains(source_path.as_str())
                    || embedded_paths.contains(nested_source_path.as_str()),
                "generated project module `{module}` has no embedded source"
            );
        }
    }

    #[test]
    fn generated_project_runtime_compiles_real_fixture() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/project_hgraph");
        let bundle = o_lang::project::assemble(&fixture, "generated-project-closure", &[])
            .expect("real project fixture must assemble");
        let build_dir = tempfile::tempdir().unwrap();
        write_project_cargo_project(&bundle, &[], build_dir.path(), "serde")
            .expect("real project fixture must generate a Cargo project");

        // Exercise actual ordinary AOT entry points against this generated
        // runtime as well. Sharing its build avoids a second dependency build;
        // neither probe uses the project's executor or the workspace library.
        let bin_dir = build_dir.path().join("src/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        for (name, source) in [
            ("diagnostic_runtime", "#!/usr/bin/env O\n$missing\n"),
            ("diagnostic_parse", "#!/usr/bin/env O\npython^(\n"),
        ] {
            let source_filename = format!("{name}.O");
            fs::write(bin_dir.join(&source_filename), source).unwrap();
            fs::write(
                bin_dir.join(format!("{name}.rs")),
                generate_main_rs("serde", &source_filename, &[], &[]),
            )
            .unwrap();
        }

        // Add real leased waits to the same generated crate so signal handling
        // is exercised after compilation without another dependency build.
        fs::write(
            bin_dir.join("cancellation_ordinary.O"),
            r#"python^(
import os, subprocess, time
child = subprocess.Popen(['/bin/sleep', '60'])
with open(os.environ['OSTADIX_CANCEL_TEST_MARKER'], 'w') as marker:
    marker.write(str(os.getpgrp()) + ' ' + str(os.getpid()) + ' ' + str(child.pid))
while os.path.exists(os.environ['OSTADIX_CANCEL_TEST_LEASE']):
    time.sleep(0.05)
child.terminate()
child.wait()
42
)_python
"#,
        )
        .unwrap();
        // Use the production emitter and bundled adapter closure. The generated
        // Python backend is a compatibility shim, so an empty shim inventory
        // cannot reach the leased payload or exercise request cancellation.
        let ordinary_build = tempfile::tempdir().unwrap();
        let bundled_shims = o_lang::shims::read_shims(None).unwrap();
        write_binary_cargo_project(
            Path::new("cancellation_ordinary.O"),
            &fs::read_to_string(bin_dir.join("cancellation_ordinary.O")).unwrap(),
            &bundled_shims,
            ordinary_build.path(),
            Path::new("serde"),
            &[],
        )
        .unwrap();
        let ordinary_src = ordinary_build.path().join("src");
        fs::copy(
            ordinary_src.join("main.rs"),
            bin_dir.join("cancellation_ordinary.rs"),
        )
        .unwrap();
        fs::copy(ordinary_src.join("program.O"), bin_dir.join("program.O")).unwrap();
        fs::create_dir(bin_dir.join("shims")).unwrap();
        for (name, _) in &bundled_shims {
            fs::copy(
                ordinary_src.join("shims").join(name),
                bin_dir.join("shims").join(name),
            )
            .unwrap();
        }
        // ### private shim dir probe ###
        // the python block reports its own adapter dir and mode while it is
        // alive, so the probe sees where the generated main put the shims.
        let shim_include_lines: Vec<String> = bundled_shims
            .iter()
            .map(|(name, _)| {
                format!(
                    "    ({name:?}, include_bytes!({:?})),",
                    format!("shims/{name}")
                )
            })
            .collect();
        fs::write(
            bin_dir.join("shim_private.O"),
            "python^(\nimport os, sys\nshim_dir = os.path.dirname(os.path.abspath(sys.modules['__main__'].__file__))\n__oval_result__ = oct(os.stat(shim_dir).st_mode & 0o777) + ' ' + shim_dir\n)_python\n",
        )
        .unwrap();
        fs::write(
            bin_dir.join("shim_private.rs"),
            generate_main_rs("serde", "shim_private.O", &shim_include_lines, &[]),
        )
        .unwrap();
        // a long python wait lets the probe deliver SIGTERM while the shim dir
        // exists; python, not bash, because `$name` in a block is an O splice.
        fs::write(
            bin_dir.join("shim_sigterm.O"),
            "python^(\nimport os, time\nopen(os.environ['OSTADIX_SHIM_TEST_MARKER'], 'w').write('ready')\ntime.sleep(60)\n)_python\n",
        )
        .unwrap();
        fs::write(
            bin_dir.join("shim_sigterm.rs"),
            generate_main_rs("serde", "shim_sigterm.O", &shim_include_lines, &[]),
        )
        .unwrap();
        let cancellation_fixture = tempfile::tempdir().unwrap();
        fs::write(
            cancellation_fixture.path().join("olang.project.toml"),
            r#"[project]
name = "generated-cancellation"
default_route = "wait"
[[routes]]
id = "wait"
kind = "shell"
command = ["/bin/sh", "wait.sh"]
default = true
"#,
        )
        .unwrap();
        fs::write(
            cancellation_fixture.path().join("wait.sh"),
            r#"#!/bin/sh
/bin/sleep 60 &
descendant=$!
finish() { kill -TERM "$descendant" 2>/dev/null || :; wait "$descendant" 2>/dev/null || :; }
trap 'finish; exit 143' TERM
printf '%s %s %s\n' "$$" "$$" "$descendant" > "$OSTADIX_CANCEL_TEST_MARKER"
while [ -f "$OSTADIX_CANCEL_TEST_LEASE" ]; do /bin/sleep 0.1; done
finish
"#,
        )
        .unwrap();
        let cancellation_bundle =
            o_lang::project::assemble(cancellation_fixture.path(), "generated-cancellation", &[])
                .unwrap();
        fs::write(
            bin_dir.join("cancellation_project.json"),
            o_lang::project::bundle::serialize(&cancellation_bundle).unwrap(),
        )
        .unwrap();
        fs::write(
            bin_dir.join("cancellation_project.rs"),
            generate_project_main_rs("serde", &[]).replace(
                "include_bytes!(\"project_bundle.json\")",
                "include_bytes!(\"cancellation_project.json\")",
            ),
        )
        .unwrap();

        let probe_dir = build_dir.path().join("tests");
        fs::create_dir_all(&probe_dir).unwrap();
        fs::write(
            probe_dir.join("generated_runtime_closure.rs"),
            r#"use ostadix_generated_serde::backend::state::{
    empty_checkpoint, validate_empty_restore, BackendStateTierV1 as CompatibilityBackendStateTierV1,
};
use ostadix_generated_serde::backend_state::BackendStateTierV1 as CanonicalBackendStateTierV1;
use ostadix_generated_serde::placement::SemanticDigestV1;
use ostadix_generated_serde::placement::protocol::SemanticDigestV1 as NestedSemanticDigestV1;
use ostadix_generated_serde::execution_contract::Policy as CanonicalPolicy;
use ostadix_generated_serde::eval::Policy as CompatibilityPolicy;
use ostadix_generated_serde::evidence::{
    admit_execution, admit_execution_v5, analyze_execution, analyze_execution_v5,
    analyze_execution_v6, graph_sha256_v1, graph_sha256_v2,
    runtime_binding_from_adapter_bytes, ExecutionIntentV1, ADMISSION_SCHEMA_V5,
    ADMISSION_SCHEMA_V6, EVIDENCE_SCHEMA_V5, EVIDENCE_SCHEMA_V6,
    EXECUTION_INTENT_SCHEMA_V1, PLACEMENT_ADMISSION_DIGEST_DOMAIN_V2,
    SCHEDULE_WHY_SCHEMA_V2, SOLVED_EXECUTABLE_HGRAPH_DIGEST_DOMAIN_V1,
    SOLVED_EXECUTABLE_HGRAPH_DIGEST_DOMAIN_V2,
};
use ostadix_generated_serde::ir::{OIr, OIrProgram};
use ostadix_generated_serde::registry::bundle::{
    BackendMorphismProfileV1, BackendRegistry, IntegerExactness,
    BACKEND_CATALOG_CURRENT_SCHEMA, BACKEND_CATALOG_SCHEMA_V4, BACKEND_CATALOG_SCHEMA_V6,
};
use ostadix_generated_serde::{resource_identity, world};

#[test]
fn generated_binaries_report_exact_embedded_source_and_genuine_failure_graphs() {
    for (binary, expected_location, expected_phase) in [
        (env!("CARGO_BIN_EXE_diagnostic_runtime"), "<embedded diagnostic_runtime.O>:2:1", "execute embedded program"),
        (env!("CARGO_BIN_EXE_diagnostic_parse"), "<embedded diagnostic_parse.O>:3:1", "parse"),
    ] {
        let working = std::env::current_dir().unwrap().join(format!("diagnostic-probe-{expected_phase}"));
        std::fs::create_dir(&working).unwrap();
        let output = std::process::Command::new(binary)
            .current_dir(&working)
            .env_remove("O_EXECUTOR")
            .env_remove("O_BACKENDS_DIR")
            .env_remove("BACKENDS_DIR")
            .output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(text.contains(expected_location), "{text}");
        assert!(text.contains(&format!("phase: {expected_phase}")), "{text}");
        assert!(!text.contains('\x1b'), "{text}");
        if expected_phase == "parse" {
            assert!(text.contains("HGraph: not constructed"), "{text}");
            assert!(!text.contains("failed P"), "{text}");
        } else {
            assert!(text.contains("failed P0 -> e"), "{text}");
            assert!(text.contains("inputs:"), "{text}");
            assert!(text.contains("outputs:"), "{text}");
            assert!(text.contains("$missing"), "{text}");
        }
        assert_eq!(std::fs::read_dir(&working).unwrap().count(), 0,
            "the failure boundary must let the embedded shim guard clean up");
        std::fs::remove_dir(&working).unwrap();
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_serde"))
        .arg("--unknown-route-option").output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("error: serde failed"), "{text}");
    assert!(text.contains("unknown argument"), "{text}");
}

#[cfg(unix)]
#[test]
fn generated_binaries_extract_shims_to_a_private_temp_dir() {
    use std::os::unix::fs::PermissionsExt as _;
    // shims used to be written to $CWD, so `/` or a read-only cwd failed with
    // permission denied and successful runs dropped .o_shims_* where the user works.
    // restore write access even when an assertion fails, so the outer
    // tempdir can always be removed.
    struct WritableOnDrop(std::path::PathBuf);
    impl Drop for WritableOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }
    // the outer test owns this tempdir and removes it after the probe run
    let scratch = std::path::PathBuf::from(std::env::var_os("OSTADIX_SHIM_PROBE_SCRATCH").unwrap())
        .join("private");
    let tmp = scratch.join("tmp");
    let read_only = scratch.join("read-only");
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::create_dir_all(&read_only).unwrap();
    std::fs::set_permissions(&read_only, std::fs::Permissions::from_mode(0o555)).unwrap();
    let _writable = WritableOnDrop(read_only.clone());
    // root ignores directory modes, so a 0555 cwd would not exercise anything
    let mut cwds = vec![std::path::Path::new("/")];
    if unsafe { libc::geteuid() } == 0 {
        println!("note: running as root, skipping the read-only cwd check");
    } else {
        cwds.push(read_only.as_path());
    }
    let shim_entries = |dir: &std::path::Path| std::fs::read_dir(dir).unwrap()
        .filter(|entry| entry.as_ref().unwrap().file_name().to_string_lossy().starts_with(".o_shims_"))
        .count();
    for working in cwds {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_shim_private"))
            .current_dir(working)
            .env("TMPDIR", &tmp)
            .env_remove("O_EXECUTOR")
            .env_remove("O_BACKENDS_DIR")
            .env_remove("BACKENDS_DIR")
            .output().unwrap();
        assert!(output.status.success(), "{working:?}: {output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("0o700"), "shim dir must be private: {text}");
        assert!(text.contains(&format!("{}/.o_shims_", tmp.display())), "shim dir must honor TMPDIR: {text}");
        assert_eq!(shim_entries(working), 0, "no shim dir may be left in the cwd");
        assert_eq!(shim_entries(&tmp), 0, "the shim guard must remove the private dir on exit");
    }
    // the failure boundary must also clean up the private dir
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_diagnostic_runtime"))
        .current_dir(&read_only)
        .env("TMPDIR", &tmp)
        .env_remove("O_EXECUTOR")
        .env_remove("O_BACKENDS_DIR")
        .env_remove("BACKENDS_DIR")
        .output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("phase: execute embedded program"), "{text}");
    assert!(!text.contains("Permission denied"), "{text}");
    assert_eq!(shim_entries(&read_only), 0);
    assert_eq!(shim_entries(&tmp), 0, "a failed run must remove the private dir");
}

#[cfg(unix)]
#[test]
fn generated_binaries_remove_the_private_shim_dir_on_sigterm() {
    use std::os::unix::process::ExitStatusExt as _;
    use std::time::{Duration, Instant};
    // a handled termination signal must still run the shim guard, or every
    // cancelled run would leak a private dir into TMPDIR.
    let scratch = std::path::PathBuf::from(std::env::var_os("OSTADIX_SHIM_PROBE_SCRATCH").unwrap())
        .join("sigterm");
    let tmp = scratch.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let marker = scratch.join("ready");
    let shim_entries = || std::fs::read_dir(&tmp).unwrap()
        .filter(|entry| entry.as_ref().unwrap().file_name().to_string_lossy().starts_with(".o_shims_"))
        .count();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_shim_sigterm"))
        .current_dir("/")
        .env("TMPDIR", &tmp)
        .env("OSTADIX_SHIM_TEST_MARKER", &marker)
        .env_remove("O_EXECUTOR")
        .env_remove("O_BACKENDS_DIR")
        .env_remove("BACKENDS_DIR")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn().unwrap();
    let ready_by = Instant::now() + Duration::from_secs(30);
    while !marker.exists() {
        assert!(child.try_wait().unwrap().is_none(), "probe exited before readiness");
        assert!(Instant::now() < ready_by, "python block did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(shim_entries(), 1, "the private shim dir must exist while the program runs");
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    let settled_by = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() { break status; }
        if Instant::now() >= settled_by { let _ = child.kill(); panic!("SIGTERM did not settle"); }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?}");
    assert_eq!(shim_entries(), 0, "SIGTERM must remove the private shim dir");
}

#[cfg(unix)]
#[test]
fn generated_entrypoints_cancel_owned_waits_and_restore_original_signal() {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    fn published_pids(path: &Path) -> Option<Vec<i32>> {
        let pids = fs::read_to_string(path).ok()?.split_whitespace()
            .map(str::parse::<i32>).collect::<Result<Vec<_>, _>>().ok()?;
        (pids.len() == 3 && pids.iter().all(|pid| *pid > 0)).then_some(pids)
    }
    fn descendant_running(pid: i32, group: i32) -> bool {
        if unsafe { libc::getpgid(pid) } != group { return false; }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            if stat.rsplit_once(") ").is_some_and(|(_, fields)| fields.starts_with("Z ")) {
                return false;
            }
        }
        unsafe { libc::kill(pid, 0) == 0 }
    }
    struct Fixture { child: Child, lease: PathBuf, marker: PathBuf }
    impl Drop for Fixture {
        fn drop(&mut self) {
            // A failing assertion still revokes this fixture's private lease;
            // a late backend cannot recreate it. Kill only published owned groups.
            let _ = fs::remove_file(&self.lease);
            if let Some(pids) = published_pids(&self.marker) {
                if pids.iter().any(|pid| unsafe { libc::getpgid(*pid) } == pids[0]) {
                    unsafe { libc::kill(-pids[0], libc::SIGKILL); }
                }
            }
            if self.child.try_wait().ok().flatten().is_none() {
                unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL); }
            }
            let _ = self.child.wait();
        }
    }
    for (kind, engine, binary) in [
        ("ordinary", "graph", env!("CARGO_BIN_EXE_cancellation_ordinary")),
        ("ordinary", "serial", env!("CARGO_BIN_EXE_cancellation_ordinary")),
        ("project", "hgraph", env!("CARGO_BIN_EXE_cancellation_project")),
        ("project", "legacy", env!("CARGO_BIN_EXE_cancellation_project")),
    ] {
        for signal in [libc::SIGINT, libc::SIGTERM] {
            let working = std::env::current_dir().unwrap()
                .join(format!("cancel-{kind}-{engine}-{signal}"));
            fs::create_dir(&working).unwrap();
            let lease = working.join("lease");
            let marker = working.join("pids");
            let trace_path = working.join("attempt.json");
            let stderr_path = working.join("stderr");
            let stdout_path = working.join("stdout");
            fs::write(&lease, "owned fixture lease").unwrap();
            let mut command = Command::new(binary);
            command.current_dir(&working)
                .env_remove("O_EXECUTOR").env_remove("O_PROJECT_EXECUTOR")
                .env_remove("O_BACKENDS_DIR").env_remove("BACKENDS_DIR")
                .env("OSTADIX_CANCEL_TEST_LEASE", &lease)
                .env("OSTADIX_CANCEL_TEST_MARKER", &marker)
                .stdout(Stdio::from(fs::File::create(&stdout_path).unwrap()))
                .stderr(Stdio::from(fs::File::create(&stderr_path).unwrap()))
                .process_group(0);
            if kind == "ordinary" { command.env("O_EXECUTOR", engine); }
            else {
                command.env("O_PROJECT_EXECUTOR", engine);
                if engine == "hgraph" { command.arg("--project-trace-out").arg(&trace_path); }
            }
            let mut fixture = Fixture { child: command.spawn().unwrap(), lease, marker };
            let ready_by = Instant::now() + Duration::from_secs(30);
            let pids = loop {
                if let Some(pids) = published_pids(&fixture.marker) { break pids; }
                assert!(fixture.child.try_wait().unwrap().is_none(),
                    "{kind}/{engine} exited before readiness: {}", fs::read_to_string(&stderr_path).unwrap());
                assert!(Instant::now() < ready_by, "{kind}/{engine}: backend did not publish complete PIDs");
                std::thread::sleep(Duration::from_millis(10));
            };
            assert_eq!(unsafe { libc::getpgid(pids[0]) }, pids[0]);
            assert_ne!(pids[0], fixture.child.id() as i32);
            assert_eq!(unsafe { libc::getpgid(pids[1]) }, pids[0]);
            assert_eq!(unsafe { libc::getpgid(pids[2]) }, pids[0]);
            let recipient = if signal == libc::SIGINT { -(fixture.child.id() as i32) }
                else { fixture.child.id() as i32 };
            assert_eq!(unsafe { libc::kill(recipient, signal) }, 0);
            let settled_by = Instant::now() + Duration::from_secs(10);
            let status = loop {
                if let Some(status) = fixture.child.try_wait().unwrap() { break status; }
                assert!(Instant::now() < settled_by, "{kind}/{engine}: cancellation did not settle");
                std::thread::sleep(Duration::from_millis(10));
            };
            assert_eq!(status.signal(), Some(signal), "{kind}/{engine}: original signal changed");
            assert!(fs::read(&stdout_path).unwrap().is_empty());
            let stderr = fs::read_to_string(&stderr_path).unwrap();
            assert!(stderr.to_lowercase().contains("cancel"), "{stderr}");
            let reaped_by = Instant::now() + Duration::from_secs(5);
            for (index, pid) in pids.iter().copied().enumerate() {
                let running = || if index == 0 { unsafe { libc::kill(pid, 0) == 0 } }
                    else { descendant_running(pid, pids[0]) };
                while running() && Instant::now() < reaped_by {
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(!running(), "{kind}/{engine}: owned process {pid} survived cancellation");
            }
            assert!(!fs::read_dir(&working).unwrap().any(|entry| entry.unwrap().file_name()
                .to_string_lossy().starts_with(".o_shims_")), "extracted shims survived cancellation");
            if kind == "project" && engine == "hgraph" {
                use ostadix_generated_serde::project::trace::{ProjectAttemptEvent, ProjectAttemptState, ProjectAttemptTrace, ProjectAttemptTraceHeader, PROJECT_ATTEMPT_TRACE_VERSION};
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct RetainedTrace {
                    format_version: u32,
                    header: ProjectAttemptTraceHeader,
                    events: Vec<ProjectAttemptEvent>,
                }
                let trace: RetainedTrace = serde_json::from_slice(&fs::read(&trace_path).unwrap()).unwrap();
                assert_eq!(trace.format_version, PROJECT_ATTEMPT_TRACE_VERSION);
                let replay = ProjectAttemptTrace::try_from_events(trace.header, trace.events).unwrap();
                assert!(replay.events().iter().any(|event| event.state == ProjectAttemptState::Aborted));
            } else { assert!(!trace_path.exists()); }
        }
    }
}

#[test]
fn catalog_placement_and_checkpoint_sources_are_live() {
    assert_eq!(BACKEND_CATALOG_CURRENT_SCHEMA, BACKEND_CATALOG_SCHEMA_V6);
    assert_eq!(BACKEND_CATALOG_SCHEMA_V4, "ostadix.backend-catalog/v4");
    let rust = BackendRegistry::global().interface_for("rust");
    assert!(matches!(
        rust.value_capabilities.integer_exactness,
        IntegerExactness::TwosComplementBits(63)
    ));
    assert_eq!(
        BackendRegistry::global().morphism_profile_for("rust"),
        Some(BackendMorphismProfileV1::RustSourceConstantStdout)
    );

    let runtime = SemanticDigestV1::hash_bytes(
        "ostadix/generated-runtime-closure-test/v1",
        b"rust-runtime",
    );
    let checkpoint = empty_checkpoint("rust", runtime.as_sha256()).unwrap();
    checkpoint.validate().unwrap();
    validate_empty_restore("rust", runtime.as_sha256(), &checkpoint).unwrap();
}

#[test]
fn backend_state_root_and_legacy_paths_share_one_type_identity() {
    let canonical = CanonicalBackendStateTierV1::SemanticSnapshot;
    let compatibility: CompatibilityBackendStateTierV1 = canonical;
    let canonical_again: CanonicalBackendStateTierV1 = compatibility;
    assert_eq!(canonical_again, CanonicalBackendStateTierV1::SemanticSnapshot);
}

#[test]
fn flat_and_nested_placement_paths_share_one_type_identity() {
    let nested = NestedSemanticDigestV1::hash_bytes(
        "ostadix/generated-runtime-placement-alias/v1",
        b"one-canonical-module",
    );
    let flat: SemanticDigestV1 = nested;
    let nested_again: NestedSemanticDigestV1 = flat;
    assert_eq!(nested_again.as_sha256().len(), 64);
}

#[test]
fn world_artifact_id_is_the_shared_identity_in_generated_aot_runtime() {
    let shared = resource_identity::ArtifactId::from_sha256("ab".repeat(32)).unwrap();
    let through_world: world::ArtifactId = shared.clone();
    let through_world_identity_module: world::identity::ArtifactId = shared.clone();
    let shared_again: resource_identity::ArtifactId = through_world;

    assert_eq!(shared_again, shared);
    assert_eq!(through_world_identity_module, shared);
}

#[test]
fn execution_policy_is_one_type_in_generated_aot_runtime() {
    let compatibility: CompatibilityPolicy = CanonicalPolicy::Autonomous;
    let canonical: CanonicalPolicy = compatibility;
    assert_eq!(canonical.name(), "autonomous");
    assert_eq!(CanonicalPolicy::from_name(canonical.name()), Some(canonical));
}

#[test]
fn current_v6_and_archival_v5_authorities_are_distinct_in_generated_runtime() {
    let program = OIrProgram {
        nodes: vec![OIr::Load("generated-runtime-input".to_string())],
    };
    let plan = program.plan();
    let mut graph = program.hgraph_for_plan(&plan).unwrap();
    ostadix_generated_serde::hgraph::solve::solve_types(&mut graph).unwrap();
    let runtime = runtime_binding_from_adapter_bytes(
        &plan,
        &[],
        &[("generated-runtime-v6", "explicit")],
    );

    let current = analyze_execution(&program, &plan, &graph, runtime.clone()).unwrap();
    assert_eq!(current.schema(), EVIDENCE_SCHEMA_V6);
    let v6 = analyze_execution_v6(&program, &plan, &graph, runtime.clone()).unwrap();
    assert_eq!(v6.schema(), EVIDENCE_SCHEMA_V6);
    assert_eq!(current, v6);
    assert_eq!(v6.bindings().analyzed_graph_sha256, graph_sha256_v2(&graph));
    assert_ne!(graph_sha256_v1(&graph), graph_sha256_v2(&graph));

    let mut archival_graph = program.hgraph_for_plan(&plan).unwrap();
    ostadix_generated_serde::hgraph::solve::solve_types(&mut archival_graph).unwrap();
    let archival =
        analyze_execution_v5(&program, &plan, &archival_graph, runtime.clone()).unwrap();
    assert_eq!(archival.schema(), EVIDENCE_SCHEMA_V5);
    assert_eq!(
        archival.bindings().analyzed_graph_sha256,
        graph_sha256_v1(&archival_graph)
    );
    let archival_admitted = admit_execution_v5(
        &program,
        &plan,
        archival_graph,
        CanonicalPolicy::Eager,
        runtime.clone(),
        archival,
    )
    .unwrap();
    assert_eq!(archival_admitted.admission().schema(), ADMISSION_SCHEMA_V5);

    let intent = ExecutionIntentV1::compile(
        b"generated-runtime-intent-v1",
        &program,
        &plan,
        &graph,
        CanonicalPolicy::Eager,
    )
    .unwrap();
    assert_eq!(intent.schema, EXECUTION_INTENT_SCHEMA_V1);
    assert_eq!(intent.analyzed_graph_sha256, graph_sha256_v1(&graph));

    let admitted = admit_execution(
        &program,
        &plan,
        graph,
        CanonicalPolicy::Eager,
        runtime,
        current,
    )
    .unwrap();
    assert_eq!(admitted.admission().schema(), ADMISSION_SCHEMA_V6);
    assert_eq!(
        SOLVED_EXECUTABLE_HGRAPH_DIGEST_DOMAIN_V1,
        "ostadix-solved-executable-hgraph/v1"
    );
    assert_eq!(
        SOLVED_EXECUTABLE_HGRAPH_DIGEST_DOMAIN_V2,
        "ostadix-solved-executable-hgraph/v2"
    );
    assert_eq!(
        PLACEMENT_ADMISSION_DIGEST_DOMAIN_V2,
        "ostadix/placement-admission/v2"
    );
    let target = admitted.admission().operations()[0].plan_node;
    assert_eq!(admitted.schedule_why(target).unwrap().schema, SCHEDULE_WHY_SCHEMA_V2);
}
"#,
        )
        .unwrap();

        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let output = Command::new(cargo)
            .args(["check", "--offline", "--locked", "--color", "never"])
            .env("CARGO_TARGET_DIR", build_dir.path().join("target"))
            .env("CARGO_INCREMENTAL", "0")
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .env("CARGO_PROFILE_TEST_DEBUG", "0")
            .current_dir(build_dir.path())
            .output()
            .expect("Cargo must be available to check the generated project");
        assert!(
            output.status.success(),
            "generated project failed cargo check\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let shim_probe_scratch = tempfile::tempdir().unwrap();
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let output = Command::new(cargo)
            .args([
                "test",
                "--offline",
                "--locked",
                "--color",
                "never",
                "--test",
                "generated_runtime_closure",
            ])
            // the shim probes put read-only and TMPDIR scratch dirs here, so
            // they are removed with this tempdir whatever the probe outcome
            .env("OSTADIX_SHIM_PROBE_SCRATCH", shim_probe_scratch.path())
            .env("CARGO_TARGET_DIR", build_dir.path().join("target"))
            .env("CARGO_INCREMENTAL", "0")
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .env("CARGO_PROFILE_TEST_DEBUG", "0")
            .current_dir(build_dir.path())
            .output()
            .expect("Cargo must be available to exercise the generated project closure");
        assert!(
            output.status.success(),
            "generated project closure probe failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn generated_project_main_handles_project_crate_name() {
        let main = generate_project_main_rs("project", &[]);
        assert!(main.contains("use ::ostadix_generated_project::project::RoutePolicy;"));
        assert!(main.contains("::ostadix_generated_project::project::bundle::deserialize"));
        assert!(!main.contains("use project::project::{self"));
        assert!(main.contains("--route requires a value"));
        assert!(main.contains("RoutePolicy::parse_checked"));
        assert!(main.contains("--project-trace-out requires a path"));
        assert!(main.contains("execute_selection_with_configured_executor"));
        assert!(main.contains("write_project_attempt_trace"));
        assert!(main.contains("ProjectExecutionError"));
    }

    #[test]
    fn dot_renders_directed_execute_ports_and_distinct_synthetic_nodes() {
        use o_lang::effects::ResourceKey;
        use o_lang::hgraph::{HNode, HNodeKind};
        use o_lang::ir::{BackendRegistry, OIr};

        let python = BackendRegistry::global().interface_for("python");
        let program = OIrProgram {
            nodes: vec![
                OIr::Exec {
                    lang: "python".into(),
                    env_id: 0,
                    attr: None,
                    backend: python.clone(),
                    body: vec![OIr::Text("first".into())],
                },
                OIr::Exec {
                    lang: "python".into(),
                    env_id: 0,
                    attr: None,
                    backend: python,
                    body: vec![OIr::Text("second".into())],
                },
            ],
        };
        let mut graph = program.hgraph();
        let control = graph.add_node(HNode::branch_control("then", 0, true));
        let dot = hgraph_to_dot(&graph);

        let value = graph
            .node_ids()
            .into_iter()
            .find(|id| {
                matches!(
                    graph.node(*id).map(|node| &node.kind),
                    Some(HNodeKind::Value)
                )
            })
            .expect("graph has an ordinary value");
        let host_world = graph
            .node_ids()
            .into_iter()
            .find(|id| {
                matches!(
                    graph.node(*id).map(|node| &node.kind),
                    Some(HNodeKind::ResourceState {
                        resource: ResourceKey::HostWorld,
                        ..
                    })
                )
            })
            .expect("unknown Python execution has HostWorld state");
        let actor_state = graph
            .node_ids()
            .into_iter()
            .find(|id| {
                matches!(
                    graph.node(*id).map(|node| &node.kind),
                    Some(HNodeKind::ResourceState {
                        resource: ResourceKey::ActorState(_),
                        ..
                    })
                )
            })
            .expect("persistent Python execution has actor state");
        let completion = graph
            .node_ids()
            .into_iter()
            .find(|id| {
                matches!(
                    graph.node(*id).map(|node| &node.kind),
                    Some(HNodeKind::Completion { .. })
                )
            })
            .expect("execute edge has a completion output");

        assert_dot_vertex_style(&dot, &format!("n{}", value.0), "ellipse", "#89b4fa");
        assert_dot_vertex_style(&dot, &format!("n{}", host_world.0), "hexagon", "#74c7ec");
        assert_dot_vertex_style(
            &dot,
            &format!("n{}", actor_state.0),
            "doubleoctagon",
            "#cba6f7",
        );
        assert_dot_vertex_style(&dot, &format!("n{}", completion.0), "diamond", "#a6e3a1");
        assert_dot_vertex_style(&dot, &format!("n{}", control.0), "octagon", "#f9e2af");
        assert!(dot.contains("HostWorld@0"));
        assert!(dot.contains("ActorState(python[0])@0"));
        assert!(dot.contains("Completion(P"));
        assert!(dot.contains("Control(then)@0"));

        let infos = graph.exec_ops_ordered();
        assert_eq!(infos.len(), 2, "the two Python blocks are executable edges");
        for info in infos {
            let execute = format!("execute{}", info.edge.0);
            assert_dot_vertex_style(&dot, &execute, "box", "#f38ba8");

            for input in &info.inputs {
                let arrow = format!("n{} -> {execute} [", input.0);
                assert_eq!(
                    dot.matches(&arrow).count(),
                    1,
                    "each execute input must point into its operation vertex: {arrow}"
                );
            }
            for output in &info.outputs {
                let arrow = format!("{execute} -> n{} [", output.0);
                assert_eq!(
                    dot.matches(&arrow).count(),
                    1,
                    "each execute output must receive one arrow from its operation vertex: {arrow}"
                );
            }
        }

        let constraint = graph
            .edge_ids()
            .into_iter()
            .next()
            .expect("lowering has constraint hyperedges");
        assert_dot_vertex_style(
            &dot,
            &format!("constraint{}", constraint.0),
            "diamond",
            "#6c7086",
        );
    }

    #[test]
    fn dot_preserves_inout_port_direction() {
        use o_lang::hgraph::{HEdge, HGraph, HNode, OpKind, Port, PortRole};

        let mut graph = HGraph::default();
        let node = graph.add_node(HNode::with_value(OValue::Null));
        let edge = graph.add_edge(HEdge::constraint(
            OpKind::Additive,
            vec![Port {
                node,
                role: PortRole::InOut,
            }],
        ));
        let dot = hgraph_to_dot(&graph);

        assert!(dot.contains(&format!("n{} -> constraint{} [", node.0, edge.0)));
        assert!(dot.contains(&format!("constraint{} -> n{} [", edge.0, node.0)));
    }

    fn assert_dot_vertex_style(dot: &str, id: &str, shape: &str, color: &str) {
        let prefix = format!("    {id} [");
        let line = dot
            .lines()
            .find(|line| line.starts_with(&prefix))
            .unwrap_or_else(|| panic!("missing DOT vertex {id}"));
        assert!(
            line.contains(&format!("shape = \"{shape}\"")),
            "DOT vertex {id} has wrong shape: {line}"
        );
        assert!(
            line.contains(&format!("color = \"{color}\"")),
            "DOT vertex {id} has wrong color: {line}"
        );
    }
}
