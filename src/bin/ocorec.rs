#[path = "ocorec/llvm_bitcode.rs"]
mod llvm_bitcode;

use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use o_lang::ocore::{CompileOptions, EmitKind, Target};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum InputKind {
    Ocore,
    /// One serialized O-core MIR document (`ocore-mir-v1`), as written by
    /// `--emit mir-file`. Verified before all output.
    OcoreMir,
    NativeIr,
    LlvmIr,
    ConfiguredAssembly,
}

/// Code generator for an imported native module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum NativeRoute {
    /// The default native emitter.
    Emitter,
    /// Opt-in: lower a verified pure-integer module to ocore-mir-v1 and use
    /// the MIR backend. Other modules are refused; there is no fallback.
    Mir,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Emit {
    Ast,
    Hir,
    Mir,
    /// Canonical serialized O-core MIR, reloadable with `--input-kind ocore-mir`.
    MirFile,
    Asm,
    Obj,
    /// Standalone static ELF executable, encoded and linked in-process.
    Exe,
    MachineUnit,
    /// JSON with diagnostic RV64GC context-restore text and its unresolved continuation.
    Rv64Restore,
    /// JSON with diagnostic RV64GC context-save text and its three unresolved transfers.
    Rv64Save,
    /// Report configured assembly syntax and all unsupported records. No machine lowering.
    AssemblySyntax,
}

#[derive(Debug, Parser)]
#[command(
    name = "ocorec",
    version,
    about = "Compile statically typed O-core to freestanding native objects"
)]
struct Cli {
    /// .oc sources, one serialized O-core MIR document, one complete imported
    /// native module, or one configured assembly input.
    #[arg(required_unless_present_any = ["verify_native_map", "list_targets"])]
    inputs: Vec<PathBuf>,

    /// Print the canonical target catalog as JSON without compiling or executing.
    /// Catalog membership alone does not qualify target health or semantics.
    #[arg(long, conflicts_with_all = ["inputs", "input_kind", "assembly_selection", "assembly_selection_sha256", "llvm_library", "llvm_sha256", "tls_profile", "atomic_profile", "wide_volatile_profile", "linux_syscall_profile", "verify_native", "receipt", "emit", "target", "output", "keep_asm", "native_map", "verify_native_map", "map_assembly", "map_artifact", "function_sections", "data_sections", "llvm_metadata_diagnostics", "check"])]
    list_targets: bool,

    /// Input representation. Imported IR is verified before all output.
    #[arg(long, value_enum, default_value_t = InputKind::Ocore)]
    input_kind: InputKind,

    /// Pinned configured-assembly floor descriptor; its inventories remain unadmitted.
    #[arg(long, requires = "assembly_selection_sha256")]
    assembly_selection: Option<PathBuf>,

    /// Exact lowercase SHA-256 of the consumed configured-assembly descriptor.
    #[arg(long, requires = "assembly_selection")]
    assembly_selection_sha256: Option<String>,

    /// Matching, digest-pinned LLVM parser shared library for LLVM import.
    #[arg(long)]
    llvm_library: Option<PathBuf>,

    /// SHA-256 pin for an explicitly selected LLVM parser library.
    #[arg(long, requires = "llvm_library")]
    llvm_sha256: Option<String>,

    /// Retain exact raw LLVM metadata printer diagnostics in a separate JSON
    /// sidecar. These process-specific bytes never enter canonical module
    /// equality and do not constitute native or runtime admission.
    #[arg(long, conflicts_with_all = ["verify_native", "check", "verify_native_map"])]
    llvm_metadata_diagnostics: Option<PathBuf>,

    /// Explicit native TLS realization for a complete static Linux ELF image.
    /// Requested LLVM models remain in IR; genuine TLS storage/providers and
    /// a nonpreemptive static final link are required separately.
    #[arg(long, value_parser = ["linux-elf-static-nonpreemptive-v1"], conflicts_with_all = ["verify_native", "check"])]
    tls_profile: Option<String>,

    /// Explicit ordinary coherent RAM contract for native atomic lowering.
    /// Device memory is excluded; RV64 masked subword operations require their
    /// entire containing word to be accessible coherent RAM and the execution
    /// environment to provide LR/SC eventuality for that region.
    #[arg(long, value_parser = ["coherent-ram-v1"], conflicts_with_all = ["verify_native", "check"])]
    atomic_profile: Option<String>,

    /// Explicit wide volatile ordinary-RAM access contract. Target-sized
    /// ordered parts are permitted; MMIO and atomicity are excluded.
    #[arg(long, value_parser = ["ordinary-ram-split-v1"], conflicts_with_all = ["verify_native", "check"])]
    wide_volatile_profile: Option<String>,

    /// Ordered raw Linux userspace syscalls with a required external Linux provider.
    #[arg(long, value_parser = ["linux-user-raw-v1"], conflicts_with_all = ["verify_native", "check"])]
    linux_syscall_profile: Option<String>,

    /// Verify a complete native module without generating machine code.
    #[arg(long, conflicts_with = "check")]
    verify_native: bool,

    /// Write a SHA-256-bound native verification receipt after successful verification.
    #[arg(long, requires = "verify_native")]
    receipt: Option<PathBuf>,

    /// Output kind. Configured assembly supports assembly-syntax, machine-unit, rv64-restore, rv64-save and asm.
    /// This output does not establish assembler, provider or native admission.
    #[arg(long, value_enum, default_value_t = Emit::Obj)]
    emit: Emit,

    /// Disable automatic finite byte tables for .oc and O-core MIR. Use for
    /// reference builds or code that forbids input-dependent table accesses.
    #[arg(long, conflicts_with = "list_targets")]
    no_finite: bool,

    /// Compilation target.
    #[arg(long, default_value = "x86_64-unknown-none")]
    target: String,

    /// Output path, or `-` for ordinary textual output on stdout.
    /// Configured assembly requires a new explicit file for every output kind.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Retain generated assembly next to an object output.
    #[arg(long)]
    keep_asm: bool,

    /// Write an artifact-bound imported-IR instruction-to-assembly map.
    /// Offsets describe assembly UTF-8 bytes, not machine PCs or HGraph nodes.
    #[arg(long, conflicts_with_all = ["check", "verify_native", "verify_native_map"])]
    native_map: Option<PathBuf>,

    /// Verify a native map against its module, exact assembly and artifact.
    #[arg(long, requires_all = ["map_assembly", "map_artifact"], conflicts_with_all = ["check", "verify_native", "native_map", "output", "emit", "keep_asm", "function_sections", "data_sections"])]
    verify_native_map: Option<PathBuf>,

    /// Exact generated assembly associated with --verify-native-map.
    #[arg(long, requires = "verify_native_map")]
    map_assembly: Option<PathBuf>,

    /// Output object or assembly associated with --verify-native-map.
    #[arg(long, requires = "verify_native_map")]
    map_artifact: Option<PathBuf>,

    /// Place ordinary functions in separate ELF sections for linker GC.
    #[arg(long)]
    function_sections: bool,

    /// Place ordinary O-core statics in separate ELF sections for linker GC.
    /// Explicit source link sections are preserved exactly.
    #[arg(long, conflicts_with = "verify_native")]
    data_sections: bool,

    /// Code generator for --input-kind native-ir or llvm-ir. `mir` is an
    /// opt-in route for verified pure-integer modules only.
    #[arg(long, value_enum, default_value_t = NativeRoute::Emitter)]
    native_route: NativeRoute,

    /// Write an ocore-native-route-receipt-v1 naming the route that produced
    /// the asm or obj output. Route attribution only; not semantic evidence.
    #[arg(long)]
    native_route_receipt: Option<PathBuf>,

    /// Parse each input module without typechecking, executing, or writing artifacts.
    /// With `--input-kind ocore-mir`, decode and verify the document instead.
    #[arg(long, conflicts_with_all = ["emit", "target", "output", "keep_asm", "function_sections", "data_sections"])]
    check: bool,
}

/// Descriptive inventory; acceptance binds the selected binary/source/build
/// identities and separately checks target profiles, runners and semantic oracles.
fn target_catalog() -> serde_json::Value {
    let targets: Vec<_> = Target::ALL
        .iter()
        .map(|target| {
            serde_json::json!({
                "id": target.id(),
                "architecture": target.architecture(),
                "target": target.name(),
                "assembler_triple": target.triple(),
                "aliases": target.aliases(),
            })
        })
        .collect();
    serde_json::json!({
        "schema": "ocore-target-catalog-v1",
        "scope": "canonical-target-declarations-only",
        "targets": targets,
    })
}

/// Usage rules for `--native-route mir` and `--native-route-receipt`, checked
/// before any other work. Neither flag changes an invocation without them.
fn native_route_arguments(cli: &Cli) -> Result<(), String> {
    let mir = cli.native_route == NativeRoute::Mir;
    let receipt = cli.native_route_receipt.is_some();
    if !mir && !receipt {
        return Ok(());
    }
    let flag = if mir {
        "--native-route mir"
    } else {
        "--native-route-receipt"
    };
    for (present, other) in [
        (cli.list_targets, "--list-targets"),
        (cli.check, "--check"),
        (cli.verify_native, "--verify-native"),
        (cli.receipt.is_some(), "--receipt"),
    ] {
        if present {
            return Err(format!("{flag} cannot be combined with {other}"));
        }
    }
    if mir && (cli.native_map.is_some() || cli.verify_native_map.is_some()) {
        return Err("native maps describe the native emitter's assembly; --native-map and --verify-native-map cannot be combined with --native-route mir".into());
    }
    if cli.verify_native_map.is_some() {
        return Err(format!(
            "{flag} cannot be combined with --verify-native-map"
        ));
    }
    if !matches!(cli.input_kind, InputKind::NativeIr | InputKind::LlvmIr) {
        return Err(format!("{flag} requires --input-kind native-ir or llvm-ir"));
    }
    if cli.inputs.len() != 1 {
        return Err("native IR input requires exactly one complete module".into());
    }
    if mir && matches!(cli.emit, Emit::Mir) {
        return Err("--emit mir writes the verified NativeModule on every route; it cannot be combined with --native-route mir".into());
    }
    if mir && matches!(cli.emit, Emit::MirFile) {
        return Err("lowered NativeIR MIR is bound to its source ISA and ocore-mir-v1 carries no ISA stamp (P6); the verified document is embedded in --native-route-receipt".into());
    }
    if !matches!(cli.emit, Emit::Asm | Emit::Obj) {
        return Err(format!("{flag} requires --emit asm or obj"));
    }
    if cli.native_route_receipt.as_deref() == Some(std::path::Path::new("-")) {
        return Err("--native-route-receipt requires an explicit file".into());
    }
    if matches!(cli.emit, Emit::Obj) && cli.output.as_deref() == Some(std::path::Path::new("-")) {
        return Err(format!(
            "{flag} with --emit obj requires an explicit output file"
        ));
    }
    Ok(())
}

/// Separate typed-unit/diagnostic-assembly routes; neither coerces a machine unit to MIR.
fn configured_arguments(cli: &Cli) -> Result<(), &'static str> {
    if cli.input_kind != InputKind::ConfiguredAssembly {
        if cli.assembly_selection.is_some()
            || cli.assembly_selection_sha256.is_some()
            || matches!(
                cli.emit,
                Emit::MachineUnit | Emit::Rv64Restore | Emit::Rv64Save | Emit::AssemblySyntax
            )
        {
            return Err("machine-unit, rv64-restore, rv64-save or assembly-syntax emission and assembly selection require --input-kind configured-assembly");
        }
        return Ok(());
    }
    if cli.inputs.len() != 1
        || !matches!(
            cli.emit,
            Emit::MachineUnit
                | Emit::Rv64Restore
                | Emit::Rv64Save
                | Emit::AssemblySyntax
                | Emit::Asm
        )
        || cli.output.is_none()
        || cli.output.as_deref() == Some(std::path::Path::new("-"))
        || cli.assembly_selection.is_none()
        || cli.assembly_selection_sha256.is_none()
    {
        return Err("configured assembly requires one text input, both selection pins, --emit machine-unit, --emit rv64-restore, --emit rv64-save, --emit assembly-syntax or --emit asm and a new explicit output file");
    }
    if cli.llvm_library.is_some()
        || cli.llvm_sha256.is_some()
        || cli.llvm_metadata_diagnostics.is_some()
        || cli.tls_profile.is_some()
        || cli.atomic_profile.is_some()
        || cli.wide_volatile_profile.is_some()
        || cli.linux_syscall_profile.is_some()
        || cli.verify_native
        || cli.receipt.is_some()
        || cli.keep_asm
        || cli.native_map.is_some()
        || cli.verify_native_map.is_some()
        || cli.map_assembly.is_some()
        || cli.map_artifact.is_some()
        || cli.function_sections
        || cli.data_sections
        || cli.check
    {
        return Err("configured machine-unit construction conflicts with ordinary native/LLVM/check/emission options");
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    if cli.no_finite && !matches!(cli.input_kind, InputKind::Ocore | InputKind::OcoreMir) {
        eprintln!("ocorec: --no-finite applies only to .oc and O-core MIR");
        std::process::exit(2);
    }
    if let Err(error) = native_route_arguments(&cli) {
        eprintln!("ocorec: {error}");
        std::process::exit(2);
    }
    if cli.list_targets {
        println!(
            "{}",
            serde_json::to_string_pretty(&target_catalog())
                .expect("target catalog is serializable")
        );
        return;
    }
    if let Err(error) = configured_arguments(&cli) {
        eprintln!("ocorec: {error}");
        std::process::exit(2);
    }
    if cli.input_kind == InputKind::ConfiguredAssembly {
        let Some(target) = Target::parse(&cli.target) else {
            eprintln!(
                "ocorec: unsupported configured-assembly target {}",
                cli.target
            );
            std::process::exit(2);
        };
        if matches!(cli.emit, Emit::AssemblySyntax) {
            let output = cli.output.as_deref().unwrap();
            match o_lang::ocore::driver::configured_assembly::inspect_configured_syntax(
                &cli.inputs[0],
                cli.assembly_selection.as_deref().unwrap(),
                cli.assembly_selection_sha256.as_deref().unwrap(),
                target,
                output,
            ) {
                Ok(true) => println!("{}", output.display()),
                Ok(false) => {
                    eprintln!(
                        "ocorec: unsupported assembly syntax retained in {}",
                        output.display()
                    );
                    std::process::exit(1);
                }
                Err(error) => {
                    eprintln!(
                        "{}",
                        render_diagnostic(&error, None, "configured assembly syntax")
                    );
                    std::process::exit(1);
                }
            }
            return;
        }
        let result = if matches!(cli.emit, Emit::Rv64Restore) {
            o_lang::ocore::driver::configured_assembly::diagnose_rv64_restore(
                &cli.inputs[0],
                cli.assembly_selection.as_deref().unwrap(),
                cli.assembly_selection_sha256.as_deref().unwrap(),
                target,
                cli.output.as_deref().unwrap(),
            )
        } else if matches!(cli.emit, Emit::Rv64Save) {
            o_lang::ocore::driver::configured_assembly::diagnose_rv64_save(
                &cli.inputs[0],
                cli.assembly_selection.as_deref().unwrap(),
                cli.assembly_selection_sha256.as_deref().unwrap(),
                target,
                cli.output.as_deref().unwrap(),
            )
        } else if matches!(cli.emit, Emit::Asm) {
            o_lang::ocore::driver::configured_assembly::emit_configured_assembly(
                &cli.inputs[0],
                cli.assembly_selection.as_deref().unwrap(),
                cli.assembly_selection_sha256.as_deref().unwrap(),
                target,
                cli.output.as_deref().unwrap(),
            )
        } else {
            o_lang::ocore::driver::construct_configured_assembly(
                &cli.inputs[0],
                cli.assembly_selection.as_deref().unwrap(),
                cli.assembly_selection_sha256.as_deref().unwrap(),
                target,
                cli.output.as_deref().unwrap(),
            )
        };
        if let Err(error) = result {
            eprintln!(
                "{}",
                render_diagnostic(&error, None, "configured assembly lowering")
            );
            std::process::exit(1);
        }
        println!("{}", cli.output.as_ref().unwrap().display());
        return;
    }
    if cli.llvm_metadata_diagnostics.is_some()
        && (cli.input_kind != InputKind::LlvmIr
            || !matches!(cli.emit, Emit::Mir | Emit::Asm | Emit::Obj))
    {
        eprintln!(
            "ocorec: --llvm-metadata-diagnostics requires LLVM import with --emit mir, asm or obj"
        );
        std::process::exit(2);
    }
    let ocore_mir_route = matches!(cli.input_kind, InputKind::Ocore | InputKind::OcoreMir);
    if !ocore_mir_route && (cli.function_sections || cli.data_sections) {
        eprintln!("ocorec: imported native function/data sections are not implemented");
        std::process::exit(2);
    }
    if matches!(cli.emit, Emit::MirFile) && !ocore_mir_route {
        eprintln!("ocorec: --emit mir-file requires .oc sources or --input-kind ocore-mir");
        std::process::exit(2);
    }
    if matches!(cli.emit, Emit::Exe) && !ocore_mir_route {
        eprintln!("ocorec: --emit exe requires .oc sources or --input-kind ocore-mir");
        std::process::exit(2);
    }
    if cli.input_kind == InputKind::OcoreMir {
        if cli.inputs.len() != 1 {
            eprintln!("ocorec: --input-kind ocore-mir requires exactly one MIR document");
            std::process::exit(2);
        }
        if cli.verify_native {
            eprintln!("ocorec: --verify-native applies to native modules; use --check to verify an O-core MIR document");
            std::process::exit(2);
        }
        if matches!(cli.emit, Emit::Ast | Emit::Hir) && !cli.check {
            eprintln!(
                "ocorec: serialized O-core MIR has no .oc AST/HIR; use --emit mir or mir-file"
            );
            std::process::exit(2);
        }
    }
    if cli.data_sections && !matches!(cli.emit, Emit::Asm | Emit::Obj | Emit::Exe) {
        eprintln!("ocorec: --data-sections requires --emit asm, obj or exe");
        std::process::exit(2);
    }
    if cli.native_map.is_some() && ocore_mir_route {
        eprintln!("ocorec: native maps currently require --input-kind native-ir or llvm-ir");
        std::process::exit(2);
    }
    if cli.native_map.is_some() && !matches!(cli.emit, Emit::Asm | Emit::Obj) {
        eprintln!("ocorec: --native-map requires --emit asm or obj");
        std::process::exit(2);
    }
    if cli.verify_native_map.is_some()
        && (cli.input_kind == InputKind::LlvmIr
            || (!cli.inputs.is_empty() && cli.input_kind != InputKind::NativeIr))
    {
        eprintln!("ocorec: --verify-native-map requires the exact --input-kind native-ir module");
        std::process::exit(2);
    }
    if cli.tls_profile.is_some() && cli.input_kind != InputKind::LlvmIr {
        eprintln!("ocorec: --tls-profile selects LLVM import; native IR preserves its own explicit profile");
        std::process::exit(2);
    }
    if cli.atomic_profile.is_some() && cli.input_kind != InputKind::LlvmIr {
        eprintln!("ocorec: --atomic-profile selects LLVM import; native IR preserves its own explicit profile");
        std::process::exit(2);
    }
    if cli.wide_volatile_profile.is_some() && cli.input_kind != InputKind::LlvmIr {
        eprintln!("ocorec: --wide-volatile-profile selects LLVM import; native IR preserves its own explicit profile");
        std::process::exit(2);
    }
    if cli.linux_syscall_profile.is_some() && cli.input_kind != InputKind::LlvmIr {
        eprintln!("ocorec: --linux-syscall-profile selects LLVM import; native IR preserves its own explicit profile");
        std::process::exit(2);
    }
    if cli.verify_native {
        if let Err(error) = verify_native(&cli.inputs, cli.receipt.as_deref()) {
            eprintln!(
                "{}",
                o_lang::cli_diagnostics::render_error("ocorec", &error)
            );
            std::process::exit(1);
        }
        return;
    }
    if cli.check && cli.input_kind == InputKind::OcoreMir {
        // Decode, require canonical encoding and verify; no output is written.
        let input = &cli.inputs[0];
        let result = std::fs::read(input)
            .map_err(|error| format!("failed to read O-core MIR: {error}"))
            .and_then(|bytes| o_lang::ocore::mir_file::MirDocument::read(&bytes).map(|_| ()));
        if let Err(message) = result {
            eprintln!(
                "{}",
                o_lang::cli_diagnostics::render_ocore_mir_error(
                    "ocorec",
                    &message,
                    &input.display().to_string(),
                    "O-core MIR verification",
                )
            );
            std::process::exit(1);
        }
        println!("ok");
        return;
    }
    if cli.check {
        for input in &cli.inputs {
            let file = input.display().to_string();
            let source = match std::fs::read_to_string(input) {
                Ok(source) => source,
                Err(error) => {
                    let error = anyhow::Error::new(error).context(format!("failed to read {file}"));
                    eprintln!(
                        "{}",
                        o_lang::cli_diagnostics::render_error("ocorec", &error)
                    );
                    std::process::exit(1);
                }
            };
            if o_lang::ocore::mir_file::looks_like_document(&source) {
                eprintln!("ocorec: {file} is a serialized O-core MIR document, not `.oc` source; pass --input-kind ocore-mir");
                std::process::exit(2);
            }
            if let Err(error) = o_lang::ocore::parser::parse(&file, &source) {
                eprintln!("{}", render_diagnostic(&error, Some(&source), "parse only"));
                std::process::exit(1);
            }
        }
        println!("ok");
        return;
    }
    let Some(target) = Target::parse(&cli.target) else {
        eprintln!(
            "ocorec: unsupported target `{}`; expected x86_64-unknown-none, aarch64-unknown-none or riscv64-unknown-none",
            cli.target
        );
        std::process::exit(2);
    };
    if let Some(map) = &cli.verify_native_map {
        let result = if cli.inputs.len() <= 1 {
            o_lang::ocore::driver::verify_native_artifact_map(
                cli.inputs.first().map(|input| input.as_path()),
                map,
                cli.map_assembly.as_deref().unwrap(),
                cli.map_artifact.as_deref().unwrap(),
                target,
            )
        } else {
            Err(o_lang::ocore::Diagnostic {
                file: "<ocorec>".into(),
                span: o_lang::ocore::Span::default(),
                message: "native map verification accepts at most one external module".into(),
            })
        };
        match result {
            Ok(_) => println!("ok: native assembly correspondence and artifact bindings"),
            Err(error) => {
                eprintln!(
                    "{}",
                    render_diagnostic(&error, None, "native map verification")
                );
                std::process::exit(1);
            }
        }
        return;
    }
    let emit = match cli.emit {
        Emit::Ast => EmitKind::Ast,
        Emit::Hir => EmitKind::Hir,
        Emit::Mir => EmitKind::Mir,
        Emit::MirFile => EmitKind::MirFile,
        Emit::Asm => EmitKind::Assembly,
        Emit::Obj => EmitKind::Object,
        Emit::Exe => EmitKind::Executable,
        Emit::MachineUnit | Emit::Rv64Restore | Emit::Rv64Save | Emit::AssemblySyntax => {
            unreachable!("configured argument validation precedes ordinary compilation")
        }
    };
    let output = cli
        .output
        .clone()
        .unwrap_or_else(|| default_output(&cli.inputs[0], emit));
    let options = CompileOptions {
        target,
        emit,
        output,
        keep_assembly: cli.keep_asm,
    };
    if cli.input_kind == InputKind::OcoreMir {
        // The default output name can coincide with the document itself.
        let mut outputs = vec![options.output.clone()];
        if options.keep_assembly {
            outputs.push(options.output.with_extension("s"));
        }
        if outputs
            .iter()
            .any(|output| same_existing_file(&cli.inputs[0], output))
        {
            eprintln!("ocorec: output would replace the input O-core MIR document; pass a different --output");
            std::process::exit(2);
        }
    }
    if matches!(cli.emit, Emit::Exe) {
        if options.output == std::path::Path::new("-") {
            eprintln!("ocorec: --emit exe requires a file path; binary executables cannot be written to stdout");
            std::process::exit(2);
        }
        let mut exe_outputs = vec![options.output.clone()];
        if options.keep_assembly {
            exe_outputs.push(options.output.with_extension("s"));
        }
        for input in &cli.inputs {
            for output in &exe_outputs {
                if same_existing_file(input, output) {
                    eprintln!(
                        "ocorec: output would replace the input {}; pass a different --output",
                        input.display()
                    );
                    std::process::exit(2);
                }
            }
        }
    }
    if let Some(diagnostics) = &cli.llvm_metadata_diagnostics {
        let mut reserved = cli.inputs.clone();
        if let Some(library) = &cli.llvm_library {
            reserved.push(library.clone());
        }
        if let Ok(executable) = std::env::current_exe() {
            reserved.push(executable);
        }
        reserved.push(options.output.clone());
        if options.keep_assembly {
            reserved.push(options.output.with_extension("s"));
        }
        if let Some(map) = &cli.native_map {
            reserved.push(map.clone());
        }
        if let Some(receipt) = &cli.native_route_receipt {
            reserved.push(receipt.clone());
        }
        let valid = resolved_import_output(diagnostics).and_then(|destination| {
            for path in reserved {
                if destination == resolved_import_output(&path)? {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,
                        "metadata diagnostics must not replace source, selected tools, module, assembly or map output"));
                }
            }
            Ok(())
        });
        if let Err(error) = valid {
            eprintln!("ocorec: invalid metadata diagnostic destination: {error}");
            std::process::exit(2);
        }
    }
    let route_mir = cli.native_route == NativeRoute::Mir;
    let routed = route_mir || cli.native_route_receipt.is_some();
    if routed && cli.native_map.is_some() {
        // The map preparation below removes the old map, so the route's own
        // alias checks (a receipt naming the map) run before it.
        let checked = route_reserved(&cli).and_then(|reserved| {
            o_lang::ocore::driver::native_mir_route::check_native_route_outputs(
                &cli.inputs,
                &options,
                cli.native_route_receipt.as_deref(),
                &reserved,
            )
        });
        if let Err(error) = checked {
            eprintln!(
                "{}",
                render_diagnostic(&error, None, "native route output validation")
            );
            std::process::exit(1);
        }
    }
    if let Some(map) = &cli.native_map {
        if let Err(error) =
            o_lang::ocore::driver::prepare_native_map_output(&cli.inputs, &options, map)
        {
            eprintln!(
                "{}",
                render_diagnostic(&error, None, "native map output validation")
            );
            std::process::exit(1);
        }
    }
    let mut route_request = None;
    if routed {
        match prepare_native_route(&cli, &options) {
            Ok(request) => route_request = Some(request),
            Err(error) => {
                eprintln!(
                    "{}",
                    render_diagnostic(&error, None, "native route output validation")
                );
                std::process::exit(1);
            }
        }
    }
    let imported;
    let native_input = if cli.input_kind == InputKind::LlvmIr {
        imported = match import_llvm(&cli) {
            Ok(input) => input,
            Err(error) => {
                eprintln!(
                    "{}",
                    o_lang::cli_diagnostics::render_error("ocorec", &error)
                );
                std::process::exit(1);
            }
        };
        Some(imported.0.as_path())
    } else if cli.input_kind == InputKind::NativeIr {
        Some(cli.inputs[0].as_path())
    } else {
        None
    };
    let planner: Option<o_lang::ocore::driver::BytePlanner> = if cli.no_finite {
        None
    } else {
        Some(o_lang::hgraph::finite::plan_byte)
    };
    let compiled = if cli.input_kind == InputKind::OcoreMir {
        o_lang::ocore::driver::compile_mir_file_with_byte_planner(
            &cli.inputs[0],
            &options,
            cli.function_sections,
            cli.data_sections,
            planner,
        )
    } else if let Some(native_input) = native_input {
        if cli.inputs.len() != 1 {
            eprintln!("ocorec: native IR input requires exactly one complete module");
            std::process::exit(2);
        }
        match &route_request {
            None => o_lang::ocore::driver::compile_native_module_with_map(
                native_input,
                &options,
                cli.native_map.as_deref(),
            ),
            Some(identity) => {
                let request = o_lang::ocore::driver::NativeRouteRequest {
                    receipt: cli.native_route_receipt.as_deref(),
                    compiler_sha256: identity.compiler_sha256.clone(),
                    input_kind: identity.input_kind,
                    input_sha256: identity.input_sha256.clone(),
                };
                if route_mir {
                    match o_lang::ocore::driver::compile_native_module_via_mir(
                        native_input,
                        &options,
                        &request,
                    ) {
                        Ok(output) => Ok(output),
                        Err(o_lang::ocore::driver::NativeRouteError::Failed(error)) => Err(error),
                        Err(refused) => {
                            eprintln!("ocorec: {refused}");
                            if let Some(receipt) = &cli.native_route_receipt {
                                eprintln!(
                                    "ocorec: wrote unadmitted native route receipt {}",
                                    receipt.display()
                                );
                            }
                            std::process::exit(1);
                        }
                    }
                } else {
                    o_lang::ocore::driver::native_mir_route::compile_native_module_via_emitter(
                        native_input,
                        &options,
                        cli.native_map.as_deref(),
                        &request,
                    )
                }
            }
        }
    } else {
        o_lang::ocore::driver::compile_with_byte_planner(
            &cli.inputs,
            &options,
            cli.function_sections,
            cli.data_sections,
            planner,
        )
    };
    match compiled {
        Ok(result) => {
            if result.output.as_path() != std::path::Path::new("-") {
                eprintln!("ocorec: wrote {}", result.output.display());
            }
            if let Some(assembly) = result.assembly.filter(|p| p != &result.output) {
                eprintln!("ocorec: kept {}", assembly.display());
            }
            if let Some(map) = &cli.native_map {
                eprintln!("ocorec: wrote native assembly map {}", map.display());
            }
            if let Some(receipt) = &cli.native_route_receipt {
                eprintln!("ocorec: wrote native route receipt {}", receipt.display());
            }
        }
        Err(error) if cli.input_kind == InputKind::OcoreMir && !error.file.starts_with('<') => {
            eprintln!(
                "{}",
                o_lang::cli_diagnostics::render_ocore_mir_error(
                    "ocorec",
                    &error.message,
                    &error.file,
                    "O-core MIR verification",
                )
            );
            std::process::exit(1);
        }
        Err(error) => {
            let source = if error.file.starts_with('<') {
                None
            } else {
                std::fs::read_to_string(&error.file).ok()
            };
            eprintln!(
                "{}",
                render_diagnostic(&error, source.as_deref(), "native compilation")
            );
            std::process::exit(1);
        }
    }
}

/// Identities a route receipt states. They are computed after the stale
/// outputs are removed and before import or compilation.
struct RouteIdentity {
    compiler_sha256: String,
    input_kind: &'static str,
    input_sha256: Option<String>,
}

fn route_failure(message: String) -> o_lang::ocore::Diagnostic {
    o_lang::ocore::Diagnostic {
        file: "<ocorec>".into(),
        span: o_lang::ocore::Span::default(),
        message,
    }
}

/// Files no route output may replace: the running compiler first, then a
/// native map, a selected LLVM library and the metadata diagnostics file.
fn route_reserved(cli: &Cli) -> Result<Vec<PathBuf>, o_lang::ocore::Diagnostic> {
    let executable = std::env::current_exe()
        .map_err(|error| route_failure(format!("cannot locate the running compiler: {error}")))?;
    let mut reserved = vec![executable];
    reserved.extend(cli.native_map.clone());
    reserved.extend(cli.llvm_library.clone());
    reserved.extend(cli.llvm_metadata_diagnostics.clone());
    Ok(reserved)
}

/// Check and clear the route outputs, then fix the identities the receipt
/// states. The compiler and input digests are computed only for a receipt.
fn prepare_native_route(
    cli: &Cli,
    options: &CompileOptions,
) -> Result<RouteIdentity, o_lang::ocore::Diagnostic> {
    let reserved = route_reserved(cli)?;
    let executable = reserved[0].clone();
    o_lang::ocore::driver::native_mir_route::prepare_native_route_outputs(
        &cli.inputs,
        options,
        cli.native_route_receipt.as_deref(),
        &reserved,
    )?;
    let llvm = cli.input_kind == InputKind::LlvmIr;
    let mut identity = RouteIdentity {
        compiler_sha256: String::new(),
        input_kind: if llvm { "llvm-ir" } else { "native-ir" },
        input_sha256: None,
    };
    if cli.native_route_receipt.is_some() {
        let digest = |path: &std::path::Path| {
            std::fs::read(path)
                .map(|bytes| hex::encode(Sha256::digest(&bytes)))
                .map_err(|error| {
                    route_failure(format!("failed to read {}: {error}", path.display()))
                })
        };
        identity.compiler_sha256 = digest(&executable)?;
        if llvm {
            identity.input_sha256 = Some(digest(&cli.inputs[0])?);
        }
    }
    Ok(identity)
}

/// Whether two paths name one existing file, through symbolic or hard links.
fn same_existing_file(left: &std::path::Path, right: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(left), std::fs::metadata(right)) {
            (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
            (Ok(left), Ok(right)) => left == right,
            _ => false,
        }
    }
}

// Resolve existing prefixes, including symlinks, without creating artifacts.
// Ambiguous nonexistent '..' paths are rejected rather than guessed.
fn resolved_import_output(path: &std::path::Path) -> std::io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut ancestor = absolute.as_path();
    let mut tail = Vec::new();
    loop {
        match ancestor.canonicalize() {
            Ok(mut resolved) => {
                for name in tail.iter().rev() {
                    resolved.push(name);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = ancestor.file_name().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "cannot resolve diagnostic output path",
                    )
                })?;
                tail.push(name.to_os_string());
                ancestor = ancestor.parent().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "diagnostic output has no parent",
                    )
                })?;
            }
            Err(error) => return Err(error),
        }
    }
}

struct ImportedFile(PathBuf);
impl Drop for ImportedFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn import_llvm(cli: &Cli) -> anyhow::Result<ImportedFile> {
    use anyhow::{bail, Context};
    use std::io::Write;
    if cli.inputs.len() != 1 {
        bail!("LLVM import requires exactly one whole module");
    }
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).context("generate importer temporary identity")?;
    let temporary = ImportedFile(
        std::env::temp_dir().join(format!("ocore-import-{}.json", hex::encode(nonce))),
    );
    let script = include_bytes!("../../scripts/ocore_llvm_import.py");
    let mut command = std::process::Command::new("python3");
    command
        .args(["-I", "-c", llvm_bitcode::BOOTSTRAP])
        .arg(&cli.inputs[0])
        .arg("--output")
        .arg(&temporary.0);
    if let Some(library) = &cli.llvm_library {
        command.arg("--llvm-library").arg(library);
    }
    if let Some(digest) = &cli.llvm_sha256 {
        command.arg("--llvm-sha256").arg(digest);
    }
    if let Some(diagnostics) = &cli.llvm_metadata_diagnostics {
        command.arg("--metadata-diagnostics").arg(diagnostics);
    }
    if let Some(profile) = &cli.tls_profile {
        command.arg("--tls-profile").arg(profile);
    }
    if let Some(profile) = &cli.atomic_profile {
        command.arg("--atomic-profile").arg(profile);
    }
    if let Some(profile) = &cli.wide_volatile_profile {
        command.arg("--wide-volatile-profile").arg(profile);
    }
    if let Some(profile) = &cli.linux_syscall_profile {
        command.arg("--linux-syscall-profile").arg(profile);
    }
    let mut child = command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("launch version-pinned LLVM import worker")?;
    let mut stdin = child
        .stdin
        .take()
        .context("LLVM import worker stdin missing")?;
    let stdout = child
        .stdout
        .take()
        .context("LLVM import worker stdout missing")?;
    let write = stdin
        .write_all(&(script.len() as u64).to_be_bytes())
        .and_then(|()| stdin.write_all(script));
    if let Err(error) = write {
        let _ = child.kill();
        let diagnostic = child
            .wait_with_output()
            .map(|output| {
                format!(
                    "{}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                )
            })
            .unwrap_or_else(|error| format!("cannot read child result: {error}"));
        return Err(error).context(format!("stream embedded LLVM import worker; {diagnostic}"));
    }
    // Drain stderr concurrently: a long LLVM diagnostic must never block
    // the worker while the audit channel waits for another frame or EOF.
    let (result, audits) = std::thread::scope(|scope| {
        let reader = scope.spawn(move || llvm_bitcode::serve(stdout, stdin));
        (child.wait_with_output(), reader.join())
    });
    let result = result.context("read LLVM import worker result")?;
    if !result.status.success() {
        bail!(
            "LLVM import failed: child {}; {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let count = audits
        .map_err(|_| anyhow::anyhow!("native LLVM bitcode audit thread failed"))?
        .context("native LLVM bitcode audit transport")?;
    if count == 0 {
        bail!("LLVM import did not complete the native bitcode audit");
    }
    if cli.native_map.is_some() {
        // Use the same reloadable bytes that `--emit mir` publishes. The
        // worker's JSON spelling otherwise exists only in a private temporary.
        let module = o_lang::ocore::native_ir::NativeModule::from_json(
            &std::fs::read(&temporary.0).context("read imported native map input")?,
        )?;
        std::fs::write(&temporary.0, module.to_json()?)
            .context("normalize imported native map input")?;
    }
    Ok(temporary)
}

fn verify_native(inputs: &[PathBuf], receipt: Option<&std::path::Path>) -> anyhow::Result<()> {
    use anyhow::{bail, Context};
    // A failed recheck must not leave evidence of an earlier successful input.
    if let Some(path) = receipt {
        if let Ok(resolved) = path.canonicalize() {
            if inputs
                .iter()
                .any(|input| input.canonicalize().is_ok_and(|p| p == resolved))
            {
                bail!("verification receipt must not overwrite the input module");
            }
        }
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("remove stale native verification receipt"),
        }
    }
    if inputs.len() != 1 {
        bail!("native verification requires exactly one complete module");
    }
    let bytes = std::fs::read(&inputs[0]).context("read native module")?;
    let module = o_lang::ocore::native_ir::NativeModule::from_json(&bytes)?;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    if let Some(path) = receipt {
        let functions: Vec<_> = module.functions.iter().map(|f| serde_json::json!({
            "name": f.name, "definition": f.entry.is_some(), "managed_method": f.managed_method,
            "intrinsic": f.intrinsic
        })).collect();
        let mut record = serde_json::json!({
            "format": "ocore-native-verification-v1",
            "module_sha256": sha256,
            "verifier": "ocore-native-v1",
            "verified": true,
            "scope": "structural_ir_verification",
            "functions": functions,
            "global_count": module.globals.len(),
            "target": module.target,
        });
        if let Some(requirement) = o_lang::ocore::native_platform::platform_requirement(&module)? {
            record["required_platform_interfaces"] = serde_json::json!([requirement]);
            record["platform_resource_closure_complete"] = serde_json::json!(false);
        }
        std::fs::write(path, serde_json::to_vec_pretty(&record)?)
            .context("write native verification receipt")?;
    }
    println!("ok {sha256}");
    Ok(())
}

fn render_diagnostic(
    diagnostic: &o_lang::ocore::Diagnostic,
    source: Option<&str>,
    phase: &str,
) -> String {
    let span = diagnostic.span;
    let location = (span.line > 0).then_some(o_lang::parser::SourceSpanV1 {
        start_byte: span.start,
        end_byte: span.end,
        start_line: span.line,
        start_column: span.column,
        end_line: span.line,
        end_column: span.column,
    });
    o_lang::cli_diagnostics::render_native_error(
        "ocorec",
        &diagnostic.message,
        &diagnostic.file,
        source,
        location,
        phase,
    )
}

fn default_output(input: &std::path::Path, emit: EmitKind) -> PathBuf {
    let stem = PathBuf::from(input.file_stem().and_then(|s| s.to_str()).unwrap_or("a"));
    if emit == EmitKind::Executable {
        // An executable has no conventional extension.
        return stem;
    }
    let mut output = stem;
    output.set_extension(match emit {
        EmitKind::Ast => "ast",
        EmitKind::Hir => "hir",
        EmitKind::Mir => "mir",
        EmitKind::MirFile => "mir.json",
        EmitKind::Assembly => "s",
        EmitKind::Object => "o",
        EmitKind::Executable => unreachable!("handled above"),
    });
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_catalog_needs_no_fake_source_and_preserves_input_requirements() {
        let cli = Cli::try_parse_from(["ocorec", "--list-targets"]).unwrap();
        assert!(cli.list_targets);
        assert!(cli.inputs.is_empty());
        assert!(Cli::try_parse_from(["ocorec"]).is_err());
        let ordinary = Cli::try_parse_from(["ocorec", "input.oc"]).unwrap();
        assert!(!ordinary.list_targets);
        assert_eq!(ordinary.inputs, vec![PathBuf::from("input.oc")]);
        for args in [
            vec!["ocorec", "--list-targets", "input.oc"],
            vec![
                "ocorec",
                "--list-targets",
                "--target",
                "x86_64-unknown-none",
            ],
            vec!["ocorec", "--list-targets", "--emit", "mir"],
            vec!["ocorec", "--list-targets", "--check"],
            vec!["ocorec", "--list-targets", "--verify-native"],
            vec!["ocorec", "--list-targets", "--input-kind", "llvm-ir"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn machine_readable_catalog_is_derived_from_every_canonical_target() {
        let catalog = target_catalog();
        assert_eq!(catalog["schema"], "ocore-target-catalog-v1");
        assert_eq!(catalog["scope"], "canonical-target-declarations-only");
        let rows = catalog["targets"].as_array().unwrap();
        assert_eq!(rows.len(), Target::ALL.len());
        for (&target, row) in Target::ALL.iter().zip(rows) {
            assert_eq!(row["id"], target.id());
            assert_eq!(row["architecture"], target.architecture());
            assert_eq!(row["target"], target.name());
            assert_eq!(row["assembler_triple"], target.triple());
            assert_eq!(row["aliases"], serde_json::json!(target.aliases()));
        }
    }

    #[test]
    fn embedded_llvm_worker_streams_source_and_literal_paths_before_library_admission() {
        let directory = tempfile::tempdir().unwrap();
        // Win32 rejects control characters in filenames; Unix also exercises
        // a literal newline, which must remain part of one argument.
        let separator = if cfg!(windows) { " " } else { "\n" };
        let input = directory.path().join(format!(
            "literal 'quotes' $dollar `ticks` λ{separator}module.ll"
        ));
        let library = directory.path().join(format!(
            "parser 'quotes' $dollar `ticks` λ{separator}library.fake"
        ));
        std::fs::write(
            &input,
            b"define i64 @identity(i64 %value) { ret i64 %value }\n",
        )
        .unwrap();
        let parser_bytes = b"deliberately not an ELF shared library";
        std::fs::write(&library, parser_bytes).unwrap();
        let cli = Cli::try_parse_from([
            std::ffi::OsString::from("ocorec"),
            input.as_os_str().into(),
            "--input-kind".into(),
            "llvm-ir".into(),
            "--llvm-library".into(),
            library.as_os_str().into(),
            "--llvm-sha256".into(),
            hex::encode(Sha256::digest(parser_bytes)).into(),
        ])
        .unwrap();
        let error = match import_llvm(&cli) {
            Ok(_) => panic!("a non-ELF parser must not be admitted"),
            Err(error) => error.to_string(),
        };
        // The real embedded worker reads the input, opens the selected parser,
        // and verifies its digest before checking ELF magic. Reaching this
        // diagnostic exercises streaming and literal argv on every host.
        assert!(error.contains("LLVM import failed: child"), "{error}");
        assert!(error.contains("\"stage\": \"toolchain\""), "{error}");
        assert!(
            error.contains("LLVM library is not an ELF shared library"),
            "{error}"
        );
    }

    /// Both the original and the normalized module must cross the native
    /// boundary. A custom scope exercises non-UTF-8 and embedded NUL bytes.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_audit_round_trips_normalization_scopes_and_diagnostics() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("audit.ll");
        let diagnostics = directory.path().join("metadata.json");
        let cli = Cli::try_parse_from([
            std::ffi::OsString::from("ocorec"),
            input.as_os_str().into(),
            "--input-kind".into(),
            "llvm-ir".into(),
            "--emit".into(),
            "mir".into(),
            "--llvm-metadata-diagnostics".into(),
            diagnostics.as_os_str().into(),
        ])
        .unwrap();
        let header = "target triple = \"x86_64-unknown-linux-gnu\"\ntarget datalayout = \"e-p:64:64-i64:64\"\n";
        let body = r#"
declare void @llvm.lifetime.start.p0(i64 immarg, ptr captures(none))
define i64 @entry(i64 %value) {
  %local = alloca i64, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %local)
  store atomic i64 %value, ptr %local syncscope("\FF\00\61") release, align 8
  ret i64 %value
}
"#;
        std::fs::write(&input, format!("{header}{body}")).unwrap();
        let imported = import_llvm(&cli).unwrap();
        let json = |path: &std::path::Path| -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
        };
        let module = json(&imported.0);
        assert_eq!(
            module["atomic_sync_scopes"][2]["name"],
            serde_json::json!([255, 0, 97])
        );
        assert!(module["provenance"]["refinements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note.as_str().unwrap().contains("LLVM PR204601")));
        assert_eq!(json(&diagnostics)["import_complete"], true);

        std::fs::write(
            &input,
            format!("{header}@g = global i32 0, partition \"other\"\n"),
        )
        .unwrap();
        let error = import_llvm(&cli).err().expect("partition must fail audit");
        assert!(
            error.to_string().contains("unsupported global partition"),
            "{error}"
        );
        let failed = json(&diagnostics);
        assert_eq!(failed["import_complete"], false);
        assert_eq!(failed["error"]["stage"], "bitcode-audit");
    }
    // Successful parsing requires the pinned ELF LLVM library; the companion
    // test above retains real embedded-worker transport coverage on other hosts.
    #[cfg(target_os = "linux")]
    #[test]
    fn embedded_whole_llvm_import_streams_large_workers_and_literal_path_arguments() {
        let directory = std::env::temp_dir().join(format!(
            "ostadix-streamed-llvm-worker-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let input = directory.join("literal 'quotes' $dollar `ticks` λ\nmodule.ll");
        let source = b"target triple = \"x86_64-unknown-linux-gnu\"\ntarget datalayout = \"e-p:64:64-i64:64\"\ndefine i64 @original_whole_unit(i64 %value) { ret i64 %value }\n";
        std::fs::write(&input, source).unwrap();
        let cli = Cli::try_parse_from([
            std::ffi::OsString::from("ocorec"),
            input.as_os_str().into(),
            "--input-kind".into(),
            "llvm-ir".into(),
        ])
        .unwrap();
        let imported = import_llvm(&cli).unwrap();
        let module =
            o_lang::ocore::native_ir::NativeModule::from_json(&std::fs::read(&imported.0).unwrap())
                .unwrap();
        assert_eq!(
            module.provenance.input_sha256,
            hex::encode(Sha256::digest(source))
        );
        assert_eq!(module.provenance.source_function_count, 1);
        assert_eq!(module.functions.len(), 1);
        assert_eq!(module.functions[0].name, "original_whole_unit");
        assert!(module.functions[0].entry.is_some());
        assert_eq!(module.functions[0].params.len(), 1);
        let imported_path = imported.0.clone();
        drop(imported);
        assert!(!imported_path.exists());
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
mod configured_assembly_cli_tests {
    use super::*;
    fn selected(extra: &[&str]) -> Cli {
        let mut args = vec![
            "ocorec",
            "configured.s",
            "--input-kind",
            "configured-assembly",
            "--assembly-selection",
            "selection.json",
            "--assembly-selection-sha256",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--emit",
            "machine-unit",
            "-o",
            "unit.machine.json",
        ];
        args.extend_from_slice(extra);
        Cli::try_parse_from(args).unwrap()
    }
    #[test]
    fn configured_cli_has_a_reachable_separate_typed_artifact_route() {
        let cli = selected(&[]);
        assert_eq!(cli.input_kind, InputKind::ConfiguredAssembly);
        assert!(matches!(cli.emit, Emit::MachineUnit));
        assert!(configured_arguments(&cli).is_ok());
    }
    #[test]
    fn rv64_restore_requires_configured_selection_and_excludes_native_options() {
        let mut cli = selected(&[]);
        cli.emit = Emit::Rv64Restore;
        assert!(configured_arguments(&cli).is_ok());
        cli.verify_native = true;
        assert!(configured_arguments(&cli).is_err());
        cli.verify_native = false;
        cli.assembly_selection = None;
        assert!(configured_arguments(&cli).is_err());
        let ordinary = Cli::try_parse_from(["ocorec", "x.oc", "--emit", "rv64-restore"]).unwrap();
        assert!(configured_arguments(&ordinary).is_err());
    }

    #[test]
    fn save_diagnostic_requires_pins_and_excludes_native_options() {
        let mut cli = selected(&[]);
        cli.emit = Emit::Rv64Save;
        assert!(configured_arguments(&cli).is_ok());
        cli.verify_native = true;
        assert!(configured_arguments(&cli).is_err());
        cli.verify_native = false;
        cli.assembly_selection_sha256 = None;
        assert!(configured_arguments(&cli).is_err());
        let ordinary = Cli::try_parse_from(["ocorec", "x.oc", "--emit", "rv64-save"]).unwrap();
        assert!(configured_arguments(&ordinary).is_err());
    }

    #[test]
    fn syntax_inspection_requires_configured_assembly_and_independent_selection() {
        let mut cli = selected(&[]);
        cli.emit = Emit::AssemblySyntax;
        assert!(configured_arguments(&cli).is_ok());
        cli.assembly_selection_sha256 = None;
        assert!(configured_arguments(&cli).is_err());
        let ordinary =
            Cli::try_parse_from(["ocorec", "x.oc", "--emit", "assembly-syntax"]).unwrap();
        assert!(configured_arguments(&ordinary).is_err());
    }
    #[test]
    fn configured_cli_refuses_ordinary_native_options_before_driver_entry() {
        for flags in [
            vec!["--keep-asm"],
            vec!["--verify-native"],
            vec!["--llvm-library", "library.so"],
        ] {
            let cli = selected(&flags);
            assert!(configured_arguments(&cli)
                .unwrap_err()
                .contains("conflicts"));
        }
        let mut cli = selected(&[]);
        cli.emit = Emit::Obj;
        assert!(configured_arguments(&cli)
            .unwrap_err()
            .contains("--emit machine-unit"));
        let ordinary = Cli::try_parse_from(["ocorec", "x.oc", "--emit", "machine-unit"]).unwrap();
        assert!(configured_arguments(&ordinary).is_err());
    }
}

#[cfg(test)]
mod native_route_cli_tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("ocorec").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn without_route_flags_nothing_new_applies() {
        for args in [
            vec!["m.json", "--input-kind", "native-ir"],
            vec!["m.json", "--input-kind", "native-ir", "--emit", "mir"],
            vec![
                "m.json",
                "--input-kind",
                "native-ir",
                "--native-route",
                "emitter",
            ],
            vec!["a.oc", "--emit", "mir-file"],
            vec!["--list-targets"],
            vec!["m.json", "--input-kind", "native-ir", "--verify-native"],
        ] {
            let cli = parse(&args);
            assert_eq!(cli.native_route, NativeRoute::Emitter);
            assert!(native_route_arguments(&cli).is_ok(), "{args:?}");
        }
        let explicit = parse(&[
            "m.json",
            "--input-kind",
            "native-ir",
            "--native-route",
            "emitter",
        ]);
        let implicit = parse(&["m.json", "--input-kind", "native-ir"]);
        assert_eq!(explicit.native_route, implicit.native_route);
    }

    #[test]
    fn every_route_usage_rule_is_enforced_in_code() {
        let mir = [
            "m.json",
            "--input-kind",
            "native-ir",
            "--native-route",
            "mir",
        ];
        let receipt = [
            "m.json",
            "--input-kind",
            "native-ir",
            "--native-route-receipt",
            "r.json",
        ];
        let cases: Vec<(Vec<&str>, &str)> = vec![
            (
                vec!["--list-targets", "--native-route", "mir"],
                "--native-route mir cannot be combined with --list-targets",
            ),
            (
                vec!["--list-targets", "--native-route-receipt", "r.json"],
                "--native-route-receipt cannot be combined with --list-targets",
            ),
            (
                [&mir[..], &["--check"]].concat(),
                "--native-route mir cannot be combined with --check",
            ),
            (
                [&receipt[..], &["--check"]].concat(),
                "--native-route-receipt cannot be combined with --check",
            ),
            (
                [&mir[..], &["--verify-native"]].concat(),
                "--native-route mir cannot be combined with --verify-native",
            ),
            (
                [&mir[..], &["--verify-native", "--receipt", "v.json"]].concat(),
                "--native-route mir cannot be combined with --verify-native",
            ),
            (
                [&receipt[..], &["--verify-native"]].concat(),
                "--native-route-receipt cannot be combined with --verify-native",
            ),
            (
                [&mir[..], &["--native-map", "m.map"]].concat(),
                "native maps describe the native emitter's assembly",
            ),
            (
                vec![
                    "--native-route", "mir", "--verify-native-map", "m.map", "--map-assembly",
                    "a.s", "--map-artifact", "a.o",
                ],
                "native maps describe the native emitter's assembly",
            ),
            (
                vec![
                    "--native-route-receipt", "r.json", "--verify-native-map", "m.map",
                    "--map-assembly", "a.s", "--map-artifact", "a.o",
                ],
                "--native-route-receipt cannot be combined with --verify-native-map",
            ),
            (
                vec!["a.oc", "--native-route", "mir"],
                "--native-route mir requires --input-kind native-ir or llvm-ir",
            ),
            (
                vec!["a.mir.json", "--input-kind", "ocore-mir", "--native-route", "mir"],
                "--native-route mir requires --input-kind native-ir or llvm-ir",
            ),
            (
                vec!["a.oc", "--native-route-receipt", "r.json"],
                "--native-route-receipt requires --input-kind native-ir or llvm-ir",
            ),
            (
                vec![
                    "c.s", "--input-kind", "configured-assembly", "--native-route-receipt",
                    "r.json",
                ],
                "--native-route-receipt requires --input-kind native-ir or llvm-ir",
            ),
            (
                [&mir[..], &["second.json"]].concat(),
                "native IR input requires exactly one complete module",
            ),
            (
                [&mir[..], &["--emit", "mir"]].concat(),
                "--emit mir writes the verified NativeModule on every route",
            ),
            (
                [&mir[..], &["--emit", "mir-file"]].concat(),
                "lowered NativeIR MIR is bound to its source ISA and ocore-mir-v1 carries no ISA stamp (P6); the verified document is embedded in --native-route-receipt",
            ),
            (
                [&mir[..], &["--emit", "ast"]].concat(),
                "--native-route mir requires --emit asm or obj",
            ),
            (
                [&mir[..], &["--emit", "hir"]].concat(),
                "--native-route mir requires --emit asm or obj",
            ),
            (
                [&mir[..], &["--emit", "machine-unit"]].concat(),
                "--native-route mir requires --emit asm or obj",
            ),
            (
                [&receipt[..], &["--emit", "mir"]].concat(),
                "--native-route-receipt requires --emit asm or obj",
            ),
            (
                [&receipt[..], &["--emit", "mir-file"]].concat(),
                "--native-route-receipt requires --emit asm or obj",
            ),
            (
                [&mir[..], &["--native-route-receipt", "-"]].concat(),
                "--native-route-receipt requires an explicit file",
            ),
            (
                [&mir[..], &["-o", "-"]].concat(),
                "--native-route mir with --emit obj requires an explicit output file",
            ),
            (
                [&receipt[..], &["--emit", "obj", "-o", "-"]].concat(),
                "--native-route-receipt with --emit obj requires an explicit output file",
            ),
        ];
        for (args, message) in cases {
            let cli = parse(&args);
            let error = native_route_arguments(&cli).unwrap_err();
            assert!(error.contains(message), "{args:?}: {error}");
        }
        for args in [
            [&mir[..], &["--emit", "asm", "-o", "-"]].concat(),
            [&mir[..], &["--emit", "obj", "--keep-asm", "-o", "m.o"]].concat(),
            [&receipt[..], &["--emit", "asm", "-o", "-"]].concat(),
            [&receipt[..], &["--native-map", "m.map"]].concat(),
            [&mir[..], &["--native-route-receipt", "r.json"]].concat(),
            vec!["m.ll", "--input-kind", "llvm-ir", "--native-route", "mir"],
        ] {
            assert!(native_route_arguments(&parse(&args)).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn route_preparation_removes_stale_outputs_and_refuses_aliases() {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        std::fs::write(path("m.json"), b"module").unwrap();
        for name in ["m.o", "m.s", "r.json"] {
            std::fs::write(path(name), b"stale").unwrap();
        }
        let text = |p: PathBuf| p.into_os_string().into_string().unwrap();
        let cli = Cli::try_parse_from([
            "ocorec".to_owned(),
            text(path("m.json")),
            "--input-kind".into(),
            "native-ir".into(),
            "--native-route".into(),
            "mir".into(),
            "--keep-asm".into(),
            "-o".into(),
            text(path("m.o")),
            "--native-route-receipt".into(),
            text(path("r.json")),
        ])
        .unwrap();
        let options = CompileOptions {
            target: Target::X86_64UnknownNone,
            emit: EmitKind::Object,
            output: path("m.o"),
            keep_assembly: true,
        };
        let identity = prepare_native_route(&cli, &options).unwrap();
        for name in ["m.o", "m.s", "r.json"] {
            assert!(!path(name).exists(), "{name}");
        }
        assert_eq!(identity.input_kind, "native-ir");
        assert_eq!(identity.input_sha256, None);
        let executable = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(
            identity.compiler_sha256,
            hex::encode(Sha256::digest(&executable))
        );

        // A receipt naming the input, through a hard link, is refused and
        // nothing is removed.
        std::fs::hard_link(path("m.json"), path("alias.json")).unwrap();
        std::fs::write(path("m.o"), b"kept").unwrap();
        let mut aliased = cli;
        aliased.native_route_receipt = Some(path("alias.json"));
        let error = match prepare_native_route(&aliased, &options) {
            Ok(_) => panic!("an aliased receipt was accepted"),
            Err(error) => error.message,
        };
        assert!(
            error.contains("route receipt must not overwrite"),
            "{error}"
        );
        assert_eq!(std::fs::read(path("m.json")).unwrap(), b"module");
        assert_eq!(std::fs::read(path("m.o")).unwrap(), b"kept");
        // A receipt naming the running compiler is refused too.
        aliased.native_route_receipt = Some(std::env::current_exe().unwrap());
        assert!(prepare_native_route(&aliased, &options).is_err());
    }

    /// `--receipt` (the verification receipt) cannot be combined with either
    /// route flag. Each forbidden pair is refused on its own, without
    /// `--verify-native` or any other forbidden flag present; the argument
    /// parser refuses it first, because `--receipt` requires `--verify-native`.
    #[test]
    fn route_flags_refuse_a_verification_receipt_on_their_own() {
        for route in [
            &["--native-route", "mir"][..],
            &["--native-route-receipt", "r.json"][..],
        ] {
            let args = [
                &["ocorec", "m.json", "--input-kind", "native-ir"][..],
                route,
                &["--receipt", "v.json"],
            ]
            .concat();
            let refused = match Cli::try_parse_from(args.iter().copied()) {
                // The parser refuses for this pair's own reason and no other.
                Err(error) => {
                    assert_eq!(
                        error.kind(),
                        clap::error::ErrorKind::MissingRequiredArgument,
                        "{route:?}: {error}"
                    );
                    assert!(
                        error.to_string().contains("--verify-native"),
                        "{route:?}: {error}"
                    );
                    true
                }
                Ok(cli) => native_route_arguments(&cli).is_err(),
            };
            assert!(
                refused,
                "{route:?} with --receipt and nothing else forbidden must be refused"
            );
        }
    }

    /// The hand-written rule is enforced in code as well: a `Cli` value that
    /// carries a verification receipt without `--verify-native` (which the
    /// parser cannot produce) is refused by `native_route_arguments` itself.
    #[test]
    fn route_arguments_refuse_a_verification_receipt_by_itself() {
        for (route, flag) in [
            (&["--native-route", "mir"][..], "--native-route mir"),
            (
                &["--native-route-receipt", "r.json"][..],
                "--native-route-receipt",
            ),
        ] {
            let mut cli = parse(&[&["m.json", "--input-kind", "native-ir"][..], route].concat());
            assert!(native_route_arguments(&cli).is_ok(), "{route:?}");
            cli.receipt = Some(PathBuf::from("v.json"));
            assert!(!cli.verify_native);
            let result = native_route_arguments(&cli);
            assert!(
                result
                    .as_ref()
                    .is_err_and(|error| error
                        .contains(&format!("{flag} cannot be combined with --receipt"))),
                "{flag} with only a verification receipt must be refused naming --receipt: \
                 {result:?}"
            );
        }
    }

    /// The selected `--llvm-library` is a reserved file: no route output,
    /// retained assembly or receipt may replace it.
    #[test]
    fn route_reserves_the_selected_llvm_library() {
        let cli = parse(&[
            "m.ll",
            "--input-kind",
            "llvm-ir",
            "--native-route",
            "mir",
            "--llvm-library",
            "parser.so",
            "--llvm-sha256",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ]);
        let reserved = route_reserved(&cli).unwrap();
        assert!(
            reserved.contains(&PathBuf::from("parser.so")),
            "the selected LLVM library must be reserved from route outputs: {reserved:?}"
        );
        assert_eq!(reserved[0], std::env::current_exe().unwrap());
    }

    /// The metadata diagnostics file is a reserved file as well, on both
    /// routes: no route output, retained assembly or receipt may replace it.
    #[test]
    fn route_reserves_the_metadata_diagnostics_file() {
        for route in [
            &["--native-route", "mir"][..],
            &["--native-route-receipt", "r.json"][..],
        ] {
            let cli = parse(
                &[
                    &[
                        "m.ll",
                        "--input-kind",
                        "llvm-ir",
                        "--llvm-metadata-diagnostics",
                        "meta.json",
                    ][..],
                    route,
                ]
                .concat(),
            );
            let reserved = route_reserved(&cli).unwrap();
            assert!(
                reserved.contains(&PathBuf::from("meta.json")),
                "the metadata diagnostics file must be reserved from route outputs: \
                 {route:?}: {reserved:?}"
            );
        }
    }
}
