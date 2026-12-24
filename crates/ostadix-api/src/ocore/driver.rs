use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::hir::{HirProgram, Type};
use super::native_abi::MachineAbi;
use super::{codegen, codegen_aarch64, codegen_riscv64};
use super::{mir, parser, typeck, Diagnostic, Span};

pub use super::finite_lower::BytePlanner;
pub use super::Target;

pub mod configured_assembly;
pub use configured_assembly::construct_configured_assembly;

pub mod native_mir_route;
pub use native_mir_route::{
    compile_native_module_via_mir, NativeRouteError, NativeRouteRequest,
    NATIVE_ROUTE_RECEIPT_FORMAT,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmitKind {
    Ast,
    Hir,
    Mir,
    /// Canonical serialized O-core MIR (`ocore-mir-v1`), reloadable with
    /// `compile_mir_file`. Ordinary `.oc` and serialized-MIR inputs only.
    MirFile,
    Assembly,
    Object,
    /// Standalone static ELF executable, encoded and linked in-process by
    /// the native exe emitter. Never invokes an external assembler or linker.
    Executable,
}

#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub target: Target,
    pub emit: EmitKind,
    pub output: PathBuf,
    pub keep_assembly: bool,
}

#[derive(Debug, Clone)]
pub struct CompileOutput {
    pub output: PathBuf,
    pub assembly: Option<PathBuf>,
}

pub fn compile(inputs: &[PathBuf], options: &CompileOptions) -> Result<CompileOutput, Diagnostic> {
    compile_with_function_sections(inputs, options, false)
}

/// Compile a complete imported module through O-core's own ISA emitter.
/// Textual MIR output here is a reloadable, verified native module.
pub fn compile_native_module(
    input: &Path,
    options: &CompileOptions,
) -> Result<CompileOutput, Diagnostic> {
    compile_native_module_with_map(input, options, None)
}

/// Descriptive correspondence between a verified imported module, its own
/// assembly emission, and the exact output artifact. This carries no admission
/// authority, runtime observations, machine-address map, or source-level map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeArtifactMap {
    pub format: String,
    pub module_file_sha256: String,
    /// Exact module snapshot, recoverable even when the LLVM worker's input
    /// module existed only in a private temporary. This is not source authority.
    pub native_module_json: String,
    pub artifact_kind: String,
    pub artifact_sha256: String,
    pub artifact_bytes: usize,
    pub assembly: super::native_map::NativeAssemblyMap,
    /// Computed frame/continuation correspondence for original returns_twice
    /// effects. This does not qualify providers or Rust/OValue exposure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonlocal_control: Option<super::native_nonlocal::NativeNonlocalReport>,
}

pub const NATIVE_ARTIFACT_MAP_FORMAT: &str = "ocore-native-artifact-map-v1";

/// Compile with an optional artifact-bound instruction-to-assembly sidecar.
/// Existing emission is unchanged when no sidecar is requested.
pub fn compile_native_module_with_map(
    input: &Path,
    options: &CompileOptions,
    map_output: Option<&Path>,
) -> Result<CompileOutput, Diagnostic> {
    if let Some(map_output) = map_output {
        prepare_native_map_output(&[input.to_path_buf()], options, map_output)?;
    }
    let bytes = fs::read(input)
        .map_err(|e| driver_error(format!("failed to read {}: {e}", input.display())))?;
    let module = super::native_ir::NativeModule::from_json(&bytes)?;
    if options.emit == EmitKind::Mir {
        let json = module.to_json()?;
        write_text(&options.output, std::str::from_utf8(&json).unwrap())?;
        return Ok(CompileOutput {
            output: options.output.clone(),
            assembly: None,
        });
    }
    if matches!(options.emit, EmitKind::Ast | EmitKind::Hir) {
        return Err(driver_error(
            "imported native modules have no .oc AST/HIR; use --emit mir",
        ));
    }
    if options.emit == EmitKind::MirFile {
        return Err(driver_error(
            "imported native modules are not O-core MIR; use --emit mir for the native module",
        ));
    }
    if options.emit == EmitKind::Executable {
        return Err(driver_error(
            "native executable emission (--emit exe) supports .oc sources and O-core MIR documents only; imported native modules support asm and obj",
        ));
    }
    let (assembly, map, nonlocal_control) =
        if map_output.is_some() && module.has_nonlocal_control_effects() {
            let (assembly, map, report) =
                super::native_codegen::emit_with_map_and_nonlocal_report(&module, options.target)?;
            (assembly, Some(map), Some(report))
        } else if map_output.is_some() {
            let (assembly, map) = super::native_codegen::emit_with_map(&module, options.target)?;
            (assembly, Some(map), None)
        } else {
            (
                super::native_codegen::emit(&module, options.target)?,
                None,
                None,
            )
        };
    let output = if options.emit == EmitKind::Assembly {
        write_text(&options.output, &assembly)?;
        CompileOutput {
            output: options.output.clone(),
            assembly: Some(options.output.clone()),
        }
    } else {
        emit_object(
            options,
            &assembly,
            module.target.abi.as_deref(),
            native_block_labels_required(&module),
        )?
    };
    if let (Some(path), Some(map)) = (map_output, map) {
        let artifact = fs::read(&output.output)
            .map_err(|error| driver_error(format!("failed to bind native output: {error}")))?;
        let record = NativeArtifactMap {
            format: NATIVE_ARTIFACT_MAP_FORMAT.into(),
            module_file_sha256: hex::encode(Sha256::digest(&bytes)),
            native_module_json: String::from_utf8(bytes.clone())
                .map_err(|error| driver_error(format!("native module is not UTF-8: {error}")))?,
            artifact_kind: if options.emit == EmitKind::Assembly {
                "assembly"
            } else {
                "object"
            }
            .into(),
            artifact_sha256: hex::encode(Sha256::digest(&artifact)),
            artifact_bytes: artifact.len(),
            assembly: map,
            nonlocal_control,
        };
        let json = serde_json::to_string_pretty(&record)
            .map_err(|error| driver_error(format!("failed to serialize native map: {error}")))?;
        write_text(path, &json)?;
    }
    Ok(output)
}

/// Check all original inputs before import or stale-map removal. The CLI must
/// include original LLVM inputs here because the driver's imported JSON is a
/// separate temporary snapshot. A failed import must invalidate an old map too.
pub fn prepare_native_map_output(
    inputs: &[PathBuf],
    options: &CompileOptions,
    map_output: &Path,
) -> Result<(), Diagnostic> {
    if !matches!(options.emit, EmitKind::Assembly | EmitKind::Object) {
        return Err(driver_error(
            "a native map requires assembly or object emission",
        ));
    }
    if map_output == Path::new("-") || options.output == Path::new("-") {
        return Err(driver_error(
            "native maps require explicit artifact and map files",
        ));
    }
    let mut artifacts = vec![options.output.clone()];
    if options.keep_assembly && options.emit == EmitKind::Object {
        let assembly = options.output.with_extension("s");
        if paths_alias(&options.output, &assembly)? {
            return Err(driver_error(
                "native output and retained assembly must be distinct files",
            ));
        }
        artifacts.push(assembly);
    }
    for path in inputs.iter().chain(&artifacts) {
        if paths_alias(map_output, path)? {
            return Err(driver_error(
                "native map must not overwrite the input, output, or retained assembly",
            ));
        }
    }
    for input in inputs {
        for path in &artifacts {
            if paths_alias(input, path)? {
                return Err(driver_error(
                    "native artifacts must not overwrite the input module",
                ));
            }
        }
    }
    match fs::remove_file(map_output) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(driver_error(format!(
            "failed to remove stale native map: {error}"
        ))),
    }
}

/// Recompute every assembly site from the verified module, then check the
/// exact artifact digest. An object digest identifies bytes; it does not prove
/// assembler correctness, linking, execution, or graph-to-native preservation.
pub fn verify_native_artifact_map(
    input: Option<&Path>,
    map_input: &Path,
    assembly_input: &Path,
    artifact_input: &Path,
    target: Target,
) -> Result<NativeArtifactMap, Diagnostic> {
    let read = |path: &Path| {
        fs::read(path)
            .map_err(|error| driver_error(format!("failed to read {}: {error}", path.display())))
    };
    let record: NativeArtifactMap = serde_json::from_slice(&read(map_input)?)
        .map_err(|error| driver_error(format!("invalid native artifact map: {error}")))?;
    let bytes = match input {
        Some(input) => read(input)?,
        None => record.native_module_json.as_bytes().to_vec(),
    };
    let module = super::native_ir::NativeModule::from_json(&bytes)?;
    if record.format != NATIVE_ARTIFACT_MAP_FORMAT
        || record.module_file_sha256 != hex::encode(Sha256::digest(&bytes))
        || record.native_module_json.as_bytes() != bytes
        || !matches!(record.artifact_kind.as_str(), "assembly" | "object")
    {
        return Err(driver_error(
            "native artifact map format or module binding mismatch",
        ));
    }
    let assembly_bytes = read(assembly_input)?;
    let assembly = std::str::from_utf8(&assembly_bytes)
        .map_err(|error| driver_error(format!("native assembly is not UTF-8: {error}")))?;
    record.assembly.verify(&module, target, assembly)?;
    match (
        &record.nonlocal_control,
        module.has_nonlocal_control_effects(),
    ) {
        (Some(report), true) => {
            let raw = serde_json::to_vec(report).map_err(|error| {
                driver_error(format!("invalid native nonlocal report: {error}"))
            })?;
            super::native_nonlocal::verify_report_json(&raw, &module, target, assembly)?;
        }
        (None, false) => {}
        _ => {
            return Err(driver_error(
                "native artifact map nonlocal-control report presence mismatch",
            ));
        }
    }
    let artifact = read(artifact_input)?;
    if record.artifact_bytes != artifact.len()
        || record.artifact_sha256 != hex::encode(Sha256::digest(&artifact))
        || (record.artifact_kind == "assembly" && artifact != assembly_bytes)
    {
        return Err(driver_error("native artifact map output binding mismatch"));
    }
    Ok(record)
}

fn paths_alias(left: &Path, right: &Path) -> Result<bool, Diagnostic> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(left), Ok(right)) = (fs::metadata(left), fs::metadata(right)) {
            if left.dev() == right.dev() && left.ino() == right.ino() {
                return Ok(true);
            }
        }
    }
    fn resolve(path: &Path) -> Result<PathBuf, Diagnostic> {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|error| driver_error(format!("resolve artifact path: {error}")))?
                .join(path)
        };
        let mut ancestor = absolute.as_path();
        let mut tail = Vec::new();
        let mut resolved = loop {
            let canonical_error = match ancestor.canonicalize() {
                Ok(resolved) => break resolved,
                Err(error) => error,
            };
            // Only genuinely absent components may be reconstructed below.
            // Unresolvable symlinks can alias the map once emission creates
            // their target; other resolution failures must also fail closed.
            match fs::symlink_metadata(ancestor) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(driver_error(format!(
                        "cannot resolve native artifact symlink {}: {canonical_error}",
                        ancestor.display()
                    )));
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        && canonical_error.kind() == std::io::ErrorKind::NotFound => {}
                _ => {
                    return Err(driver_error(format!(
                        "cannot resolve native artifact path {}: {canonical_error}",
                        ancestor.display()
                    )));
                }
            }
            let name = ancestor
                .file_name()
                .ok_or_else(|| driver_error("cannot resolve native artifact path"))?;
            tail.push(name.to_os_string());
            ancestor = ancestor
                .parent()
                .ok_or_else(|| driver_error("native artifact path has no parent"))?;
        };
        for component in tail.iter().rev() {
            resolved.push(component);
        }
        Ok(resolved)
    }
    Ok(resolve(left)? == resolve(right)?)
}

pub fn compile_with_function_sections(
    inputs: &[PathBuf],
    options: &CompileOptions,
    function_sections: bool,
) -> Result<CompileOutput, Diagnostic> {
    compile_with_object_sections(inputs, options, function_sections, false)
}

/// Compile ordinary O-core with optional ELF section granularity. Explicit
/// source link sections retain their names and placement. Linker roots and
/// reachability, not source visibility, decide what a later GC link retains.
pub fn compile_with_object_sections(
    inputs: &[PathBuf],
    options: &CompileOptions,
    function_sections: bool,
    data_sections: bool,
) -> Result<CompileOutput, Diagnostic> {
    compile_with_byte_planner(
        inputs,
        options,
        function_sections,
        data_sections,
        Some(super::finite_lower::direct),
    )
}

/// Compile with a finite-domain planner at the composition boundary.
/// Every proposed byte is checked against the verified MIR evaluator.
/// None selects reference emission for comparison or constrained targets.
pub fn compile_with_byte_planner(
    inputs: &[PathBuf],
    options: &CompileOptions,
    function_sections: bool,
    data_sections: bool,
    planner: Option<BytePlanner>,
) -> Result<CompileOutput, Diagnostic> {
    if inputs.is_empty() {
        return Err(driver_error("at least one .oc input is required"));
    }
    if data_sections
        && !matches!(
            options.emit,
            EmitKind::Assembly | EmitKind::Object | EmitKind::Executable
        )
    {
        return Err(driver_error(
            "data sections require assembly, object or executable output",
        ));
    }
    let mut parsed = Vec::new();
    for path in inputs {
        let file = path.display().to_string();
        parser::reject_orchestration_input(&file, None)?;
        let source = fs::read_to_string(path).map_err(|error| Diagnostic {
            file: file.clone(),
            span: Span::default(),
            message: format!("failed to read source: {error}"),
        })?;
        if super::mir_file::looks_like_document(&source) {
            return Err(driver_error(format!(
                "{file} is a serialized O-core MIR document, not `.oc` source; pass --input-kind ocore-mir"
            )));
        }
        parsed.push((file.clone(), parser::parse(&file, &source)?));
    }

    if options.emit == EmitKind::Ast {
        write_text(&options.output, &format!("{parsed:#?}"))?;
        return Ok(CompileOutput {
            output: options.output.clone(),
            assembly: None,
        });
    }

    let hir = typeck::check(&parsed)?;
    if options.emit == EmitKind::Hir {
        write_text(&options.output, &hir_text(&hir))?;
        return Ok(CompileOutput {
            output: options.output.clone(),
            assembly: None,
        });
    }

    let mir = mir::lower(&hir)?;
    emit_from_mir(
        &hir,
        &mir,
        options,
        function_sections,
        data_sections,
        planner,
    )
}

/// Compile one serialized O-core MIR document (`ocore-mir-v1`).
///
/// The document is decoded, required to be in canonical encoding and
/// structurally verified before any output is produced. From there it takes
/// exactly the backend path that `.oc` sources take after lowering.
pub fn compile_mir_file(
    input: &Path,
    options: &CompileOptions,
    function_sections: bool,
    data_sections: bool,
) -> Result<CompileOutput, Diagnostic> {
    compile_mir_file_with_byte_planner(
        input,
        options,
        function_sections,
        data_sections,
        Some(super::finite_lower::direct),
    )
}

/// Compile with a finite-domain planner at the composition boundary.
/// Every proposed byte is checked against the verified MIR evaluator.
/// None selects reference emission for comparison or constrained targets.
pub fn compile_mir_file_with_byte_planner(
    input: &Path,
    options: &CompileOptions,
    function_sections: bool,
    data_sections: bool,
    planner: Option<BytePlanner>,
) -> Result<CompileOutput, Diagnostic> {
    if data_sections
        && !matches!(
            options.emit,
            EmitKind::Assembly | EmitKind::Object | EmitKind::Executable
        )
    {
        return Err(driver_error(
            "data sections require assembly, object or executable output",
        ));
    }
    if matches!(options.emit, EmitKind::Ast | EmitKind::Hir) {
        return Err(driver_error(
            "serialized O-core MIR has no .oc AST/HIR; use --emit mir or mir-file",
        ));
    }
    let file = input.display().to_string();
    let bytes = fs::read(input).map_err(|error| Diagnostic {
        file: file.clone(),
        span: Span::default(),
        message: format!("failed to read O-core MIR: {error}"),
    })?;
    let (hir, mir) = super::mir_file::MirDocument::read(&bytes).map_err(|message| Diagnostic {
        file,
        span: Span::default(),
        message,
    })?;
    emit_from_mir(
        &hir,
        &mir,
        options,
        function_sections,
        data_sections,
        planner,
    )
}

/// Shared tail for every producer of O-core MIR: textual MIR, the serialized
/// document, or one target's assembly/object.
fn emit_from_mir(
    hir: &HirProgram,
    mir: &mir::MirProgram,
    options: &CompileOptions,
    function_sections: bool,
    data_sections: bool,
    planner: Option<BytePlanner>,
) -> Result<CompileOutput, Diagnostic> {
    if options.emit == EmitKind::Mir {
        write_text(&options.output, &mir.to_text(hir))?;
        return Ok(CompileOutput {
            output: options.output.clone(),
            assembly: None,
        });
    }
    if options.emit == EmitKind::MirFile {
        // The writer verifies, encodes and reads its own bytes back, so a
        // document this compiler publishes is one this compiler accepts.
        let bytes = super::mir_file::MirDocument::publish(hir, mir).map_err(driver_error)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|error| driver_error(format!("O-core MIR is not UTF-8: {error}")))?;
        write_text(&options.output, text)?;
        return Ok(CompileOutput {
            output: options.output.clone(),
            assembly: None,
        });
    }

    // An executable keeps only the sections its entry point reaches.
    let closed = options.emit == EmitKind::Executable;
    let assembly = planned_assembly(
        hir,
        mir,
        options.target,
        function_sections || closed,
        data_sections || closed,
        planner,
    )?;
    if options.emit == EmitKind::Assembly {
        write_text(&options.output, &assembly)?;
        return Ok(CompileOutput {
            output: options.output.clone(),
            assembly: Some(options.output.clone()),
        });
    }
    if options.emit == EmitKind::Executable {
        reject_exe_asm_syntax(hir, mir, options.target)?;
        reject_exe_returning_entry(hir, mir)?;
        reject_exe_register_named_symbols(hir, options.target)?;
        reject_exe_shared_output(options)?;
        return super::native_exe::emit_executable(options, hir, &assembly);
    }

    emit_object(options, &assembly, None, false)
}

/// The executable must not take the place of the assembly retained beside it.
fn reject_exe_shared_output(options: &CompileOptions) -> Result<(), Diagnostic> {
    if !options.keep_assembly {
        return Ok(());
    }
    let assembly = options.output.with_extension("s");
    // Some file systems do not distinguish program.s and program.S.
    let alike = assembly.as_os_str().eq_ignore_ascii_case(&options.output);
    if alike || paths_alias(&options.output, &assembly)? {
        return Err(driver_error(
            "executable output and retained assembly must be distinct files",
        ));
    }
    Ok(())
}

/// The inline assembly of an executable holds instructions, labels and data,
/// one on each line. Anything else could move or hide the lines around it, so
/// it is refused even where nothing reaches it.
fn reject_exe_asm_syntax(
    hir: &HirProgram,
    mir: &mir::MirProgram,
    target: Target,
) -> Result<(), Diagnostic> {
    for function in &mir.functions {
        let instructions = function.blocks.iter().flat_map(|block| &block.instructions);
        for instruction in instructions {
            let mir::Instruction::Asm { template, .. } = instruction else {
                continue;
            };
            let acting = |line| super::native_exe::acting_syntax(target, line);
            if let Some(found) = template.lines().find_map(acting) {
                return Err(driver_error(format!(
                    "native executable emission refuses `{found}` in the inline assembly of `{}`: only instructions, labels and data are supported there, one on each line",
                    hir.functions[function.source].symbol
                )));
            }
        }
    }
    Ok(())
}

/// A `_start` declared `-> never` gets no code after it, so it must not
/// return. The type checker guarantees that for source, but a verified MIR
/// document (--input-kind ocore-mir) may carry a Return in a Never function.
fn reject_exe_returning_entry(hir: &HirProgram, mir: &mir::MirProgram) -> Result<(), Diagnostic> {
    for function in &mir.functions {
        let source = &hir.functions[function.source];
        if source.symbol == "_start"
            && matches!(hir.types.types[source.result], Type::Never)
            && function
                .blocks
                .iter()
                .any(|block| matches!(block.terminator, mir::Terminator::Return(_)))
        {
            return Err(driver_error(
                "native executable emission refuses a _start declared `-> never` whose body contains a return",
            ));
        }
    }
    Ok(())
}

/// The x86-64 exe path re-reads codegen assembly text, where a direct call is
/// spelled `call {symbol}`. A symbol spelled like a register (a `@no_mangle`
/// function named `rcx`, for example) would be read back as a register and
/// encoded as an indirect call, so the exe path refuses such symbols.
fn reject_exe_register_named_symbols(hir: &HirProgram, target: Target) -> Result<(), Diagnostic> {
    if !matches!(target, Target::X86_64UnknownNone) {
        return Ok(());
    }
    let symbols = hir
        .functions
        .iter()
        .map(|function| function.symbol.as_str())
        .chain(hir.statics.iter().map(|item| item.symbol.as_str()));
    for symbol in symbols {
        if super::native_exe_x86_64::parse_reg(symbol).is_some() {
            return Err(driver_error(format!(
                "native executable emission refuses the symbol `{}`: it has the name of an x86-64 register, so the generated assembly would read it as a register (for example `call {}`); rename it",
                symbol, symbol
            )));
        }
    }
    Ok(())
}

fn planned_assembly(
    hir: &HirProgram,
    mir: &mir::MirProgram,
    target: Target,
    function_sections: bool,
    data_sections: bool,
    planner: Option<BytePlanner>,
) -> Result<String, Diagnostic> {
    // Retain original diagnostics even for malformed serialized inputs.
    // If the replacement cannot be verified or emitted, use that same output.
    let emit = |h: &HirProgram, m: &mir::MirProgram| {
        mir_assembly(h, m, target, function_sections, data_sections)
    };
    let original = emit(hir, mir)?;
    if let Some((h, m)) = planner.and_then(|plan| super::finite_lower::lower(hir, mir, plan)) {
        if let Ok(replacement) = emit(&h, &m) {
            return Ok(replacement);
        }
    }
    Ok(original)
}

/// One target's assembly for verified O-core MIR. Every MIR producer reaches
/// the backends through here.
fn mir_assembly(
    hir: &HirProgram,
    mir: &mir::MirProgram,
    target: Target,
    function_sections: bool,
    data_sections: bool,
) -> Result<String, Diagnostic> {
    match target {
        Target::X86_64UnknownNone => {
            codegen::emit_assembly_with_object_sections(hir, mir, function_sections, data_sections)
        }
        Target::Aarch64UnknownNone => codegen_aarch64::emit_assembly_with_object_sections(
            hir,
            mir,
            function_sections,
            data_sections,
        ),
        Target::Riscv64UnknownNone => codegen_riscv64::emit_assembly_with_object_sections(
            hir,
            mir,
            function_sections,
            data_sections,
        ),
    }
}

fn native_block_labels_required(module: &super::native_ir::NativeModule) -> bool {
    // Retain exact local landing labels for encoded BTI artifact verification.
    if module.aarch64_branch_protection.is_some() {
        return true;
    }
    use super::native_ir::{Operand, Terminator};
    fn contains_block(value: &Operand) -> bool {
        let mut pending = vec![value];
        while let Some(value) = pending.pop() {
            match value {
                Operand::BlockAddress { .. } => return true,
                Operand::PointerToInteger { pointer, .. } => pending.push(pointer),
                Operand::Aggregate { elements, .. } => pending.extend(elements),
                _ => {}
            }
        }
        false
    }
    module.globals.iter().any(|global| {
        global.initializer.as_ref().is_some_and(|initializer| {
            initializer
                .relocations
                .iter()
                .any(|relocation| relocation.block.is_some())
        })
    }) || module
        .functions
        .iter()
        .flat_map(|function| &function.blocks)
        .any(|block| {
            matches!(block.terminator, Terminator::IndirectBranch { .. })
                || block.instructions.iter().any(|instruction| {
                    super::native_verify::instruction_operands(&instruction.operation)
                        .into_iter()
                        .any(contains_block)
                })
                || super::native_verify::terminator_operands(&block.terminator)
                    .into_iter()
                    .any(contains_block)
        })
}

fn object_assembler_abi(
    target: Target,
    imported_abi: Option<&str>,
) -> Result<MachineAbi, Diagnostic> {
    MachineAbi::from_frontend(target, imported_abi).ok_or_else(|| {
        driver_error(format!(
            "unsupported imported assembler ABI `{}` for {}",
            imported_abi.unwrap_or_default(),
            target.architecture()
        ))
    })
}

fn emit_object(
    options: &CompileOptions,
    assembly: &str,
    imported_abi: Option<&str>,
    retain_block_labels: bool,
) -> Result<CompileOutput, Diagnostic> {
    let abi = object_assembler_abi(options.target, imported_abi)?;
    if let Some(parent) = options.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| driver_error(format!("failed to create {}: {e}", parent.display())))?;
        }
    }
    // the scratch dir is removed when this guard drops, including on a panic.
    let mut scratch = None;
    let assembly_path = if options.keep_assembly {
        let path = options.output.with_extension("s");
        fs::write(&path, assembly)
            .map_err(|e| driver_error(format!("failed to write {}: {e}", path.display())))?;
        path
    } else {
        let dir = PrivateScratch::new()?;
        let path = dir.0.join("module.s");
        write_new_private(&path, assembly)?;
        scratch = Some(dir);
        path
    };

    let clang = which::which("clang").map_err(|_| {
        driver_error(format!(
            "clang is required to assemble {} ELF objects",
            options.target.architecture()
        ))
    })?;
    let mut command = object_assembler_command(&clang, abi, retain_block_labels);
    let output = command
        .arg(&assembly_path)
        .arg("-o")
        .arg(&options.output)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| driver_error(format!("failed to run {}: {e}", clang.display())))?;

    drop(scratch);
    if !output.status.success() {
        return Err(driver_error(format!(
            "{} assembler failed:\n{}",
            options.target.architecture(),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(CompileOutput {
        output: options.output.clone(),
        assembly: options.keep_assembly.then_some(assembly_path),
    })
}

/// The argument list `emit_object` passes to the object assembler, with
/// `<in>` and `<out>` in place of the assembly and object paths. It is read
/// from the same command builder, so it cannot drift from what runs.
pub(crate) fn object_assembler_argv(
    target: Target,
    imported_abi: Option<&str>,
    retain_block_labels: bool,
) -> Result<Vec<String>, Diagnostic> {
    let abi = object_assembler_abi(target, imported_abi)?;
    let command = object_assembler_command(Path::new("clang"), abi, retain_block_labels);
    let mut argv = vec!["clang".to_owned()];
    for arg in command.get_args() {
        argv.push(
            arg.to_str()
                .ok_or_else(|| driver_error("object assembler argv must be UTF-8"))?
                .to_owned(),
        );
    }
    argv.extend(["<in>", "-o", "<out>"].map(str::to_owned));
    Ok(argv)
}

fn object_assembler_command(clang: &Path, abi: MachineAbi, retain_block_labels: bool) -> Command {
    let mut command = Command::new(clang);
    command.args([
        "-target",
        abi.target().triple(),
        "-ffreestanding",
        "-fno-stack-protector",
        "-c",
        "-x",
        "assembler",
    ]);
    if retain_block_labels {
        // The independent object inventory binds verified BlockLabel map sites
        // to local ELF identities. A folded section offset alone cannot identify
        // an original block. Keep the ordinary emission command unchanged.
        command.arg("-Wa,-L");
    }
    command.args(abi.assembler_flags());
    command
}

/// In-process authority minted only by exact object reproduction below. There
/// is deliberately no Deserialize implementation or public field constructor.
/// This binds an artifact to the selected assembler's result; it does not prove
/// the assembler's correctness or its shared-library/dependency closure.
pub struct NativeObjectReproduction {
    target: Target,
    module_json: Vec<u8>,
    assembly: String,
    input_directory: PathBuf,
    inputs_before: ReproductionInputSnapshot,
    inputs_after: ReproductionInputSnapshot,
    object: Vec<u8>,
    assembler_invoked: PathBuf,
    assembler_resolved: PathBuf,
    assembler_sha256: String,
    environment: (Option<std::ffi::OsString>, Option<std::ffi::OsString>),
    receipt: serde_json::Value,
}

#[derive(serde::Serialize)]
struct ReproductionInputObservation {
    path: PathBuf,
    expected_sha256: String,
    expected_bytes: usize,
    observed_sha256: Option<String>,
    observed_bytes: Option<usize>,
    read_error: Option<String>,
    exact_match: bool,
    retained_mismatch: Option<PathBuf>,
}

#[derive(serde::Serialize)]
struct ReproductionInputSnapshot {
    module: ReproductionInputObservation,
    assembly: ReproductionInputObservation,
}

impl ReproductionInputSnapshot {
    fn matches(&self) -> bool {
        self.module.exact_match && self.assembly.exact_match
    }
}

/// Observe full bytes, not merely the expected in-memory digest. These checks
/// do not seal the files or prevent a change-and-restore race during assembly.
fn observe_reproduction_inputs(
    directory: &Path,
    module: &[u8],
    assembly: &[u8],
    phase: &str,
) -> Result<ReproductionInputSnapshot, Diagnostic> {
    fn observe(
        path: PathBuf,
        expected: &[u8],
        mismatch: PathBuf,
    ) -> Result<ReproductionInputObservation, Diagnostic> {
        let mut observation = ReproductionInputObservation {
            path: path.clone(),
            expected_sha256: hex::encode(Sha256::digest(expected)),
            expected_bytes: expected.len(),
            observed_sha256: None,
            observed_bytes: None,
            read_error: None,
            exact_match: false,
            retained_mismatch: None,
        };
        match fs::read(&path) {
            Ok(bytes) => {
                observation.observed_sha256 = Some(hex::encode(Sha256::digest(&bytes)));
                observation.observed_bytes = Some(bytes.len());
                observation.exact_match = bytes == expected;
                if !observation.exact_match {
                    fs::write(&mismatch, &bytes).map_err(|error| {
                        driver_error(format!("retain changed reproduction input: {error}"))
                    })?;
                    observation.retained_mismatch = Some(mismatch);
                }
            }
            Err(error) => observation.read_error = Some(error.to_string()),
        }
        Ok(observation)
    }
    let snapshot = ReproductionInputSnapshot {
        module: observe(
            directory.join("module.native.json"),
            module,
            directory.join(format!("{phase}-module.observed.json")),
        )?,
        assembly: observe(
            directory.join("module.s"),
            assembly,
            directory.join(format!("{phase}-assembly.observed.s")),
        )?,
    };
    fs::write(
        directory.join(format!("inputs-{phase}.json")),
        serde_json::to_vec_pretty(&snapshot).map_err(|error| {
            driver_error(format!(
                "serialize reproduction input observations: {error}"
            ))
        })?,
    )
    .map_err(|error| driver_error(format!("retain reproduction input observations: {error}")))?;
    Ok(snapshot)
}

fn selected_object_assembler() -> Result<(PathBuf, PathBuf, String), Diagnostic> {
    // This is the existing compiler-owned selection policy, not an executable
    // or expected digest supplied by a witness/receipt caller.
    let invoked = which::which("clang")
        .map_err(|_| driver_error("clang is required for independent object reproduction"))?;
    let resolved = invoked
        .canonicalize()
        .map_err(|error| driver_error(format!("resolve selected assembler: {error}")))?;
    let bytes = fs::read(&resolved)
        .map_err(|error| driver_error(format!("pin selected assembler: {error}")))?;
    Ok((invoked, resolved, hex::encode(Sha256::digest(&bytes))))
}

impl NativeObjectReproduction {
    pub fn receipt(&self) -> &serde_json::Value {
        &self.receipt
    }

    /// Rebind private observed bytes, never a supplied success flag/digest.
    pub fn verify(
        &self,
        module: &super::native_ir::NativeModule,
        target: Target,
        object: &[u8],
    ) -> Result<(), Diagnostic> {
        if target != self.target || module.to_json()? != self.module_json || object != self.object {
            return Err(driver_error(
                "independent object reproduction module/target/object mismatch",
            ));
        }
        let (assembly, _) = super::native_codegen::emit_with_map(module, target)?;
        if assembly != self.assembly {
            return Err(driver_error(
                "independent object reproduction assembly changed",
            ));
        }
        if !self.inputs_before.matches() || !self.inputs_after.matches() {
            return Err(driver_error(
                "independent object reproduction has unbound input observations",
            ));
        }
        let current_inputs = observe_reproduction_inputs(
            &self.input_directory,
            &self.module_json,
            self.assembly.as_bytes(),
            &format!("verify-{}", monotonic_nonce()),
        )?;
        if !current_inputs.matches() {
            return Err(driver_error(format!(
                "on-disk reproduction inputs changed; see {}",
                self.input_directory.display()
            )));
        }
        let (invoked, resolved, sha256) = selected_object_assembler()?;
        if invoked != self.assembler_invoked
            || resolved != self.assembler_resolved
            || sha256 != self.assembler_sha256
            || self.environment
                != (
                    std::env::var_os("PATH"),
                    std::env::var_os("LD_LIBRARY_PATH"),
                )
        {
            return Err(driver_error(
                "independent object reproduction assembler/environment changed",
            ));
        }
        Ok(())
    }
}

/// Independently regenerate verified MIR assembly and reproduce exact object
/// bytes under the compiler-owned selected/pinned assembler and ABI. Every
/// attempted invocation and its raw output remain in a fresh evidence directory.
/// A mismatch is an unmet gate; no symbol/section/path normalization is allowed.
pub fn reproduce_native_object(
    module: &super::native_ir::NativeModule,
    target: Target,
    supplied_object: &[u8],
    evidence_root: &Path,
) -> Result<NativeObjectReproduction, Diagnostic> {
    let (assembly, map) = super::native_codegen::emit_with_map(module, target)?;
    let module_json = module.to_json()?;
    let abi = object_assembler_abi(target, module.target.abi.as_deref())?;
    let (invoked, resolved, assembler_sha256) = selected_object_assembler()?;
    let environment = (
        std::env::var_os("PATH"),
        std::env::var_os("LD_LIBRARY_PATH"),
    );
    let directory = evidence_root.join(format!(
        "attempt-{}-{}",
        std::process::id(),
        monotonic_nonce()
    ));
    fs::create_dir_all(&directory)
        .map_err(|error| driver_error(format!("create object reproduction evidence: {error}")))?;
    let directory = directory
        .canonicalize()
        .map_err(|error| driver_error(format!("resolve object reproduction evidence: {error}")))?;
    let assembly_path = directory.join("module.s");
    let object_path = directory.join("module.o");
    fs::write(directory.join("module.native.json"), &module_json)
        .and_then(|_| fs::write(&assembly_path, &assembly))
        .map_err(|error| driver_error(format!("retain object reproduction inputs: {error}")))?;
    let mut command = object_assembler_command(&invoked, abi, native_block_labels_required(module));
    command.arg(&assembly_path).arg("-o").arg(&object_path);
    let argv: Vec<_> = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|arg| {
            arg.to_str()
                .map(str::to_owned)
                .ok_or_else(|| driver_error("object reproduction argv must be lossless UTF-8"))
        })
        .collect::<Result<_, _>>()?;
    let cwd = std::env::current_dir()
        .map_err(|error| driver_error(format!("resolve object reproduction cwd: {error}")))?;
    command.current_dir(&cwd);
    let inputs_before =
        observe_reproduction_inputs(&directory, &module_json, assembly.as_bytes(), "before")?;
    let invocation = serde_json::json!({
        "format":"ocore-independent-object-invocation-v1",
        "module_sha256":hex::encode(Sha256::digest(&module_json)),
        "module_path":directory.join("module.native.json"),"target":target.name(),
        "frontend_target_and_profiles":module.target,"semantics":module.semantics,
        "assembly_sha256":map.assembly_sha256,"assembly_path":assembly_path,
        "assembler_selection_policy":"ocore-driver-which-clang-v1",
        "assembler_invoked":invoked,"assembler_resolved":resolved,"assembler_sha256":assembler_sha256,
        "argv":argv,"cwd":cwd,"PATH":environment.0,"LD_LIBRARY_PATH":environment.1,
        "object_path":object_path,"supplied_object_sha256":hex::encode(Sha256::digest(supplied_object)),
        "evidence_directory":directory,"inputs_before":inputs_before,
        "input_file_guard_scope":"full-byte observations; no sealed-file or TOCTOU protection"
    });
    fs::write(
        directory.join("invocation.json"),
        serde_json::to_vec_pretty(&invocation)
            .map_err(|error| driver_error(format!("serialize object invocation: {error}")))?,
    )
    .map_err(|error| driver_error(format!("retain object invocation before launch: {error}")))?;
    if !inputs_before.matches() {
        let failure = serde_json::json!({"format":"ocore-independent-object-reproduction-v1",
            "status":"not_launched_input_drift","invocation":"invocation.json",
            "inputs_before":inputs_before,"proof_minted":false,
            "input_file_guard_scope":"full-byte observations; no sealed-file or TOCTOU protection"});
        fs::write(
            directory.join("receipt.json"),
            serde_json::to_vec_pretty(&failure).map_err(|error| {
                driver_error(format!("serialize changed-input receipt: {error}"))
            })?,
        )
        .map_err(|error| driver_error(format!("retain changed-input receipt: {error}")))?;
        return Err(driver_error(format!(
            "on-disk reproduction inputs changed before launch; see {}",
            directory.display()
        )));
    }
    let launched = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let output = match launched {
        Ok(output) => output,
        Err(error) => {
            let inputs_after = observe_reproduction_inputs(
                &directory,
                &module_json,
                assembly.as_bytes(),
                "after-launch-error",
            )?;
            let failure = serde_json::json!({"format":"ocore-independent-object-launch-failure-v1",
                "status":"spawn_failed","error":error.to_string(),"kind":format!("{:?}",error.kind()),
                "raw_os_error":error.raw_os_error(),"invocation":"invocation.json","proof_minted":false,
                "inputs_before":inputs_before,"inputs_after":inputs_after});
            fs::write(
                directory.join("launch-error.json"),
                serde_json::to_vec_pretty(&failure).map_err(|error| {
                    driver_error(format!("serialize object launch failure: {error}"))
                })?,
            )
            .map_err(|error| driver_error(format!("retain object launch failure: {error}")))?;
            return Err(driver_error(format!(
                "launch independent object reproduction failed: {error}; see {}",
                directory.display()
            )));
        }
    };
    let inputs_after =
        observe_reproduction_inputs(&directory, &module_json, assembly.as_bytes(), "after")?;
    fs::write(directory.join("stdout"), &output.stdout)
        .and_then(|_| fs::write(directory.join("stderr"), &output.stderr))
        .map_err(|error| driver_error(format!("retain object reproduction output: {error}")))?;
    let reproduced = fs::read(&object_path).ok();
    let stable = selected_object_assembler().is_ok_and(|identity| {
        identity == (invoked.clone(), resolved.clone(), assembler_sha256.clone())
    }) && environment
        == (
            std::env::var_os("PATH"),
            std::env::var_os("LD_LIBRARY_PATH"),
        );
    let exact = reproduced.as_deref() == Some(supplied_object);
    let receipt = serde_json::json!({
        "format":"ocore-independent-object-reproduction-v1",
        "module_sha256":hex::encode(Sha256::digest(&module_json)),"target":target.name(),
        "frontend_target_and_profiles":module.target,"semantics":module.semantics,
        "assembly_sha256":map.assembly_sha256,"assembly_map":map,
        "assembler_selection_policy":"ocore-driver-which-clang-v1",
        "assembler_invoked":invoked,"assembler_resolved":resolved,"assembler_sha256":assembler_sha256,
        "argv":argv,"cwd":cwd,"PATH":environment.0,"LD_LIBRARY_PATH":environment.1,
        "status":output.status.code(),"assembler_stable":stable,
        "stdout_sha256":hex::encode(Sha256::digest(&output.stdout)),
        "stderr_sha256":hex::encode(Sha256::digest(&output.stderr)),
        "supplied_object_sha256":hex::encode(Sha256::digest(supplied_object)),
        "reproduced_object_sha256":reproduced.as_ref().map(|bytes| hex::encode(Sha256::digest(bytes))),
        "exact_byte_identity":exact,"evidence_directory":directory,
        "inputs_before":inputs_before,"inputs_after":inputs_after,
        "input_files_match_verified_bytes":inputs_before.matches() && inputs_after.matches(),
        "input_file_guard_scope":"full-byte observations; no sealed-file or TOCTOU protection",
        "assembler_correctness_qualified":false,"assembler_shared_library_closure_qualified":false,
        "native_execution_qualified":false
    });
    fs::write(
        directory.join("receipt.json"),
        serde_json::to_vec_pretty(&receipt).map_err(|error| {
            driver_error(format!("serialize object reproduction receipt: {error}"))
        })?,
    )
    .map_err(|error| driver_error(format!("retain object reproduction receipt: {error}")))?;
    if !output.status.success()
        || !stable
        || !exact
        || !inputs_before.matches()
        || !inputs_after.matches()
    {
        return Err(driver_error(format!(
            "independent exact object reproduction failed; see {}",
            directory.display()
        )));
    }
    Ok(NativeObjectReproduction {
        target,
        module_json,
        assembly,
        input_directory: directory,
        inputs_before,
        inputs_after,
        object: reproduced.unwrap(),
        assembler_invoked: invoked,
        assembler_resolved: resolved,
        assembler_sha256,
        environment,
        receipt,
    })
}

fn write_text(path: &Path, text: &str) -> Result<(), Diagnostic> {
    if path == Path::new("-") {
        print!("{text}");
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| driver_error(format!("failed to create {}: {e}", parent.display())))?;
        }
    }
    fs::write(path, text)
        .map_err(|e| driver_error(format!("failed to write {}: {e}", path.display())))
}

fn hir_text(hir: &HirProgram) -> String {
    let mut out = String::from("; O-core resolved typed HIR\n; layouts\n");
    for def in &hir.types.structs {
        out.push_str(&format!(
            "struct {} size={} align={}{}\n",
            def.name,
            def.layout.size,
            def.layout.align,
            if def.packed { " packed" } else { "" }
        ));
        for field in &def.fields {
            out.push_str(&format!(
                "  +{} {}: {}\n",
                field.offset,
                field.name,
                hir.types.name(field.ty)
            ));
        }
    }
    for def in &hir.types.enums {
        out.push_str(&format!(
            "enum {} size={} align={} tag={} payload_offset={}\n",
            def.name, def.layout.size, def.layout.align, def.tag_size, def.payload_offset
        ));
    }
    out.push_str("; functions\n");
    for function in &hir.functions {
        out.push_str(&format!(
            "{}fn {}({}) -> {} abi={:?} symbol={}\n",
            if function.unsafe_ { "unsafe " } else { "" },
            function.qualified_name,
            function
                .params
                .iter()
                .map(|id| {
                    let local = &function.locals[*id];
                    format!("{}: {}", local.name, hir.types.name(local.ty))
                })
                .collect::<Vec<_>>()
                .join(", "),
            hir.types.name(function.result),
            function.abi,
            function.symbol
        ));
    }
    out.push_str("; static types\n");
    for static_ in &hir.statics {
        let class = match hir.types.types[static_.ty] {
            Type::Array { .. } => "aggregate",
            _ => "scalar",
        };
        out.push_str(&format!(
            "static {}: {} ({class}) symbol={}\n",
            static_.qualified_name,
            hir.types.name(static_.ty),
            static_.symbol
        ));
    }
    out
}

static TEMP_NONCE: AtomicU64 = AtomicU64::new(0);

// ############################################################################
// private scratch for the transient assembly file
// ############################################################################

/// A fresh 0700 directory with a random name under the temp dir. why: the
/// old `ocorec-<pid>-<nanos>.s` name was predictable, the file was 0644,
/// and `fs::write` followed a planted symlink.
struct PrivateScratch(PathBuf);

impl PrivateScratch {
    fn new() -> Result<Self, Diagnostic> {
        use std::os::unix::fs::DirBuilderExt as _;
        let base = std::env::temp_dir();
        for _ in 0..16 {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random)
                .map_err(|e| driver_error(format!("no randomness for a scratch dir: {e}")))?;
            let dir = base.join(format!("ocorec-{}", hex::encode(random)));
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(driver_error(format!(
                        "failed to create {}: {e}",
                        dir.display()
                    )))
                }
            }
        }
        Err(driver_error(format!(
            "no free scratch dir name under {}",
            base.display()
        )))
    }
}

impl Drop for PrivateScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Write `text` to a file that must not exist yet, 0600, never through a
/// symlink.
fn write_new_private(path: &Path, text: &str) -> Result<(), Diagnostic> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| driver_error(format!("failed to create {}: {e}", path.display())))?;
    file.write_all(text.as_bytes())
        .map_err(|e| driver_error(format!("failed to write {}: {e}", path.display())))
}

fn monotonic_nonce() -> String {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let sequence = TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    format!("{timestamp}-{sequence}")
}

fn driver_error(message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        file: "<ocorec>".into(),
        span: Span::default(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn transient_assembly_lives_in_a_private_random_dir_that_is_removed() {
        use std::os::unix::fs::PermissionsExt as _;
        let first = PrivateScratch::new().unwrap();
        let second = PrivateScratch::new().unwrap();
        assert_ne!(first.0, second.0);
        let mode = fs::metadata(&first.0).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let path = first.0.join("module.s");
        write_new_private(&path, "nop\n").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // an existing file or a planted symlink is refused, not followed.
        assert!(write_new_private(&path, "again").is_err());
        let target = second.0.join("victim");
        std::os::unix::fs::symlink(&target, second.0.join("module.s")).unwrap();
        assert!(write_new_private(&second.0.join("module.s"), "x").is_err());
        assert!(!target.exists());
        let kept = first.0.clone();
        drop(first);
        assert!(!kept.exists());
    }

    use super::*;

    #[test]
    fn ordinary_object_section_api_preserves_old_wrappers_and_explicit_sections() {
        let scratch = PrivateScratch::new().unwrap();
        let source = scratch.0.join("sections.oc");
        fs::write(
            &source,
            r#"module api_sections;
@export @no_mangle static READONLY: u64 = 17;
@export @no_mangle static mut MUTABLE: u64 = 23;
@link_section(".data.exact") static mut EXACT: u64 = 31;
@export @no_mangle fn entry() -> u64 { return READONLY; }
"#,
        )
        .unwrap();
        for target in Target::ALL {
            let options = CompileOptions {
                target: *target,
                emit: EmitKind::Assembly,
                output: scratch.0.join("sections.s"),
                keep_assembly: false,
            };
            compile(std::slice::from_ref(&source), &options).unwrap();
            let ordinary = fs::read(&options.output).unwrap();
            compile_with_object_sections(std::slice::from_ref(&source), &options, false, false)
                .unwrap();
            assert_eq!(ordinary, fs::read(&options.output).unwrap());
            compile_with_function_sections(std::slice::from_ref(&source), &options, true).unwrap();
            let functions = fs::read(&options.output).unwrap();
            compile_with_object_sections(std::slice::from_ref(&source), &options, true, false)
                .unwrap();
            assert_eq!(functions, fs::read(&options.output).unwrap());
            compile_with_object_sections(std::slice::from_ref(&source), &options, true, true)
                .unwrap();
            let data = fs::read_to_string(&options.output).unwrap();
            assert!(data.contains(".section .rodata.ocore_static.READONLY,\"a\""));
            assert!(data.contains(".section .data.ocore_static.MUTABLE,\"aw\""));
            assert!(data.contains(".section .data.exact\n"));
            assert!(!data.contains("ocore_static._O_api_sections__EXACT"));
        }
    }

    #[test]
    fn object_section_api_rejects_non_machine_output_before_reading_input() {
        let scratch = PrivateScratch::new().unwrap();
        for emit in [EmitKind::Ast, EmitKind::Hir, EmitKind::Mir] {
            let output = scratch.0.join("must-not-exist");
            let options = CompileOptions {
                target: Target::X86_64UnknownNone,
                emit,
                output: output.clone(),
                keep_assembly: false,
            };
            let error = compile_with_object_sections(
                &[scratch.0.join("nonexistent-input.oc")],
                &options,
                false,
                true,
            )
            .unwrap_err();
            assert_eq!(
                error.message,
                "data sections require assembly, object or executable output"
            );
            assert!(!output.exists());
        }
    }

    #[test]
    fn compiles_an_elf64_relocatable_object() {
        let dir = std::env::temp_dir().join(format!("ocore-driver-test-{}", monotonic_nonce()));
        fs::create_dir_all(&dir).unwrap();
        let source = dir.join("kernel.oc");
        let object = dir.join("kernel.o");
        fs::write(
            &source,
            r#"
module kernel;
@export @no_mangle
unsafe fn kernel_main() -> never {
    unsafe { outb(0x3f8, b'O'); }
    loop { unsafe { halt(); } }
}
"#,
        )
        .unwrap();
        compile(
            &[source],
            &CompileOptions {
                target: Target::X86_64UnknownNone,
                emit: EmitKind::Object,
                output: object.clone(),
                keep_assembly: false,
            },
        )
        .unwrap();
        let bytes = fs::read(object).unwrap();
        assert_eq!(&bytes[..4], b"\x7fELF");
        assert_eq!(bytes[4], 2); // ELFCLASS64
        assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 62); // EM_X86_64
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn accepts_both_freestanding_target_aliases() {
        assert_eq!(
            Target::parse("x86_64-unknown-none-elf"),
            Some(Target::X86_64UnknownNone)
        );
        assert_eq!(
            Target::parse("aarch64-unknown-none"),
            Some(Target::Aarch64UnknownNone)
        );
        assert_eq!(
            Target::parse("aarch64-unknown-none-elf"),
            Some(Target::Aarch64UnknownNone)
        );
        assert_eq!(Target::parse("aarch64-linux-gnu"), None);
        for alias in [
            "riscv64-unknown-none",
            "riscv64-unknown-none-elf",
            "riscv64gc-unknown-none-elf",
        ] {
            assert_eq!(Target::parse(alias), Some(Target::Riscv64UnknownNone));
        }
        assert_eq!(Target::parse("riscv32-unknown-none"), None);
    }

    #[test]
    fn imported_rv64_integer_objects_preserve_declared_float_abi_marker() {
        let dir = std::env::temp_dir().join(format!(
            "ocore-riscv64-imported-abi-test-{}",
            monotonic_nonce()
        ));
        fs::create_dir_all(&dir).unwrap();
        for (name, abi, expected_flags) in [
            ("unspecified", None, 0),
            ("lp64", Some("lp64"), 0),
            ("lp64d", Some("lp64d"), 4),
        ] {
            let source = dir.join(format!("{name}.json"));
            let object = dir.join(format!("{name}.o"));
            fs::write(
                &source,
                serde_json::to_vec(&serde_json::json!({
                    "format":"ocore-native-module-v1", "name":"integer-abi-profile",
                    "target":{"triple":"riscv64-unknown-linux-gnu",
                              "data_layout":"e-p:64:64-i64:64", "pointer_bits":64,
                              "little_endian":true, "abi":abi},
                    "semantics":"llvm_defined_behavior_v1",
                    "types":[{"kind":"void"},{"kind":"int","bits":64}],
                    "globals":[],
                    "functions":[{"name":"answer", "linkage":"external",
                                  "signature":{"params":[], "result":1, "abi":"c",
                                               "variadic":false},
                                  "params":[], "entry":0,
                                  "blocks":[{"id":0, "instructions":[],
                                             "terminator":{"op":"return", "value":{
                                                 "kind":"int", "ty":1, "bits":"42"}}}]}],
                    "provenance":{"input_sha256":"0".repeat(64), "frontend":"test",
                                  "frontend_version":"1", "importer":"test",
                                  "importer_version":"1", "source_function_count":1,
                                  "source_global_count":0, "refinements":[]}
                }))
                .unwrap(),
            )
            .unwrap();
            compile_native_module(
                &source,
                &CompileOptions {
                    target: Target::Riscv64UnknownNone,
                    emit: EmitKind::Object,
                    output: object.clone(),
                    keep_assembly: false,
                },
            )
            .unwrap();
            let bytes = fs::read(object).unwrap();
            assert_eq!(u16::from_le_bytes(bytes[18..20].try_into().unwrap()), 243);
            let flags = u32::from_le_bytes(bytes[48..52].try_into().unwrap());
            assert_eq!(flags & !1, expected_flags, "lost imported {name} ABI");
        }
        let source = dir.join("ordinary.oc");
        let object = dir.join("ordinary.o");
        fs::write(
            &source,
            "module ordinary; @export @no_mangle fn answer() -> u64 { return 42; }",
        )
        .unwrap();
        compile(
            &[source],
            &CompileOptions {
                target: Target::Riscv64UnknownNone,
                emit: EmitKind::Object,
                output: object.clone(),
                keep_assembly: false,
            },
        )
        .unwrap();
        let bytes = fs::read(object).unwrap();
        let flags = u32::from_le_bytes(bytes[48..52].try_into().unwrap());
        assert_eq!(flags & !1, 0, "ordinary .oc changed from LP64");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn object_assembler_argv_is_the_command_emit_object_runs() {
        let common = [
            "-ffreestanding",
            "-fno-stack-protector",
            "-c",
            "-x",
            "assembler",
        ];
        for (target, abi, triple, flags) in [
            (
                Target::X86_64UnknownNone,
                None,
                "x86_64-unknown-none-elf",
                &[][..],
            ),
            (
                Target::Aarch64UnknownNone,
                None,
                "aarch64-unknown-none-elf",
                &[][..],
            ),
            (
                Target::Riscv64UnknownNone,
                None,
                "riscv64-unknown-none-elf",
                &["-march=rv64gc", "-mabi=lp64"][..],
            ),
            (
                Target::Riscv64UnknownNone,
                Some("lp64"),
                "riscv64-unknown-none-elf",
                &["-march=rv64gc", "-mabi=lp64"][..],
            ),
            (
                Target::Riscv64UnknownNone,
                Some("lp64d"),
                "riscv64-unknown-none-elf",
                &["-march=rv64gc", "-mabi=lp64d"][..],
            ),
        ] {
            for labels in [false, true] {
                let argv = object_assembler_argv(target, abi, labels).unwrap();
                let command = object_assembler_command(
                    Path::new("clang"),
                    object_assembler_abi(target, abi).unwrap(),
                    labels,
                );
                let args: Vec<String> = command
                    .get_args()
                    .map(|arg| arg.to_str().unwrap().to_owned())
                    .collect();
                assert_eq!(argv[0], "clang");
                assert_eq!(argv[1..argv.len() - 3], args[..]);
                assert_eq!(argv[argv.len() - 3..], ["<in>", "-o", "<out>"]);
                let mut expected = vec!["clang", "-target", triple];
                expected.extend(common);
                if labels {
                    expected.push("-Wa,-L");
                }
                expected.extend(flags);
                expected.extend(["<in>", "-o", "<out>"]);
                assert_eq!(argv, expected, "{target:?} {abi:?} {labels}");
            }
        }
        assert!(object_assembler_argv(Target::X86_64UnknownNone, Some("lp64d"), false).is_err());
    }

    #[test]
    fn assembler_abi_selection_rejects_unsupported_profiles() {
        for abi in ["lp64f", "lp64q", "ilp32", "LP64D", "", "lp64d "] {
            assert!(object_assembler_abi(Target::Riscv64UnknownNone, Some(abi)).is_err());
        }
        for target in [Target::X86_64UnknownNone, Target::Aarch64UnknownNone] {
            assert!(object_assembler_abi(target, None)
                .unwrap()
                .assembler_flags()
                .is_empty());
            assert!(object_assembler_abi(target, Some("lp64d")).is_err());
        }
    }

    #[test]
    fn compiles_an_aarch64_elf64_relocatable_object() {
        let dir =
            std::env::temp_dir().join(format!("ocore-aarch64-driver-test-{}", monotonic_nonce()));
        fs::create_dir_all(&dir).unwrap();
        let source = dir.join("answer.oc");
        let object = dir.join("answer.o");
        fs::write(
            &source,
            r#"
module answer;
static ANSWER: u64 = 42;
@export @no_mangle
fn answer() -> u64 {
    return ANSWER;
}
"#,
        )
        .unwrap();
        compile(
            &[source],
            &CompileOptions {
                target: Target::Aarch64UnknownNone,
                emit: EmitKind::Object,
                output: object.clone(),
                keep_assembly: false,
            },
        )
        .unwrap();
        let bytes = fs::read(object).unwrap();
        assert_eq!(&bytes[..4], b"\x7fELF");
        assert_eq!(bytes[4], 2); // ELFCLASS64
        assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 183); // EM_AARCH64
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn assembles_aarch64_calls_control_flow_memory_and_privileged_intrinsics() {
        let dir = std::env::temp_dir().join(format!(
            "ocore-aarch64-corpus-driver-test-{}",
            monotonic_nonce()
        ));
        fs::create_dir_all(&dir).unwrap();
        let source = dir.join("corpus.oc");
        let object = dir.join("corpus.o");
        fs::write(
            &source,
            r#"
module corpus;
static mut CELL: u64 = 7;

fn add(left: u64, right: u64) -> u64 {
    return left + right;
}

@export @no_mangle
unsafe fn exercise(pointer: *mut u64, left: u64, right: u64) -> u64 {
    let current: u64 = volatile_load(pointer);
    volatile_store(pointer, current + 1);
    let result: u64 = syscall1(9, current);
    if left < right {
        return add(result, left);
    }
    return result - right;
}

@export @no_mangle
unsafe fn idle() -> never {
    disable_interrupts();
    enable_interrupts();
    loop { halt(); }
}
"#,
        )
        .unwrap();
        compile(
            &[source],
            &CompileOptions {
                target: Target::Aarch64UnknownNone,
                emit: EmitKind::Object,
                output: object.clone(),
                keep_assembly: false,
            },
        )
        .unwrap();
        let bytes = fs::read(object).unwrap();
        assert_eq!(&bytes[..4], b"\x7fELF");
        assert_eq!(bytes[4], 2); // ELFCLASS64
        assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 183); // EM_AARCH64
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn aarch64_object_is_byte_reproducible_across_source_directories() {
        let dir =
            std::env::temp_dir().join(format!("ocore-aarch64-repro-test-{}", monotonic_nonce()));
        let first_dir = dir.join("first-root");
        let second_dir = dir.join("second-root");
        fs::create_dir_all(&first_dir).unwrap();
        fs::create_dir_all(&second_dir).unwrap();
        let source_text = r#"
module reproducible_aarch64;
static ANSWER: u64 = 42;
@export @no_mangle
fn answer() -> u64 {
    return ANSWER;
}
"#;
        let first_source = first_dir.join("input.oc");
        let second_source = second_dir.join("renamed.oc");
        let first_object = first_dir.join("first.o");
        let second_object = second_dir.join("second.o");
        fs::write(&first_source, source_text).unwrap();
        fs::write(&second_source, source_text).unwrap();

        for (source, output) in [
            (first_source, first_object.clone()),
            (second_source, second_object.clone()),
        ] {
            compile(
                &[source],
                &CompileOptions {
                    target: Target::Aarch64UnknownNone,
                    emit: EmitKind::Object,
                    output,
                    keep_assembly: false,
                },
            )
            .unwrap();
        }

        assert_eq!(
            fs::read(first_object).unwrap(),
            fs::read(second_object).unwrap(),
            "identical O-core modules emitted different AArch64 object bytes"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn ocore_object_is_byte_reproducible_across_source_directories() {
        let dir = std::env::temp_dir().join(format!("ocore-repro-test-{}", monotonic_nonce()));
        let first_dir = dir.join("first-root");
        let second_dir = dir.join("second-root");
        fs::create_dir_all(&first_dir).unwrap();
        fs::create_dir_all(&second_dir).unwrap();
        let source_text = r#"
module reproducible;
static ANSWER: u64 = 42;
@export @no_mangle
fn answer() -> u64 {
    return ANSWER;
}
"#;
        let first_source = first_dir.join("input.oc");
        let second_source = second_dir.join("renamed.oc");
        let first_object = first_dir.join("first.o");
        let second_object = second_dir.join("second.o");
        fs::write(&first_source, source_text).unwrap();
        fs::write(&second_source, source_text).unwrap();

        for (source, output) in [
            (first_source, first_object.clone()),
            (second_source, second_object.clone()),
        ] {
            compile(
                &[source],
                &CompileOptions {
                    target: Target::X86_64UnknownNone,
                    emit: EmitKind::Object,
                    output,
                    keep_assembly: false,
                },
            )
            .unwrap();
        }

        assert_eq!(
            fs::read(first_object).unwrap(),
            fs::read(second_object).unwrap(),
            "identical O-core modules emitted different object bytes"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_float_miscompilation_before_object_emission() {
        let dir =
            std::env::temp_dir().join(format!("ocore-float-regression-test-{}", monotonic_nonce()));
        fs::create_dir_all(&dir).unwrap();
        let source = dir.join("float.oc");
        let object = dir.join("float.o");
        fs::write(
            &source,
            r#"
module floats;
fn compare() -> bool {
    let x: f64 = 1 as f64;
    let y: f64 = 2 as f64;
    return x < y;
}
"#,
        )
        .unwrap();

        let error = compile(
            &[source],
            &CompileOptions {
                target: Target::X86_64UnknownNone,
                emit: EmitKind::Object,
                output: object.clone(),
                keep_assembly: false,
            },
        )
        .unwrap_err();

        assert!(error.message.contains("floating-point cast"));
        assert!(!object.exists(), "invalid float program emitted an object");
        let _ = fs::remove_dir_all(dir);
    }

    /// `emit_object` runs exactly the command `object_assembler_argv`
    /// reports, with the real paths in place of `<in>` and `<out>`. The test
    /// runs itself again as a child whose PATH selects a stand-in `clang`
    /// that records its arguments; this process's PATH is never changed, so
    /// concurrent tests keep the real assembler.
    #[cfg(unix)]
    #[test]
    fn object_assembler_argv_is_the_command_emit_object_runs_with_a_stand_in_assembler() {
        const CHILD: &str = "OCORE_DRIVER_TEST_STAND_IN_ASSEMBLER";
        let mut runs = Vec::new();
        for (target, abi) in [
            (Target::X86_64UnknownNone, None),
            (Target::Aarch64UnknownNone, None),
            (Target::Riscv64UnknownNone, None),
            (Target::Riscv64UnknownNone, Some("lp64")),
            (Target::Riscv64UnknownNone, Some("lp64d")),
        ] {
            for labels in [false, true] {
                for keep in [false, true] {
                    runs.push((target, abi, labels, keep));
                }
            }
        }
        let output = |directory: &Path, index: usize| directory.join(format!("run{index}.o"));

        if let Some(directory) = std::env::var_os(CHILD) {
            use std::os::unix::fs::PermissionsExt as _;
            let directory = PathBuf::from(directory);
            let bin = directory.join("bin");
            fs::create_dir(&bin).unwrap();
            // Shell builtins only: the child's PATH holds nothing else. The
            // last argument is the object path.
            let script = bin.join("clang");
            fs::write(
                &script,
                "#!/bin/sh\nfor last; do :; done\nprintf '%s\\n' \"$@\" > \"$last.argv\"\n: > \"$last\"\n",
            )
            .unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            for (index, (target, abi, labels, keep)) in runs.iter().enumerate() {
                let options = CompileOptions {
                    target: *target,
                    emit: EmitKind::Object,
                    output: output(&directory, index),
                    keep_assembly: *keep,
                };
                emit_object(&options, "\n", *abi, *labels).unwrap();
            }
            return;
        }

        let scratch = PrivateScratch::new().unwrap();
        let name = format!(
            "{}::object_assembler_argv_is_the_command_emit_object_runs_with_a_stand_in_assembler",
            module_path!().split_once("::").unwrap().1
        );
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--test-threads=1"])
            .env(CHILD, &scratch.0)
            .env("PATH", scratch.0.join("bin"))
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        assert!(
            String::from_utf8_lossy(&child.stdout).contains("1 passed"),
            "the child must run this test: {child:?}"
        );
        for (index, (target, abi, labels, keep)) in runs.into_iter().enumerate() {
            let object = output(&scratch.0, index);
            let recorded = object.with_extension("o.argv");
            let ran: Vec<String> = fs::read_to_string(&recorded)
                .unwrap_or_else(|error| panic!("{}: {error}", recorded.display()))
                .lines()
                .map(str::to_owned)
                .collect();
            let reported = object_assembler_argv(target, abi, labels).unwrap();
            assert_eq!(reported[0], "clang");
            let input_at = reported.iter().position(|argument| argument == "<in>");
            let input = if keep {
                object.with_extension("s").display().to_string()
            } else {
                // Without a retained assembly the input is a private temporary.
                input_at
                    .and_then(|at| ran.get(at - 1))
                    .filter(|argument| argument.ends_with("/module.s"))
                    .cloned()
                    .unwrap_or_else(|| "<a private module.s>".to_owned())
            };
            let expected: Vec<String> = reported[1..]
                .iter()
                .map(|argument| match argument.as_str() {
                    "<in>" => input.clone(),
                    "<out>" => object.display().to_string(),
                    other => other.to_owned(),
                })
                .collect();
            assert_eq!(
                ran, expected,
                "emit_object must run exactly the reported assembler argv: \
                 {target:?} {abi:?} labels={labels} keep={keep}"
            );
        }
    }
}
