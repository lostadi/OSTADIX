//! The opt-in NativeIR to MIR route and the route receipt.
//!
//! `compile_native_module_via_mir` lowers one verified pure-integer imported
//! module with [`native_mir_lower::lower`], which publishes and reads back an
//! `ocore-mir-v1` document, and hands the read-back programs to the same MIR
//! backends that `.oc` sources and serialized MIR documents use. It never
//! calls the default native emitter, and a refused module is not handed to it
//! either: there is no fallback.
//!
//! The receipt (`ocore-native-route-receipt-v1`) records which route produced
//! an artifact and binds it to its input, document, assembly and output bytes.
//! It is route attribution only. It is not semantic evidence, and neither
//! route qualifies anything by producing one.
//!
//! [`native_mir_lower::lower`]: super::super::native_mir_lower::lower

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use super::super::assembly::Wanted;
use super::super::native_ir::NativeModule;
use super::super::native_mir_lower::{
    self, ledger, LowerError, Refusal, Site, SymbolRecord, LOWERING_ID, PROFILE,
};
use super::{driver_error, paths_alias, CompileOptions, CompileOutput, Diagnostic, EmitKind};

pub const NATIVE_ROUTE_RECEIPT_FORMAT: &str = "ocore-native-route-receipt-v1";

/// The fixed `scope` of every receipt.
pub const NATIVE_ROUTE_RECEIPT_SCOPE: &str = "route attribution only; not semantic evidence";

/// What a caller states about one route invocation.
#[derive(Debug, Clone)]
pub struct NativeRouteRequest<'a> {
    /// Where to write the receipt; `None` writes none.
    pub receipt: Option<&'a Path>,
    /// Lowercase SHA-256 of the running compiler executable.
    pub compiler_sha256: String,
    /// The command's input kind, `native-ir` or `llvm-ir`.
    pub input_kind: &'a str,
    /// Lowercase SHA-256 of the exact bytes the user supplied. `None` means
    /// the module file the route reads is that input (`native-ir`); an LLVM
    /// import passes the digest of the original LLVM input here.
    pub input_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub enum NativeRouteError {
    /// The module is outside the admitted subset, failed verification, or hit
    /// an internal lowering defect. An `admitted: false` receipt lists them.
    Refused(Vec<Refusal>),
    /// Reading, assembling or writing failed. No receipt is written.
    Failed(Diagnostic),
}

impl std::fmt::Display for NativeRouteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusals) => {
                write!(f, "native MIR route refused: {}", refusal_summary(refusals))
            }
            Self::Failed(diagnostic) => f.write_str(&diagnostic.message),
        }
    }
}

impl std::error::Error for NativeRouteError {}

/// `<code>: <detail> (function F, block B, instruction I) and N more`, for
/// the first refusal; the location lists only the parts that are known.
pub fn refusal_summary(refusals: &[Refusal]) -> String {
    let Some(first) = refusals.first() else {
        return "no refusal recorded".into();
    };
    let mut text = format!("{}: {}", first.code, first.detail);
    let mut place = Vec::new();
    if let Some(function) = &first.function {
        place.push(format!("function {function}"));
    }
    if let Some(block) = first.block {
        place.push(format!("block {block}"));
    }
    if let Some(instruction) = first.instruction {
        place.push(format!("instruction {instruction}"));
    }
    if !place.is_empty() {
        text.push_str(&format!(" ({})", place.join(", ")));
    }
    if refusals.len() > 1 {
        text.push_str(&format!(" and {} more", refusals.len() - 1));
    }
    text
}

#[derive(Serialize)]
struct SourceTarget<'a> {
    triple: &'a str,
    abi: Option<&'a str>,
}

/// One receipt. Field order is the serialized order; there are no paths and
/// no timestamps, so equal inputs and compiler give equal bytes.
#[derive(Serialize)]
struct Receipt<'a> {
    format: &'static str,
    scope: &'static str,
    route: &'static str,
    admitted: bool,
    refusals: &'a [Refusal],
    compiler_sha256: &'a str,
    lowering: Option<&'static str>,
    profile: Option<&'static str>,
    ledger_sha256: Option<String>,
    input_kind: &'a str,
    input_sha256: &'a str,
    native_module_sha256: Option<String>,
    source_target: Option<SourceTarget<'a>>,
    target: &'static str,
    assembler_argv: Option<Vec<String>>,
    mir_document: Option<&'a str>,
    mir_document_sha256: Option<String>,
    assembly_sha256: Option<String>,
    artifact_kind: Option<&'static str>,
    artifact_sha256: Option<String>,
    artifact_bytes: Option<usize>,
    rules_used: Option<Vec<&'static str>>,
    rule_counts: Option<&'a BTreeMap<&'static str, usize>>,
    declared_differences: Option<Vec<&'static str>>,
    sites: Option<&'a [Site]>,
    symbols: Option<&'a [SymbolRecord]>,
    retained_without_code: Option<&'a [String]>,
    dropped_call_target_constraints: Option<usize>,
    guarded_divisions: Option<usize>,
}

impl<'a> Receipt<'a> {
    fn new(
        route: &'static str,
        request: &'a NativeRouteRequest<'a>,
        input_sha256: &'a str,
        module: Option<&'a NativeModule>,
        options: &CompileOptions,
    ) -> Result<Self, Diagnostic> {
        let native_module_sha256 = match module {
            Some(module) => Some(sha256(&module.to_json()?)),
            None => None,
        };
        let mir = route == "mir";
        Ok(Self {
            format: NATIVE_ROUTE_RECEIPT_FORMAT,
            scope: NATIVE_ROUTE_RECEIPT_SCOPE,
            route,
            admitted: false,
            refusals: &[],
            compiler_sha256: &request.compiler_sha256,
            lowering: mir.then_some(LOWERING_ID),
            profile: mir.then_some(PROFILE),
            ledger_sha256: mir.then(ledger::ledger_sha256),
            input_kind: request.input_kind,
            input_sha256,
            native_module_sha256,
            source_target: module.map(|module| SourceTarget {
                triple: &module.target.triple,
                abi: module.target.abi.as_deref(),
            }),
            target: options.target.name(),
            assembler_argv: None,
            mir_document: None,
            mir_document_sha256: None,
            assembly_sha256: None,
            artifact_kind: None,
            artifact_sha256: None,
            artifact_bytes: None,
            rules_used: None,
            rule_counts: None,
            declared_differences: None,
            sites: None,
            symbols: None,
            retained_without_code: None,
            dropped_call_target_constraints: None,
            guarded_divisions: None,
        })
    }

    /// Bind the artifact the route just wrote.
    fn bind_artifact(
        &mut self,
        options: &CompileOptions,
        assembly: &str,
        assembler_argv: Option<Vec<String>>,
    ) -> Result<(), Diagnostic> {
        let artifact = if options.output == Path::new("-") {
            // Only assembly may go to stdout; it is exactly these bytes.
            assembly.as_bytes().to_vec()
        } else {
            fs::read(&options.output).map_err(|error| {
                driver_error(format!(
                    "failed to read {} for the route receipt: {error}",
                    options.output.display()
                ))
            })?
        };
        self.admitted = true;
        self.assembler_argv = assembler_argv;
        self.assembly_sha256 = Some(sha256(assembly.as_bytes()));
        self.artifact_kind = Some(if options.emit == EmitKind::Assembly {
            "assembly"
        } else {
            "object"
        });
        self.artifact_sha256 = Some(sha256(&artifact));
        self.artifact_bytes = Some(artifact.len());
        Ok(())
    }

    fn write(&self, path: &Path) -> Result<(), Diagnostic> {
        let mut text = serde_json::to_string(self)
            .map_err(|error| driver_error(format!("failed to serialize route receipt: {error}")))?;
        text.push('\n');
        super::write_text(path, &text)
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Check and clear every file a route invocation with a receipt, or any
/// `--native-route mir` invocation, may write: the output, the retained
/// assembly and the receipt. None of them may name an input, the receipt may
/// not name an output, and none may name a `reserved` file (the running
/// compiler, a native map, a selected tool). Then the old files are removed,
/// so a refusal or failure cannot leave an earlier artifact or receipt
/// behind. Call this before import or compilation.
pub fn prepare_native_route_outputs(
    inputs: &[PathBuf],
    options: &CompileOptions,
    receipt: Option<&Path>,
    reserved: &[PathBuf],
) -> Result<(), Diagnostic> {
    let artifacts = check_native_route_outputs(inputs, options, receipt, reserved)?;
    for path in artifacts.iter().map(PathBuf::as_path).chain(receipt) {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(driver_error(format!(
                    "failed to remove stale {}: {error}",
                    path.display()
                )))
            }
        }
    }
    Ok(())
}

/// The checks of [`prepare_native_route_outputs`] without removing anything.
/// A caller that clears other outputs first (a native map) runs this before
/// them, so an aliased receipt is refused before any file is removed. Returns
/// the artifact paths the route may write, receipt excluded.
pub fn check_native_route_outputs(
    inputs: &[PathBuf],
    options: &CompileOptions,
    receipt: Option<&Path>,
    reserved: &[PathBuf],
) -> Result<Vec<PathBuf>, Diagnostic> {
    if receipt == Some(Path::new("-")) {
        return Err(driver_error("the route receipt requires an explicit file"));
    }
    let mut artifacts = Vec::new();
    if options.output != Path::new("-") {
        artifacts.push(options.output.clone());
    }
    if options.keep_assembly && options.emit == EmitKind::Object {
        let assembly = options.output.with_extension("s");
        if paths_alias(&options.output, &assembly)? {
            return Err(driver_error(
                "native output and retained assembly must be distinct files",
            ));
        }
        artifacts.push(assembly);
    }
    for artifact in &artifacts {
        for other in inputs.iter().chain(reserved) {
            if paths_alias(artifact, other)? {
                return Err(driver_error(
                    "native route artifacts must not overwrite an input module, map or the compiler",
                ));
            }
        }
    }
    if let Some(receipt) = receipt {
        for other in inputs.iter().chain(&artifacts).chain(reserved) {
            if paths_alias(receipt, other)? {
                return Err(driver_error(
                    "the route receipt must not overwrite the input, output, retained assembly, map or compiler",
                ));
            }
        }
    }
    Ok(artifacts)
}

/// Compile one verified pure-integer imported module through
/// `ocore-native-mir-lowering-v1` and the MIR backend of `options.target`.
///
/// `--emit asm` writes the MIR backend's assembly of the read-back document;
/// `--emit obj` assembles it with the module's own ABI (an RV64 `lp64d`
/// module gives an `lp64d` object). Other emit kinds are refused. A refusal
/// writes an `admitted: false` receipt and no artifact. The caller removes
/// stale outputs first with [`prepare_native_route_outputs`].
pub fn compile_native_module_via_mir(
    input: &Path,
    options: &CompileOptions,
    request: &NativeRouteRequest,
) -> Result<CompileOutput, NativeRouteError> {
    if !matches!(options.emit, EmitKind::Assembly | EmitKind::Object) {
        return Err(NativeRouteError::Failed(driver_error(
            "the native MIR route writes assembly or objects only",
        )));
    }
    let bytes = fs::read(input).map_err(|error| {
        NativeRouteError::Failed(driver_error(format!(
            "failed to read {}: {error}",
            input.display()
        )))
    })?;
    let input_sha256 = request
        .input_sha256
        .clone()
        .unwrap_or_else(|| sha256(&bytes));
    let refuse = |refusals: Vec<Refusal>, module: Option<&NativeModule>| {
        if let Some(path) = request.receipt {
            let mut receipt = Receipt::new("mir", request, &input_sha256, module, options)
                .map_err(NativeRouteError::Failed)?;
            receipt.refusals = &refusals;
            receipt.write(path).map_err(NativeRouteError::Failed)?;
        }
        Err(NativeRouteError::Refused(refusals))
    };
    let module = match NativeModule::from_json(&bytes) {
        Ok(module) => module,
        Err(error) => {
            return refuse(
                vec![Refusal {
                    code: "module-verification",
                    detail: error.message,
                    function: None,
                    block: None,
                    instruction: None,
                }],
                None,
            )
        }
    };
    let lowered = match native_mir_lower::lower(&module, options.target) {
        Ok(lowered) => lowered,
        Err(LowerError::Refused(refusals)) => return refuse(refusals, Some(&module)),
        Err(LowerError::Internal(diagnostic)) => {
            let detail = match diagnostic.message.strip_prefix("internal-lowering-error: ") {
                Some(rest) => rest.to_owned(),
                None => diagnostic.message,
            };
            return refuse(
                vec![Refusal {
                    code: "internal-lowering-error",
                    detail,
                    function: None,
                    block: None,
                    instruction: None,
                }],
                Some(&module),
            );
        }
    };
    let failed = NativeRouteError::Failed;
    let document = std::str::from_utf8(&lowered.document)
        .map_err(|error| failed(driver_error(format!("O-core MIR is not UTF-8: {error}"))))?;
    let assembly = super::mir_assembly(&lowered.hir, &lowered.mir, options.target, Wanted::TEXT)
        .map_err(failed)?;
    let abi = module.target.abi.as_deref();
    let (output, assembler_argv) = if options.emit == EmitKind::Assembly {
        super::write_text(&options.output, assembly.text()).map_err(failed)?;
        (
            CompileOutput {
                output: options.output.clone(),
                assembly: Some(options.output.clone()),
            },
            None,
        )
    } else {
        let argv = super::object_assembler_argv(options.target, abi, false).map_err(failed)?;
        (
            super::emit_object(options, assembly.text(), abi, false).map_err(failed)?,
            Some(argv),
        )
    };
    if let Some(path) = request.receipt {
        let mut receipt =
            Receipt::new("mir", request, &input_sha256, Some(&module), options).map_err(failed)?;
        receipt
            .bind_artifact(options, assembly.text(), assembler_argv)
            .map_err(failed)?;
        receipt.mir_document = Some(document);
        receipt.mir_document_sha256 = Some(sha256(&lowered.document));
        receipt.rules_used = Some(
            ledger::RULES
                .iter()
                .map(|rule| rule.id)
                .filter(|id| lowered.rule_counts.get(id).is_some_and(|count| *count > 0))
                .collect(),
        );
        receipt.rule_counts = Some(&lowered.rule_counts);
        receipt.declared_differences = Some(
            ledger::DIFFERENCES
                .iter()
                .map(|difference| difference.id)
                .collect(),
        );
        receipt.sites = Some(&lowered.sites);
        receipt.symbols = Some(&lowered.symbols);
        receipt.retained_without_code = Some(&lowered.retained_without_code);
        receipt.dropped_call_target_constraints = Some(lowered.dropped_call_target_constraints);
        receipt.guarded_divisions = Some(lowered.guarded_divisions);
        receipt.write(path).map_err(failed)?;
    }
    Ok(output)
}

/// The default emitter route with a receipt. Compilation is exactly
/// [`super::compile_native_module_with_map`]; afterwards the receipt records
/// route `native-emitter`, the module, assembly and artifact digests, and
/// null for every MIR field. The assembly digest is recomputed by the same
/// deterministic emitter, since that path does not return its text.
pub fn compile_native_module_via_emitter(
    input: &Path,
    options: &CompileOptions,
    map_output: Option<&Path>,
    request: &NativeRouteRequest,
) -> Result<CompileOutput, Diagnostic> {
    let output = super::compile_native_module_with_map(input, options, map_output)?;
    let Some(path) = request.receipt else {
        return Ok(output);
    };
    let bytes = fs::read(input)
        .map_err(|error| driver_error(format!("failed to read {}: {error}", input.display())))?;
    let input_sha256 = request
        .input_sha256
        .clone()
        .unwrap_or_else(|| sha256(&bytes));
    let module = NativeModule::from_json(&bytes)?;
    let assembly = super::super::native_codegen::emit(&module, options.target)?;
    let argv = if options.emit == EmitKind::Object {
        Some(super::object_assembler_argv(
            options.target,
            module.target.abi.as_deref(),
            super::native_block_labels_required(&module),
        )?)
    } else {
        None
    };
    let mut receipt = Receipt::new(
        "native-emitter",
        request,
        &input_sha256,
        Some(&module),
        options,
    )?;
    receipt.bind_artifact(options, &assembly, argv)?;
    receipt.write(path)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::super::{compile_mir_file, PrivateScratch, Target};
    use super::*;

    const TRIPLES: [(Target, &str, Option<&str>); 3] = [
        (Target::X86_64UnknownNone, "x86_64-unknown-linux-gnu", None),
        (
            Target::Aarch64UnknownNone,
            "aarch64-unknown-linux-gnu",
            None,
        ),
        (
            Target::Riscv64UnknownNone,
            "riscv64-unknown-linux-gnu",
            Some("lp64d"),
        ),
    ];

    /// `quot(a, b)`: an unsigned i32 division, a compare and a select, plus
    /// an internal helper called once. Every value is an integer.
    fn module_json(triple: &str, abi: Option<&str>) -> Vec<u8> {
        let value = |id: u64| serde_json::json!({"kind":"value","id":id});
        let int = |bits: &str| serde_json::json!({"kind":"int","ty":1,"bits":bits});
        serde_json::to_vec(&serde_json::json!({
            "format":"ocore-native-module-v1", "name":"route-tests",
            "target":{"triple":triple, "data_layout":"e-p:64:64-i64:64",
                      "pointer_bits":64, "little_endian":true, "abi":abi},
            "semantics":"llvm_defined_behavior_v1",
            "types":[{"kind":"void"},{"kind":"int","bits":32},{"kind":"int","bits":1},
                     {"kind":"pointer","address_space":0}],
            "globals":[],
            "functions":[
                {"name":"quot", "linkage":"external",
                 "signature":{"params":[1,1], "result":1, "abi":"c", "variadic":false},
                 "params":[{"id":0,"ty":1},{"id":1,"ty":1}], "entry":0,
                 "blocks":[{"id":0, "instructions":[
                    {"result":{"id":2,"ty":1},"operation":{"op":"binary","kind":"u_div",
                        "lhs":value(0),"rhs":value(1),"flags":[]}},
                    {"result":{"id":3,"ty":2},"operation":{"op":"i_cmp","predicate":"ult",
                        "lhs":value(2),"rhs":int("7")}},
                    {"result":{"id":4,"ty":1},"operation":{"op":"select",
                        "condition":value(3),"on_true":value(2),"on_false":int("7")}},
                    {"result":{"id":5,"ty":1},"operation":{"op":"call",
                        "callee":{"kind":"symbol","ty":3,"name":"twice"},
                        "signature":{"params":[1], "result":1, "abi":"c", "variadic":false},
                        "args":[value(4)]}}],
                    "terminator":{"op":"return","value":value(5)}}]},
                {"name":"twice", "linkage":"internal",
                 "signature":{"params":[1], "result":1, "abi":"c", "variadic":false},
                 "params":[{"id":0,"ty":1}], "entry":0,
                 "blocks":[{"id":0, "instructions":[
                    {"result":{"id":1,"ty":1},"operation":{"op":"binary","kind":"add",
                        "lhs":value(0),"rhs":value(0),"flags":[]}}],
                    "terminator":{"op":"return","value":value(1)}}]}],
            "provenance":{"input_sha256":"0".repeat(64), "frontend":"route-tests",
                          "frontend_version":"1", "importer":"route-tests",
                          "importer_version":"1", "source_function_count":2,
                          "source_global_count":0, "refinements":[]}
        }))
        .unwrap()
    }

    /// The same module with one memory load, which the route refuses.
    fn refused_json(triple: &str) -> Vec<u8> {
        let mut module: serde_json::Value =
            serde_json::from_slice(&module_json(triple, None)).unwrap();
        module["functions"][1]["signature"]["params"] = serde_json::json!([3]);
        module["functions"][1]["params"] = serde_json::json!([{"id":0,"ty":3}]);
        module["functions"][1]["blocks"][0]["instructions"] = serde_json::json!([
            {"result":{"id":1,"ty":1},"operation":{"op":"load",
                "pointer":{"kind":"value","id":0},"alignment":4,"volatile":false}}]);
        module["functions"][0]["blocks"][0]["instructions"][3]["operation"]["signature"]
            ["params"] = serde_json::json!([3]);
        module["functions"][0]["blocks"][0]["instructions"][3]["operation"]["args"] =
            serde_json::json!([{"kind":"null","ty":3}]);
        serde_json::to_vec(&module).unwrap()
    }

    fn request<'a>(receipt: &'a Path) -> NativeRouteRequest<'a> {
        NativeRouteRequest {
            receipt: Some(receipt),
            compiler_sha256: "c".repeat(64),
            input_kind: "native-ir",
            input_sha256: None,
        }
    }

    fn options(target: Target, emit: EmitKind, output: PathBuf, keep: bool) -> CompileOptions {
        CompileOptions {
            target,
            emit,
            output,
            keep_assembly: keep,
        }
    }

    fn read_receipt(path: &Path) -> serde_json::Value {
        let bytes = fs::read(path).unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'));
        assert!(!bytes[..bytes.len() - 1].contains(&b'\n'), "not compact");
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn admitted_modules_compile_on_three_targets_and_their_receipt_replays() {
        let scratch = PrivateScratch::new().unwrap();
        for (target, triple, abi) in TRIPLES {
            let name = target.architecture();
            let input = scratch.0.join(format!("{name}.native.json"));
            let module = module_json(triple, abi);
            fs::write(&input, &module).unwrap();

            let object = scratch.0.join(format!("{name}.o"));
            let receipt_path = scratch.0.join(format!("{name}.receipt.json"));
            let object_options = options(target, EmitKind::Object, object.clone(), true);
            let written =
                compile_native_module_via_mir(&input, &object_options, &request(&receipt_path))
                    .unwrap();
            assert_eq!(written.output, object);
            let kept = object.with_extension("s");
            assert_eq!(written.assembly.as_deref(), Some(kept.as_path()));
            let receipt = read_receipt(&receipt_path);
            let object_bytes = fs::read(&object).unwrap();
            let kept_bytes = fs::read(&kept).unwrap();

            assert_eq!(receipt["format"], NATIVE_ROUTE_RECEIPT_FORMAT);
            assert_eq!(receipt["scope"], NATIVE_ROUTE_RECEIPT_SCOPE);
            assert_eq!(receipt["route"], "mir");
            assert_eq!(receipt["admitted"], true);
            assert_eq!(receipt["refusals"], serde_json::json!([]));
            assert_eq!(receipt["lowering"], LOWERING_ID);
            assert_eq!(receipt["profile"], PROFILE);
            assert_eq!(receipt["ledger_sha256"], ledger::ledger_sha256());
            assert_eq!(receipt["input_sha256"], sha256(&module));
            let parsed = NativeModule::from_json(&module).unwrap();
            assert_eq!(
                receipt["native_module_sha256"],
                sha256(&parsed.to_json().unwrap())
            );
            assert_eq!(receipt["source_target"]["triple"], triple);
            assert_eq!(receipt["source_target"]["abi"], serde_json::json!(abi));
            assert_eq!(receipt["target"], target.name());
            assert_eq!(receipt["artifact_kind"], "object");
            assert_eq!(receipt["artifact_sha256"], sha256(&object_bytes));
            assert_eq!(receipt["artifact_bytes"], object_bytes.len());
            assert_eq!(receipt["assembly_sha256"], sha256(&kept_bytes));
            assert_eq!(
                receipt["assembler_argv"],
                serde_json::json!(super::super::object_assembler_argv(target, abi, false).unwrap())
            );
            assert_eq!(
                receipt["declared_differences"],
                serde_json::json!(["D1", "D2", "D3", "D4", "D5", "D6"])
            );
            assert_eq!(receipt["guarded_divisions"], 1);
            assert!(receipt["rules_used"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("div.zero_trap")));
            assert_eq!(receipt["symbols"].as_array().unwrap().len(), 2);
            assert!(!receipt["sites"].as_array().unwrap().is_empty());

            // ELF machine and the module's float ABI reach the object.
            let machine = u16::from_le_bytes(object_bytes[18..20].try_into().unwrap());
            let flags = u32::from_le_bytes(object_bytes[48..52].try_into().unwrap());
            match target {
                Target::X86_64UnknownNone => assert_eq!((machine, flags), (62, 0)),
                Target::Aarch64UnknownNone => assert_eq!((machine, flags), (183, 0)),
                Target::Riscv64UnknownNone => assert_eq!((machine, flags & !1), (243, 4)),
            }

            // The embedded document is the one the backend consumed: it
            // verifies through the plain MIR door and gives the same assembly.
            let document = receipt["mir_document"].as_str().unwrap();
            assert_eq!(receipt["mir_document_sha256"], sha256(document.as_bytes()));
            let replay_input = scratch.0.join(format!("{name}.mir.json"));
            fs::write(&replay_input, document).unwrap();
            let replay = scratch.0.join(format!("{name}.replay.s"));
            compile_mir_file(
                &replay_input,
                &options(target, EmitKind::Assembly, replay.clone(), false),
                false,
                false,
            )
            .unwrap();
            assert_eq!(fs::read(&replay).unwrap(), kept_bytes);

            // --emit asm writes the same assembly and binds it as the artifact.
            let assembly = scratch.0.join(format!("{name}.s"));
            let asm_receipt = scratch.0.join(format!("{name}.asm-receipt.json"));
            compile_native_module_via_mir(
                &input,
                &options(target, EmitKind::Assembly, assembly.clone(), false),
                &request(&asm_receipt),
            )
            .unwrap();
            assert_eq!(fs::read(&assembly).unwrap(), kept_bytes);
            let asm = read_receipt(&asm_receipt);
            assert_eq!(asm["artifact_kind"], "assembly");
            assert_eq!(asm["artifact_sha256"], sha256(&kept_bytes));
            assert_eq!(asm["assembly_sha256"], sha256(&kept_bytes));
            assert_eq!(asm["assembler_argv"], serde_json::Value::Null);

            // A second run gives byte-identical receipt, assembly and object.
            let receipt_bytes = fs::read(&receipt_path).unwrap();
            compile_native_module_via_mir(&input, &object_options, &request(&receipt_path))
                .unwrap();
            assert_eq!(fs::read(&receipt_path).unwrap(), receipt_bytes);
            assert_eq!(fs::read(&object).unwrap(), object_bytes);
            assert_eq!(fs::read(&kept).unwrap(), kept_bytes);

            // The default emitter produces a different object for the module.
            let emitter = scratch.0.join(format!("{name}.emitter.o"));
            super::super::compile_native_module(
                &input,
                &options(target, EmitKind::Object, emitter.clone(), false),
            )
            .unwrap();
            assert_ne!(fs::read(&emitter).unwrap(), object_bytes);
        }
    }

    /// The receipt's field names and order are part of its format.
    #[test]
    fn receipt_field_names_and_order_are_pinned() {
        let scratch = PrivateScratch::new().unwrap();
        let input = scratch.0.join("module.native.json");
        fs::write(&input, module_json("x86_64-unknown-linux-gnu", None)).unwrap();
        let receipt_path = scratch.0.join("receipt.json");
        compile_native_module_via_mir(
            &input,
            &options(
                Target::X86_64UnknownNone,
                EmitKind::Object,
                scratch.0.join("module.o"),
                false,
            ),
            &request(&receipt_path),
        )
        .unwrap();
        let receipt = read_receipt(&receipt_path);
        let keys = |value: &serde_json::Value| -> Vec<String> {
            value.as_object().unwrap().keys().cloned().collect()
        };
        assert_eq!(
            keys(&receipt),
            [
                "format",
                "scope",
                "route",
                "admitted",
                "refusals",
                "compiler_sha256",
                "lowering",
                "profile",
                "ledger_sha256",
                "input_kind",
                "input_sha256",
                "native_module_sha256",
                "source_target",
                "target",
                "assembler_argv",
                "mir_document",
                "mir_document_sha256",
                "assembly_sha256",
                "artifact_kind",
                "artifact_sha256",
                "artifact_bytes",
                "rules_used",
                "rule_counts",
                "declared_differences",
                "sites",
                "symbols",
                "retained_without_code",
                "dropped_call_target_constraints",
                "guarded_divisions",
            ]
        );
        assert_eq!(keys(&receipt["source_target"]), ["triple", "abi"]);
        let division = receipt["sites"]
            .as_array()
            .unwrap()
            .iter()
            .find(|site| site["construct"] == "binary.u_div")
            .unwrap();
        assert_eq!(
            keys(division),
            [
                "function",
                "native_function",
                "native_block",
                "anchor",
                "construct",
                "rules",
                "width",
                "mir_block",
                "mir_instruction",
                "guards",
            ]
        );
        assert_eq!(division["anchor"], serde_json::json!({"instruction": 0}));
        assert_eq!(
            keys(&division["guards"][0]),
            ["kind", "mir_block", "mir_instruction", "guarded_value"]
        );
        assert_eq!(division["guards"][0]["kind"], "zero_divisor");
        assert_eq!(
            keys(&receipt["symbols"][0]),
            [
                "native_name",
                "linkage",
                "mir_function",
                "qualified_name",
                "link_symbol",
                "binding",
                "source_abi",
            ]
        );

        // A refusal names the same fields as the audit's records.
        fs::write(&input, refused_json("x86_64-unknown-linux-gnu")).unwrap();
        compile_native_module_via_mir(
            &input,
            &options(
                Target::X86_64UnknownNone,
                EmitKind::Object,
                scratch.0.join("module.o"),
                false,
            ),
            &request(&receipt_path),
        )
        .unwrap_err();
        let refused = read_receipt(&receipt_path);
        assert_eq!(keys(&refused), keys(&receipt));
        assert_eq!(
            keys(&refused["refusals"][0]),
            ["code", "detail", "function", "block", "instruction"]
        );
    }

    #[test]
    fn a_refused_module_writes_an_unadmitted_receipt_and_no_artifact() {
        let scratch = PrivateScratch::new().unwrap();
        let input = scratch.0.join("refused.native.json");
        fs::write(&input, refused_json("x86_64-unknown-linux-gnu")).unwrap();
        let output = scratch.0.join("refused.o");
        let receipt_path = scratch.0.join("refused.receipt.json");
        let error = compile_native_module_via_mir(
            &input,
            &options(
                Target::X86_64UnknownNone,
                EmitKind::Object,
                output.clone(),
                true,
            ),
            &request(&receipt_path),
        )
        .unwrap_err();
        let NativeRouteError::Refused(refusals) = &error else {
            panic!("{error:?}");
        };
        let codes: Vec<&str> = refusals.iter().map(|refusal| refusal.code).collect();
        assert!(codes.contains(&"memory"), "{codes:?}");
        assert!(codes.contains(&"pointer-value"), "{codes:?}");
        assert!(error.to_string().starts_with("native MIR route refused: "));
        assert!(!output.exists());
        assert!(!output.with_extension("s").exists());
        let receipt = read_receipt(&receipt_path);
        assert_eq!(receipt["route"], "mir");
        assert_eq!(receipt["admitted"], false);
        assert_eq!(
            receipt["refusals"].as_array().unwrap().len(),
            refusals.len()
        );
        assert_eq!(receipt["refusals"][0]["code"], refusals[0].code);
        for field in [
            "mir_document",
            "mir_document_sha256",
            "assembly_sha256",
            "artifact_kind",
            "artifact_sha256",
            "artifact_bytes",
            "assembler_argv",
            "sites",
            "symbols",
        ] {
            assert_eq!(receipt[field], serde_json::Value::Null, "{field}");
        }

        // A file that is not a verified module is refused the same way.
        let broken = scratch.0.join("broken.native.json");
        fs::write(&broken, b"{\"format\":\"ocore-native-module-v1\"}").unwrap();
        let error = compile_native_module_via_mir(
            &broken,
            &options(
                Target::X86_64UnknownNone,
                EmitKind::Object,
                output.clone(),
                false,
            ),
            &request(&receipt_path),
        )
        .unwrap_err();
        let NativeRouteError::Refused(refusals) = error else {
            panic!("{error:?}");
        };
        assert_eq!(refusals[0].code, "module-verification");
        let receipt = read_receipt(&receipt_path);
        assert_eq!(receipt["admitted"], false);
        assert_eq!(receipt["native_module_sha256"], serde_json::Value::Null);
        assert!(!output.exists());
    }

    #[test]
    fn every_wrong_target_is_refused_like_the_default_emitter() {
        let scratch = PrivateScratch::new().unwrap();
        for (source, triple, abi) in TRIPLES {
            let input = scratch
                .0
                .join(format!("{}.native.json", source.architecture()));
            fs::write(&input, module_json(triple, abi)).unwrap();
            for (target, _, _) in TRIPLES {
                if target == source {
                    continue;
                }
                let output = scratch.0.join("wrong.o");
                let receipt_path = scratch.0.join("wrong.receipt.json");
                let options = options(target, EmitKind::Object, output.clone(), false);
                let error =
                    compile_native_module_via_mir(&input, &options, &request(&receipt_path))
                        .unwrap_err();
                let NativeRouteError::Refused(refusals) = error else {
                    panic!("{error:?}");
                };
                assert!(
                    refusals
                        .iter()
                        .any(|refusal| refusal.code == "target-mismatch"),
                    "{refusals:?}"
                );
                assert!(!output.exists());
                assert_eq!(read_receipt(&receipt_path)["admitted"], false);
                assert!(super::super::compile_native_module(&input, &options).is_err());
                assert!(!output.exists());
            }
        }
    }

    #[test]
    fn the_emitter_route_receipt_names_its_route_and_has_no_mir_fields() {
        let scratch = PrivateScratch::new().unwrap();
        for (target, triple, abi) in TRIPLES {
            let input = scratch.0.join("module.native.json");
            let module = module_json(triple, abi);
            fs::write(&input, &module).unwrap();
            let plain = scratch.0.join("plain.o");
            super::super::compile_native_module(
                &input,
                &options(target, EmitKind::Object, plain.clone(), false),
            )
            .unwrap();
            let output = scratch.0.join("routed.o");
            let receipt_path = scratch.0.join("routed.receipt.json");
            compile_native_module_via_emitter(
                &input,
                &options(target, EmitKind::Object, output.clone(), true),
                None,
                &request(&receipt_path),
            )
            .unwrap();
            let object = fs::read(&output).unwrap();
            // Byte-identical to the emitter without a receipt.
            assert_eq!(object, fs::read(&plain).unwrap());
            let receipt = read_receipt(&receipt_path);
            assert_eq!(receipt["route"], "native-emitter");
            assert_eq!(receipt["admitted"], true);
            assert_eq!(receipt["artifact_sha256"], sha256(&object));
            assert_eq!(
                receipt["assembly_sha256"],
                sha256(&fs::read(output.with_extension("s")).unwrap())
            );
            assert_eq!(receipt["input_sha256"], sha256(&module));
            for field in [
                "lowering",
                "profile",
                "ledger_sha256",
                "mir_document",
                "mir_document_sha256",
                "rules_used",
                "rule_counts",
                "declared_differences",
                "sites",
                "symbols",
                "retained_without_code",
                "dropped_call_target_constraints",
                "guarded_divisions",
            ] {
                assert_eq!(receipt[field], serde_json::Value::Null, "{field}");
            }
        }
    }

    #[test]
    fn stale_outputs_are_removed_and_aliases_refused() {
        let scratch = PrivateScratch::new().unwrap();
        let input = scratch.0.join("module.native.json");
        fs::write(&input, b"module").unwrap();
        let output = scratch.0.join("out.o");
        let receipt = scratch.0.join("out.receipt.json");
        let compiler = scratch.0.join("compiler");
        fs::write(&compiler, b"compiler").unwrap();
        let options = options(
            Target::X86_64UnknownNone,
            EmitKind::Object,
            output.clone(),
            true,
        );
        for path in [&output, &output.with_extension("s"), &receipt] {
            fs::write(path, b"stale").unwrap();
        }
        prepare_native_route_outputs(
            std::slice::from_ref(&input),
            &options,
            Some(&receipt),
            std::slice::from_ref(&compiler),
        )
        .unwrap();
        assert!(!output.exists() && !output.with_extension("s").exists() && !receipt.exists());

        let linked = scratch.0.join("linked.json");
        fs::hard_link(&input, &linked).unwrap();
        for (receipt, message) in [
            (&input, "route receipt must not overwrite"),
            (&linked, "route receipt must not overwrite"),
            (&output, "route receipt must not overwrite"),
            (
                &output.with_extension("s"),
                "route receipt must not overwrite",
            ),
            (&compiler, "route receipt must not overwrite"),
        ] {
            let error = prepare_native_route_outputs(
                std::slice::from_ref(&input),
                &options,
                Some(receipt),
                std::slice::from_ref(&compiler),
            )
            .unwrap_err();
            assert!(error.message.contains(message), "{}", error.message);
        }
        let error = prepare_native_route_outputs(
            std::slice::from_ref(&linked),
            &super::CompileOptions {
                output: input.clone(),
                ..options.clone()
            },
            None,
            &[],
        )
        .unwrap_err();
        assert!(error.message.contains("must not overwrite an input"));
        assert_eq!(fs::read(&input).unwrap(), b"module");
        assert_eq!(fs::read(&compiler).unwrap(), b"compiler");
        assert!(prepare_native_route_outputs(&[], &options, Some(Path::new("-")), &[]).is_err());
    }

    #[test]
    fn removal_failures_abort_and_reserved_maps_are_kept() {
        let scratch = PrivateScratch::new().unwrap();
        let input = scratch.0.join("module.native.json");
        fs::write(&input, b"module").unwrap();
        let map = scratch.0.join("module.map.json");
        fs::write(&map, b"map").unwrap();
        let receipt = scratch.0.join("route.json");
        let reserved = [map.clone()];

        // An output that cannot be removed (a directory) aborts before the
        // retained assembly or the receipt is touched.
        let output = scratch.0.join("dir.o");
        fs::create_dir(&output).unwrap();
        let options = options(
            Target::X86_64UnknownNone,
            EmitKind::Object,
            output.clone(),
            true,
        );
        fs::write(output.with_extension("s"), b"stale").unwrap();
        fs::write(&receipt, b"stale").unwrap();
        let error = prepare_native_route_outputs(
            std::slice::from_ref(&input),
            &options,
            Some(&receipt),
            &reserved,
        )
        .unwrap_err();
        assert!(
            error.message.contains("failed to remove stale") && error.message.contains("dir.o"),
            "{}",
            error.message
        );
        assert!(output.is_dir());
        assert_eq!(fs::read(output.with_extension("s")).unwrap(), b"stale");
        assert_eq!(fs::read(&receipt).unwrap(), b"stale");

        // A receipt that cannot be removed aborts as well.
        let file_output = scratch.0.join("out.o");
        let file_options = super::CompileOptions {
            output: file_output.clone(),
            keep_assembly: false,
            ..options.clone()
        };
        let receipt_directory = scratch.0.join("receipt.d");
        fs::create_dir(&receipt_directory).unwrap();
        let error = prepare_native_route_outputs(
            std::slice::from_ref(&input),
            &file_options,
            Some(&receipt_directory),
            &reserved,
        )
        .unwrap_err();
        assert!(
            error.message.contains("failed to remove stale"),
            "{}",
            error.message
        );
        assert!(receipt_directory.is_dir());

        // A receipt or output naming a reserved native map is refused, and
        // the check alone removes nothing even when it passes.
        fs::write(&file_output, b"stale").unwrap();
        fs::write(&receipt, b"stale").unwrap();
        let error = check_native_route_outputs(
            std::slice::from_ref(&input),
            &file_options,
            Some(&map),
            &reserved,
        )
        .unwrap_err();
        assert!(
            error.message.contains("route receipt must not overwrite"),
            "{}",
            error.message
        );
        let error = check_native_route_outputs(
            std::slice::from_ref(&input),
            &super::CompileOptions {
                output: map.clone(),
                ..file_options.clone()
            },
            None,
            &reserved,
        )
        .unwrap_err();
        assert!(
            error
                .message
                .contains("must not overwrite an input module, map"),
            "{}",
            error.message
        );
        let artifacts = check_native_route_outputs(
            std::slice::from_ref(&input),
            &file_options,
            Some(&receipt),
            &reserved,
        )
        .unwrap();
        assert_eq!(artifacts, vec![file_output.clone()]);
        assert_eq!(fs::read(&file_output).unwrap(), b"stale");
        assert_eq!(fs::read(&receipt).unwrap(), b"stale");
        assert_eq!(fs::read(&map).unwrap(), b"map");
        assert_eq!(fs::read(&input).unwrap(), b"module");
    }

    #[test]
    fn refusal_summaries_name_the_first_refusal_and_count_the_rest() {
        let refusal = |code, function: Option<&str>, block, instruction| Refusal {
            code,
            detail: "detail".into(),
            function: function.map(str::to_owned),
            block,
            instruction,
        };
        assert_eq!(
            refusal_summary(&[
                refusal("memory", Some("f"), Some(2), Some(0)),
                refusal("global", None, None, None),
                refusal("float", None, None, None),
            ]),
            "memory: detail (function f, block 2, instruction 0) and 2 more"
        );
        assert_eq!(
            refusal_summary(&[refusal("global", None, None, None)]),
            "global: detail"
        );
    }

    fn without_receipt() -> NativeRouteRequest<'static> {
        NativeRouteRequest {
            receipt: None,
            compiler_sha256: "c".repeat(64),
            input_kind: "native-ir",
            input_sha256: None,
        }
    }

    /// There is no fallback whether or not a receipt is requested: a module
    /// the route refuses is reported as refused, and no output or retained
    /// assembly is written for it, for either output kind.
    #[test]
    fn a_refused_module_without_a_receipt_is_still_refused_and_writes_nothing() {
        let scratch = PrivateScratch::new().unwrap();
        let refused = scratch.0.join("refused.native.json");
        fs::write(&refused, refused_json("x86_64-unknown-linux-gnu")).unwrap();
        let broken = scratch.0.join("broken.native.json");
        fs::write(&broken, b"{\"format\":\"ocore-native-module-v1\"}").unwrap();
        let foreign = scratch.0.join("foreign.native.json");
        fs::write(&foreign, module_json("aarch64-unknown-linux-gnu", None)).unwrap();
        for (input, code) in [
            (&refused, "memory"),
            (&broken, "module-verification"),
            (&foreign, "target-mismatch"),
        ] {
            for (emit, name, keep) in [
                (EmitKind::Object, "kept.o", true),
                (EmitKind::Object, "plain.o", false),
                (EmitKind::Assembly, "listing.s", false),
            ] {
                let output = scratch.0.join(name);
                let result = compile_native_module_via_mir(
                    input,
                    &options(Target::X86_64UnknownNone, emit, output.clone(), keep),
                    &without_receipt(),
                );
                assert!(
                    matches!(&result, Err(NativeRouteError::Refused(_))),
                    "a refused module without a receipt must be refused, never compiled by \
                     another route: {code} {emit:?}: {result:?}"
                );
                if let Err(NativeRouteError::Refused(refusals)) = &result {
                    assert!(
                        refusals.iter().any(|refusal| refusal.code == code),
                        "{code}: {refusals:?}"
                    );
                }
                assert!(
                    !output.exists(),
                    "a refused module must not leave an output: {code} {emit:?}"
                );
                assert!(
                    !output.with_extension("s").exists(),
                    "a refused module must not leave a retained assembly: {code} {emit:?}"
                );
            }
        }
    }

    /// Output preparation removes stale outputs whether or not a receipt is
    /// requested, so a later refusal or failure cannot leave them behind.
    #[test]
    fn stale_outputs_are_removed_without_a_receipt_too() {
        let scratch = PrivateScratch::new().unwrap();
        let input = scratch.0.join("module.native.json");
        fs::write(&input, b"module").unwrap();
        for (emit, name, keep) in [
            (EmitKind::Object, "kept.o", true),
            (EmitKind::Object, "plain.o", false),
            (EmitKind::Assembly, "listing.s", false),
        ] {
            let output = scratch.0.join(name);
            let kept = output.with_extension("s");
            fs::write(&output, b"stale").unwrap();
            if keep {
                fs::write(&kept, b"stale").unwrap();
            }
            prepare_native_route_outputs(
                std::slice::from_ref(&input),
                &options(Target::X86_64UnknownNone, emit, output.clone(), keep),
                None,
                &[],
            )
            .unwrap();
            assert!(
                !output.exists(),
                "a stale output must be removed without a receipt: {name}"
            );
            assert!(
                !kept.exists(),
                "a stale retained assembly must be removed without a receipt: {name}"
            );
        }
        assert_eq!(fs::read(&input).unwrap(), b"module");
    }

    /// Every artifact the route may write, the retained assembly as much as
    /// the output, is checked against the inputs and the reserved files, and
    /// a refusal removes nothing.
    #[test]
    fn the_retained_assembly_may_not_replace_an_input_or_reserved_file() {
        let scratch = PrivateScratch::new().unwrap();
        // `--keep-asm -o m.o` retains `m.s`.
        let input = scratch.0.join("m.s");
        fs::write(&input, b"module").unwrap();
        let output = scratch.0.join("m.o");
        let object = options(Target::X86_64UnknownNone, EmitKind::Object, output, true);
        let linked = scratch.0.join("linked.native.json");
        fs::hard_link(&input, &linked).unwrap();
        let other_input = scratch.0.join("other.native.json");
        fs::write(&other_input, b"other").unwrap();
        for (inputs, reserved, receipt) in [
            (vec![input.clone()], vec![], None),
            (vec![linked.clone()], vec![], None),
            (vec![input.clone()], vec![], Some(scratch.0.join("r.json"))),
            (vec![other_input.clone()], vec![input.clone()], None),
            (vec![other_input.clone()], vec![linked.clone()], None),
        ] {
            let result =
                prepare_native_route_outputs(&inputs, &object, receipt.as_deref(), &reserved);
            assert!(
                result.as_ref().is_err_and(|error| error
                    .message
                    .contains("must not overwrite an input module, map or the compiler")),
                "a retained assembly naming an input or reserved file must be refused: \
                 {inputs:?} {reserved:?}: {result:?}"
            );
            assert_eq!(
                fs::read(&input).unwrap(),
                b"module",
                "a refused preparation must not remove the file the retained assembly names"
            );
        }
        assert_eq!(fs::read(&other_input).unwrap(), b"other");
    }

    /// An admitted MIR receipt states the lowering's own records: the rule
    /// counts, the rules used in ledger order, the dropped call-target
    /// constraints and the guarded divisions, on every target.
    #[test]
    fn an_admitted_receipt_states_the_lowering_records_in_ledger_order() {
        let scratch = PrivateScratch::new().unwrap();
        for (target, triple, abi) in TRIPLES {
            let input = scratch.0.join("module.native.json");
            let bytes = module_json(triple, abi);
            fs::write(&input, &bytes).unwrap();
            let lowered =
                native_mir_lower::lower(&NativeModule::from_json(&bytes).unwrap(), target).unwrap();
            for emit in [EmitKind::Object, EmitKind::Assembly] {
                let receipt_path = scratch.0.join("records.receipt.json");
                compile_native_module_via_mir(
                    &input,
                    &options(target, emit, scratch.0.join("records.out"), false),
                    &request(&receipt_path),
                )
                .unwrap();
                let receipt = read_receipt(&receipt_path);
                assert_eq!(
                    receipt["rule_counts"],
                    serde_json::json!(lowered.rule_counts),
                    "the receipt's rule counts must be the lowering's: {target:?} {emit:?}"
                );
                assert!(
                    receipt["rule_counts"]
                        .as_object()
                        .is_some_and(|counts| !counts.is_empty()),
                    "an admitted receipt must state its rule counts: {target:?} {emit:?}"
                );
                let ledger_order: Vec<&str> = ledger::RULES
                    .iter()
                    .map(|rule| rule.id)
                    .filter(|id| lowered.rule_counts.get(id).is_some_and(|count| *count > 0))
                    .collect();
                let mut alphabetical = ledger_order.clone();
                alphabetical.sort_unstable();
                assert_ne!(
                    ledger_order, alphabetical,
                    "the fixture must use rules whose ledger order is not alphabetical"
                );
                assert_eq!(
                    receipt["rules_used"],
                    serde_json::json!(ledger_order),
                    "rules_used lists every rule with a nonzero count, in ledger order: \
                     {target:?} {emit:?}"
                );
                let constraints: usize = NativeModule::from_json(&bytes)
                    .unwrap()
                    .functions
                    .iter()
                    .filter(|function| function.entry.is_some())
                    .map(|function| function.call_target_constraints.len())
                    .sum();
                assert_eq!(constraints, lowered.dropped_call_target_constraints);
                assert_eq!(
                    receipt["dropped_call_target_constraints"],
                    serde_json::json!(lowered.dropped_call_target_constraints),
                    "the receipt counts exactly the call-target constraints the lowering \
                     dropped: {target:?} {emit:?}"
                );
                assert_eq!(
                    receipt["guarded_divisions"],
                    serde_json::json!(lowered.guarded_divisions),
                    "{target:?} {emit:?}"
                );
                assert_eq!(receipt["sites"], serde_json::json!(lowered.sites));
                assert_eq!(receipt["symbols"], serde_json::json!(lowered.symbols));
            }
        }
    }

    /// The emitter route's receipt binds the module it compiled (its digest
    /// and source target) on every output kind, and for an object the
    /// assembler command; an assembly listing has none.
    #[test]
    fn the_emitter_route_receipt_binds_its_module_and_assembler_command() {
        let scratch = PrivateScratch::new().unwrap();
        for (target, triple, abi) in TRIPLES {
            let input = scratch.0.join("module.native.json");
            let bytes = module_json(triple, abi);
            fs::write(&input, &bytes).unwrap();
            let module = NativeModule::from_json(&bytes).unwrap();
            for (emit, name) in [
                (EmitKind::Object, "emitted.o"),
                (EmitKind::Assembly, "emitted.s"),
            ] {
                let receipt_path = scratch.0.join("emitter.receipt.json");
                compile_native_module_via_emitter(
                    &input,
                    &options(target, emit, scratch.0.join(name), false),
                    None,
                    &request(&receipt_path),
                )
                .unwrap();
                let receipt = read_receipt(&receipt_path);
                assert_eq!(
                    receipt["native_module_sha256"],
                    sha256(&module.to_json().unwrap()),
                    "the emitter receipt must bind the compiled module: {target:?} {emit:?}"
                );
                assert_eq!(
                    receipt["source_target"],
                    serde_json::json!({"triple": triple, "abi": abi}),
                    "the emitter receipt must state the module's source target: \
                     {target:?} {emit:?}"
                );
                let expected = if emit == EmitKind::Object {
                    serde_json::json!(super::super::object_assembler_argv(
                        target,
                        abi,
                        super::super::native_block_labels_required(&module),
                    )
                    .unwrap())
                } else {
                    serde_json::Value::Null
                };
                assert_eq!(
                    receipt["assembler_argv"], expected,
                    "the emitter receipt states the assembler command of an object, and \
                     none for assembly: {target:?} {emit:?}"
                );
            }
        }
    }

    /// An assembler failure is a failure, not a refusal: no receipt is
    /// written on either route.
    #[test]
    fn an_assembler_failure_writes_no_receipt() {
        let scratch = PrivateScratch::new().unwrap();
        for (target, triple, abi) in TRIPLES {
            let input = scratch.0.join("module.native.json");
            fs::write(&input, module_json(triple, abi)).unwrap();
            // The assembler cannot write its object over a directory; one
            // that is not empty also survives the assembler's cleanup.
            let output = scratch.0.join("directory.o");
            fs::create_dir_all(&output).unwrap();
            fs::write(output.join("occupied"), b"").unwrap();
            let object = options(target, EmitKind::Object, output.clone(), false);
            let receipt_path = scratch.0.join("failed.receipt.json");
            let result = compile_native_module_via_mir(&input, &object, &request(&receipt_path));
            assert!(
                matches!(&result, Err(NativeRouteError::Failed(diagnostic))
                    if diagnostic.message.contains("assembler failed")),
                "an assembler failure must be reported as a failure: {target:?}: {result:?}"
            );
            assert!(
                !receipt_path.exists(),
                "an assembler failure on the MIR route must write no receipt: {target:?}"
            );
            let result =
                compile_native_module_via_emitter(&input, &object, None, &request(&receipt_path));
            assert!(
                result
                    .as_ref()
                    .is_err_and(|diagnostic| diagnostic.message.contains("assembler failed")),
                "{target:?}: {result:?}"
            );
            assert!(
                !receipt_path.exists(),
                "an assembler failure on the emitter route must write no receipt: {target:?}"
            );
            assert!(output.is_dir());
        }
    }

    /// `module_json` with three callee constraints: two on calls in `quot`
    /// (which gets a second call) and one in a further function, which is
    /// internal and called by a new external one. The lowering keeps the
    /// calls, drops the constraints and counts each of them.
    fn constrained_json(triple: &str, abi: Option<&str>) -> Vec<u8> {
        let mut module: serde_json::Value =
            serde_json::from_slice(&module_json(triple, abi)).unwrap();
        let call = |callee: &str, result: u64, argument: u64| {
            serde_json::json!({"result":{"id":result,"ty":1},"operation":{"op":"call",
                "callee":{"kind":"symbol","ty":3,"name":callee},
                "signature":{"params":[1], "result":1, "abi":"c", "variadic":false},
                "args":[{"kind":"value","id":argument}]}})
        };
        let site = |function: &str, instruction: u64| {
            serde_json::json!({"site":{"function":function, "block":0,
                "instruction":instruction, "instruction_count":1,
                "source_instruction":instruction}, "callees":["twice"]})
        };
        let quot = &mut module["functions"][0];
        quot["blocks"][0]["instructions"]
            .as_array_mut()
            .unwrap()
            .push(call("twice", 6, 5));
        quot["blocks"][0]["terminator"] =
            serde_json::json!({"op":"return","value":{"kind":"value","id":6}});
        quot["call_target_constraints"] = serde_json::json!([site("quot", 3), site("quot", 4)]);
        let function = |name: &str, linkage: &str, callee: &str| {
            serde_json::json!({
                "name":name, "linkage":linkage,
                "signature":{"params":[1], "result":1, "abi":"c", "variadic":false},
                "params":[{"id":0,"ty":1}], "entry":0,
                "blocks":[{"id":0, "instructions":[call(callee, 1, 0)],
                    "terminator":{"op":"return","value":{"kind":"value","id":1}}}]})
        };
        let mut again = function("again", "internal", "twice");
        again["call_target_constraints"] = serde_json::json!([site("again", 0)]);
        let functions = module["functions"].as_array_mut().unwrap();
        functions.push(again);
        functions.push(function("outer", "external", "again"));
        module["provenance"]["source_function_count"] = serde_json::json!(4);
        serde_json::to_vec(&module).unwrap()
    }

    /// `module_json` with one more function, which branches indirectly to a
    /// block address, so its object needs retained block labels. The emitter
    /// compiles it; the MIR route has no rule for an indirect branch.
    fn labelled_json(triple: &str, abi: Option<&str>) -> Vec<u8> {
        let mut module: serde_json::Value =
            serde_json::from_slice(&module_json(triple, abi)).unwrap();
        module["functions"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "name":"cold", "linkage":"external",
                "signature":{"params":[], "result":1, "abi":"c", "variadic":false},
                "params":[], "entry":7,
                "blocks":[
                    {"id":7, "instructions":[], "terminator":{"op":"indirect_branch",
                        "address":{"kind":"block_address","ty":3,"function":"cold","block":11},
                        "destinations":[11]}},
                    {"id":11, "instructions":[], "terminator":{"op":"return",
                        "value":{"kind":"int","ty":1,"bits":"17"}}}]}));
        module["provenance"]["source_function_count"] = serde_json::json!(3);
        serde_json::to_vec(&module).unwrap()
    }

    /// The receipt counts the call-target constraints the lowering dropped:
    /// three for a module that carries two in one function and one in
    /// another, an internal one, and none for the same module without them.
    #[test]
    fn an_admitted_receipt_counts_the_dropped_call_target_constraints() {
        let scratch = PrivateScratch::new().unwrap();
        for (target, triple, abi) in TRIPLES {
            for (bytes, dropped) in [
                (constrained_json(triple, abi), 3_usize),
                (module_json(triple, abi), 0),
            ] {
                let input = scratch.0.join("constrained.native.json");
                fs::write(&input, &bytes).unwrap();
                let module = NativeModule::from_json(&bytes).unwrap();
                let constraints: usize = module
                    .functions
                    .iter()
                    .map(|function| function.call_target_constraints.len())
                    .sum();
                assert_eq!(constraints, dropped, "the fixture's own count: {target:?}");
                let lowered = native_mir_lower::lower(&module, target).unwrap();
                assert_eq!(
                    lowered.dropped_call_target_constraints, dropped,
                    "the lowering drops and counts every constraint: {target:?}"
                );
                for emit in [EmitKind::Object, EmitKind::Assembly] {
                    let receipt_path = scratch.0.join("constrained.receipt.json");
                    compile_native_module_via_mir(
                        &input,
                        &options(target, emit, scratch.0.join("constrained.out"), false),
                        &request(&receipt_path),
                    )
                    .unwrap();
                    assert_eq!(
                        read_receipt(&receipt_path)["dropped_call_target_constraints"],
                        serde_json::json!(dropped),
                        "the receipt states the number of constraints dropped: \
                         {target:?} {emit:?}"
                    );
                }
            }
        }
    }

    /// There is no fallback for any combination of a receipt and an output,
    /// an assembly listing on standard output included: the module is
    /// refused, a requested receipt is the unadmitted one, and no output file
    /// is written.
    #[test]
    fn a_refused_module_is_refused_for_every_receipt_and_output() {
        let scratch = PrivateScratch::new().unwrap();
        let refused = scratch.0.join("refused.native.json");
        fs::write(&refused, refused_json("x86_64-unknown-linux-gnu")).unwrap();
        let broken = scratch.0.join("broken.native.json");
        fs::write(&broken, b"{\"format\":\"ocore-native-module-v1\"}").unwrap();
        let foreign = scratch.0.join("foreign.native.json");
        fs::write(&foreign, module_json("aarch64-unknown-linux-gnu", None)).unwrap();
        let receipt_path = scratch.0.join("matrix.receipt.json");
        for (input, code) in [
            (&refused, "memory"),
            (&broken, "module-verification"),
            (&foreign, "target-mismatch"),
        ] {
            for (emit, output) in [
                (EmitKind::Assembly, PathBuf::from("-")),
                (EmitKind::Assembly, scratch.0.join("listing.s")),
                (EmitKind::Object, scratch.0.join("plain.o")),
            ] {
                for with_receipt in [true, false] {
                    let _ = fs::remove_file(&receipt_path);
                    let route_request = if with_receipt {
                        request(&receipt_path)
                    } else {
                        without_receipt()
                    };
                    let result = compile_native_module_via_mir(
                        input,
                        &options(Target::X86_64UnknownNone, emit, output.clone(), false),
                        &route_request,
                    );
                    let Err(NativeRouteError::Refused(refusals)) = &result else {
                        panic!(
                            "a refused module must be refused, never compiled by another \
                             route: {code} {emit:?} {output:?} receipt={with_receipt}: {result:?}"
                        );
                    };
                    assert!(
                        refusals.iter().any(|refusal| refusal.code == code),
                        "{code}: {refusals:?}"
                    );
                    assert_eq!(
                        receipt_path.exists(),
                        with_receipt,
                        "a receipt is written exactly when one is requested: {code} {emit:?} \
                         {output:?}"
                    );
                    if with_receipt {
                        let receipt = read_receipt(&receipt_path);
                        assert_eq!(receipt["route"], "mir");
                        assert_eq!(receipt["admitted"], false, "{code} {emit:?} {output:?}");
                        // Every refusal as the audit gave it: its code, its
                        // detail and where in the module it applies.
                        assert_eq!(
                            receipt["refusals"],
                            serde_json::to_value(refusals).unwrap(),
                            "{code} {emit:?} {output:?}"
                        );
                        assert!(
                            refusals.iter().all(|refusal| !refusal.detail.is_empty()),
                            "{refusals:?}"
                        );
                        assert_eq!(receipt["artifact_sha256"], serde_json::Value::Null);
                    }
                    if output.as_path() != Path::new("-") {
                        assert!(
                            !output.exists(),
                            "a refused module must not leave an output: {code} {emit:?} \
                             {output:?} receipt={with_receipt}"
                        );
                    }
                }
            }
        }
    }

    /// A failure that is not the assembler's is a failure too: when the
    /// assembly listing cannot be written, neither route writes a receipt.
    #[test]
    fn a_listing_that_cannot_be_written_writes_no_receipt() {
        let scratch = PrivateScratch::new().unwrap();
        for (target, triple, abi) in TRIPLES {
            let input = scratch.0.join("module.native.json");
            fs::write(&input, module_json(triple, abi)).unwrap();
            // A listing cannot be written over a directory.
            let output = scratch.0.join("directory.s");
            fs::create_dir_all(&output).unwrap();
            fs::write(output.join("occupied"), b"").unwrap();
            let listing = options(target, EmitKind::Assembly, output.clone(), false);
            let receipt_path = scratch.0.join("unwritten.receipt.json");
            let result = compile_native_module_via_mir(&input, &listing, &request(&receipt_path));
            assert!(
                matches!(&result, Err(NativeRouteError::Failed(diagnostic))
                    if diagnostic.message.contains("failed to write")),
                "a listing that cannot be written must be reported as a failure: \
                 {target:?}: {result:?}"
            );
            assert!(
                !receipt_path.exists(),
                "a failed listing write on the MIR route must write no receipt: {target:?}"
            );
            let result =
                compile_native_module_via_emitter(&input, &listing, None, &request(&receipt_path));
            assert!(
                result
                    .as_ref()
                    .is_err_and(|diagnostic| diagnostic.message.contains("failed to write")),
                "{target:?}: {result:?}"
            );
            assert!(
                !receipt_path.exists(),
                "a failed listing write on the emitter route must write no receipt: {target:?}"
            );
            assert!(output.is_dir());
        }
    }

    /// For a module whose object needs retained block labels, the emitter
    /// route's receipt states the command the emitter ran, with the label
    /// flag, not the plain command.
    #[test]
    fn the_emitter_route_receipt_states_the_block_label_assembler_command() {
        let scratch = PrivateScratch::new().unwrap();
        for (target, triple, abi) in TRIPLES {
            let input = scratch.0.join("labelled.native.json");
            let bytes = labelled_json(triple, abi);
            fs::write(&input, &bytes).unwrap();
            let module = NativeModule::from_json(&bytes).unwrap();
            assert!(
                super::super::native_block_labels_required(&module),
                "the fixture must need retained block labels"
            );
            let with_labels = super::super::object_assembler_argv(target, abi, true).unwrap();
            let plain = super::super::object_assembler_argv(target, abi, false).unwrap();
            assert_ne!(with_labels, plain);
            assert!(
                with_labels.iter().any(|argument| argument == "-Wa,-L"),
                "{with_labels:?}"
            );
            let receipt_path = scratch.0.join("labelled.receipt.json");
            compile_native_module_via_emitter(
                &input,
                &options(
                    target,
                    EmitKind::Object,
                    scratch.0.join("labelled.o"),
                    false,
                ),
                None,
                &request(&receipt_path),
            )
            .unwrap();
            assert_eq!(
                read_receipt(&receipt_path)["assembler_argv"],
                serde_json::json!(with_labels),
                "the emitter receipt must state the block-label assembler command: {target:?}"
            );
        }
    }
}
