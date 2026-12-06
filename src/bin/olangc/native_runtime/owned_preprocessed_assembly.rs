//! A distinct owned CPP output -> assembly reader/floor/consumer route.
//!
//! The only SourceWitness file is the newly produced intermediate itself.
//! Original `.S` and header buffers stay separate transformation inputs. Identity
//! origins below describe offsets in that intermediate, never macro expansion
//! spans or the input consumed by an earlier assembler. All external source,
//! reference-object, ABI, provider, unwind, runtime and ISA authority stays absent.
use super::configured_assembly_consumer::{RequiredConfiguredOutput, WholeOutputSelector};
use o_lang::ocore::{
    native_machine_asm_reader::{
        self as asm,
        inventory::{select_identity_mapped_source, SelectedSyntaxFloor},
    },
    native_machine_asm_unit::{
        observe_source_declarations, BodyFloor, ObservedSourceDeclarations, SourceBodySelection,
    },
    native_machine_asm_unit_artifact::RequiredFloors,
    native_machine_ir::{
        ArtifactIdentity, MachineInterface, MachineProfile, SelectedInstructionInventory,
        SourceWitness, INVENTORY_FORMAT,
    },
    native_machine_unit::{self as unit, BodyId, SelectedUnitInventory, UnitSelection},
    Target,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const POLICY: &str = "clang-owned-cpp-assembly-v1";
fn identity(raw: &[u8]) -> Result<ArtifactIdentity, String> {
    Ok(ArtifactIdentity {
        bytes: u64::try_from(raw.len()).map_err(|_| "input length exceeds u64")?,
        sha256: super::digest(raw),
    })
}
fn valid_identity(value: &ArtifactIdentity) -> bool {
    value.sha256.len() == 64
        && value
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn pin(path: &str, value: &ArtifactIdentity) -> Value {
    json!({"path": path, "bytes": value.bytes, "sha256": value.sha256})
}
fn equal(actual: Option<&Value>, expected: &Value, reason: &str) -> Result<(), String> {
    if actual == Some(expected) {
        Ok(())
    } else {
        Err(reason.into())
    }
}
fn object<'a>(value: &'a Value, key: &str) -> Result<&'a serde_json::Map<String, Value>, String> {
    value
        .get(key)
        .and_then(Value::as_object)
        .ok_or_else(|| format!("missing/malformed CPP {key}"))
}

/// Exact caller-held original input membership; no source witness is inferred.
pub(crate) struct OwnedCppInputPolicy {
    path: String,
    identity: ArtifactIdentity,
    original_source: bool,
}
impl OwnedCppInputPolicy {
    pub(crate) fn original_source(path: String, identity: ArtifactIdentity) -> Self {
        Self {
            path,
            identity,
            original_source: true,
        }
    }
    pub(crate) fn closure_input(path: String, identity: ArtifactIdentity) -> Self {
        Self {
            path,
            identity,
            original_source: false,
        }
    }
}
/// A complete held function/interface set, independently selected before observe.
/// Name equality never derives ABI, a provider, or reference-object association.
pub(crate) struct OwnedCppFunctionPolicy {
    symbol: String,
    inventory: ArtifactIdentity,
    interface: MachineInterface,
}
impl OwnedCppFunctionPolicy {
    pub(crate) fn new(
        symbol: String,
        inventory: ArtifactIdentity,
        interface: MachineInterface,
    ) -> Self {
        Self {
            symbol,
            inventory,
            interface,
        }
    }
}
pub(crate) struct OwnedCppActionSelection {
    event: String,
    cwd: String,
    original_argv: Vec<String>,
    output_path: String,
}
impl OwnedCppActionSelection {
    pub(crate) fn hold(
        event: String,
        cwd: String,
        original_argv: Vec<String>,
        output_path: String,
    ) -> Self {
        Self {
            event,
            cwd,
            original_argv,
            output_path,
        }
    }
}
/// Holding these values does not authenticate their origin or temporal authority.
/// The immutable configuration bytes are retained before fresh observed buffers.
pub(crate) struct OwnedCppCommitment {
    source: SourceWitness,
    profile: MachineProfile,
    intermediate_file: u64,
    target: Target,
    selection: OwnedCppActionSelection,
    configuration: Vec<u8>,
    inputs: Vec<OwnedCppInputPolicy>,
    functions: Vec<OwnedCppFunctionPolicy>,
}
#[derive(Debug, Serialize)]
pub(crate) struct OwnedCppIssue {
    pub record: Option<u64>,
    pub function: Option<String>,
    pub stage: &'static str,
    pub reason: String,
}
fn problem(
    record: Option<u64>,
    function: Option<&str>,
    stage: &'static str,
    reason: impl Into<String>,
) -> OwnedCppIssue {
    OwnedCppIssue {
        record,
        function: function.map(str::to_owned),
        stage,
        reason: reason.into(),
    }
}
struct OwnedBodyFloor {
    body: BodyId,
    raw: Vec<u8>,
}
/// All original buffers, the genuine intermediate, action and every failed record
/// remain owned once. No success-only conversion, Serialize or Deserialize exists.
pub(crate) struct OwnedCppObservation {
    policy: OwnedCppCommitment,
    original_inputs: Vec<Vec<u8>>,
    configured: Vec<u8>,
    action: Vec<u8>,
    syntax: Option<SelectedSyntaxFloor>,
    parsed: Option<asm::ParsedAssembly>,
    source_bodies: Vec<SourceBodySelection>,
    declarations: Option<ObservedSourceDeclarations>,
    body_floors: Vec<OwnedBodyFloor>,
    unit_selection: Option<UnitSelection>,
    unit_floor: Option<Vec<u8>>,
    issues: Vec<OwnedCppIssue>,
}
impl OwnedCppCommitment {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn hold(
        source: SourceWitness,
        profile: MachineProfile,
        intermediate_file: u64,
        target: Target,
        selection: OwnedCppActionSelection,
        configuration: Vec<u8>,
        inputs: Vec<OwnedCppInputPolicy>,
        functions: Vec<OwnedCppFunctionPolicy>,
    ) -> Self {
        Self {
            source,
            profile,
            intermediate_file,
            target,
            selection,
            configuration,
            inputs,
            functions,
        }
    }
    pub(crate) fn observe(
        self,
        original_inputs: Vec<Vec<u8>>,
        configured: Vec<u8>,
        action: Vec<u8>,
    ) -> OwnedCppObservation {
        let mut result = OwnedCppObservation {
            policy: self,
            original_inputs,
            configured,
            action,
            syntax: None,
            parsed: None,
            source_bodies: Vec::new(),
            declarations: None,
            body_floors: Vec::new(),
            unit_selection: None,
            unit_floor: None,
            issues: Vec::new(),
        };
        result.inspect();
        result
    }
}
impl OwnedCppObservation {
    pub(crate) fn issues(&self) -> &[OwnedCppIssue] {
        &self.issues
    }
    pub(crate) fn original_inputs(&self) -> &[Vec<u8>] {
        &self.original_inputs
    }
    pub(crate) fn configured_assembly(&self) -> &[u8] {
        &self.configured
    }
    pub(crate) fn frontend_action(&self) -> &[u8] {
        &self.action
    }
    pub(crate) fn parsed(&self) -> Option<&asm::ParsedAssembly> {
        self.parsed.as_ref()
    }
    pub(crate) fn source_bodies(&self) -> &[SourceBodySelection] {
        &self.source_bodies
    }
    pub(crate) fn declarations(&self) -> Option<&ObservedSourceDeclarations> {
        self.declarations.as_ref()
    }
    pub(crate) fn unit_inventory_json(&self) -> Option<&[u8]> {
        self.unit_floor.as_deref()
    }
    pub(crate) fn floors_complete(&self) -> bool {
        self.issues.is_empty()
            && self.syntax.is_some()
            && self.parsed.is_some()
            && self.unit_selection.is_some()
            && self.unit_floor.is_some()
            && !self.body_floors.is_empty()
            && self.body_floors.len() == self.policy.functions.len()
    }
    pub(crate) fn producer_evidence_verified(&self) -> bool {
        false
    }
    pub(crate) fn original_assembler_consumption_verified(&self) -> bool {
        false
    }
    pub(crate) fn original_function_fde_authority_verified(&self) -> bool {
        false
    }
    pub(crate) fn native_unwind_verified(&self) -> bool {
        false
    }

    fn check_transform(&self) -> Result<(), String> {
        let source = &self.policy.source;
        if source.files.len() != 1
            || source.files[0].id != self.policy.intermediate_file
            || source.files[0].identity != source.decoded_assembly
            || !source.files[0].logical_path.ends_with(".s")
        {
            return Err(
                "SourceWitness must describe only the actual owned intermediate .s file".into(),
            );
        }
        if identity(&self.configured)? != source.decoded_assembly
            || identity(&self.policy.configuration)? != source.build_configuration
            || identity(&self.action)? != source.frontend_event
        {
            return Err("owned CPP buffers differ from independently held intermediate/configuration/action pins".into());
        }
        let configuration = super::super::provider_order::checked_json(&self.policy.configuration)
            .map_err(|e| e.to_string())?;
        let action =
            super::super::provider_order::checked_json(&self.action).map_err(|e| e.to_string())?;
        equal(
            configuration.get("schema"),
            &json!("ocore-clang-owned-cpp-assembly-policy-v1"),
            "CPP configuration schema differs",
        )?;
        equal(
            configuration.get("policy"),
            &json!(POLICY),
            "CPP configuration policy differs",
        )?;
        equal(
            action.get("schema"),
            &json!("ocore-owned-cpp-action-v1"),
            "CPP action schema differs",
        )?;
        equal(
            action.get("policy"),
            &json!(POLICY),
            "CPP action policy differs",
        )?;
        equal(
            action.get("issues"),
            &json!([]),
            "CPP action retained required refusals",
        )?;
        equal(
            action.get("reference_event_id"),
            &json!(self.policy.selection.event),
            "CPP event selection differs",
        )?;
        equal(
            action.get("original_directory"),
            &json!(self.policy.selection.cwd),
            "CPP original cwd differs",
        )?;
        equal(
            action.get("directory"),
            &json!(self.policy.selection.cwd),
            "CPP effective cwd differs",
        )?;
        equal(
            action.get("original_argv"),
            &json!(self.policy.selection.original_argv),
            "CPP original argv differs",
        )?;
        equal(
            action.get("reference_exit_code"),
            &json!(0),
            "original reference outcome is not known zero",
        )?;
        equal(
            action.get("output_path"),
            &json!(self.policy.selection.output_path),
            "CPP owned output path differs",
        )?;
        equal(
            action.get("output"),
            &pin(&self.policy.selection.output_path, &source.decoded_assembly),
            "CPP owned output pin differs",
        )?;
        equal(
            action.get("configuration").and_then(|v| v.get("bytes")),
            &json!(source.build_configuration.bytes),
            "CPP configuration length differs",
        )?;
        equal(
            action.get("configuration").and_then(|v| v.get("sha256")),
            &json!(source.build_configuration.sha256),
            "CPP configuration digest differs",
        )?;
        let execution = object(&action, "execution")?;
        for key in [
            "constructor_entered",
            "handle_returned",
            "reaped",
            "wait_status_observed",
        ] {
            if execution.get(key).and_then(Value::as_bool) != Some(true) {
                return Err(format!("CPP execution lacks exact {key}"));
            }
        }
        if execution
            .get("wait_attempt_active")
            .and_then(Value::as_bool)
            != Some(false)
            || execution.get("state").and_then(Value::as_str) != Some("known-reaped")
            || execution
                .get("pid")
                .and_then(Value::as_u64)
                .is_none_or(|pid| pid == 0)
            || execution.get("exit_code").and_then(Value::as_i64) != Some(0)
            || execution.get("wait_status").and_then(Value::as_u64) != Some(0)
        {
            return Err(
                "CPP constructor/status/transport is not the exact known successful invocation"
                    .into(),
            );
        }
        let qualifiers = json!({"source_consumption_authority":false,"old_assembler_consumption":false,"abi":false,
            "provider_closure":false,"native_module_verified":false,"runtime_complete":false,
            "native_execution_qualified":false,"all_isa_qualified":false});
        equal(
            action.get("qualifications"),
            &qualifiers,
            "CPP action cannot mint qualification",
        )?;
        let rows = action
            .get("inputs")
            .and_then(Value::as_array)
            .ok_or("CPP original input rows absent")?;
        if rows.len() != self.policy.inputs.len() + 1
            || self.original_inputs.len() != self.policy.inputs.len()
        {
            return Err(
                "CPP original input occurrence membership differs from held closure".into(),
            );
        }
        let compiler = object(&configuration, "compiler")?;
        let compiler_path = compiler
            .get("path")
            .and_then(Value::as_str)
            .ok_or("held CPP compiler path absent")?;
        let invoked = compiler
            .get("invoked_path")
            .and_then(Value::as_str)
            .ok_or("held CPP compiler alias absent")?;
        let compiler_pin = json!({"path":compiler_path,"bytes":compiler.get("bytes").ok_or("compiler length absent")?,
            "sha256":compiler.get("sha256").ok_or("compiler digest absent")?});
        equal(
            rows[0].get("role"),
            &json!("compiler"),
            "CPP first input is not the original compiler",
        )?;
        equal(
            rows[0].get("pin"),
            &compiler_pin,
            "CPP compiler pin differs from held configuration",
        )?;
        if rows[0].get("retained") != Some(&Value::Null) {
            return Err("compiler binary is not an embedded original source".into());
        }
        let mut seen = BTreeSet::new();
        let mut original_count = 0;
        for ((held, raw), row) in self
            .policy
            .inputs
            .iter()
            .zip(&self.original_inputs)
            .zip(rows.iter().skip(1))
        {
            if !valid_identity(&held.identity)
                || !seen.insert(&held.path)
                || identity(raw)? != held.identity
            {
                return Err("CPP original input bytes or unique held ownership differs".into());
            }
            if held.original_source {
                original_count += 1;
                if !held.path.ends_with(".S") {
                    return Err("upstream original source is not uppercase .S".into());
                }
            }
            let role = if held.original_source {
                "original_source"
            } else {
                "input"
            };
            equal(
                row.get("role"),
                &json!(role),
                "CPP original input role differs",
            )?;
            equal(
                row.get("pin"),
                &pin(&held.path, &held.identity),
                "CPP original input pin differs",
            )?;
            let retained = row
                .get("retained")
                .and_then(Value::as_object)
                .ok_or("CPP original input bytes were not retained")?;
            if retained
                .get("path")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
                || retained.get("bytes").and_then(Value::as_u64) != Some(held.identity.bytes)
                || retained.get("sha256").and_then(Value::as_str)
                    != Some(held.identity.sha256.as_str())
            {
                return Err("CPP retained original input pin differs".into());
            }
        }
        if original_count != 1 {
            return Err("CPP first profile requires one complete selected original source".into());
        }
        for row in rows {
            let before = row
                .get("native_before")
                .and_then(Value::as_object)
                .ok_or("CPP native input seal absent")?;
            let keys: BTreeSet<_> = before.keys().map(String::as_str).collect();
            let expected: BTreeSet<_> = [
                "device", "inode", "mode", "uid", "gid", "nlink", "bytes", "mtime_ns", "ctime_ns",
            ]
            .into_iter()
            .collect();
            if keys != expected
                || before.values().any(|v| !(v.is_i64() || v.is_u64()))
                || row.get("native_before") != row.get("native_after")
            {
                return Err("CPP native input seal/postguard differs".into());
            }
        }
        for phase in [
            "new_cpp_prelaunch_guards",
            "after_cpp_input_guards",
            "input_postguards",
        ] {
            let guards = action
                .get(phase)
                .and_then(Value::as_array)
                .ok_or("CPP guard phase absent")?;
            if guards.len() != rows.len() {
                return Err("CPP guard phase lost an input occurrence".into());
            }
            for (guard, row) in guards.iter().zip(rows) {
                if guard.get("checked").and_then(Value::as_bool) != Some(true)
                    || guard.get("error") != Some(&Value::Null)
                    || guard.get("pin") != row.get("pin")
                    || guard.get("native_after") != row.get("native_before")
                    || guard.get("observed").and_then(|v| v.get("bytes"))
                        != row.get("pin").and_then(|v| v.get("bytes"))
                    || guard.get("observed").and_then(|v| v.get("sha256"))
                        != row.get("pin").and_then(|v| v.get("sha256"))
                {
                    return Err(
                        "CPP input guard contains a failure or mismatched observation".into(),
                    );
                }
            }
            equal(
                action.get(format!("{phase}_compiler_alias")),
                &json!({"checked":true,"invoked_path":invoked,"physical_path":compiler_path,"error":null}),
                "CPP compiler alias guard differs",
            )?;
        }
        let closes: Vec<_> = rows
            .iter()
            .map(|row| json!({"path":row["pin"]["path"],"known":true}))
            .collect();
        equal(
            action.get("closes"),
            &json!(closes),
            "CPP input descriptor closes differ",
        )?;
        equal(
            action.get("output_closes"),
            &json!([{"role":"output_fd","known":true},{"role":"stderr_fd","known":true}]),
            "CPP output descriptor closes differ",
        )?;
        let stdout = action
            .get("streams")
            .and_then(|v| v.get("stdout"))
            .ok_or("CPP stdout transport absent")?;
        if stdout.get("eof").and_then(Value::as_bool) != Some(true)
            || stdout.get("bytes").and_then(Value::as_u64) != Some(source.decoded_assembly.bytes)
        {
            return Err("CPP stream EOF/length differs from held intermediate".into());
        }
        let dependencies = action
            .get("dependencies")
            .and_then(Value::as_array)
            .ok_or("CPP dependency occurrences absent")?;
        let original = self
            .policy
            .inputs
            .iter()
            .find(|v| v.original_source)
            .ok_or("CPP original source policy absent")?;
        if dependencies.is_empty()
            || !dependencies
                .iter()
                .any(|v| v.as_str() == Some(original.path.as_str()))
            || dependencies.iter().any(|v| {
                v.as_str()
                    .is_none_or(|path| !seen.iter().any(|held| held.as_str() == path))
            })
        {
            return Err(
                "CPP actual dependencies escape the preheld original-input membership".into(),
            );
        }
        Ok(())
    }

    fn inspect(&mut self) {
        let mut policy_names = BTreeMap::<String, usize>::new();
        if self.policy.functions.is_empty() {
            self.issues.push(problem(
                None,
                None,
                "policy",
                "complete original function/interface policy absent",
            ));
        }
        for (index, function) in self.policy.functions.iter().enumerate() {
            if function.symbol.is_empty()
                || function.symbol.contains('\0')
                || function.inventory.bytes == 0
                || !valid_identity(&function.inventory)
            {
                self.issues.push(problem(
                    None,
                    Some(&function.symbol),
                    "policy",
                    "invalid held source function/inventory claim",
                ));
            }
            if policy_names
                .insert(function.symbol.clone(), index)
                .is_some()
            {
                self.issues.push(problem(
                    None,
                    Some(&function.symbol),
                    "policy",
                    "duplicate held function name",
                ));
            }
        }
        if let Err(reason) = self.check_transform() {
            self.issues
                .push(problem(None, None, "owned-cpp-transform", reason));
            // Raw input/action buffers and every refusal stay owned. Refused or
            // UNKNOWN producer output is never interpreted as assembly here.
            return;
        }
        // Both byte arguments denote ONLY the new owned intermediate source. The
        // upstream .S/headers are never passed to this identity-origin selector.
        match select_identity_mapped_source(
            &self.configured,
            &self.configured,
            self.policy.intermediate_file,
            &self.policy.source,
            &self.policy.profile,
            self.policy.target,
        ) {
            Ok(syntax) => {
                match syntax.read_configured(&self.configured, self.policy.target) {
                    Ok(parsed) => self.parsed = Some(parsed),
                    Err(error) => {
                        self.issues
                            .push(problem(None, None, "syntax", error.to_string()))
                    }
                }
                self.syntax = Some(syntax);
            }
            Err(error) => self.issues.push(problem(
                None,
                None,
                "intermediate-origin",
                error.to_string(),
            )),
        }
        if let Some(parsed) = &self.parsed {
            let mut typed = BTreeSet::new();
            for record in &parsed.records {
                if let asm::Syntax::Directive(asm::Directive::SymbolType {
                    name,
                    kind: asm::SymbolType::Function,
                }) = &record.syntax
                {
                    typed.insert(name.clone());
                }
            }
            let expected: BTreeSet<_> = policy_names.keys().cloned().collect();
            if typed != expected {
                self.issues.push(problem(
                    None,
                    None,
                    "source-functions",
                    "held names differ from every intermediate function type directive",
                ));
            }
            let mut active: Option<SourceBodySelection> = None;
            let mut seen = BTreeSet::new();
            for record in &parsed.records {
                if let asm::Syntax::Label(asm::Label::Named(name)) = &record.syntax {
                    if typed.contains(name) {
                        if active.is_some() {
                            self.issues.push(problem(
                                Some(record.required.id),
                                Some(name),
                                "source-functions",
                                "new function precedes previous explicit size boundary",
                            ));
                        } else {
                            if !seen.insert(name.clone()) {
                                self.issues.push(problem(
                                    Some(record.required.id),
                                    Some(name),
                                    "source-functions",
                                    "repeated intermediate function label",
                                ));
                            }
                            match u64::try_from(self.source_bodies.len()) {
                                Ok(id) => {
                                    active = Some(SourceBodySelection {
                                        id,
                                        symbol: name.clone(),
                                        record_ids: Vec::new(),
                                    })
                                }
                                Err(_) => self.issues.push(problem(
                                    Some(record.required.id),
                                    Some(name),
                                    "source-functions",
                                    "source function count exceeds u64",
                                )),
                            }
                        }
                    }
                }
                if let asm::Syntax::Directive(asm::Directive::Size { name, .. }) = &record.syntax {
                    if typed.contains(name) {
                        if active.as_ref().is_some_and(|body| &body.symbol == name) {
                            if let Some(body) = active.take() {
                                self.source_bodies.push(body);
                            }
                        } else {
                            self.issues.push(problem(
                                Some(record.required.id),
                                Some(name),
                                "source-functions",
                                "function size lacks matching active label",
                            ));
                        }
                        continue;
                    }
                }
                if let Some(body) = active.as_mut() {
                    body.record_ids.push(record.required.id);
                } else if matches!(&record.syntax, asm::Syntax::Instruction { .. }) {
                    self.issues.push(problem(
                        Some(record.required.id),
                        None,
                        "source-functions",
                        "intermediate instruction outside explicit function boundaries",
                    ));
                }
            }
            if let Some(body) = active {
                self.issues.push(problem(
                    body.record_ids.last().copied(),
                    Some(&body.symbol),
                    "source-functions",
                    "function lacks explicit matching size boundary",
                ));
                self.source_bodies.push(body);
            }
            if seen != expected {
                self.issues.push(problem(
                    None,
                    None,
                    "source-functions",
                    "intermediate labels do not cover exact held function membership",
                ));
            }
            let observed = observe_source_declarations(parsed, &self.source_bodies);
            for issue in &observed.issues {
                self.issues.push(problem(
                    issue.record,
                    None,
                    issue.stage,
                    issue.reason.clone(),
                ));
            }
            if let Some(declarations) = &observed.declarations {
                let mut kinds = BTreeMap::new();
                for symbol in &declarations.symbols {
                    if kinds.insert(symbol.id, symbol.kind).is_some() {
                        self.issues.push(problem(
                            None,
                            None,
                            "source-functions",
                            "duplicate decoded symbol ID",
                        ));
                    }
                }
                for body in &observed.bodies {
                    if body.symbol.and_then(|symbol| kinds.get(&symbol))
                        != Some(&unit::SymbolKind::Function)
                    {
                        self.issues.push(problem(
                            None,
                            Some(&body.source_symbol),
                            "source-functions",
                            "decoded body symbol is not a function declaration",
                        ));
                    }
                }
            }
            self.declarations = Some(observed);
        }
        if self.issues.is_empty() {
            self.prepare_floors(&policy_names);
        }
    }
    fn prepare_floors(&mut self, policy_names: &BTreeMap<String, usize>) {
        let Some(observed) = self.declarations.as_mut() else {
            return;
        };
        let mut required_bodies = Vec::with_capacity(observed.bodies.len());
        for body in &mut observed.bodies {
            let Some(&policy_index) = policy_names.get(&body.source_symbol) else {
                self.issues.push(problem(
                    None,
                    Some(&body.source_symbol),
                    "floor",
                    "source body policy absent",
                ));
                continue;
            };
            let Some(symbol) = body.symbol else {
                self.issues.push(problem(
                    None,
                    Some(&body.source_symbol),
                    "floor",
                    "source body symbol absent",
                ));
                continue;
            };
            let policy = &self.policy.functions[policy_index];
            let inventory = SelectedInstructionInventory {
                format: INVENTORY_FORMAT.into(),
                identity: policy.inventory.clone(),
                source: self.policy.source.clone(),
                symbol: body.source_symbol.clone(),
                profile: self.policy.profile.clone(),
                interface: policy.interface.clone(),
                items: std::mem::take(&mut body.items),
            };
            let raw = serde_json::to_vec(&inventory);
            body.items = inventory.items;
            match raw {
                Ok(raw) => match identity(&raw) {
                    Ok(pin) => {
                        required_bodies.push(unit::RequiredBody {
                            id: body.id,
                            symbol,
                            inventory: pin,
                            machine_inventory_claim: policy.inventory.clone(),
                            record_ids: body.record_ids.clone(),
                        });
                        self.body_floors.push(OwnedBodyFloor { body: body.id, raw });
                    }
                    Err(reason) => {
                        self.issues
                            .push(problem(None, Some(&body.source_symbol), "floor", reason))
                    }
                },
                Err(error) => self.issues.push(problem(
                    None,
                    Some(&body.source_symbol),
                    "floor",
                    error.to_string(),
                )),
            }
        }
        if !self.issues.is_empty() || required_bodies.len() != self.policy.functions.len() {
            return;
        }
        let Some(required) = observed.declarations.take() else {
            self.issues.push(problem(
                None,
                None,
                "floor",
                "complete intermediate declarations absent",
            ));
            return;
        };
        let floor = SelectedUnitInventory {
            format: unit::inventory_format_for_declarations(&required).into(),
            source: self.policy.source.clone(),
            profile: self.policy.profile.clone(),
            required,
            bodies: required_bodies,
        };
        let raw = serde_json::to_vec(&floor);
        observed.declarations = Some(floor.required);
        match raw {
            Ok(raw) => match identity(&raw) {
                Ok(pin) => {
                    self.unit_selection = Some(UnitSelection {
                        source: self.policy.source.clone(),
                        profile: self.policy.profile.clone(),
                        inventory: pin,
                    });
                    self.unit_floor = Some(raw);
                }
                Err(reason) => self.issues.push(problem(None, None, "floor", reason)),
            },
            Err(error) => self
                .issues
                .push(problem(None, None, "floor", error.to_string())),
        }
    }
    pub(crate) fn body_floor_views(&self) -> Vec<BodyFloor<'_>> {
        self.body_floors
            .iter()
            .map(|floor| BodyFloor {
                body: floor.body,
                inventory_json: &floor.raw,
            })
            .collect()
    }
    /// Callable typed handoff; still UNADMITTED. No old-object function map or
    /// empty original-functions vector is supplied. RequiredCFI remains refused
    /// by the real consumer when no independently genuine initial CIE is held.
    pub(crate) fn required_output<'a>(
        &'a self,
        selector: WholeOutputSelector,
        artifact: ArtifactIdentity,
        body_floors: &'a [BodyFloor<'a>],
    ) -> Result<RequiredConfiguredOutput<'a>, String> {
        if !self.floors_complete() {
            return Err(
                "owned intermediate floors incomplete; all outcomes remain retained".into(),
            );
        }
        // No configured output leaves this route until every authority it lacks
        // is verified; today each gate is false, so this always refuses.
        if !(self.producer_evidence_verified()
            && self.original_assembler_consumption_verified()
            && self.original_function_fde_authority_verified()
            && self.native_unwind_verified())
        {
            return Err("owned CPP producer, assembler-consumption, FDE and unwind authority unverified; output withheld".into());
        }
        if body_floors.len() != self.body_floors.len()
            || body_floors
                .iter()
                .zip(&self.body_floors)
                .any(|(view, owned)| {
                    view.body != owned.body || view.inventory_json != owned.raw.as_slice()
                })
        {
            return Err("body views differ from held intermediate observation".into());
        }
        let syntax = self
            .syntax
            .as_ref()
            .ok_or("held intermediate syntax floor absent")?;
        let unit_selection = self
            .unit_selection
            .as_ref()
            .ok_or("held intermediate unit selection absent")?;
        let unit_floor = self
            .unit_floor
            .as_deref()
            .ok_or("held intermediate unit floor absent")?;
        RequiredConfiguredOutput::new(
            selector,
            self.policy.source.unit_id.clone(),
            artifact,
            self.policy.source.decoded_assembly.clone(),
            RequiredFloors {
                syntax_selection: syntax.selection(),
                syntax_inventory_json: syntax.inventory_json(),
                unit_selection,
                unit_inventory_json: unit_floor,
                body_floors,
            },
            None,
        )
    }
}
