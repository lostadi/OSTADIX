//! Evaluator-independent graph execution vocabulary.
//!
//! This module owns the pure frame, trace, policy-projection, fingerprint, and
//! splice-rendering contracts shared by the evaluator and graph executor. Live
//! evaluator state and authority remain behind `GraphEvaluationHost`, so the
//! executor depends on this narrow seam rather than on `eval`.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use num_traits::{FromPrimitive, ToPrimitive};

use crate::backend_catalog::{BackendInterface, IntegerExactness, SpliceRenderer};
use crate::capability::BackendSandboxPolicy;
use crate::evidence::AdmittedExecution;
use crate::execution_contract::Policy;
use crate::ir::{
    ExecutionPlan, ExecutionPlanIndex, InvokeMode, OIr, PlanEdgeKind, PlanNodeId, PlanNodeKind,
};
use crate::value::{
    fingerprint_preview, DecimalSpecial, FloatFormat, GroupMode, ONumber, OValue, SeqKind,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionTrace {
    pub events: Vec<TraceEvent>,
    pub backend_crossings: Vec<crate::backend_morphism::BackendCrossingObservationV1>,
    /// Actual source-fragment preparation, never a guest-execution claim.
    pub source_renderings: Vec<SourceRenderingObservationV1>,
    /// Actual successful settlement outputs; no static or predicted state.
    pub publications: Vec<serde_json::Value>,
    /// `batch(...)` members that failed and settled as their own error value.
    /// The document still produces a value, but its run is reported failed.
    pub failed_batch_members: Vec<BatchMemberFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SourceRenderingObservationV1 {
    pub schema: &'static str,
    pub phase: &'static str,
    pub scope: &'static str,
    pub receiver_plan_node: usize,
    pub child_plan_node: usize,
    pub language: String,
    pub renderer: String,
    pub role: &'static str,
    pub value_type: String,
    pub fidelity: RenderFidelity,
    pub reinterpreted_as_code: bool,
    pub value_sha256: String,
    pub rendered_fragment_sha256: String,
    /// Absent if preparation failed before the receiver buffer was complete.
    pub final_body_sha256: Option<String>,
    /// Integers in this literal that its receiver cannot hold exactly. This
    /// is diagnostic state for the caller and is never serialized, so the
    /// versioned record is unchanged.
    #[serde(skip)]
    pub numeric_hazards: NumericCrossingHazards,
}

/// One integer in a rendered value that its receiver cannot hold exactly.
///
/// This is a known-value observation at the moment of rendering: the catalog
/// states which integers the receiver preserves, and the literal carries this
/// one. It is not a claim about what the guest computed afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumericCrossingHazard {
    /// Position inside the rendered value: `$`, `$[1]`, `$.key`.
    pub path: String,
    /// The integer as O holds it.
    pub integer: String,
    /// The receiver's exact interval, as the catalog declares it.
    pub exact_range: String,
    /// What a binary64 receiver holds instead, when the catalog interval is
    /// binary64's own and the result is finite.
    pub binary64_value: Option<String>,
}

/// The hazards of one rendering. `first` is bounded so an array of a million
/// large integers yields one notice; `total` still counts them all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NumericCrossingHazards {
    pub first: Vec<NumericCrossingHazard>,
    pub total: usize,
}

impl NumericCrossingHazards {
    pub const KEPT: usize = 4;

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }
}

/// Find the integers a value hole turns into numeric literals that the
/// receiver's declared integer capability does not cover.
///
/// Only two renderers are considered, because only for them is the literal
/// position established: the JavaScript renderer writes bare decimal
/// literals at every depth of a list, map, object, sequence or set, and the
/// SQL renderer writes one for a top-level number. Every other renderer
/// reports nothing here, which is silence about the question and not a
/// finding of exactness.
pub fn numeric_crossing_hazards(
    language: &str,
    renderer: SpliceRenderer,
    value: &OValue,
) -> NumericCrossingHazards {
    let mut found = NumericCrossingHazards::default();
    let recursive = match renderer {
        SpliceRenderer::JavaScript => true,
        SpliceRenderer::Sql => false,
        _ => return found,
    };
    let exactness = crate::backend_catalog::BackendRegistry::global()
        .value_capabilities_for(language)
        .integer_exactness;
    // Almost every value crosses exactly. Decide that without building a
    // path, sorting a map or allocating, and walk in detail only otherwise.
    if !any_integer_may_be_excluded(value, &exactness, recursive) {
        return found;
    }
    let mut path = String::from("$");
    collect_numeric_hazards(value, &exactness, recursive, &mut path, &mut found);
    found
}

/// Whether the renderer would write any integer that might fall outside the
/// receiver's interval. It may say yes for an integer on the edge that the
/// exact check then clears; it never says no for one that is excluded.
fn any_integer_may_be_excluded(
    value: &OValue,
    exactness: &IntegerExactness,
    recursive: bool,
) -> bool {
    match value {
        OValue::Number {
            v: ONumber::Int { v },
        } => integer_may_be_excluded(v, exactness),
        OValue::List { v } if recursive => v
            .iter()
            .any(|item| any_integer_may_be_excluded(item, exactness, true)),
        OValue::Seq { items, .. } | OValue::Set { items, .. } if recursive => items
            .iter()
            .any(|item| any_integer_may_be_excluded(item, exactness, true)),
        OValue::Map { v } if recursive => v
            .values()
            .any(|item| any_integer_may_be_excluded(item, exactness, true)),
        OValue::Object { fields } if recursive => fields
            .iter()
            .any(|(_, item)| any_integer_may_be_excluded(item, exactness, true)),
        _ => false,
    }
}

/// An integer of at most `bits` magnitude bits is below 2^bits in absolute
/// value, so it lies inside both the ±2^bits interval and the two's-complement
/// interval of that width. Only a wider integer needs the exact comparison.
fn integer_may_be_excluded(integer: &num_bigint::BigInt, exactness: &IntegerExactness) -> bool {
    match exactness {
        IntegerExactness::Unknown | IntegerExactness::Arbitrary => false,
        IntegerExactness::ExactMagnitudeBits(bits) | IntegerExactness::TwosComplementBits(bits) => {
            integer.bits() > u64::from(*bits)
        }
        IntegerExactness::ExactRange { .. } => exactness.excludes(integer) == Some(true),
    }
}

fn collect_numeric_hazards(
    value: &OValue,
    exactness: &IntegerExactness,
    recursive: bool,
    path: &mut String,
    found: &mut NumericCrossingHazards,
) {
    match value {
        OValue::Number {
            v: ONumber::Int { v },
        } => {
            if let Some(hazard) = integer_hazard(v, exactness, path) {
                found.total += 1;
                if found.first.len() < NumericCrossingHazards::KEPT {
                    found.first.push(hazard);
                }
            }
        }
        OValue::List { v } if recursive => {
            for (index, item) in v.iter().enumerate() {
                descend_numeric_hazards(item, &format!("[{index}]"), exactness, path, found);
            }
        }
        OValue::Seq { items, .. } | OValue::Set { items, .. } if recursive => {
            for (index, item) in items.iter().enumerate() {
                descend_numeric_hazards(item, &format!("[{index}]"), exactness, path, found);
            }
        }
        OValue::Map { v } if recursive => {
            for (key, item) in sorted_map_entries(v) {
                descend_numeric_hazards(item, &format!(".{key}"), exactness, path, found);
            }
        }
        OValue::Object { fields } if recursive => {
            for (key, item) in fields.iter() {
                descend_numeric_hazards(item, &format!(".{key}"), exactness, path, found);
            }
        }
        _ => {}
    }
}

/// Visit one member of a container the renderer walks. Only the recursive
/// renderer reaches this, so the walk below it stays recursive.
fn descend_numeric_hazards(
    child: &OValue,
    step: &str,
    exactness: &IntegerExactness,
    path: &mut String,
    found: &mut NumericCrossingHazards,
) {
    let parent = path.len();
    path.push_str(step);
    collect_numeric_hazards(child, exactness, true, path, found);
    path.truncate(parent);
}

fn integer_hazard(
    integer: &num_bigint::BigInt,
    exactness: &IntegerExactness,
    path: &str,
) -> Option<NumericCrossingHazard> {
    if exactness.excludes(integer) != Some(true) {
        return None;
    }
    let (exact_range, binary64_value) = match exactness {
        // An interval of exactly ±2^53 is binary64's own. Such a receiver
        // reads a decimal literal to the nearest representable value, so the
        // result is known here. An integer beyond the interval that binary64
        // still represents exactly loses nothing at this boundary.
        IntegerExactness::ExactMagnitudeBits(53) => {
            let nearest = integer.to_f64().filter(|nearest| nearest.is_finite());
            let held = nearest.and_then(num_bigint::BigInt::from_f64);
            if held.as_ref() == Some(integer) {
                return None;
            }
            (
                "[-2^53, 2^53]".to_owned(),
                held.map(|held| held.to_string()),
            )
        }
        IntegerExactness::ExactMagnitudeBits(bits) => (format!("[-2^{bits}, 2^{bits}]"), None),
        IntegerExactness::TwosComplementBits(bits) => (format!("[-2^{bits}, 2^{bits} - 1]"), None),
        IntegerExactness::ExactRange { min, max } => (format!("[{min}, {max}]"), None),
        IntegerExactness::Unknown | IntegerExactness::Arbitrary => return None,
    };
    Some(NumericCrossingHazard {
        path: path.to_owned(),
        integer: integer.to_string(),
        exact_range,
        binary64_value,
    })
}

/// Render one stderr notice per rendering that carried a hazard. `subject`
/// names the spliced value of a plan node (`$name`) when the caller can.
pub fn lossy_crossing_notices(
    trace: &ExecutionTrace,
    subject: impl Fn(usize) -> Option<String>,
) -> Vec<String> {
    let mut notices: Vec<String> = trace
        .source_renderings
        .iter()
        .filter(|rendering| !rendering.numeric_hazards.is_empty())
        .map(|rendering| {
            let hazards = &rendering.numeric_hazards;
            let name = subject(rendering.child_plan_node)
                .unwrap_or_else(|| "the spliced value".to_owned());
            let mut notice = format!(
                "warning: lossy crossing into {} at P{}",
                rendering.language, rendering.receiver_plan_node
            );
            for hazard in &hazards.first {
                notice.push_str(&format!(
                    "\n  {name}{} holds {}, outside the receiver's exact integer range {}",
                    &hazard.path[1..],
                    hazard.integer,
                    hazard.exact_range
                ));
                if let Some(held) = &hazard.binary64_value {
                    notice.push_str(&format!("; a binary64 receiver holds {held}"));
                }
            }
            if hazards.total > hazards.first.len() {
                notice.push_str(&format!(
                    "\n  and {} more in the same value",
                    hazards.total - hazards.first.len()
                ));
            }
            notice
        })
        .collect();
    // A value written into several holes of one block renders once per hole
    // and would repeat the same notice. The reader needs it once.
    let mut seen = std::collections::HashSet::new();
    notices.retain(|notice| seen.insert(notice.clone()));
    notices
}

pub(crate) fn observe_source_rendering(
    receiver: PlanNodeId,
    child: PlanNodeId,
    language: &str,
    renderer: SpliceRenderer,
    value: &OValue,
    explicit_code: bool,
    fragment: &str,
) -> SourceRenderingObservationV1 {
    use sha2::{Digest, Sha256};
    let fidelity = render_splice_fidelity(renderer, value, explicit_code);
    SourceRenderingObservationV1 {
        schema: "ostadix.source-render-observation/v1",
        phase: "prepared",
        scope: "rendered_fragment_not_guest_execution",
        receiver_plan_node: receiver.0,
        child_plan_node: child.0,
        language: language.into(),
        renderer: renderer.label().into(),
        role: if explicit_code {
            "explicit_code"
        } else {
            "value"
        },
        value_type: value.type_name().into(),
        fidelity,
        reinterpreted_as_code: fidelity == RenderFidelity::Reinterpretation,
        value_sha256: crate::backend_morphism::observed_value_sha256(value),
        rendered_fragment_sha256: hex::encode(Sha256::digest(fragment.as_bytes())),
        final_body_sha256: None,
        // Explicit code is source, not a literal, so it has no numeric position.
        numeric_hazards: if explicit_code {
            NumericCrossingHazards::default()
        } else {
            numeric_crossing_hazards(language, renderer, value)
        },
    }
}

pub(crate) fn finish_source_preparation(
    trace: &mut ExecutionTrace,
    receiver: PlanNodeId,
    body: &str,
) {
    use sha2::{Digest, Sha256};
    let digest = hex::encode(Sha256::digest(body.as_bytes()));
    for observation in &mut trace.source_renderings {
        if observation.receiver_plan_node == receiver.0 && observation.final_body_sha256.is_none() {
            observation.final_body_sha256 = Some(digest.clone());
        }
    }
}

/// One `batch(...)` member that failed and settled as its own error value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchMemberFailure {
    /// Plan node of the failed member.
    pub node: PlanNodeId,
    /// Zero-based position of the member in its `batch(...)` call.
    pub member: usize,
    /// The member's error, rendered once; a nested batch whose members all
    /// failed reports only its summary here, since its members are listed
    /// on their own.
    pub message: String,
}

/// A document finished and produced `value`, but `failures` members of a
/// `batch(...)` failed. Every `eval_document*` and `eval_ir_program*` entry
/// point returns this as its error, so embedders cannot mistake a partial
/// batch failure for success.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{}", render_batch_failures(.failures))]
pub struct BatchMemberFailures {
    pub value: OValue,
    pub failures: Vec<BatchMemberFailure>,
}

fn render_batch_failures(failures: &[BatchMemberFailure]) -> String {
    failures
        .iter()
        .map(|failure| {
            format!(
                "batch member {} failed: {}",
                failure.member, failure.message
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every direct member of a `batch(...)` failed, so the batch itself fails.
/// Its own text lists each member once; as a member of an outer batch it is
/// reported by [`BatchAllMembersFailed::summary`] only, because its members
/// were already recorded on their own.
#[derive(Debug, thiserror::Error)]
#[error("every {fn_name}(...) member failed{}", render_member_lines(.members))]
pub(crate) struct BatchAllMembersFailed {
    pub(crate) fn_name: String,
    pub(crate) members: Vec<(usize, String)>,
}

impl BatchAllMembersFailed {
    pub(crate) fn summary(&self) -> String {
        format!("every {}(...) member failed", self.fn_name)
    }
}

fn render_member_lines(members: &[(usize, String)]) -> String {
    members
        .iter()
        .map(|(member, message)| format!("\nmember {member}: {message}"))
        .collect()
}

/// A buffered request had no cached result after an `autonomous(...)`
/// flush. This is a scheduler invariant failure, never a member failure.
#[derive(Debug, thiserror::Error)]
#[error(
    "autonomous: scheduler failed to materialize request fp={fingerprint}; cache miss after flush"
)]
pub(crate) struct StrictCacheMiss {
    pub(crate) fingerprint: String,
}

impl ExecutionTrace {
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            backend_crossings: Vec::new(),
            source_renderings: Vec::new(),
            publications: Vec::new(),
            failed_batch_members: Vec::new(),
        }
    }
}

impl Default for ExecutionTrace {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEvent {
    NodeReady(PlanNodeId),
    NodeStarted(PlanNodeId),
    NodeFinished {
        id: PlanNodeId,
        value_type: String,
        fingerprint: Option<String>,
    },
    NodeFailed {
        id: PlanNodeId,
        message: String,
    },
    /// The operation executed speculatively, but strict fail-stop settlement
    /// withheld its result after an earlier semantic failure or infrastructure
    /// abort.
    NodeDiscarded {
        id: PlanNodeId,
        reason: String,
    },
}

/// bash drops a NUL in its script text without a word, so a bare splice that
/// renders one is refused, naming the variable when the splice is a `$name`.
/// shared by the serial and graph paths so both say the same thing.
pub(crate) fn refuse_nul_in_bash_splice(
    canonical: &str,
    name: Option<&str>,
    rendered: &str,
) -> Result<()> {
    if canonical == "bash" && rendered.contains('\0') {
        let what = match name {
            Some(name) => format!("`${name}`"),
            None => "a spliced value".to_string(),
        };
        bail!("{what} contains a NUL byte, which a bash block cannot hold");
    }
    Ok(())
}

/// Whether a plan node is a plain bash block: a fresh-environment bash exec
/// that a reusable plain helper runs.
pub(crate) fn is_plain_bash_exec(kind: &PlanNodeKind) -> bool {
    kind.is_plain_bash_exec()
}

/// Materialized values and policy context for one graph evaluation.
pub(crate) struct GraphEvalFrame {
    pub(crate) plan_index: ExecutionPlanIndex,
    pub(crate) values: Vec<Option<OValue>>,
    pub(crate) base_scope: HashMap<String, OValue>,
    pub(crate) node_policy: Vec<Policy>,
    pub(crate) trace: ExecutionTrace,
    /// Batch members whose failure settled as their own error value. The
    /// all-failed check reads these flags, never the value shape, because a
    /// member may legitimately return an error value.
    pub(crate) failed_batch_members: HashSet<PlanNodeId>,
    /// Member failures of a `batch(...)` forced by `now(...)` inside the node
    /// that just ran, waiting to be moved into the run's trace.
    pub(crate) forced_batch_failures: Vec<BatchMemberFailure>,
}

impl GraphEvalFrame {
    /// Whether the plan still holds a plain bash block, other than `id`, that
    /// has no value yet. the helper uses it to spawn the next block's shell
    /// before answering, and to skip that spawn for the last block.
    pub(crate) fn plain_bash_block_ahead(&self, plan: &ExecutionPlan, id: PlanNodeId) -> bool {
        plan.nodes.iter().enumerate().any(|(index, node)| {
            index != id.0
                && self.values.get(index).is_some_and(Option::is_none)
                && is_plain_bash_exec(&node.kind)
        })
    }

    pub(crate) fn value(&self, id: PlanNodeId) -> Result<&OValue> {
        self.values
            .get(id.0)
            .and_then(Option::as_ref)
            .ok_or_else(|| anyhow::anyhow!("plan node {} has not produced a value", id.0))
    }

    pub(crate) fn set_value(&mut self, id: PlanNodeId, value: OValue) -> Result<()> {
        let slot = self
            .values
            .get_mut(id.0)
            .ok_or_else(|| anyhow::anyhow!("plan node {} is out of bounds", id.0))?;
        *slot = Some(value);
        Ok(())
    }

    pub(crate) fn scope_from_data_edges(
        &self,
        node_id: PlanNodeId,
        plan: &ExecutionPlan,
    ) -> Result<HashMap<String, OValue>> {
        let mut scope = self.base_scope.clone();
        for source in data_predecessors(&self.plan_index, node_id) {
            if let PlanNodeKind::Store { name } = &plan.nodes[source.0].kind {
                scope.insert(name.clone(), self.value(source)?.clone());
            }
        }
        Ok(scope)
    }

    pub(crate) fn exec_scope(
        &self,
        node_id: PlanNodeId,
        plan: &ExecutionPlan,
    ) -> Result<HashMap<String, OValue>> {
        let mut scope = self.scope_from_data_edges(node_id, plan)?;
        for child in structural_children(&self.plan_index, node_id) {
            if let PlanNodeKind::Store { name } = &plan.nodes[child.0].kind {
                scope.insert(name.clone(), self.value(child)?.clone());
            }
        }
        if matches!(
            &plan.nodes[node_id.0].kind,
            PlanNodeKind::Exec { backend, .. } if backend.canonical == "bash"
        ) {
            for (name, value) in scope.iter_mut() {
                *value = bash_let_value(name, value)?;
            }
        }
        Ok(scope)
    }
}

/// The value a bash block receives for a referenced `let`, the same for the
/// shim and the native backend. Text, numbers, and booleans pass through and
/// the backend renders them as scalars. A list, map, null, or any other value
/// becomes the text the `$name` splice renders, so `$x` and `${x}` agree. A
/// NUL byte cannot live in a bash variable, so it is an error instead of a
/// silent truncation. A writable bash special such as `PATH` replaces
/// session state, so it must receive text.
pub(crate) fn bash_let_value(name: &str, value: &OValue) -> Result<OValue> {
    if crate::ir::bash_special_name(name).is_some() && !matches!(value, OValue::Text { .. }) {
        bail!(
            "let `{name}` names a bash special variable, so a bash block can only receive \
             it as text, got {}",
            value.type_name()
        );
    }
    let value = match value {
        OValue::Text { .. } | OValue::Number { .. } | OValue::Bool { .. } => value.clone(),
        other => OValue::str_(render_with(SpliceRenderer::Default, other)),
    };
    if let OValue::Text { v } = &value {
        if v.utf8.contains('\0') {
            bail!("let `{name}` contains a NUL byte, which a bash variable cannot hold");
        }
    }
    Ok(value)
}

/// Original inputs temporarily replaced at one operation's execution boundary.
/// The coordinator restores them after preparation or execution, including
/// ordinary error returns, so another consumer keeps its original inputs.
pub(crate) struct GraphInputRestore {
    values: Vec<(PlanNodeId, OValue)>,
    scope: HashMap<String, OValue>,
}

impl GraphInputRestore {
    pub(crate) fn replace(
        frame: &mut GraphEvalFrame,
        replacements: Vec<(PlanNodeId, OValue)>,
        bindings: HashMap<String, OValue>,
    ) -> Self {
        let scope = std::mem::replace(&mut frame.base_scope, bindings);
        let mut values = Vec::with_capacity(replacements.len());
        for (id, value) in replacements {
            values.push((
                id,
                frame.values[id.0]
                    .replace(value)
                    .expect("materialized source"),
            ));
        }
        Self { values, scope }
    }

    pub(crate) fn restore(self, frame: &mut GraphEvalFrame) {
        for (id, value) in self.values {
            frame.values[id.0] = Some(value);
        }
        frame.base_scope = self.scope;
    }
}

/// Optional input delivery and lifecycle hooks for an admitted graph run.
///
/// The coordinator remains the scheduling and admission authority; this
/// interface cannot select workers or execute an operation. Indices follow
/// the admitted ready-operation schedule. Implementations must validate every
/// delivered input before replacing the frame, leaving it unchanged on error.
/// Planning records and transport implementations stay above this shared
/// evaluator-independent boundary.
pub(crate) trait GraphExecutionBoundary: Send + Sync {
    fn prepare_inputs(
        &mut self,
        index: usize,
        frame: &mut GraphEvalFrame,
    ) -> Result<GraphInputRestore>;

    fn started(&self, index: usize);

    fn completed(&mut self, index: usize, success: bool);
}

/// The evaluator authority and state operations required by graph execution.
///
/// This trait is deliberately crate-private and has no `Send` bound: the
/// process registry and live actor state stay on the coordinator thread.
pub(crate) trait GraphEvaluationHost {
    fn morphism_contract(&self) -> Option<crate::backend_morphism::BackendCrossingContractV1> {
        None
    }

    fn crossing_observations_enabled(&self) -> bool {
        false
    }

    fn verify_admitted_runtime_context(&self, admitted: &AdmittedExecution<'_>) -> Result<()>;

    /// Observe request-private cancellation/deadline state at coordinator safe
    /// points. Hosts without an external request owner keep the default.
    fn check_request_control(&self) -> Result<()> {
        Ok(())
    }

    fn request_cancellation_token(&self) -> Option<crate::cancellation::CancellationToken> {
        None
    }

    fn local_worker_parallelism_override(&self) -> Option<usize>;

    fn shim_path(&self, language: &str) -> PathBuf;

    fn authorize_autonomous_ephemeral_shim(
        &self,
        backend: &BackendInterface,
        authority_scope: &HashMap<String, OValue>,
    ) -> Result<BackendSandboxPolicy>;

    fn set_policy(&mut self, policy: Policy) -> Policy;

    fn eval_source_with_scope_until(
        &mut self,
        src: &str,
        caller_scope: &HashMap<String, OValue>,
        deadline: Option<Instant>,
    ) -> Result<OValue>;

    fn execute_ready_plan_node(
        &mut self,
        node_id: PlanNodeId,
        node: &OIr,
        plan: &ExecutionPlan,
        frame: &mut GraphEvalFrame,
    ) -> Result<OValue>;

    fn install_execution_trace(&mut self, trace: ExecutionTrace);

    fn flush_autonomous_buffer(&mut self) -> Result<()>;

    fn resolve_after_flush(&mut self, value: OValue) -> Result<OValue>;
}

pub(crate) fn trace_fingerprint(value: &OValue) -> Option<String> {
    match value {
        OValue::NixExpr { fingerprint, .. }
        | OValue::Request { fingerprint, .. }
        | OValue::Thunk { fingerprint, .. }
        | OValue::Group { fingerprint, .. } => Some(fingerprint.clone()),
        _ => None,
    }
}

pub(crate) fn data_predecessors(
    index: &ExecutionPlanIndex,
    node_id: PlanNodeId,
) -> Vec<PlanNodeId> {
    let mut sources = index
        .incoming(node_id)
        .iter()
        .filter_map(|edge| (edge.kind == PlanEdgeKind::Data).then_some(edge.from))
        .collect::<Vec<_>>();
    sources.sort_by_key(|id| id.0);
    sources
}

/// Settle a failed node as a `batch(...)` member error, if it is one: the
/// record for the trace, and the error value the member slot holds. `None`
/// means the failure stays fatal.
pub(crate) fn settle_batch_member_failure(
    plan: &ExecutionPlan,
    frame: &mut GraphEvalFrame,
    node_id: PlanNodeId,
    error: &anyhow::Error,
    absorbable: bool,
) -> Option<(BatchMemberFailure, OValue)> {
    // the caller classifies the error: process errors are not visible here.
    if !absorbable {
        return None;
    }
    let member = batch_member_index(plan, &frame.plan_index, node_id)?;
    frame.failed_batch_members.insert(node_id);
    // a nested batch whose members all failed already listed them, so only
    // its summary is reported here; the slot value keeps the full text.
    let message = match error.downcast_ref::<BatchAllMembersFailed>() {
        Some(nested) => nested.summary(),
        None => format!("{error:#}"),
    };
    let failure = BatchMemberFailure {
        node: node_id,
        member,
        message,
    };
    Some((failure, OValue::error(format!("{error:#}"))))
}

/// Position of `node_id` among the members of the `batch(...)` group it
/// directly belongs to, if any.
pub(crate) fn batch_member_index(
    plan: &ExecutionPlan,
    index: &ExecutionPlanIndex,
    node_id: PlanNodeId,
) -> Option<usize> {
    let group = index.outgoing(node_id).iter().find(|edge| {
        edge.kind == PlanEdgeKind::Structural
            && matches!(
                plan.nodes[edge.to.0].kind,
                PlanNodeKind::Group {
                    mode: GroupMode::Batch,
                    ..
                }
            )
    })?;
    structural_children(index, group.to)
        .iter()
        .position(|member| *member == node_id)
}

#[cfg(test)]
pub(crate) fn structural_children_for_test(
    index: &ExecutionPlanIndex,
    parent: PlanNodeId,
) -> Vec<PlanNodeId> {
    structural_children(index, parent)
}

fn structural_children(index: &ExecutionPlanIndex, parent: PlanNodeId) -> Vec<PlanNodeId> {
    let mut children = index
        .incoming(parent)
        .iter()
        .filter_map(|edge| (edge.kind == PlanEdgeKind::Structural).then_some(edge.from))
        .collect::<Vec<_>>();
    children.sort_by_key(|id| id.0);
    children
}

pub(crate) fn derive_policy_contexts(
    plan: &ExecutionPlan,
    index: &ExecutionPlanIndex,
    flat: &[&OIr],
    base_policy: Policy,
) -> Result<Vec<Policy>> {
    if flat.len() != plan.nodes.len() {
        bail!(
            "OIR flatten produced {} nodes but plan has {} nodes",
            flat.len(),
            plan.nodes.len()
        );
    }

    let mut policies = vec![base_policy; plan.nodes.len()];
    for plan_node in &plan.nodes {
        let id = plan_node.id;
        let parent_policy = policies[id.0];
        let child_policy = match flat[id.0] {
            OIr::Invoke {
                mode: InvokeMode::Lazy,
                ..
            } => Policy::Lazy,
            OIr::Invoke {
                mode: InvokeMode::Autonomous,
                ..
            } => Policy::Autonomous,
            OIr::Invoke {
                mode: InvokeMode::Group(_),
                ..
            } => match parent_policy {
                Policy::Autonomous => Policy::Autonomous,
                Policy::Lazy => Policy::Lazy,
                Policy::Eager => Policy::Lazy,
            },
            _ => parent_policy,
        };

        for child in structural_children(index, id) {
            policies[child.0] = child_policy;
        }
    }

    Ok(policies)
}

/// Render using the strategy frozen into executable OIR. Keeping this as a
/// value-level function lets tests exercise renderers directly while runtime
/// execution never has to rediscover backend policy from a language string.
pub(crate) fn render_with(renderer: SpliceRenderer, val: &OValue) -> String {
    match renderer {
        SpliceRenderer::Python => render_python(val),
        SpliceRenderer::Sql => render_sql(val),
        SpliceRenderer::Shell => render_shell(val),
        SpliceRenderer::JavaScript => render_javascript(val),
        SpliceRenderer::Html => render_html(val),
        SpliceRenderer::Latex => render_latex(val),
        SpliceRenderer::Markdown => render_markdown(val),
        SpliceRenderer::Nix => render_nix(val),
        SpliceRenderer::Default => val.splice_repr(),
    }
}

/// How much OValue information survives a source-splice rendering.
///
/// This classification is deliberately separate from OValue's wire lifting.
/// Wire lifting preserves the tagged OValue. A splice renderer projects that
/// value into a consumer language and may erase tags or retain only a readable
/// marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RenderFidelity {
    /// Explicit source or trusted active markup is reinterpreted as guest
    /// syntax. This is not a value-preservation or confinement guarantee.
    Reinterpretation,
    /// The consumer syntax retains the value and its O-level type.
    Typed,
    /// Portable payload or structure survives, but O-level tags or auxiliary
    /// metadata may be erased.
    Structural,
    /// The renderer intentionally produces a human-facing presentation.
    Presentation,
    /// Only an identifying marker or summary survives.
    Opaque,
}

/// Select the weaker classification while folding children of one renderer.
///
/// This is deliberately not a public cross-renderer order. `Structural` is
/// reachable only for source-oriented renderers while `Presentation` is
/// reachable only for human-facing renderers, so their relative branch below
/// is defensive rather than a claimed semantic comparison.
const fn weaker_for_container(left: RenderFidelity, right: RenderFidelity) -> RenderFidelity {
    match (left, right) {
        (RenderFidelity::Reinterpretation, _) | (_, RenderFidelity::Reinterpretation) => {
            RenderFidelity::Reinterpretation
        }
        (RenderFidelity::Opaque, _) | (_, RenderFidelity::Opaque) => RenderFidelity::Opaque,
        (RenderFidelity::Presentation, _) | (_, RenderFidelity::Presentation) => {
            RenderFidelity::Presentation
        }
        (RenderFidelity::Structural, _) | (_, RenderFidelity::Structural) => {
            RenderFidelity::Structural
        }
        _ => RenderFidelity::Typed,
    }
}

fn container_fidelity<'a>(
    renderer: SpliceRenderer,
    children: impl IntoIterator<Item = &'a OValue>,
    base: RenderFidelity,
) -> RenderFidelity {
    children
        .into_iter()
        .map(|child| render_fidelity(renderer, child))
        .fold(base, weaker_for_container)
}

fn entry_container_fidelity(
    renderer: SpliceRenderer,
    entries: &[(OValue, OValue)],
    base: RenderFidelity,
) -> RenderFidelity {
    container_fidelity(
        renderer,
        entries.iter().flat_map(|(key, value)| [key, value]),
        base,
    )
}

/// Recompute the descriptive source projection for one value and renderer
/// under that backend's standard shim prelude.
///
/// Recursive containers inherit their weakest child classification within the
/// same renderer. This is neither an admission check nor a conversion to the
/// value-crossing [`crate::value::Fidelity`] domains.
pub fn render_fidelity(renderer: SpliceRenderer, val: &OValue) -> RenderFidelity {
    use OValue::*;
    use RenderFidelity::*;

    match renderer {
        SpliceRenderer::Sql | SpliceRenderer::Shell | SpliceRenderer::JavaScript => match val {
            Scope { .. }
            | Request { .. }
            | Capability { .. }
            | Snapshot { .. }
            | Group { .. }
            | Graph { .. }
            | Native { .. }
            | Error { .. } => Opaque,
            List { v } => container_fidelity(renderer, v, Structural),
            Map { v } => container_fidelity(renderer, v.values(), Structural),
            Seq { items, .. } | Set { items, .. } => {
                container_fidelity(renderer, items, Structural)
            }
            Object { fields } => container_fidelity(renderer, fields.values(), Structural),
            EntriesMap { entries } => entry_container_fidelity(renderer, entries, Structural),
            _ => Structural,
        },
        SpliceRenderer::Python => match val {
            Null
            | Bool { .. }
            | Html { .. }
            | StorePath { .. }
            | Expr { .. }
            | Scope { .. }
            | NixExpr { .. }
            | Derivation { .. }
            | Request { .. }
            | System { .. }
            | Capability { .. }
            | Snapshot { .. }
            | Thunk { .. }
            | Group { .. }
            | Graph { .. }
            | Native { .. }
            | Error { .. } => Typed,
            Number {
                v: ONumber::Int { .. },
            } => Typed,
            Number {
                v:
                    ONumber::Decimal {
                        coeff,
                        exp10,
                        special,
                    },
            } if python_decimal_round_trips_exactly(coeff, *exp10, *special) => Typed,
            Number {
                v:
                    ONumber::BinaryFloat {
                        format: FloatFormat::F64,
                        bits,
                    },
            } if bits.len() == 8 => Typed,
            Number { .. } => Structural,
            Text { .. } | Char { .. } | Bytes { .. } | Symbol { .. } | Keyword { .. } => Structural,
            List { v } => container_fidelity(renderer, v, Typed),
            Map { v } => container_fidelity(renderer, v.values(), Typed),
            Seq {
                kind: SeqKind::Tuple,
                items,
            } => container_fidelity(renderer, items, Typed),
            Seq { items, .. } | Set { items, .. } => {
                container_fidelity(renderer, items, Structural)
            }
            Object { fields } => container_fidelity(renderer, fields.values(), Structural),
            EntriesMap { entries } => entry_container_fidelity(renderer, entries, Structural),
            Blob { .. } => Structural,
        },
        SpliceRenderer::Nix => match val {
            Null | Bool { .. } => Typed,
            Number {
                v: ONumber::Int { v },
            } if v.to_i64().is_some() => Typed,
            Text { v } if v.encoding.as_deref() == Some("utf-8") && !v.utf8.contains('\0') => Typed,
            Number { .. } | Text { .. } => Structural,
            List { v } => container_fidelity(renderer, v, Typed),
            Map { v } => container_fidelity(
                renderer,
                v.values(),
                if v.keys().all(|key| !key.contains('\0')) {
                    Typed
                } else {
                    Structural
                },
            ),
            Seq { items, .. } | Set { items, .. } => {
                container_fidelity(renderer, items, Structural)
            }
            Object { fields } => container_fidelity(renderer, fields.values(), Structural),
            EntriesMap { entries } => entry_container_fidelity(renderer, entries, Structural),
            Char { .. } | Symbol { .. } | Keyword { .. } => Structural,
            Bytes { v } if v.media_type.is_some() => Structural,
            Bytes { .. } | Graph { .. } | Native { .. } => Opaque,
            Html { .. }
            | StorePath { .. }
            | Blob { .. }
            | Thunk { .. }
            | Derivation { .. }
            | System { .. }
            | Expr { .. } => Structural,
            NixExpr { .. } => Reinterpretation,
            Scope { .. }
            | Request { .. }
            | Capability { .. }
            | Snapshot { .. }
            | Group { .. }
            | Error { .. } => Opaque,
        },
        SpliceRenderer::Html if matches!(val, Html { .. }) => Reinterpretation,
        SpliceRenderer::Html | SpliceRenderer::Latex | SpliceRenderer::Markdown => match val {
            Null
            | Bool { .. }
            | Number { .. }
            | Text { .. }
            | Char { .. }
            | Html { .. }
            | StorePath { .. }
            | Blob { .. }
            | Bytes { .. }
            | Symbol { .. }
            | Keyword { .. }
            | NixExpr { .. }
            | Derivation { .. }
            | System { .. }
            | Thunk { .. }
            | Expr { .. }
            | Error { .. } => Presentation,
            List { v } => container_fidelity(renderer, v, Presentation),
            Map { v } => container_fidelity(renderer, v.values(), Presentation),
            Seq { items, .. } | Set { items, .. } => {
                container_fidelity(renderer, items, Presentation)
            }
            Object { fields } => container_fidelity(renderer, fields.values(), Presentation),
            EntriesMap { entries } => entry_container_fidelity(renderer, entries, Presentation),
            Scope { .. }
            | Request { .. }
            | Capability { .. }
            | Snapshot { .. }
            | Group { .. }
            | Graph { .. }
            | Native { .. } => Opaque,
        },
        SpliceRenderer::Default => match val {
            Null
            | Bool { .. }
            | Number { .. }
            | Text { .. }
            | Char { .. }
            | Symbol { .. }
            | Keyword { .. } => Structural,
            Bytes { v } if v.media_type.is_some() => Structural,
            Bytes { .. } => Opaque,
            List { v } => container_fidelity(renderer, v, Structural),
            Map { v } => container_fidelity(renderer, v.values(), Structural),
            Seq { items, .. } | Set { items, .. } => {
                container_fidelity(renderer, items, Structural)
            }
            Object { fields } => container_fidelity(renderer, fields.values(), Structural),
            EntriesMap { entries } => entry_container_fidelity(renderer, entries, Structural),
            Html { .. }
            | StorePath { .. }
            | Blob { .. }
            | NixExpr { .. }
            | Derivation { .. }
            | Thunk { .. }
            | Expr { .. }
            | System { .. } => Structural,
            Scope { .. }
            | Request { .. }
            | Capability { .. }
            | Snapshot { .. }
            | Group { .. }
            | Graph { .. }
            | Native { .. }
            | Error { .. } => Opaque,
        },
    }
}

/// Context-sensitive classification for the syntactic `$!name` code path.
/// Source reinterpretation never inherits the ordinary literal's fidelity.
pub fn render_splice_fidelity(
    renderer: SpliceRenderer,
    val: &OValue,
    explicit_code: bool,
) -> RenderFidelity {
    if explicit_code {
        RenderFidelity::Reinterpretation
    } else {
        render_fidelity(renderer, val)
    }
}

/// Deliberate source reinterpretation is syntactic, not a sticky OValue tag.
/// Calling `code($x)` elsewhere returns the same ordinary value; only an
/// immediate code invocation in a foreign splice buffer uses this path.
pub(crate) fn render_explicit_code(val: &OValue) -> Result<String> {
    match val {
        OValue::Text { v } => Ok(v.utf8.clone()),
        OValue::NixExpr { body, .. } => Ok(body.clone()),
        OValue::Expr { src } => Ok(src.clone()),
        other => bail!(
            "explicit code splice requires Text, NixExpr or Expr source, got {}",
            other.type_name()
        ),
    }
}

fn quoted_sql_text(text: &str) -> String {
    // sqlite3's .read normalizes CRLF in source lines, including SQL string
    // literals. A closed hex-to-text expression preserves these UTF-8 bytes.
    if text.contains(['\0', '\r']) {
        return format!("CAST(X'{}' AS TEXT)", hex::encode(text.as_bytes()));
    }
    format!("'{}'", text.replace('\'', "''"))
}

fn render_sql(val: &OValue) -> String {
    match val {
        OValue::Null => "NULL".into(),
        OValue::Bool { v } => if *v { "1" } else { "0" }.into(),
        OValue::Number { v } => {
            literal_finite_number(v).unwrap_or_else(|| quoted_sql_text(&val.splice_repr()))
        }
        _ => quoted_sql_text(&val.splice_repr()),
    }
}

fn literal_finite_number(number: &ONumber) -> Option<String> {
    let value = match number {
        ONumber::Int { v } => return Some(v.to_string()),
        ONumber::BinaryFloat {
            format: FloatFormat::F64,
            bits,
        } if bits.len() == 8 => {
            f64::from_bits(u64::from_be_bytes(bits.as_slice().try_into().ok()?))
        }
        ONumber::BinaryFloat {
            format: FloatFormat::F32,
            bits,
        } if bits.len() == 4 => {
            f32::from_bits(u32::from_be_bytes(bits.as_slice().try_into().ok()?)) as f64
        }
        _ => return None,
    };
    value.is_finite().then(|| render_float_literal(value))
}

fn render_shell(val: &OValue) -> String {
    format!("'{}'", val.splice_repr().replace('\'', "'\\''"))
}

fn js_string(text: &str) -> String {
    serde_json::to_string(text)
        .expect("UTF-8 strings serialize")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn render_javascript(val: &OValue) -> String {
    match val {
        OValue::Null => "null".into(),
        OValue::Bool { v } => v.to_string(),
        OValue::Number { v } => {
            literal_finite_number(v).unwrap_or_else(|| js_string(&val.splice_repr()))
        }
        OValue::List { v } => format!(
            "[{}]",
            v.iter()
                .map(render_javascript)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        OValue::Map { v } => format!(
            "({{{}}})",
            sorted_map_entries(v)
                .iter()
                .map(|(key, value)| format!("[{}]: {}", js_string(key), render_javascript(value)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        OValue::Object { fields } => format!(
            "({{{}}})",
            fields
                .iter()
                .map(|(key, value)| format!("[{}]: {}", js_string(key), render_javascript(value)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        OValue::Seq { items, .. } | OValue::Set { items, .. } => format!(
            "[{}]",
            items
                .iter()
                .map(render_javascript)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        _ => js_string(&val.splice_repr()),
    }
}

fn sorted_map_entries(values: &HashMap<String, OValue>) -> Vec<(&String, &OValue)> {
    let mut entries = values.iter().collect::<Vec<_>>();
    entries.sort_by_key(|(key, _)| *key);
    entries
}

fn python_decimal_round_trips_exactly(
    coeff: &num_bigint::BigInt,
    exp10: i64,
    special: Option<DecimalSpecial>,
) -> bool {
    const PORTABLE_MAX_EMAX: i64 = 425_000_000;
    const PORTABLE_MIN_ETINY: i64 = -849_999_999;
    const PORTABLE_MAX_PREC: usize = 425_000_000;
    let coeff_is_zero = coeff == &num_bigint::BigInt::from(0);
    match special {
        None => {
            let coefficient_digits = coeff.to_str_radix(10).trim_start_matches('-').len();
            let adjusted_exponent = i64::try_from(coefficient_digits)
                .ok()
                .and_then(|digits| exp10.checked_add(digits - 1));
            !coeff_is_zero
                && coefficient_digits <= PORTABLE_MAX_PREC
                && exp10 >= PORTABLE_MIN_ETINY
                && adjusted_exponent.is_some_and(|adjusted| adjusted <= PORTABLE_MAX_EMAX)
        }
        Some(_) => coeff_is_zero && exp10 == 0,
    }
}

fn render_python_bigint(value: &num_bigint::BigInt) -> String {
    // CPython permits the decimal conversion ceiling to be configured as low
    // as 640 digits. Power-of-two bases are exempt, so larger integers use an
    // exact hexadecimal constructor instead of an invalid decimal literal.
    const PORTABLE_DECIMAL_DIGITS: usize = 640;
    let decimal = value.to_string();
    if decimal.trim_start_matches('-').len() <= PORTABLE_DECIMAL_DIGITS {
        decimal
    } else {
        let hex = value.to_str_radix(16);
        match hex.strip_prefix('-') {
            Some(magnitude) => format!("-0x{magnitude}"),
            None => format!("0x{hex}"),
        }
    }
}

fn python_render_is_hashable(value: &OValue) -> bool {
    match value {
        OValue::List { .. }
        | OValue::Map { .. }
        | OValue::Object { .. }
        | OValue::EntriesMap { .. }
        | OValue::Set { .. }
        | OValue::Blob { .. } => false,
        OValue::Seq {
            kind: SeqKind::Tuple,
            items,
        } => items.iter().all(python_render_is_hashable),
        OValue::Seq { .. } => false,
        _ => true,
    }
}

fn render_nix_string(value: &str) -> String {
    if value.contains('\0') {
        // Nix strings cannot contain NUL. A tagged Unicode-scalar sequence is
        // syntactically valid, reconstructible, and domain-separated from
        // every ordinary string (including the old JSON-spelling fallback).
        let codepoints = value
            .chars()
            .map(|ch| u32::from(ch).to_string())
            .collect::<Vec<_>>()
            .join(" ");
        return format!(
            "{{ __ostadix_string_encoding = \"unicode-codepoints-v1\"; codepoints = [ {codepoints} ]; }}"
        );
    }

    let mut rendered = String::with_capacity(value.len() + 2);
    rendered.push('"');
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => rendered.push_str("\\\""),
            '\\' => rendered.push_str("\\\\"),
            '\n' => rendered.push_str("\\n"),
            '\r' => rendered.push_str("\\r"),
            '\t' => rendered.push_str("\\t"),
            '$' if chars.peek() == Some(&'{') => rendered.push_str("\\$"),
            _ => rendered.push(ch),
        }
    }
    rendered.push('"');
    rendered
}

fn render_nix_attr_name(value: &str) -> String {
    debug_assert!(!value.contains('\0'));
    render_nix_string(value)
}

fn render_nix_keyed_entries(entries: &[(&String, &OValue)]) -> String {
    let items = entries
        .iter()
        .map(|(key, value)| {
            format!(
                "{{ key = {}; value = {}; }}",
                render_nix_string(key),
                render_nix(value)
            )
        })
        .collect::<Vec<_>>()
        .join(" ");
    format!("[ {items} ]")
}

// ═════════════════════════════════════════════════════════════════════════════
// Language-specific renderers
// ═════════════════════════════════════════════════════════════════════════════

// ── Python ───────────────────────────────────────────────────────────────────

fn render_nix(val: &OValue) -> String {
    match val {
        OValue::Null => "null".to_string(),
        OValue::Bool { v } => {
            if *v {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        OValue::Number { v } => render_nix_number(v),
        OValue::Text { v } => render_nix_string(&v.utf8),
        OValue::Char { scalar } => render_nix_string(&scalar.to_string()),
        OValue::Html { v } => render_nix_string(v),
        OValue::StorePath { path } => render_nix_string(path),
        OValue::List { v } => {
            let items = v.iter().map(render_nix).collect::<Vec<_>>().join(" ");
            format!("[ {} ]", items)
        }
        OValue::Map { v } => {
            let entries = sorted_map_entries(v);
            if entries.iter().any(|(key, _)| key.contains('\0')) {
                return render_nix_keyed_entries(&entries);
            }
            let items = entries
                .into_iter()
                .map(|(k, val)| {
                    let key = render_nix_attr_name(k);
                    format!("{key} = {};", render_nix(val))
                })
                .collect::<Vec<_>>()
                .join(" ");
            format!("{{ {} }}", items)
        }
        OValue::Seq { items, .. } | OValue::Set { items, .. } => {
            let items = items.iter().map(render_nix).collect::<Vec<_>>().join(" ");
            format!("[ {} ]", items)
        }
        OValue::Object { fields } => {
            let entries = fields.iter().collect::<Vec<_>>();
            if entries.iter().any(|(key, _)| key.contains('\0')) {
                return render_nix_keyed_entries(&entries);
            }
            let items = entries
                .iter()
                .map(|(k, val)| {
                    let key = render_nix_attr_name(k);
                    format!("{key} = {};", render_nix(val))
                })
                .collect::<Vec<_>>()
                .join(" ");
            format!("{{ {} }}", items)
        }
        OValue::EntriesMap { entries } => {
            let items = entries
                .iter()
                .map(|(key, value)| {
                    format!(
                        "{{ key = {}; value = {}; }}",
                        render_nix(key),
                        render_nix(value)
                    )
                })
                .collect::<Vec<_>>()
                .join(" ");
            format!("[ {} ]", items)
        }
        OValue::Symbol { .. } | OValue::Keyword { .. } => render_nix_string(&val.splice_repr()),
        OValue::Scope { bindings } => {
            format!("\"<scope bindings={}>\"", bindings.len())
        }
        OValue::Blob { v, .. } => render_nix_string(v),
        OValue::Bytes { .. } | OValue::Graph { .. } | OValue::Native { .. } => {
            render_nix_string(&val.splice_repr())
        }
        // An ONixExpr spliced into a Nix context is its already-assembled body.
        // Internal producers expect valid Nix; the public/deserialized carrier
        // intentionally retains that backend parse obligation. Empty public
        // bodies still fall back to an inert, syntactically valid string.
        OValue::NixExpr { body, .. } if !body.trim().is_empty() => format!("({body})"),
        OValue::NixExpr { body, .. } => render_nix_string(body),
        // A Derivation in a Nix context is its .drv path literal.
        OValue::Derivation { drv_path, .. } => render_nix_string(drv_path),
        // A Request rendered into Nix source is almost certainly a user error:
        // the user spliced a control value into source text. Preserve that fact
        // as an inert marker; STEP3 can elevate it or auto-resolve it earlier.
        OValue::Request { fingerprint, .. } => {
            // STEP-3.5: in a Nix context, an unforced Request is almost
            // always a user error. We emit an inert string marker. {lazy} Eval
            // requests should have been
            // auto-forced before reaching here; {defer} should have errored;
            // Instantiate/Realise have no sensible Nix-context splice form.
            render_nix_string(&format!(
                "<request fp={}>",
                fingerprint_preview(fingerprint)
            ))
        }
        // A Thunk does not carry its source language (that lives on its
        // wrapping Request), so an unforced cross-language thunk is preserved
        // as inert source text rather than guessed to be a Nix expression.
        OValue::Thunk { body, .. } => render_nix_string(body),

        // A Group is a control/topology value with no Nix splice form. Render
        // an inert marker, as for an unforced Request. Force the group with
        // `now(...)` before splicing.
        OValue::Group {
            mode, fingerprint, ..
        } => render_nix_string(&format!(
            "<group:{} fp={}>",
            mode.name(),
            fingerprint_preview(fingerprint)
        )),

        // A System in a Nix context renders as its profile path as a string
        // literal. Useful for Nix expressions that want to inspect or compare
        // against the live profile location.
        OValue::System { profile_path } => render_nix_string(profile_path),

        OValue::Capability { kind, identity, .. } => {
            render_nix_string(&format!("<capability:{} {}>", kind.name(), identity))
        }

        OValue::Snapshot { kind, identity, .. } => {
            render_nix_string(&format!("<snapshot:{} {}>", kind.name(), identity))
        }

        // An Expr in Nix context renders its quoted source as a Nix string
        // literal. Rarely useful — the user almost always wants O.eval first.
        OValue::Expr { src } => render_nix_string(src),

        // Preserve an error outcome as an inert string marker; errors normally
        // should not reach Nix source.
        OValue::Error { msg } => render_nix_string(&format!("<error: {msg}>")),
    }
}

fn render_python(val: &OValue) -> String {
    match val {
        OValue::Null => "None".to_string(),

        OValue::Bool { v } => {
            if *v {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }

        OValue::Number { v } => render_python_number(v),

        OValue::Text { v } => serde_json::to_string(&v.utf8).unwrap_or_else(|_| "''".to_string()),
        OValue::Char { scalar } => {
            serde_json::to_string(&scalar.to_string()).unwrap_or_else(|_| "''".to_string())
        }

        OValue::Html { v } => {
            let lit = serde_json::to_string(v).unwrap_or_else(|_| "''".to_string());
            format!("OHtml({})", lit)
        }

        OValue::StorePath { path } => {
            let lit = serde_json::to_string(path).unwrap_or_else(|_| "''".to_string());
            format!("OStorePath({})", lit)
        }

        OValue::List { v } => {
            let items = v.iter().map(render_python).collect::<Vec<_>>().join(", ");

            format!("[{}]", items)
        }
        OValue::Seq {
            kind: SeqKind::Tuple,
            items,
        } => {
            let singleton = items.len() == 1;
            let rendered = items
                .iter()
                .map(render_python)
                .collect::<Vec<_>>()
                .join(", ");
            if singleton {
                format!("({},)", rendered)
            } else {
                format!("({})", rendered)
            }
        }
        OValue::Seq { items, .. } => {
            let items = items
                .iter()
                .map(render_python)
                .collect::<Vec<_>>()
                .join(", ");
            format!("[{}]", items)
        }

        OValue::Map { v } => {
            let items = sorted_map_entries(v)
                .into_iter()
                .map(|(k, val)| {
                    let key = serde_json::to_string(k).unwrap_or_else(|_| "''".to_string());
                    format!("{}: {}", key, render_python(val))
                })
                .collect::<Vec<_>>()
                .join(", ");

            format!("{{{}}}", items)
        }
        OValue::Object { fields } => {
            let items = fields
                .iter()
                .map(|(k, val)| {
                    let key = serde_json::to_string(k).unwrap_or_else(|_| "''".to_string());
                    format!("{}: {}", key, render_python(val))
                })
                .collect::<Vec<_>>()
                .join(", ");

            format!("{{{}}}", items)
        }
        OValue::EntriesMap { entries } => {
            let items = entries
                .iter()
                .map(|(key, value)| format!("({}, {})", render_python(key), render_python(value)))
                .collect::<Vec<_>>()
                .join(", ");
            format!("[{}]", items)
        }
        OValue::Set { items, .. } => {
            let all_hashable = items.iter().all(python_render_is_hashable);
            let rendered = items
                .iter()
                .map(render_python)
                .collect::<Vec<_>>()
                .join(", ");
            if all_hashable {
                format!("set([{rendered}])")
            } else {
                format!("[{rendered}]")
            }
        }
        OValue::Symbol { .. } | OValue::Keyword { .. } => {
            serde_json::to_string(&val.splice_repr()).unwrap_or_else(|_| "''".to_string())
        }

        OValue::Scope { bindings } => {
            let wire = serde_json::to_string(&OValue::Scope {
                bindings: bindings.clone(),
            })
            .expect("OValue::Scope must serialize");
            let encoded = serde_json::to_string(&wire).expect("scope JSON string must serialize");
            format!("OScopeValue.from_wire_json({encoded})")
        }

        OValue::Blob { v, mime } => {
            let mime_lit = serde_json::to_string(mime).unwrap_or_else(|_| "''".to_string());
            let data_lit = serde_json::to_string(v).unwrap_or_else(|_| "''".to_string());

            format!("{{'mime': {}, 'base64': {}}}", mime_lit, data_lit)
        }
        OValue::Bytes { v } => {
            let items = v
                .bytes
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("bytes([{}])", items)
        }

        OValue::NixExpr { .. }
        | OValue::Derivation { .. }
        | OValue::Request { .. }
        | OValue::Thunk { .. }
        | OValue::System { .. }
        | OValue::Capability { .. }
        | OValue::Snapshot { .. }
        | OValue::Graph { .. }
        | OValue::Native { .. }
        | OValue::Group { .. }
        | OValue::Error { .. } => render_python_opaque(val),

        // An Expr value in Python is available as an OExprValue object (set up
        // by the Python shim's oval_to_py). Splicing it into source text as a
        // Python repr would lose the type, so we render it as an OExprValue
        // constructor that the shim recognises. The shim ensures OExprValue is
        // always in scope when handling exec bindings.
        OValue::Expr { src } => {
            let src_lit = serde_json::to_string(src).unwrap_or_else(|_| "''".to_string());
            format!("OExprValue({})", src_lit)
        }
    }
}

fn render_python_opaque(val: &OValue) -> String {
    let wire = serde_json::to_string(val).expect("OValue must serialize for Python rendering");
    let encoded = serde_json::to_string(&wire).expect("OValue JSON string must serialize");
    format!("OOpaqueValue.from_wire_json({encoded})")
}

fn render_nix_number(value: &ONumber) -> String {
    match value {
        ONumber::Int { v } if v.to_i64() == Some(i64::MIN) => {
            "(-9223372036854775807 - 1)".to_string()
        }
        ONumber::Int { v } if v.to_i64().is_some() => v.to_string(),
        ONumber::Int { v } => render_nix_string(&v.to_string()),
        ONumber::BinaryFloat {
            format: FloatFormat::F32,
            bits,
        } if bits.len() == 4 => {
            let mut raw = [0_u8; 4];
            raw.copy_from_slice(bits);
            let decoded = f32::from_bits(u32::from_be_bytes(raw)) as f64;
            if decoded.is_finite() {
                render_float_literal(decoded)
            } else {
                render_nix_string(&render_number_fallback(value))
            }
        }
        ONumber::BinaryFloat {
            format: FloatFormat::F64,
            bits,
        } if bits.len() == 8 => {
            let mut raw = [0_u8; 8];
            raw.copy_from_slice(bits);
            let decoded = f64::from_bits(u64::from_be_bytes(raw));
            if decoded.is_finite() {
                render_float_literal(decoded)
            } else {
                render_nix_string(&render_number_fallback(value))
            }
        }
        other => render_nix_string(&render_number_fallback(other)),
    }
}

fn render_number_fallback(value: &ONumber) -> String {
    match value {
        ONumber::Int { v } => v.to_string(),
        ONumber::Rational { num, den } => format!("{num}/{den}"),
        ONumber::Decimal {
            coeff,
            exp10,
            special,
        } => match special {
            Some(special) => format!("{special:?}").to_lowercase(),
            None => format!("{coeff}e{exp10}"),
        },
        ONumber::BinaryFloat { format, bits } => {
            format!("{format:?}:{}", hex::encode(bits))
        }
        ONumber::BigFloat {
            mantissa,
            exp2,
            precision,
            special,
        } => match special {
            Some(special) => format!("{special:?}").to_lowercase(),
            None => format!("{mantissa}p{exp2}@{precision:?}"),
        },
        ONumber::Complex { re, im } => {
            format!(
                "{}+{}i",
                render_number_fallback(re),
                render_number_fallback(im)
            )
        }
    }
}

fn render_float_literal(value: f64) -> String {
    let rendered = value.to_string();
    if value.is_finite()
        && !rendered.contains('.')
        && !rendered.contains('e')
        && !rendered.contains('E')
    {
        format!("{rendered}.0")
    } else {
        rendered
    }
}

fn render_python_number(value: &ONumber) -> String {
    match value {
        ONumber::Int { v } => render_python_bigint(v),
        ONumber::Rational { num, den } if den != &num_bigint::BigInt::from(0) => {
            format!(
                "__import__('fractions').Fraction({}, {})",
                render_python_bigint(num),
                render_python_bigint(den)
            )
        }
        ONumber::Rational { .. } => py_string_literal(&render_number_fallback(value)),
        ONumber::Decimal {
            coeff,
            exp10,
            special,
        } => {
            let literal = match special {
                Some(DecimalSpecial::Nan) => "NaN".to_string(),
                Some(DecimalSpecial::PosInf) => "Infinity".to_string(),
                Some(DecimalSpecial::NegInf) => "-Infinity".to_string(),
                Some(DecimalSpecial::PosZero) => "0".to_string(),
                Some(DecimalSpecial::NegZero) => "-0".to_string(),
                None => format!("{coeff}e{exp10}"),
            };
            if special.is_none() && !python_decimal_round_trips_exactly(coeff, *exp10, *special) {
                py_string_literal(&render_number_fallback(value))
            } else {
                format!(
                    "__import__('decimal').Decimal({})",
                    py_string_literal(&literal)
                )
            }
        }
        ONumber::BinaryFloat {
            format: FloatFormat::F32,
            bits,
        } if bits.len() == 4 => {
            let mut raw = [0_u8; 4];
            raw.copy_from_slice(bits);
            let value = f32::from_bits(u32::from_be_bytes(raw)) as f64;
            if value.is_finite() {
                return render_float_literal(value);
            }
            let bytes = bits
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("__import__('struct').unpack('>f', bytes([{bytes}]))[0]")
        }
        ONumber::BinaryFloat {
            format: FloatFormat::F64,
            bits,
        } if bits.len() == 8 => {
            let mut raw = [0_u8; 8];
            raw.copy_from_slice(bits);
            let value = f64::from_bits(u64::from_be_bytes(raw));
            if value.is_finite() {
                return render_float_literal(value);
            }
            let bytes = bits
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("__import__('struct').unpack('>d', bytes([{bytes}]))[0]")
        }
        ONumber::BinaryFloat { .. } => py_string_literal(&render_number_fallback(value)),
        ONumber::BigFloat { .. } => py_string_literal(&render_number_fallback(value)),
        // A complex is a value, not a caption. Splicing the fallback text
        // made `$cx` arrive in Python as the string "F64:…+F64:…i".
        ONumber::Complex { re, im } => format!(
            "complex({}, {})",
            render_python_number(re),
            render_python_number(im)
        ),
    }
}

fn py_string_literal(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "''".to_string())
}

// ── HTML ─────────────────────────────────────────────────────────────────────

fn render_html(val: &OValue) -> String {
    match val {
        OValue::Null => String::new(),

        OValue::Bool { v } => html_escape(&v.to_string()),
        OValue::Number { .. } => html_escape(&val.splice_repr()),

        // Plain strings are untrusted text — escape them. Trusted raw HTML
        // must arrive as OValue::Html (the "trusted HTML fragment" type per
        // SPEC.md), e.g. produced by an inner html^(...)_html block.
        OValue::Text { v } => html_escape(&v.utf8),
        OValue::Char { scalar } => html_escape(&scalar.to_string()),
        OValue::Html { v } => v.clone(),

        OValue::StorePath { path } => {
            format!("<code class=\"o-store-path\">{}</code>", html_escape(path))
        }

        OValue::List { v } => {
            let items = v
                .iter()
                .map(|item| format!("<li>{}</li>", render_html(item)))
                .collect::<Vec<_>>()
                .join("");
            format!("<ul>{}</ul>", items)
        }
        OValue::Seq { items, .. } | OValue::Set { items, .. } => {
            let items = items
                .iter()
                .map(|item| format!("<li>{}</li>", render_html(item)))
                .collect::<Vec<_>>()
                .join("");
            format!("<ul>{}</ul>", items)
        }

        OValue::Map { v } => sorted_map_entries(v)
            .into_iter()
            .map(|(k, val)| {
                format!(
                    "<div data-o-key=\"{}\">{}</div>",
                    html_escape(k),
                    render_html(val)
                )
            })
            .collect::<Vec<_>>()
            .join(""),
        OValue::Object { fields } => fields
            .iter()
            .map(|(k, val)| {
                format!(
                    "<div data-o-key=\"{}\">{}</div>",
                    html_escape(k),
                    render_html(val)
                )
            })
            .collect::<Vec<_>>()
            .join(""),
        OValue::EntriesMap { entries } => entries
            .iter()
            .map(|(key, value)| {
                format!(
                    "<div data-o-entry><span>{}</span>{}</div>",
                    render_html(key),
                    render_html(value)
                )
            })
            .collect::<Vec<_>>()
            .join(""),
        OValue::Symbol { .. } | OValue::Keyword { .. } => html_escape(&val.splice_repr()),

        OValue::Scope { bindings } => {
            format!(
                "<code class=\"o-scope\" data-bindings=\"{}\">&lt;scope&gt;</code>",
                bindings.len()
            )
        }

        OValue::Blob { v, mime } => render_html_blob(v, mime),
        OValue::Bytes { v } => render_html_blob(
            &B64.encode(&v.bytes),
            v.media_type
                .as_deref()
                .unwrap_or("application/octet-stream"),
        ),
        OValue::Graph { root, nodes } => {
            format!(
                "<code class=\"o-graph\" data-root=\"{}\" data-nodes=\"{}\">&lt;graph&gt;</code>",
                root,
                nodes.len(),
            )
        }
        OValue::Native { v } => {
            format!(
                "<code class=\"o-native\" data-lang=\"{}\" data-codec=\"{}\">{}</code>",
                html_escape(&v.lang),
                html_escape(&v.codec),
                html_escape(&v.type_name),
            )
        }

        OValue::NixExpr {
            body, fingerprint, ..
        } => {
            format!(
                "<code class=\"o-nix-expr\" data-fp=\"{}\">{}</code>",
                html_escape(fingerprint),
                html_escape(body),
            )
        }

        OValue::Derivation {
            drv_path, outputs, ..
        } => {
            format!(
                "<code class=\"o-derivation\" data-outputs=\"{}\">{}</code>",
                html_escape(&outputs.join(",")),
                html_escape(drv_path),
            )
        }

        OValue::Request { fingerprint, .. } => {
            format!(
                "<code class=\"o-request\" data-fp=\"{}\">&lt;request&gt;</code>",
                html_escape(fingerprint_preview(fingerprint)),
            )
        }
        OValue::Thunk {
            body, fingerprint, ..
        } => {
            format!(
                "<code class=\"o-thunk\" data-fp=\"{}\">{}</code>",
                html_escape(fingerprint_preview(fingerprint)),
                html_escape(body),
            )
        }
        OValue::System { profile_path } => {
            format!(
                "<code class=\"o-system\">{}</code>",
                html_escape(profile_path),
            )
        }
        OValue::Capability {
            kind,
            identity,
            metadata,
        } => {
            format!(
                "<code class=\"o-capability\" data-kind=\"{}\" data-meta=\"{}\">{}</code>",
                html_escape(kind.name()),
                metadata.len(),
                html_escape(identity),
            )
        }
        OValue::Snapshot {
            kind,
            identity,
            state,
        } => {
            format!(
                "<code class=\"o-snapshot\" data-kind=\"{}\" data-fields=\"{}\">{}</code>",
                html_escape(kind.name()),
                state.len(),
                html_escape(identity),
            )
        }

        OValue::Group {
            mode,
            members,
            fingerprint,
        } => {
            format!(
                "<code class=\"o-group\" data-mode=\"{}\" data-fp=\"{}\">&lt;group n={}&gt;</code>",
                html_escape(mode.name()),
                html_escape(fingerprint_preview(fingerprint)),
                members.len(),
            )
        }

        OValue::Expr { src } => {
            // Render an OExpr as a <code> block showing the quoted source.
            // Users should O.eval() it rather than splice it into HTML, but
            // we provide a readable fallback so debugging is easier.
            format!("<code class=\"o-expr\">{}</code>", html_escape(src),)
        }

        // An error outcome in HTML renders as a styled error span.
        OValue::Error { msg } => {
            format!(
                "<span class=\"o-error\" role=\"alert\">{}</span>",
                html_escape(msg),
            )
        }
    }
}

fn render_html_blob(b64: &str, mime: &str) -> String {
    if mime.starts_with("image/") {
        // Inline data URI — the standard way to embed binary images in HTML
        // without a separate file.  Matches the Python HtmlBackend exactly.
        return format!("<img src=\"data:{};base64,{}\" />", mime, b64);
    }

    if mime == "text/html" {
        // The blob carries raw HTML bytes.  Decode and embed directly.
        if let Ok(bytes) = B64.decode(b64) {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                return text.to_string();
            }
        }
        return format!("<!-- blob decode error: {} -->", mime);
    }

    if mime.starts_with("text/") {
        // Escaped plain text embedded in HTML.
        if let Ok(bytes) = B64.decode(b64) {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                return html_escape(text);
            }
        }
    }

    // Generic binary: data URI link.
    format!(
        "<a href=\"data:{};base64,{}\">[blob {}, {} bytes (base64)]</a>",
        mime,
        b64,
        mime,
        b64.len() * 3 / 4, // approximate decoded byte count
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

// ── LaTeX ─────────────────────────────────────────────────────────────────────

fn render_latex(val: &OValue) -> String {
    match val {
        OValue::Null => String::new(),
        OValue::Bool { v } => v.to_string(),
        OValue::Number { .. } => val.splice_repr(),
        OValue::Text { v } => v.utf8.clone(),
        OValue::Char { scalar } => scalar.to_string(),
        OValue::Html { v } => v.clone(),
        OValue::StorePath { path } => {
            format!("\\texttt{{{}}}", path.replace("_", "\\_"))
        }
        OValue::List { v } => v.iter().map(render_latex).collect::<Vec<_>>().join(", "),
        OValue::Seq { items, .. } | OValue::Set { items, .. } => items
            .iter()
            .map(render_latex)
            .collect::<Vec<_>>()
            .join(", "),
        OValue::Map { v } => sorted_map_entries(v)
            .into_iter()
            .map(|(k, val)| format!("{}: {}", k, render_latex(val)))
            .collect::<Vec<_>>()
            .join(", "),
        OValue::Object { fields } => fields
            .iter()
            .map(|(k, val)| format!("{}: {}", k, render_latex(val)))
            .collect::<Vec<_>>()
            .join(", "),
        OValue::EntriesMap { entries } => entries
            .iter()
            .map(|(key, value)| format!("{} => {}", render_latex(key), render_latex(value)))
            .collect::<Vec<_>>()
            .join(", "),
        OValue::Symbol { .. } | OValue::Keyword { .. } => val.splice_repr(),
        OValue::Scope { bindings } => {
            format!("\\texttt{{<scope bindings={}>}}", bindings.len())
        }
        OValue::Blob { mime, .. } => format!("\\texttt{{<blob:{}>}}", mime),
        OValue::Bytes { v } => format!("\\texttt{{<bytes:{}>}}", v.bytes.len()),
        OValue::Graph { root, nodes } => {
            format!("\\texttt{{<graph root={} nodes={}>}}", root, nodes.len())
        }
        OValue::Native { v } => {
            format!(
                "\\texttt{{<native:{} {}>}}",
                v.lang.replace("_", "\\_"),
                v.type_name.replace("_", "\\_")
            )
        }
        OValue::NixExpr { body, .. } => format!("\\texttt{{{}}}", body.replace("_", "\\_")),
        OValue::Derivation { drv_path, .. } => {
            format!("\\texttt{{{}}}", drv_path.replace("_", "\\_"))
        }
        OValue::Request { fingerprint, .. } => {
            format!(
                "\\texttt{{<request fp={}>}}",
                fingerprint_preview(fingerprint)
            )
        }
        OValue::Thunk { body, .. } => {
            format!("\\texttt{{{}}}", body.replace("_", "\\_"))
        }
        OValue::System { profile_path } => {
            format!("\\texttt{{{}}}", profile_path.replace("_", "\\_"))
        }
        OValue::Capability { kind, identity, .. } => {
            format!(
                "\\texttt{{<capability:{} {}>}}",
                kind.name(),
                identity.replace("_", "\\_")
            )
        }
        OValue::Snapshot { kind, identity, .. } => {
            format!(
                "\\texttt{{<snapshot:{} {}>}}",
                kind.name(),
                identity.replace("_", "\\_")
            )
        }
        OValue::Group {
            mode,
            members,
            fingerprint,
        } => {
            format!(
                "\\texttt{{<group:{} n={} fp={}>}}",
                mode.name(),
                members.len(),
                fingerprint_preview(fingerprint)
            )
        }
        OValue::Expr { src } => {
            format!("\\texttt{{{}}}", src.replace("_", "\\_"))
        }
        OValue::Error { msg } => {
            format!("\\texttt{{<error: {}>}}", msg.replace("_", "\\_"))
        }
    }
}

// ── Markdown ──────────────────────────────────────────────────────────────────

fn render_markdown(val: &OValue) -> String {
    match val {
        OValue::Null => String::new(),
        OValue::Bool { v } => v.to_string(),
        OValue::Number { .. } => val.splice_repr(),
        OValue::Text { v } => v.utf8.clone(),
        OValue::Char { scalar } => scalar.to_string(),
        OValue::Html { v } => v.clone(),
        OValue::StorePath { path } => format!("`{}`", path),
        // Inline presentation: lists/sequences/sets render on one line,
        // matching the LaTeX renderer, so `A: py^([1,2])_py` stays inline.
        OValue::List { v } => v.iter().map(render_markdown).collect::<Vec<_>>().join(", "),
        OValue::Seq { items, .. } | OValue::Set { items, .. } => items
            .iter()
            .map(render_markdown)
            .collect::<Vec<_>>()
            .join(", "),
        OValue::Map { v } => sorted_map_entries(v)
            .into_iter()
            .map(|(k, val)| format!("**{}**: {}", k, render_markdown(val)))
            .collect::<Vec<_>>()
            .join("\n"),
        OValue::Object { fields } => fields
            .iter()
            .map(|(k, val)| format!("**{}**: {}", k, render_markdown(val)))
            .collect::<Vec<_>>()
            .join("\n"),
        OValue::EntriesMap { entries } => entries
            .iter()
            .map(|(key, value)| format!("{} => {}", render_markdown(key), render_markdown(value)))
            .collect::<Vec<_>>()
            .join("\n"),
        OValue::Symbol { .. } | OValue::Keyword { .. } => val.splice_repr(),
        OValue::Scope { bindings } => format!("`<scope bindings={}>`", bindings.len()),
        OValue::Blob { mime, .. } => format!("<blob:{}>", mime),
        OValue::Bytes { v } => format!("<bytes:{}>", v.bytes.len()),
        OValue::Graph { root, nodes } => format!("`<graph root={} nodes={}>`", root, nodes.len()),
        OValue::Native { v } => format!("`<native:{} {}>`", v.lang, v.type_name),
        OValue::NixExpr { body, .. } => format!("`{}`", body),
        OValue::Derivation { drv_path, .. } => format!("`{}`", drv_path),
        OValue::Request { fingerprint, .. } => {
            format!("`<request fp={}>`", fingerprint_preview(fingerprint))
        }
        OValue::Thunk { body, .. } => {
            format!("`{}`", body)
        }
        OValue::System { profile_path } => {
            format!("`{}`", profile_path)
        }
        OValue::Capability { kind, identity, .. } => {
            format!("`<capability:{} {}>`", kind.name(), identity)
        }
        OValue::Snapshot { kind, identity, .. } => {
            format!("`<snapshot:{} {}>`", kind.name(), identity)
        }
        OValue::Group {
            mode,
            members,
            fingerprint,
        } => {
            format!(
                "`<group:{} n={} fp={}>`",
                mode.name(),
                members.len(),
                fingerprint_preview(fingerprint)
            )
        }
        OValue::Expr { src } => {
            format!("`{}`", src)
        }
        OValue::Error { msg } => {
            format!("`<error: {}>`", msg)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::any::TypeId;

    use super::{weaker_for_container, ExecutionTrace, RenderFidelity, TraceEvent};

    #[test]
    fn explicit_source_and_active_markup_cannot_be_upgraded_by_containers() {
        use super::{render_fidelity, render_splice_fidelity};
        use crate::{backend_catalog::SpliceRenderer, value::OValue};
        assert_eq!(
            render_splice_fidelity(SpliceRenderer::Python, &OValue::str_("1 + 1"), true),
            RenderFidelity::Reinterpretation
        );
        assert_eq!(
            render_fidelity(SpliceRenderer::Python, &OValue::str_("1 + 1")),
            RenderFidelity::Structural
        );
        assert_eq!(
            render_fidelity(
                SpliceRenderer::Nix,
                &OValue::list(vec![OValue::nix_expr("builtins.currentSystem", vec![])])
            ),
            RenderFidelity::Reinterpretation
        );
        assert_eq!(
            render_fidelity(
                SpliceRenderer::Html,
                &OValue::list(vec![OValue::html("<script>active()</script>")])
            ),
            RenderFidelity::Reinterpretation
        );
        assert_eq!(
            weaker_for_container(RenderFidelity::Opaque, RenderFidelity::Reinterpretation),
            RenderFidelity::Reinterpretation
        );
    }

    #[test]
    fn renderer_local_container_combiner_obeys_semilattice_laws() {
        let renderer_local_domains: [&[RenderFidelity]; 4] = [
            &[RenderFidelity::Typed, RenderFidelity::Structural],
            &[
                RenderFidelity::Typed,
                RenderFidelity::Structural,
                RenderFidelity::Opaque,
            ],
            &[RenderFidelity::Presentation, RenderFidelity::Opaque],
            &[RenderFidelity::Structural, RenderFidelity::Opaque],
        ];

        for domain in renderer_local_domains {
            for &a in domain {
                assert_eq!(weaker_for_container(a, a), a);
                for &b in domain {
                    assert_eq!(weaker_for_container(a, b), weaker_for_container(b, a),);
                    for &c in domain {
                        assert_eq!(
                            weaker_for_container(weaker_for_container(a, b), c),
                            weaker_for_container(a, weaker_for_container(b, c)),
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn eval_compatibility_exports_are_the_canonical_core_types() {
        assert_eq!(
            TypeId::of::<ExecutionTrace>(),
            TypeId::of::<crate::eval::ExecutionTrace>()
        );
        assert_eq!(
            TypeId::of::<TraceEvent>(),
            TypeId::of::<crate::eval::TraceEvent>()
        );
        assert_eq!(
            TypeId::of::<RenderFidelity>(),
            TypeId::of::<crate::eval::RenderFidelity>()
        );

        let canonical = ExecutionTrace::new();
        let compatibility: crate::eval::ExecutionTrace = canonical;
        let _: ExecutionTrace = compatibility;
    }

    #[test]
    fn numeric_hazards_report_only_integers_the_receiver_cannot_hold() {
        use super::numeric_crossing_hazards;
        use crate::{backend_catalog::SpliceRenderer, value::OValue};
        const WITNESS: i64 = 9_007_199_254_740_993;
        let js = |value: &OValue| {
            numeric_crossing_hazards("javascript", SpliceRenderer::JavaScript, value)
        };

        // Inside the exact interval, and on its edge.
        assert!(js(&OValue::int(42)).is_empty());
        assert!(js(&OValue::int(9_007_199_254_740_992)).is_empty());
        assert!(js(&OValue::int(-9_007_199_254_740_992)).is_empty());
        // Beyond the interval yet exactly representable: nothing is lost.
        assert!(js(&OValue::big_int(1_u128 << 60)).is_empty());
        // Text and floats are not integer literals.
        assert!(js(&OValue::str_("9007199254740993")).is_empty());
        assert!(js(&OValue::float(1e300)).is_empty());

        // The recorded precision witness, with what the receiver ends up holding.
        let found = js(&OValue::int(WITNESS));
        assert_eq!(found.total, 1);
        assert_eq!(found.first[0].path, "$");
        assert_eq!(found.first[0].integer, "9007199254740993");
        assert_eq!(found.first[0].exact_range, "[-2^53, 2^53]");
        assert_eq!(
            found.first[0].binary64_value.as_deref(),
            Some("9007199254740992")
        );

        // Every position the renderer writes as a literal, in a stable order.
        let nested = OValue::list(vec![
            OValue::int(1),
            OValue::int(WITNESS),
            OValue::map(std::collections::HashMap::from([
                ("b".to_owned(), OValue::int(-WITNESS)),
                ("a".to_owned(), OValue::str_("text")),
            ])),
        ]);
        let found = js(&nested);
        assert_eq!(
            found
                .first
                .iter()
                .map(|hazard| hazard.path.as_str())
                .collect::<Vec<_>>(),
            ["$[1]", "$[2].b"]
        );
        assert_eq!(
            found.first[1].binary64_value.as_deref(),
            Some("-9007199254740992")
        );

        // Too large for binary64 at all: a hazard with no finite counterpart.
        let enormous = OValue::big_int(num_bigint::BigInt::from(1_u8) << 2000_usize);
        let found = js(&enormous);
        assert_eq!(found.total, 1);
        assert_eq!(found.first[0].binary64_value, None);

        // The kept list is bounded; the count is not.
        let many = OValue::list((0..7).map(|_| OValue::int(WITNESS)).collect());
        let found = js(&many);
        assert_eq!(found.total, 7);
        assert_eq!(found.first.len(), super::NumericCrossingHazards::KEPT);
    }

    #[test]
    fn numeric_hazards_follow_each_renderer_literal_positions() {
        use super::numeric_crossing_hazards;
        use crate::{backend_catalog::SpliceRenderer, value::OValue};
        let beyond_i64 = || OValue::big_int(9_223_372_036_854_775_808_u128);
        let sql = |value: &OValue| numeric_crossing_hazards("sql", SpliceRenderer::Sql, value);

        assert!(sql(&OValue::int(i64::MAX)).is_empty());
        assert!(sql(&OValue::int(i64::MIN)).is_empty());
        let found = sql(&beyond_i64());
        assert_eq!(found.total, 1);
        assert_eq!(found.first[0].exact_range, "[-2^63, 2^63 - 1]");
        assert_eq!(found.first[0].binary64_value, None);
        // The SQL renderer quotes a container as text, so nothing inside it
        // is a numeric literal.
        assert!(sql(&OValue::list(vec![beyond_i64()])).is_empty());

        // Renderers whose literal positions are not established stay silent.
        for (language, renderer) in [
            ("python", SpliceRenderer::Python),
            ("bash", SpliceRenderer::Shell),
            ("nix", SpliceRenderer::Nix),
            ("matlab", SpliceRenderer::Default),
        ] {
            assert!(
                numeric_crossing_hazards(language, renderer, &beyond_i64()).is_empty(),
                "{language}"
            );
        }
    }

    #[test]
    fn lossy_crossing_notices_name_the_value_and_what_the_receiver_holds() {
        use super::{lossy_crossing_notices, observe_source_rendering};
        use crate::{backend_catalog::SpliceRenderer, ir::PlanNodeId, value::OValue};
        let observe = |child: usize, value: &OValue, explicit_code: bool| {
            observe_source_rendering(
                PlanNodeId(7),
                PlanNodeId(child),
                "javascript",
                SpliceRenderer::JavaScript,
                value,
                explicit_code,
                "",
            )
        };
        let mut trace = ExecutionTrace::new();
        trace
            .source_renderings
            .push(observe(9, &OValue::int(42), false));
        trace
            .source_renderings
            .push(observe(10, &OValue::int(9_007_199_254_740_993), false));
        trace.source_renderings.push(observe(
            11,
            &OValue::list(vec![OValue::int(9_007_199_254_740_995)]),
            false,
        ));
        // Explicit code is source text, never a numeric literal position.
        trace
            .source_renderings
            .push(observe(12, &OValue::str_("9007199254740993"), true));

        let notices =
            lossy_crossing_notices(&trace, |node| (node == 10).then(|| "$big".to_owned()));
        assert_eq!(
            notices,
            [
                "warning: lossy crossing into javascript at P7\n  $big holds 9007199254740993, \
                 outside the receiver's exact integer range [-2^53, 2^53]; a binary64 receiver \
                 holds 9007199254740992",
                "warning: lossy crossing into javascript at P7\n  the spliced value[0] holds \
                 9007199254740995, outside the receiver's exact integer range [-2^53, 2^53]; a \
                 binary64 receiver holds 9007199254740996",
            ]
        );

        // The hazards are diagnostic state only: the versioned record that
        // enters execution evidence does not carry them.
        let record = serde_json::to_value(&trace.source_renderings[1]).unwrap();
        assert!(record.get("numeric_hazards").is_none());
        assert_eq!(record["schema"], "ostadix.source-render-observation/v1");
    }

    #[test]
    fn the_quick_scan_never_clears_an_integer_the_exact_check_excludes() {
        use super::{integer_may_be_excluded, IntegerExactness};
        use num_bigint::BigInt;
        let two = |bits: usize| BigInt::from(1_u8) << bits;
        let mut edges = vec![BigInt::from(0_u8)];
        for bits in [8_usize, 53, 63, 64] {
            for offset in -2_i8..=2 {
                edges.push(two(bits) + BigInt::from(offset));
                edges.push(-two(bits) + BigInt::from(offset));
            }
        }
        for exactness in [
            IntegerExactness::Unknown,
            IntegerExactness::Arbitrary,
            IntegerExactness::ExactMagnitudeBits(8),
            IntegerExactness::ExactMagnitudeBits(53),
            IntegerExactness::TwosComplementBits(8),
            IntegerExactness::TwosComplementBits(63),
            IntegerExactness::ExactRange {
                min: BigInt::from(-5_i8),
                max: BigInt::from(300_u16),
            },
        ] {
            let mut excluded = 0;
            for integer in &edges {
                if exactness.excludes(integer) == Some(true) {
                    excluded += 1;
                    assert!(
                        integer_may_be_excluded(integer, &exactness),
                        "{exactness:?} {integer}"
                    );
                }
            }
            // The edge set really reaches outside every bounded interval.
            let bounded = !matches!(
                exactness,
                IntegerExactness::Unknown | IntegerExactness::Arbitrary
            );
            assert_eq!(excluded > 0, bounded, "{exactness:?}");
        }
        // Ordinary integers are cleared without the exact comparison.
        assert!(!integer_may_be_excluded(
            &BigInt::from(1_000_000_u32),
            &IntegerExactness::ExactMagnitudeBits(53)
        ));
        assert!(!integer_may_be_excluded(
            &BigInt::from(i64::MIN + 1),
            &IntegerExactness::TwosComplementBits(63)
        ));
    }

    #[test]
    fn one_value_in_two_holes_of_a_block_yields_one_notice() {
        use super::{lossy_crossing_notices, observe_source_rendering};
        use crate::{backend_catalog::SpliceRenderer, ir::PlanNodeId, value::OValue};
        let witness = OValue::int(9_007_199_254_740_993);
        let observe = |receiver: usize, child: usize| {
            observe_source_rendering(
                PlanNodeId(receiver),
                PlanNodeId(child),
                "javascript",
                SpliceRenderer::JavaScript,
                &witness,
                false,
                "",
            )
        };
        let mut trace = ExecutionTrace::new();
        // Two holes of block P7 and one hole of block P8, all naming `$big`.
        trace.source_renderings.push(observe(7, 3));
        trace.source_renderings.push(observe(7, 4));
        trace.source_renderings.push(observe(8, 5));

        let notices = lossy_crossing_notices(&trace, |_| Some("$big".to_owned()));
        assert_eq!(notices.len(), 2, "{notices:?}");
        assert!(notices[0].starts_with("warning: lossy crossing into javascript at P7\n"));
        assert!(notices[1].starts_with("warning: lossy crossing into javascript at P8\n"));
    }
}
