//! Automatic placement over an explicitly enrolled pool of authenticated peers.
//! Costs are caller-supplied estimates, never admission or performance evidence.
use super::capacity::{ExecutionPermit, ExecutionSlots};
use super::coordinator::{
    physical_attempt_coordinate_v1, prepare_remote_pure_attempt_v1, RemotePureAttemptDriver,
    RemotePureExecutionConfigV1,
};
use super::operation_control::{bind_profile, query_profile};
use crate::eval::Evaluator;
use crate::eval_core::GraphEvalFrame;
use crate::evidence::AdmittedExecution;
use crate::executor::task::{PreparedTask, TaskContext};
use crate::executor::{
    AttemptDriver, PhysicalAttemptAdapterV1, PhysicalAttemptSelectionV1, PreparedPhysicalAttemptV1,
};
use crate::ir::{ExecutionPlan, OIr, PlanNodeId};
use crate::value::OValue;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// All quantities are advisory nanosecond estimates, including both RPC legs.
#[derive(Clone, Debug)]
pub struct OperationMeshCostV1 {
    pub execution_ns: u64,
    pub round_trip_and_setup_ns: u64,
    pub input_byte_ns: u64,
    pub output_byte_ns: u64,
}
impl OperationMeshCostV1 {
    fn total(&self, input: usize, output: usize) -> Option<u64> {
        self.execution_ns
            .checked_add(self.round_trip_and_setup_ns)?
            .checked_add(self.input_byte_ns.checked_mul(input.try_into().ok()?)?)?
            .checked_add(self.output_byte_ns.checked_mul(output.try_into().ok()?)?)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct OperationMeshDecisionV1 {
    pub plan_node: usize,
    pub target_node: Option<String>,
    pub capsule_bytes: usize,
    pub estimated_ns: u64,
    pub reason: String,
}

struct Peer {
    config: RemotePureExecutionConfigV1,
    cost: OperationMeshCostV1,
    slots: ExecutionSlots,
}
struct State {
    local: ExecutionSlots,
    local_ns: u64,
    peers: Vec<Peer>,
    decisions: Mutex<Vec<OperationMeshDecisionV1>>,
}

/// Initial API: automatic target choice within an explicitly enrolled peer pool.
/// This does not enroll issuers, modify paired credentials, start nodes or retry.
#[derive(Clone)]
pub struct OperationMeshExecutionConfigV1 {
    state: Arc<State>,
}

impl OperationMeshExecutionConfigV1 {
    pub fn new(
        local_workers: u32,
        local_execution_estimate_ns: u64,
        peers: Vec<(RemotePureExecutionConfigV1, OperationMeshCostV1)>,
    ) -> Result<Self> {
        if local_execution_estimate_ns == 0 || peers.is_empty() {
            bail!("automatic operation placement requires a nonzero local estimate and an enrolled peer pool");
        }
        let mut names = std::collections::HashSet::new();
        let mut admitted_peers = Vec::new();
        for (config, cost) in peers {
            config.validate()?;
            if !names.insert(config.target.node_id().to_owned()) {
                bail!("duplicate operation-mesh node");
            }
            if cost.execution_ns == 0 || cost.total(64 * 1024, 16 * 1024).is_none() {
                bail!("invalid or overflowing operation cost estimate");
            }
            admitted_peers.push(Peer {
                slots: ExecutionSlots::new(
                    config
                        .worker_capacity
                        .try_into()
                        .context("peer worker capacity exceeds u32")?,
                )?,
                config,
                cost,
            });
        }
        Ok(Self {
            state: Arc::new(State {
                local: ExecutionSlots::new(local_workers)?,
                local_ns: local_execution_estimate_ns,
                peers: admitted_peers,
                decisions: Mutex::new(Vec::new()),
            }),
        })
    }
    pub fn decisions(&self) -> Result<Vec<OperationMeshDecisionV1>> {
        Ok(self
            .state
            .decisions
            .lock()
            .map_err(|_| anyhow::anyhow!("placement decision lock poisoned"))?
            .clone())
    }
    fn record(
        &self,
        id: PlanNodeId,
        target: Option<String>,
        bytes: usize,
        ns: u64,
        reason: &str,
    ) -> Result<()> {
        self.state
            .decisions
            .lock()
            .map_err(|_| anyhow::anyhow!("placement decision lock poisoned"))?
            .push(OperationMeshDecisionV1 {
                plan_node: id.0,
                target_node: target,
                capsule_bytes: bytes,
                estimated_ns: ns,
                reason: reason.to_owned(),
            });
        Ok(())
    }
}
impl Evaluator {
    pub fn with_operation_mesh_execution(self, config: OperationMeshExecutionConfigV1) -> Self {
        self.with_physical_attempt_adapter(Arc::new(config))
    }
}

struct PermittedTask {
    task: Box<dyn PreparedTask>,
    _permit: ExecutionPermit,
}
impl PreparedTask for PermittedTask {
    fn execute(self: Box<Self>, context: &TaskContext) -> Result<OValue> {
        let Self { task, _permit } = *self;
        let result = task.execute(context);
        drop(_permit);
        result
    }
}

impl PhysicalAttemptAdapterV1 for OperationMeshExecutionConfigV1 {
    fn automatic_placement(&self) -> bool {
        true
    }
    fn create_driver(&self) -> Result<Box<dyn AttemptDriver>> {
        let capacity =
            self.state
                .peers
                .iter()
                .try_fold(self.state.local.total() as usize, |n, p| {
                    n.checked_add(p.slots.total() as usize)
                        .context("operation worker capacity overflow")
                })?;
        let config = self.state.peers[0]
            .config
            .clone()
            .with_worker_capacity(capacity)?;
        Ok(Box::new(RemotePureAttemptDriver::new(&config)?))
    }
    fn prepare_attempt(
        &self,
        _: &AdmittedExecution<'_>,
        _: &GraphEvalFrame,
        _: &[&OIr],
        _: &ExecutionPlan,
        _: PlanNodeId,
    ) -> Result<PreparedPhysicalAttemptV1> {
        bail!("automatic placement requires the typed local/external/deferred selection")
    }
    fn prepare_local_task(
        &self,
        task: Box<dyn PreparedTask>,
    ) -> Result<Option<Box<dyn PreparedTask>>> {
        Ok(self.state.local.reserve().map(|permit| {
            Box::new(PermittedTask {
                task,
                _permit: permit,
            }) as Box<dyn PreparedTask>
        }))
    }
    fn select_attempt(
        &self,
        admitted: &AdmittedExecution<'_>,
        frame: &GraphEvalFrame,
        flat: &[&OIr],
        plan: &ExecutionPlan,
        id: PlanNodeId,
    ) -> Result<PhysicalAttemptSelectionV1> {
        // No unknown costs: callers explicitly supplied the local and remote estimates.
        // A busy local lane may be worth waiting for. One additional local wave
        // is a conservative baseline, not an exact future-release prediction.
        let local_free = self.state.local.free();
        let local_finish = self
            .state
            .local_ns
            .saturating_mul(if local_free > 0 { 1 } else { 2 });
        let mut selected = None;
        let mut best = local_finish;
        let mut saw_ineligible = false;
        for peer in &self.state.peers {
            if peer.slots.free() == 0 {
                continue;
            }
            if peer.cost.total(0, 0).is_none_or(|lower| lower >= best) {
                continue;
            }
            // Profile failure occurs before submission, so excluding the peer
            // is safe. Execution failure after selection never falls back.
            let profile = match query_profile(&peer.config) {
                Ok(p) => p,
                Err(_) => {
                    saw_ineligible = true;
                    continue;
                }
            };
            if profile.free_slots == 0
                || peer.slots.total() - peer.slots.free() >= profile.free_slots
            {
                continue;
            }
            let OIr::Exec { backend, .. } = flat[id.0] else {
                continue;
            };
            let Some(realization) = profile.renderers.get(&backend.canonical) else {
                saw_ineligible = true;
                continue;
            };
            let config = bind_profile(&peer.config, &profile, realization)?;
            let started = Instant::now();
            let prepared =
                match prepare_remote_pure_attempt_v1(&config, admitted, frame, flat, plan, id) {
                    Ok(p) => p,
                    Err(_) => {
                        saw_ineligible = true;
                        continue;
                    }
                };
            let encoded = crate::execution_fabric_authority::encode_fabric_request_v1(
                &crate::execution_fabric_authority::FabricRequestV1::SubmitPureAttempt(
                    prepared.submission.clone(),
                ),
            )?;
            let bytes =
                encoded.header_bytes().len() + encoded.payload_bytes().map_or(0, |p| p.len()) + 8;
            let output = config.limits.max_output_bytes() as usize;
            let estimate = peer
                .cost
                .total(bytes, output)
                .context("operation cost overflow")?
                .saturating_add(started.elapsed().as_nanos().min(u64::MAX as u128) as u64);
            if estimate < best {
                if let Some(permit) = peer.slots.reserve() {
                    best = estimate;
                    selected = Some((prepared, permit, profile.node_id, bytes));
                }
            }
        }
        if let Some((prepared, permit, node, bytes)) = selected {
            let coordinate = physical_attempt_coordinate_v1(prepared.attempt())?;
            self.record(
                id,
                Some(node),
                bytes,
                best,
                "lowest estimated finish including capsule and result transfer",
            )?;
            return Ok(PhysicalAttemptSelectionV1::External(
                PreparedPhysicalAttemptV1::new(
                    coordinate,
                    Box::new(PermittedTask {
                        task: Box::new(prepared),
                        _permit: permit,
                    }),
                ),
            ));
        }
        if local_free > 0 {
            self.record(
                id,
                None,
                0,
                local_finish,
                if saw_ineligible {
                    "local: remote profile or portable preparation unavailable"
                } else {
                    "local: lower estimated finish"
                },
            )?;
            Ok(PhysicalAttemptSelectionV1::Local)
        } else {
            Ok(PhysicalAttemptSelectionV1::Deferred)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn costs_include_both_dependency_and_result_legs_and_reject_overflow() {
        let c = OperationMeshCostV1 {
            execution_ns: 10,
            round_trip_and_setup_ns: 20,
            input_byte_ns: 3,
            output_byte_ns: 5,
        };
        assert_eq!(c.total(7, 11), Some(106));
        assert!(OperationMeshCostV1 {
            execution_ns: u64::MAX,
            ..c
        }
        .total(1, 1)
        .is_none());
    }
}
