//! Opt-in authenticated profile control plane; frozen Mesh/Fabric frames stay unchanged.
use super::capacity::ExecutionSlots;
use super::coordinator::RemotePureExecutionConfigV1;
use super::provider::FabricAttemptProviderV1;
use crate::execution_fabric_authority::FabricTargetBindingV1;
use crate::hosted_remote::tls::{self, HostedServerStream};
use crate::placement::{PlacementReservationV1, SemanticDigestV1};
use anyhow::{bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) const OPERATION_MESH_ALPN: &[u8] = b"ostadix-operation-mesh/1";
const SCHEMA: &str = "ostadix.operation-mesh-profile/v1";
const MAX_FRAME: usize = 16 * 1024;
const SNAPSHOT_TTL: Duration = Duration::from_secs(2);
const MAX_SNAPSHOTS: usize = 256;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationMeshProfileV1 {
    pub schema: String,
    pub node_id: String,
    pub node_generation: u64,
    pub execution_cell_incarnation: u64,
    pub architecture: String,
    pub operating_system: String,
    pub receipt_key: String,
    pub total_slots: u32,
    pub free_slots: u32,
    pub nonce: String,
    pub renderers: BTreeMap<String, SemanticDigestV1>,
    pub target_descriptor: SemanticDigestV1,
    pub reservation: SemanticDigestV1,
    pub capacity_observation: SemanticDigestV1,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileRequest {
    schema: String,
    nonce: String,
}

#[derive(Debug)]
pub(crate) struct OperationMeshProviderState {
    pub(crate) slots: ExecutionSlots,
    observations: Mutex<BTreeMap<SemanticDigestV1, (Instant, SemanticDigestV1)>>,
}

pub(crate) fn digest<T: Serialize>(domain: &str, value: &T) -> Result<SemanticDigestV1> {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update([0]);
    h.update(serde_json::to_vec(value)?);
    Ok(SemanticDigestV1::from_sha256(hex::encode(h.finalize()))?)
}
fn reservation_digest() -> Result<SemanticDigestV1> {
    digest(
        "ostadix/operation-mesh/reservation/v1",
        &PlacementReservationV1::new(1, 0, 0)?,
    )
}

impl OperationMeshProviderState {
    pub(crate) fn new(slots: u32) -> Result<Self> {
        Ok(Self {
            slots: ExecutionSlots::new(slots)?,
            observations: Mutex::new(BTreeMap::new()),
        })
    }
    pub(super) fn profile(
        &self,
        provider: &FabricAttemptProviderV1,
        nonce: String,
    ) -> Result<OperationMeshProfileV1> {
        let mut renderers = BTreeMap::new();
        for backend in ["text", "html", "markdown", "latex"] {
            renderers.insert(
                backend.to_owned(),
                super::profile::trusted_inline_fabric_realization_pipeline_sha256_v1(backend)?,
            );
        }
        let descriptor = digest(
            "ostadix/operation-mesh/target/v1",
            &(
                provider.node_id(),
                provider.node_generation().get(),
                provider.execution_cell_incarnation().get(),
                std::env::consts::ARCH,
                std::env::consts::OS,
                &renderers,
            ),
        )?;
        let reservation = reservation_digest()?;
        let mut p = OperationMeshProfileV1 {
            schema: SCHEMA.to_owned(),
            node_id: provider.node_id().to_owned(),
            node_generation: provider.node_generation().get(),
            execution_cell_incarnation: provider.execution_cell_incarnation().get(),
            architecture: std::env::consts::ARCH.to_owned(),
            operating_system: std::env::consts::OS.to_owned(),
            receipt_key: hex::encode(provider.node_public_key()),
            total_slots: self.slots.total(),
            free_slots: self.slots.free(),
            nonce,
            renderers,
            target_descriptor: descriptor,
            reservation,
            capacity_observation: digest("empty", &0)?,
        };
        p.capacity_observation = profile_observation(&p)?;
        let now = Instant::now();
        let mut records = self
            .observations
            .lock()
            .map_err(|_| anyhow::anyhow!("capacity observation lock poisoned"))?;
        records.retain(|_, (deadline, _)| *deadline > now);
        if records.len() >= MAX_SNAPSHOTS {
            bail!("operation capacity observation table is full");
        }
        records.insert(
            p.capacity_observation.clone(),
            (now + SNAPSHOT_TTL, p.target_descriptor.clone()),
        );
        Ok(p)
    }
    pub(crate) fn validate_target(&self, target: &FabricTargetBindingV1) -> Result<()> {
        if target.reservation_sha256() != &reservation_digest()? {
            bail!("unsupported operation reservation; only one CPU slot and zero memory/scratch are supported");
        }
        if target.profile_generation().get() != 1 || target.capacity_generation().get() != 1 {
            bail!("unsupported operation profile generation");
        }
        let records = self
            .observations
            .lock()
            .map_err(|_| anyhow::anyhow!("capacity observation lock poisoned"))?;
        let (expires, descriptor) = records
            .get(target.capacity_observation_sha256())
            .context("unknown operation capacity observation")?;
        if *expires <= Instant::now() || descriptor != target.target_descriptor_sha256() {
            bail!("stale operation capacity or target binding");
        }
        Ok(())
    }
}

fn profile_observation(p: &OperationMeshProfileV1) -> Result<SemanticDigestV1> {
    digest(
        "ostadix/operation-mesh/capacity/v1",
        &(
            &p.schema,
            &p.node_id,
            p.node_generation,
            p.execution_cell_incarnation,
            &p.architecture,
            &p.operating_system,
            &p.receipt_key,
            p.total_slots,
            p.free_slots,
            &p.nonce,
            &p.renderers,
            &p.target_descriptor,
            &p.reservation,
        ),
    )
}

pub(crate) fn read_record<R: Read, T: DeserializeOwned + Serialize>(reader: &mut R) -> Result<T> {
    let mut size = [0u8; 4];
    reader.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > MAX_FRAME {
        bail!("operation control frame exceeds bound");
    }
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes)?;
    let value: T = serde_json::from_slice(&bytes)?;
    if serde_json::to_vec(&value)? != bytes {
        bail!("noncanonical operation control record");
    }
    // Rustls only returns clean EOF for authenticated close_notify; raw EOF fails.
    let mut tail = [0u8; 1];
    if reader.read(&mut tail)? != 0 {
        bail!("trailing operation control frame");
    }
    Ok(value)
}
fn write_record<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        bail!("operation control frame exceeds bound");
    }
    writer.write_all(&(bytes.len() as u32).to_be_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

pub(crate) fn serve_operation_control(
    stream: &mut HostedServerStream,
    provider: &FabricAttemptProviderV1,
) -> Result<()> {
    let state = provider
        .operation_mesh
        .as_ref()
        .context("operation mesh is not enabled")?;
    let request: ProfileRequest = read_record(stream)?;
    if request.schema != SCHEMA
        || request.nonce.len() != 64
        || hex::decode(&request.nonce)?.len() != 32
    {
        bail!("invalid operation profile request");
    }
    let profile = state.profile(provider, request.nonce)?;
    write_record(stream, &profile)?;
    stream.conn.send_close_notify();
    stream.flush()?;
    Ok(())
}

pub(crate) fn query_profile(
    config: &RemotePureExecutionConfigV1,
) -> Result<OperationMeshProfileV1> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("operation nonce: {e}"))?;
    let nonce = hex::encode(nonce);
    let tls = tls::build_client_config_for_alpn(&config.tls_identity, OPERATION_MESH_ALPN)?;
    let mut stream = tls::connect_mutual_tls_for_alpn(
        &config.address.to_string(),
        &config.tls_identity,
        config.connect_timeout,
        config.io_timeout,
        tls,
        OPERATION_MESH_ALPN,
        "operation-mesh ALPN was not negotiated",
    )?;
    if tls::peer_server_principal_sha256(&stream)?
        != config.expected_server_principal_sha256.as_sha256()
    {
        bail!("operation profile server principal differs from pinned peer");
    }
    write_record(
        &mut stream,
        &ProfileRequest {
            schema: SCHEMA.to_owned(),
            nonce: nonce.clone(),
        },
    )?;
    stream.conn.send_close_notify();
    stream.flush()?;
    let p: OperationMeshProfileV1 = read_record(&mut stream)?;
    if p.schema != SCHEMA
        || p.nonce != nonce
        || p.node_id != config.target.node_id()
        || p.node_generation != config.target.node_generation().get()
        || p.execution_cell_incarnation != config.target.execution_cell_incarnation().get()
        || p.receipt_key != hex::encode(config.pinned_node.public_key())
        || p.total_slots == 0
        || p.free_slots > p.total_slots
        || p.capacity_observation != profile_observation(&p)?
    {
        bail!("operation profile does not match the pinned provider or request");
    }
    Ok(p)
}

pub(crate) fn bind_profile(
    config: &RemotePureExecutionConfigV1,
    p: &OperationMeshProfileV1,
    realization: &SemanticDigestV1,
) -> Result<RemotePureExecutionConfigV1> {
    let old = &config.target;
    let target = FabricTargetBindingV1::new(
        old.tls_client_principal_sha256().clone(),
        p.node_id.clone(),
        old.node_generation(),
        old.execution_cell_incarnation(),
        p.target_descriptor.clone(),
        crate::placement::GenerationV1::new(1)?,
        crate::placement::GenerationV1::new(1)?,
        p.capacity_observation.clone(),
        old.candidate_eligibility_sha256().clone(),
        old.requirement_footprint_sha256().clone(),
        old.warrant_discharge_sha256().clone(),
        old.trust_policy_sha256().clone(),
        p.reservation.clone(),
        realization.clone(),
    )?;
    let mut out = config.clone();
    out.target = target;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_profile_decoder_rejects_oversize_trailing_and_unknown_fields() {
        assert!(read_record::<_, ProfileRequest>(&mut std::io::Cursor::new([0xff; 4])).is_err());
        let mut bytes = Vec::new();
        write_record(
            &mut bytes,
            &ProfileRequest {
                schema: SCHEMA.into(),
                nonce: "a".repeat(64),
            },
        )
        .unwrap();
        assert!(read_record::<_, ProfileRequest>(&mut std::io::Cursor::new(&bytes)).is_ok());
        bytes.push(0);
        assert!(read_record::<_, ProfileRequest>(&mut std::io::Cursor::new(bytes)).is_err());
        assert!(
            serde_json::from_str::<ProfileRequest>(r#"{"schema":"x","nonce":"y","extra":1}"#)
                .is_err()
        );
    }
    #[test]
    fn expired_capacity_observation_cannot_authorize_a_fresh_attempt() {
        use crate::execution_fabric_authority::{FabricSigningKeyV1, TrustedFabricAuthoritiesV1};
        use crate::placement::GenerationV1;
        let root = tempfile::tempdir().unwrap();
        let key = FabricSigningKeyV1::generate().unwrap();
        let mut trust = TrustedFabricAuthoritiesV1::new();
        trust.enroll(key.public_key());
        let config = super::super::provider::FabricAttemptProviderConfigV1 {
            state_base: root.path().to_path_buf(),
            node_id: "profile-expiry".into(),
            node_generation: GenerationV1::new(1).unwrap(),
            node_signer: key,
            trusted_authorities: trust,
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // TempDir permissions depend on platform/umask. Show the actual
            // provider rejects an exposed state root, then make the fixture
            // satisfy the same private-root admission rule.
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
            let error = match FabricAttemptProviderV1::open(config.clone()) {
                Ok(_) => panic!("provider accepted a non-private state root"),
                Err(error) => error,
            };
            let diagnostic = format!("{error:#}");
            assert!(
                diagnostic.contains("Fabric state base") && diagnostic.contains("mode 0700"),
                "unexpected refusal: {diagnostic}"
            );
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let provider = FabricAttemptProviderV1::open(config)
            .unwrap()
            .with_operation_mesh_slots(1)
            .unwrap();
        let state = provider.operation_mesh.as_ref().unwrap();
        let p = state.profile(&provider, "04".repeat(32)).unwrap();
        let policy = digest("test-policy", &1).unwrap();
        let target = FabricTargetBindingV1::new(
            policy.clone(),
            p.node_id.clone(),
            provider.node_generation(),
            provider.execution_cell_incarnation(),
            p.target_descriptor.clone(),
            GenerationV1::new(1).unwrap(),
            GenerationV1::new(1).unwrap(),
            p.capacity_observation.clone(),
            policy.clone(),
            policy.clone(),
            policy.clone(),
            policy,
            p.reservation.clone(),
            p.renderers["text"].clone(),
        )
        .unwrap();
        state.validate_target(&target).unwrap();
        state
            .observations
            .lock()
            .unwrap()
            .get_mut(&p.capacity_observation)
            .unwrap()
            .0 = Instant::now() - Duration::from_millis(1);
        assert!(state
            .validate_target(&target)
            .unwrap_err()
            .to_string()
            .contains("stale"));
    }
    #[test]
    fn canonical_control_rejects_whitespace_and_duplicate_map_entries() {
        for raw in [
            br#"{ "x":"b"}"#.as_slice(),
            br#"{"x":"a","x":"b"}"#.as_slice(),
        ] {
            let mut frame = (raw.len() as u32).to_be_bytes().to_vec();
            frame.extend_from_slice(raw);
            assert!(
                read_record::<_, BTreeMap<String, String>>(&mut std::io::Cursor::new(frame))
                    .is_err()
            );
        }
    }
}
