//! The `trust.json` sidecar that records how a paired peer was admitted.
//!
//! `peer.json` (`StoredLanPeerV1`) rejects unknown fields and older binaries
//! read it, so the trust state lives next to it in `trust.json`. Older readers
//! open only the files they name and ignore the sidecar.

use std::fs;
use std::io::ErrorKind;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::lan::{read_regular_file, require_real_directory, write_atomic, StoredLanPeerPathsV1};

pub const PEER_TRUST_SCHEMA_V1: &str = "ostadix.lan-peer-trust/v1";

/// Which tailscaled mode produced a `tailnet` attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustVia {
    Native,
    Userspace,
    Companion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustState {
    Active,
    Suspended,
    Unattested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustSource {
    Passcode,
    Tailnet,
    SshKey,
    OwnerKeys,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialType {
    Passcode,
    Tailnet,
    SshKey,
    OwnerKeys,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialEntry {
    #[serde(rename = "type")]
    pub kind: CredentialType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// The sidecar record. The `tailnet_*` fields are present only when a
/// `tailnet` credential is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerTrustV1 {
    pub schema: String,
    pub trust_source: TrustSource,
    pub credentials: Vec<CredentialEntry>,
    pub state: TrustState,
    pub state_reason: Option<String>,
    pub exchange_id: String,
    pub issued_leaf_sha256: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tailnet_stable_node_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet_user_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet_node_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<TrustVia>,
    pub committed_at: String,
    pub attested_at: String,
}

impl PeerTrustV1 {
    pub fn validate(&self) -> Result<()> {
        if self.schema != PEER_TRUST_SCHEMA_V1 {
            bail!("unsupported peer trust schema `{}`", self.schema);
        }
        Ok(())
    }
}

/// Read a peer's `trust.json`. `None` when the file is absent.
pub fn read_peer_trust(paths: &StoredLanPeerPathsV1) -> Result<Option<PeerTrustV1>> {
    match fs::symlink_metadata(&paths.trust) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| {
                format!("failed to inspect peer trust `{}`", paths.trust.display())
            })
        }
        Ok(_) => {}
    }
    let trust: PeerTrustV1 =
        serde_json::from_slice(&read_regular_file(&paths.trust, "peer trust")?)
            .with_context(|| format!("failed to decode peer trust `{}`", paths.trust.display()))?;
    trust.validate()?;
    Ok(Some(trust))
}

/// Atomically rewrite `trust.json` in an existing peer directory, for state
/// changes that keep the record.
pub fn write_peer_trust(paths: &StoredLanPeerPathsV1, trust: &PeerTrustV1) -> Result<()> {
    trust.validate()?;
    require_real_directory(&paths.directory, "stored LAN peer")?;
    write_atomic(&paths.trust, &encode_peer_trust(trust)?, false)
}

pub(super) fn encode_peer_trust(trust: &PeerTrustV1) -> Result<Vec<u8>> {
    trust.validate()?;
    let mut encoded = serde_json::to_vec_pretty(trust)?;
    encoded.push(b'\n');
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample_trust() -> PeerTrustV1 {
        PeerTrustV1 {
            schema: PEER_TRUST_SCHEMA_V1.to_owned(),
            trust_source: TrustSource::Tailnet,
            credentials: vec![
                CredentialEntry {
                    kind: CredentialType::Tailnet,
                    fingerprint: None,
                    url: None,
                },
                CredentialEntry {
                    kind: CredentialType::SshKey,
                    fingerprint: Some("SHA256:abc".to_owned()),
                    url: None,
                },
            ],
            state: TrustState::Active,
            state_reason: None,
            exchange_id: "e".repeat(64),
            issued_leaf_sha256: vec!["f".repeat(64)],
            tailnet_stable_node_ids: vec!["nStable1".to_owned(), "nStable2".to_owned()],
            tailnet_user_id: Some(123_456_789_012_345),
            tailnet_node_name: Some("phone".to_owned()),
            via: Some(TrustVia::Companion),
            committed_at: "2026-01-01T00:00:00Z".to_owned(),
            attested_at: "2026-01-01T00:00:00Z".to_owned(),
        }
    }

    #[test]
    fn sidecar_round_trips() {
        let trust = sample_trust();
        let encoded = encode_peer_trust(&trust).unwrap();
        let decoded: PeerTrustV1 = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, trust);
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(value["via"], "companion");
        assert_eq!(value["trust_source"], "tailnet");
        assert_eq!(value["credentials"][1]["type"], "ssh-key");
        assert_eq!(value["state_reason"], serde_json::Value::Null);
        assert!(value["credentials"][0].get("fingerprint").is_none());
    }

    #[test]
    fn passcode_sidecar_omits_tailnet_fields() {
        let mut trust = sample_trust();
        trust.trust_source = TrustSource::Passcode;
        trust.credentials = vec![CredentialEntry {
            kind: CredentialType::Passcode,
            fingerprint: None,
            url: None,
        }];
        trust.tailnet_stable_node_ids.clear();
        trust.tailnet_user_id = None;
        trust.tailnet_node_name = None;
        trust.via = None;
        let value: serde_json::Value =
            serde_json::from_slice(&encode_peer_trust(&trust).unwrap()).unwrap();
        for key in [
            "tailnet_stable_node_ids",
            "tailnet_user_id",
            "tailnet_node_name",
            "via",
        ] {
            assert!(value.get(key).is_none(), "{key} must be omitted");
        }
        let decoded: PeerTrustV1 = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, trust);
    }

    #[test]
    fn unknown_fields_and_schema_are_rejected() {
        let mut value = serde_json::to_value(sample_trust()).unwrap();
        value["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<PeerTrustV1>(value).is_err());
        let mut wrong = sample_trust();
        wrong.schema = "other/v1".to_owned();
        assert!(wrong.validate().is_err());
    }

    #[test]
    fn absent_sidecar_reads_none() {
        let root = tempfile::tempdir().unwrap();
        let paths = StoredLanPeerPathsV1::for_root(root.path(), "ostadix-test-node").unwrap();
        assert!(read_peer_trust(&paths).unwrap().is_none());
    }

    #[test]
    fn write_peer_trust_rewrites_in_place() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("ostadix-test-node");
        fs::create_dir(&dir).unwrap();
        let paths = StoredLanPeerPathsV1::for_root(root.path(), "ostadix-test-node").unwrap();
        let mut trust = sample_trust();
        write_peer_trust(&paths, &trust).unwrap();
        assert_eq!(read_peer_trust(&paths).unwrap().unwrap(), trust);
        trust.state = TrustState::Suspended;
        trust.state_reason = Some("owner changed".to_owned());
        write_peer_trust(&paths, &trust).unwrap();
        assert_eq!(read_peer_trust(&paths).unwrap().unwrap(), trust);
    }

    #[test]
    fn write_peer_trust_refuses_missing_directory() {
        let root = tempfile::tempdir().unwrap();
        let paths = StoredLanPeerPathsV1::for_root(root.path(), "ostadix-test-node").unwrap();
        assert!(write_peer_trust(&paths, &sample_trust()).is_err());
        assert!(!paths.directory.exists());
    }
}
