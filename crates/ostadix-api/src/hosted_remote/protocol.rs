//! Versioned, bounded messages for the hosted-placement preview.
//!
//! These messages intentionally carry one prepared O source operation. They
//! are not project bundles, World mutations, migration checkpoints, or a
//! generic command-execution protocol.

use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backend_catalog::BackendRegistry;
use crate::value::OValue;

pub const HOSTED_PROTOCOL_V1: &str = "ostadix.hosted-transport/v1";
pub const NODE_PROFILE_SCHEMA_V1: &str = "ostadix.node-profile/v1";
pub const NODE_DOCTOR_SCHEMA_V1: &str = "ostadix.node-doctor/v1";
pub const REMOTE_PREPARED_OPERATION_SCHEMA_V1: &str = "ostadix.remote-prepared-operation/v1";
pub const HOSTED_OPERATION_RECEIPT_SCHEMA_V1: &str = "ostadix.hosted-operation-receipt/v1";

/// Hard payload ceiling for every request and response (the four-byte frame
/// prefix is additional). The generic backend wire protocol has a larger
/// compatibility ceiling; hosted placement deliberately narrows it here.
pub const MAX_HOSTED_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Largest source document accepted in one prepared operation.
pub const MAX_HOSTED_SOURCE_BYTES: usize = 1024 * 1024;
/// Largest serialized successful value a caller may request.
pub const MAX_HOSTED_OUTPUT_BYTES: usize = 768 * 1024;
/// The deepest nesting one hosted frame may carry, counted as the canonical
/// decoder counts it: the message is at depth 0 and every array element, map
/// key and map value is one deeper than its container.
///
/// Decoding descends once per level, and lifting the decoded tree into a
/// message descends again, so the bound has to hold on the smallest stack a
/// frame is read on: connection threads have a 2 MiB stack. Unbounded, a
/// frame of nested arrays well inside the byte ceiling overflowed that stack
/// and aborted the process.
///
/// What a level costs depends on what it lifts into. A value is the
/// costliest thing a frame carries: in an unoptimised build each value nested
/// in another took about 20 KiB of stack to read. A list or map spends two
/// levels for each value, so a response overflowed a 2 MiB stack once its
/// value nested past about 100 lists. A request value holds its source
/// directly and spends one level, so 124 of them inside one another, 128
/// levels in a response, needed 2.5 MiB. At 64 levels that shape, the
/// costliest found, is read and written on 1,152 KiB, measured on a thread
/// that does nothing else. An optimised build needs a small fraction of
/// that.
pub const MAX_HOSTED_FRAME_DEPTH: usize = 64;
/// Levels a hosted message may spend around a user value it carries. The V1
/// run response spends three and the V2 commit response five.
const HOSTED_VALUE_ENVELOPE_DEPTH: usize = 8;
/// The deepest nesting of a value a hosted operation may return. A list or a
/// string-keyed map spends two levels and a map with other keys three, so
/// this admits 27 of the former or 18 of the latter inside one another
/// around a null. A leaf spends at least one level itself: a float three, a
/// complex number four.
pub const MAX_HOSTED_VALUE_DEPTH: usize = MAX_HOSTED_FRAME_DEPTH - HOSTED_VALUE_ENVELOPE_DEPTH;
pub const MAX_HOSTED_ID_BYTES: usize = 128;
pub const MAX_HOSTED_ERROR_BYTES: usize = 8 * 1024;

pub(crate) fn truncate_hosted_error_message(mut message: String) -> String {
    if message.len() > MAX_HOSTED_ERROR_BYTES {
        let mut boundary = MAX_HOSTED_ERROR_BYTES;
        while !message.is_char_boundary(boundary) {
            boundary -= 1;
        }
        message.truncate(boundary);
        message.push_str(" [truncated]");
    }
    message
}

/// Encode a message with Ostadix's deterministic CBOR encoder and the hosted
/// transport's smaller frame bounds. A message that nests deeper than
/// [`MAX_HOSTED_FRAME_DEPTH`] is refused here, since no reader would accept
/// it.
pub fn write_hosted_frame<W, T>(writer: &mut W, message: &T) -> Result<()>
where
    W: Write,
    T: Serialize,
{
    crate::wire::write_frame_payload(writer, &encode_hosted_frame(message)?)
}

/// The payload of one hosted frame, or a refusal when the message exceeds
/// the frame's byte or depth bound. Nothing is written.
fn encode_hosted_frame<T: Serialize>(message: &T) -> Result<Vec<u8>> {
    let payload = crate::canonical_cbor::encode_within_depth(message, MAX_HOSTED_FRAME_DEPTH)?;
    if payload.len() > MAX_HOSTED_FRAME_BYTES {
        bail!(
            "wire frame length {} exceeds maximum {MAX_HOSTED_FRAME_BYTES}",
            payload.len()
        );
    }
    Ok(payload)
}

/// Write a server's response. When the response itself cannot be framed,
/// because it nests or weighs more than a frame may, write the error message
/// that `unframeable` builds instead, so the peer is answered and not left
/// with a closed connection. The request has been handled by then, so the
/// text given to `unframeable` says that its outcome is not being reported;
/// it does not mean the request was rejected. A stored outcome from before
/// the depth bound existed is the expected case.
///
/// Returns the refusal when the substitute was written, for the caller to
/// log.
pub fn write_hosted_response<W, T>(
    writer: &mut W,
    response: &T,
    unframeable: impl FnOnce(String) -> T,
) -> Result<Option<String>>
where
    W: Write,
    T: Serialize,
{
    match encode_hosted_frame(response) {
        Ok(payload) => crate::wire::write_frame_payload(writer, &payload).map(|()| None),
        Err(refusal) => {
            let refusal = format!("{refusal:#}");
            let text = format!(
                "the request was handled, but its response cannot be framed and its outcome is not reported here: {refusal}"
            );
            write_hosted_frame(writer, &unframeable(text)).with_context(|| {
                format!("failed to answer a response that could not be framed: {refusal}")
            })?;
            Ok(Some(refusal))
        }
    }
}

/// Decode one hosted frame from a peer. EOF before a new frame is `Ok(None)`;
/// truncated, oversized or too deeply nested frames fail closed.
pub fn read_hosted_frame<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: Read,
    T: DeserializeOwned + Serialize,
{
    read_hosted_frame_with(reader, Some(MAX_HOSTED_FRAME_DEPTH))
}

/// Decode one hosted frame from this node's own durable store. It applies the
/// byte ceiling and the canonical-encoding check of [`read_hosted_frame`] but
/// no depth bound, so that a record written before the depth bound existed
/// still reads. Never use it for bytes a peer supplied.
pub(crate) fn read_stored_hosted_frame<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: Read,
    T: DeserializeOwned + Serialize,
{
    read_hosted_frame_with(reader, None)
}

fn read_hosted_frame_with<R, T>(reader: &mut R, max_depth: Option<usize>) -> Result<Option<T>>
where
    R: Read,
    T: DeserializeOwned + Serialize,
{
    let mut len_bytes = [0_u8; 4];
    let mut read = 0;
    while read < len_bytes.len() {
        let count = reader
            .read(&mut len_bytes[read..])
            .context("failed to read hosted frame length")?;
        if count == 0 {
            if read == 0 {
                return Ok(None);
            }
            bail!("connection closed in the middle of a hosted frame length");
        }
        read += count;
    }
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_HOSTED_FRAME_BYTES {
        bail!("hosted frame length {len} exceeds maximum {MAX_HOSTED_FRAME_BYTES}");
    }
    let mut payload = vec![0_u8; len];
    reader
        .read_exact(&mut payload)
        .context("connection closed in the middle of a hosted frame payload")?;
    let decoded: T = match max_depth {
        Some(max_depth) => crate::canonical_cbor::decode_bounded(
            &payload,
            crate::canonical_cbor::DecodeLimits {
                max_bytes: MAX_HOSTED_FRAME_BYTES,
                // Every decoded item occupies at least one payload byte, so
                // this adds no bound beyond the byte ceiling.
                max_items: MAX_HOSTED_FRAME_BYTES,
                max_depth,
            },
        )?,
        None => crate::wire::decode_message(&payload)?,
    };
    let canonical = crate::wire::encode_message(&decoded)?;
    if canonical != payload {
        bail!("hosted frame payload is valid CBOR but not canonical Ostadix CBOR");
    }
    Ok(Some(decoded))
}

/// Canonical bytes used by protocol digests. This is intentionally a wrapper
/// rather than making the crate-internal wire primitives public globally.
pub fn canonical_hosted_bytes<T: Serialize>(message: &T) -> Result<Vec<u8>> {
    let bytes = crate::wire::encode_message(message)?;
    if bytes.len() > MAX_HOSTED_FRAME_BYTES {
        bail!(
            "canonical hosted message length {} exceeds maximum {}",
            bytes.len(),
            MAX_HOSTED_FRAME_BYTES
        );
    }
    Ok(bytes)
}

/// Encoded length of a value a hosted operation is about to return. A value
/// nested deeper than [`MAX_HOSTED_VALUE_DEPTH`] is refused, so that the
/// response carrying it stays within [`MAX_HOSTED_FRAME_DEPTH`].
pub(crate) fn canonical_hosted_len<T: Serialize>(message: &T) -> Result<usize> {
    let len = crate::canonical_cbor::encoded_len_within_depth(message, MAX_HOSTED_VALUE_DEPTH)?;
    if len > MAX_HOSTED_FRAME_BYTES {
        bail!("canonical hosted message length {len} exceeds maximum {MAX_HOSTED_FRAME_BYTES}");
    }
    Ok(len)
}

pub fn canonical_hosted_sha256<T: Serialize>(message: &T) -> Result<String> {
    Ok(hex::encode(Sha256::digest(canonical_hosted_bytes(
        message,
    )?)))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn unix_time_ms() -> Result<u64> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_millis();
    millis
        .try_into()
        .context("Unix timestamp exceeds the hosted protocol's u64 range")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeBackendCatalogEntryV1 {
    pub canonical_name: String,
    pub aliases: Vec<String>,
    pub specification_sha256: String,
}

/// Descriptive facts advertised by one node. Catalog entries describe
/// adapters compiled into this runtime; they are not probes, health evidence,
/// leases, or permission to execute them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProfileV1 {
    pub schema: String,
    pub protocol: String,
    pub node_id: String,
    pub transport: String,
    pub backend_catalog_sha256: String,
    pub catalogued_backends: Vec<NodeBackendCatalogEntryV1>,
    pub max_frame_bytes: u64,
    pub max_source_bytes: u64,
    pub max_output_bytes: u64,
    pub max_concurrent_connections: u32,
    pub execution_isolation: String,
}

impl NodeProfileV1 {
    pub fn local(node_id: impl Into<String>, max_concurrent_connections: usize) -> Result<Self> {
        let registry = BackendRegistry::global();
        let catalogued_backends = registry
            .canonical_specs()
            .iter()
            .map(|spec| {
                Ok(NodeBackendCatalogEntryV1 {
                    canonical_name: spec.name.to_string(),
                    aliases: spec.aliases.iter().map(|alias| alias.to_string()).collect(),
                    specification_sha256: registry.specification_sha256(spec.name).with_context(
                        || format!("catalog omitted specification digest for `{}`", spec.name),
                    )?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let profile = Self {
            schema: NODE_PROFILE_SCHEMA_V1.to_string(),
            protocol: HOSTED_PROTOCOL_V1.to_string(),
            node_id: node_id.into(),
            transport: "tcp+tls1.3+mutual-x509".to_string(),
            backend_catalog_sha256: registry.catalog_sha256(),
            catalogued_backends,
            max_frame_bytes: MAX_HOSTED_FRAME_BYTES as u64,
            max_source_bytes: MAX_HOSTED_SOURCE_BYTES as u64,
            max_output_bytes: MAX_HOSTED_OUTPUT_BYTES as u64,
            max_concurrent_connections: max_concurrent_connections
                .try_into()
                .context("node connection limit exceeds u32")?,
            execution_isolation: "fresh-evaluator-per-operation".to_string(),
        };
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != NODE_PROFILE_SCHEMA_V1 {
            bail!("unsupported node profile schema `{}`", self.schema);
        }
        if self.protocol != HOSTED_PROTOCOL_V1 {
            bail!("unsupported hosted protocol `{}`", self.protocol);
        }
        validate_identifier("node_id", &self.node_id)?;
        validate_sha256("backend_catalog_sha256", &self.backend_catalog_sha256)?;
        if self.transport != "tcp+tls1.3+mutual-x509" {
            bail!(
                "node profile advertises unsupported transport `{}`",
                self.transport
            );
        }
        if self.max_frame_bytes != MAX_HOSTED_FRAME_BYTES as u64
            || self.max_source_bytes > MAX_HOSTED_SOURCE_BYTES as u64
            || self.max_output_bytes > MAX_HOSTED_OUTPUT_BYTES as u64
            || self.max_concurrent_connections == 0
        {
            bail!("node profile advertises invalid hosted transport limits");
        }
        for backend in &self.catalogued_backends {
            if backend.canonical_name.is_empty() {
                bail!("node profile contains an empty backend name");
            }
            validate_sha256(
                "backend specification digest",
                &backend.specification_sha256,
            )?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDoctorV1 {
    pub schema: String,
    pub node_id: String,
    pub ready: bool,
    pub backend_catalog_sha256: String,
    pub profile_sha256: String,
    pub shim_directory: String,
    pub checks: Vec<NodeDoctorCheckV1>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDoctorCheckV1 {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// A single source operation prepared by a client. `deadline_unix_ms` is an
/// absolute latest-completion boundary. The node checks it before evaluation
/// and suppresses a late result after evaluation; current `Evaluator` APIs do
/// not provide safe asynchronous cancellation of already-running effects.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemotePreparedOperationV1 {
    pub schema: String,
    pub task_id: String,
    pub attempt_id: String,
    pub source_utf8: String,
    pub source_sha256: String,
    pub expected_backend_catalog_sha256: String,
    pub deadline_unix_ms: u64,
    pub output_limit_bytes: u64,
}

impl RemotePreparedOperationV1 {
    pub fn new(
        task_id: impl Into<String>,
        attempt_id: impl Into<String>,
        source_utf8: impl Into<String>,
        expected_backend_catalog_sha256: impl Into<String>,
        deadline_unix_ms: u64,
        output_limit_bytes: u64,
    ) -> Result<Self> {
        let source_utf8 = source_utf8.into();
        let operation = Self {
            schema: REMOTE_PREPARED_OPERATION_SCHEMA_V1.to_string(),
            task_id: task_id.into(),
            attempt_id: attempt_id.into(),
            source_sha256: sha256_hex(source_utf8.as_bytes()),
            source_utf8,
            expected_backend_catalog_sha256: expected_backend_catalog_sha256.into(),
            deadline_unix_ms,
            output_limit_bytes,
        };
        operation.validate_structure()?;
        Ok(operation)
    }

    /// Validate bounded syntax without consulting mutable node state or time.
    pub fn validate_structure(&self) -> Result<()> {
        if self.schema != REMOTE_PREPARED_OPERATION_SCHEMA_V1 {
            bail!("unsupported prepared-operation schema `{}`", self.schema);
        }
        validate_identifier("task_id", &self.task_id)?;
        validate_identifier("attempt_id", &self.attempt_id)?;
        if self.source_utf8.len() > MAX_HOSTED_SOURCE_BYTES {
            bail!(
                "prepared source length {} exceeds maximum {}",
                self.source_utf8.len(),
                MAX_HOSTED_SOURCE_BYTES
            );
        }
        validate_sha256("source_sha256", &self.source_sha256)?;
        validate_sha256(
            "expected_backend_catalog_sha256",
            &self.expected_backend_catalog_sha256,
        )?;
        if self.deadline_unix_ms == 0 {
            bail!("prepared operation requires a non-zero absolute deadline");
        }
        if self.output_limit_bytes == 0 || self.output_limit_bytes > MAX_HOSTED_OUTPUT_BYTES as u64
        {
            bail!(
                "output limit {} must be between 1 and {} bytes",
                self.output_limit_bytes,
                MAX_HOSTED_OUTPUT_BYTES
            );
        }
        Ok(())
    }

    pub fn operation_sha256(&self) -> Result<String> {
        canonical_hosted_sha256(self)
    }
}

// Preserve the V1 public outcome API. Boxing the successful value would only
// move this versioned schema's size trade-off into every producer and consumer.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HostedOperationOutcomeV1 {
    Succeeded {
        value: OValue,
    },
    Failed {
        stage: HostedFailureStageV1,
        code: String,
        message: String,
    },
}

impl HostedOperationOutcomeV1 {
    pub fn failed(
        stage: HostedFailureStageV1,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        let message = truncate_hosted_error_message(message.into());
        Self::Failed {
            stage,
            code: code.into(),
            message,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostedFailureStageV1 {
    Admission,
    Parse,
    Evaluate,
    Output,
    Deadline,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostedOperationReceiptV1 {
    pub schema: String,
    pub node_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub operation_sha256: String,
    pub source_sha256: String,
    pub backend_catalog_sha256: String,
    pub started_unix_ms: u64,
    pub finished_unix_ms: u64,
    pub outcome: HostedOperationOutcomeV1,
    pub outcome_sha256: String,
    pub receipt_sha256: String,
}

#[derive(Serialize)]
struct ReceiptDigestMaterialV1<'a> {
    schema: &'a str,
    node_id: &'a str,
    task_id: &'a str,
    attempt_id: &'a str,
    operation_sha256: &'a str,
    source_sha256: &'a str,
    backend_catalog_sha256: &'a str,
    started_unix_ms: u64,
    finished_unix_ms: u64,
    outcome: &'a HostedOperationOutcomeV1,
    outcome_sha256: &'a str,
}

impl HostedOperationReceiptV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        node_id: impl Into<String>,
        operation: &RemotePreparedOperationV1,
        actual_source_sha256: impl Into<String>,
        backend_catalog_sha256: impl Into<String>,
        started_unix_ms: u64,
        finished_unix_ms: u64,
        outcome: HostedOperationOutcomeV1,
    ) -> Result<Self> {
        let outcome_sha256 = canonical_hosted_sha256(&outcome)?;
        let mut receipt = Self {
            schema: HOSTED_OPERATION_RECEIPT_SCHEMA_V1.to_string(),
            node_id: node_id.into(),
            task_id: operation.task_id.clone(),
            attempt_id: operation.attempt_id.clone(),
            operation_sha256: operation.operation_sha256()?,
            source_sha256: actual_source_sha256.into(),
            backend_catalog_sha256: backend_catalog_sha256.into(),
            started_unix_ms,
            finished_unix_ms,
            outcome,
            outcome_sha256,
            receipt_sha256: String::new(),
        };
        receipt.receipt_sha256 = receipt.compute_receipt_sha256()?;
        Ok(receipt)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != HOSTED_OPERATION_RECEIPT_SCHEMA_V1 {
            bail!("unsupported hosted receipt schema `{}`", self.schema);
        }
        validate_identifier("node_id", &self.node_id)?;
        validate_identifier("task_id", &self.task_id)?;
        validate_identifier("attempt_id", &self.attempt_id)?;
        validate_sha256("operation_sha256", &self.operation_sha256)?;
        validate_sha256("source_sha256", &self.source_sha256)?;
        validate_sha256("backend_catalog_sha256", &self.backend_catalog_sha256)?;
        validate_sha256("outcome_sha256", &self.outcome_sha256)?;
        validate_sha256("receipt_sha256", &self.receipt_sha256)?;
        if self.finished_unix_ms < self.started_unix_ms {
            bail!("hosted receipt finishes before it starts");
        }
        let actual_outcome = canonical_hosted_sha256(&self.outcome)?;
        if actual_outcome != self.outcome_sha256 {
            bail!("hosted receipt outcome digest mismatch");
        }
        let actual_receipt = self.compute_receipt_sha256()?;
        if actual_receipt != self.receipt_sha256 {
            bail!("hosted receipt digest mismatch");
        }
        Ok(())
    }

    fn compute_receipt_sha256(&self) -> Result<String> {
        canonical_hosted_sha256(&ReceiptDigestMaterialV1 {
            schema: &self.schema,
            node_id: &self.node_id,
            task_id: &self.task_id,
            attempt_id: &self.attempt_id,
            operation_sha256: &self.operation_sha256,
            source_sha256: &self.source_sha256,
            backend_catalog_sha256: &self.backend_catalog_sha256,
            started_unix_ms: self.started_unix_ms,
            finished_unix_ms: self.finished_unix_ms,
            outcome: &self.outcome,
            outcome_sha256: &self.outcome_sha256,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case")]
pub enum HostedRequestV1 {
    Profile {
        protocol: String,
    },
    Doctor {
        protocol: String,
    },
    Run {
        protocol: String,
        operation: RemotePreparedOperationV1,
    },
}

impl HostedRequestV1 {
    pub fn profile() -> Self {
        Self::Profile {
            protocol: HOSTED_PROTOCOL_V1.to_string(),
        }
    }

    pub fn doctor() -> Self {
        Self::Doctor {
            protocol: HOSTED_PROTOCOL_V1.to_string(),
        }
    }

    pub fn run(operation: RemotePreparedOperationV1) -> Self {
        Self::Run {
            protocol: HOSTED_PROTOCOL_V1.to_string(),
            operation,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let protocol = match self {
            Self::Profile { protocol } | Self::Doctor { protocol } | Self::Run { protocol, .. } => {
                protocol
            }
        };
        if protocol != HOSTED_PROTOCOL_V1 {
            bail!("unsupported hosted protocol `{protocol}`");
        }
        if let Self::Run { operation, .. } = self {
            operation.validate_structure()?;
        }
        Ok(())
    }
}

// Preserve direct construction of the frozen V1 response variants; the wire
// boundary is intentionally kept distinct from an internal boxed transport.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum HostedResponseV1 {
    Profile { profile: NodeProfileV1 },
    Doctor { doctor: NodeDoctorV1 },
    Run { receipt: HostedOperationReceiptV1 },
    Error { error: HostedProtocolErrorV1 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedProtocolErrorV1 {
    pub code: String,
    pub message: String,
}

impl HostedProtocolErrorV1 {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        let message = truncate_hosted_error_message(message.into());
        Self {
            code: code.into(),
            message,
        }
    }
}

fn validate_identifier(field: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_HOSTED_ID_BYTES {
        bail!("{field} length must be between 1 and {MAX_HOSTED_ID_BYTES} bytes");
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        bail!("{field} contains characters outside [A-Za-z0-9._:-]");
    }
    Ok(())
}

fn validate_sha256(field: &str, value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{field} must be a lowercase 64-character SHA-256 digest");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn profile_is_catalog_bound_and_explicitly_descriptive() {
        let profile = NodeProfileV1::local("node-a", 4).unwrap();
        profile.validate().unwrap();
        assert_eq!(
            profile.backend_catalog_sha256,
            BackendRegistry::global().catalog_sha256()
        );
        assert_eq!(profile.execution_isolation, "fresh-evaluator-per-operation");
        assert!(!profile.catalogued_backends.is_empty());
    }

    #[test]
    fn prepared_operation_hashes_exact_source_bytes() {
        let source = "python^[*]($: print('ok'))";
        let operation =
            RemotePreparedOperationV1::new("task-1", "attempt-1", source, "a".repeat(64), 1, 1024)
                .unwrap();
        assert_eq!(operation.source_sha256, sha256_hex(source.as_bytes()));
        operation.validate_structure().unwrap();

        let mut changed = operation;
        changed.source_utf8.push(' ');
        // Structural validation deliberately does not trust mutable node time
        // or state; execution performs this semantic re-hash.
        assert_ne!(
            changed.source_sha256,
            sha256_hex(changed.source_utf8.as_bytes())
        );
    }

    #[test]
    fn hosted_frame_round_trip_uses_bounded_wire_codec() {
        let request = HostedRequestV1::profile();
        let mut bytes = Vec::new();
        write_hosted_frame(&mut bytes, &request).unwrap();
        let decoded: HostedRequestV1 = read_hosted_frame(&mut Cursor::new(bytes)).unwrap().unwrap();
        assert_eq!(decoded, request);
    }

    #[test]
    fn hosted_reader_rejects_oversized_and_noncanonical_payloads() {
        let oversized = ((MAX_HOSTED_FRAME_BYTES + 1) as u32).to_be_bytes().to_vec();
        let error =
            read_hosted_frame::<_, HostedRequestV1>(&mut Cursor::new(oversized)).unwrap_err();
        assert!(error.to_string().contains("exceeds maximum"));

        let canonical = canonical_hosted_bytes(&HostedRequestV1::profile()).unwrap();
        assert_eq!(canonical[0] >> 5, 5, "request must encode as a CBOR map");
        let map_len = canonical[0] & 0x1f;
        assert!(map_len < 24);
        let mut noncanonical_payload = vec![0xb8, map_len];
        noncanonical_payload.extend_from_slice(&canonical[1..]);
        let mut framed = (noncanonical_payload.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&noncanonical_payload);
        let error = read_hosted_frame::<_, HostedRequestV1>(&mut Cursor::new(framed)).unwrap_err();
        assert!(error.to_string().contains("not canonical"));
    }

    #[test]
    fn receipt_digest_detects_outcome_mutation() {
        let operation =
            RemotePreparedOperationV1::new("task-1", "attempt-1", "2", "b".repeat(64), 1, 1024)
                .unwrap();
        let mut receipt = HostedOperationReceiptV1::issue(
            "node-a",
            &operation,
            operation.source_sha256.clone(),
            "b".repeat(64),
            10,
            11,
            HostedOperationOutcomeV1::Succeeded {
                value: OValue::int(2),
            },
        )
        .unwrap();
        receipt.validate().unwrap();
        receipt.outcome = HostedOperationOutcomeV1::Succeeded {
            value: OValue::int(3),
        };
        assert!(receipt.validate().is_err());
    }

    #[test]
    fn error_truncation_preserves_utf8_boundaries() {
        let message = format!(
            "{}{}",
            "a".repeat(MAX_HOSTED_ERROR_BYTES - 1),
            "é".repeat(8)
        );
        let error = HostedProtocolErrorV1::new("invalid-frame", message);
        assert!(error.message.ends_with(" [truncated]"));
        assert_eq!(
            error.message.trim_end_matches(" [truncated]").len(),
            MAX_HOSTED_ERROR_BYTES - 1
        );
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut framed = (payload.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(payload);
        framed
    }

    /// `levels` lists inside one another around a null.
    fn nested_lists(levels: usize) -> OValue {
        let mut value = OValue::Null;
        for _ in 0..levels {
            value = OValue::List { v: vec![value] };
        }
        value
    }

    fn run_response(value: OValue) -> HostedResponseV1 {
        let operation =
            RemotePreparedOperationV1::new("task-1", "attempt-1", "2", "b".repeat(64), 1, 1024)
                .unwrap();
        HostedResponseV1::Run {
            receipt: HostedOperationReceiptV1::issue(
                "node-a",
                &operation,
                operation.source_sha256.clone(),
                "b".repeat(64),
                10,
                11,
                HostedOperationOutcomeV1::Succeeded { value },
            )
            .unwrap(),
        }
    }

    /// A V2 commit response around `value`, filled only as far as its
    /// encoding needs; it is never validated.
    fn v2_commit_response(value: OValue) -> crate::hosted_remote::v2::HostedResponseV2 {
        use crate::hosted_remote::v2::{
            HostedResponseV2, JournalEntryV2, JournalEventV2, OperationOutcomeV2,
            SignedJournalEntryV2,
        };
        HostedResponseV2::Committed {
            receipt: SignedJournalEntryV2 {
                schema: String::new(),
                entry: JournalEntryV2 {
                    schema: String::new(),
                    session_id: String::new(),
                    sequence: 0,
                    previous_entry_sha256: None,
                    recorded_unix_ms: 0,
                    event: JournalEventV2::OperationTerminal {
                        operation_id: String::new(),
                        operation_sha256: String::new(),
                        finished_unix_ms: 0,
                        outcome: OperationOutcomeV2::Succeeded { value },
                        state_durable: true,
                        actor_state_touched: false,
                    },
                },
                signer_public_key: String::new(),
                signer_key_id: String::new(),
                entry_sha256: String::new(),
                signature: String::new(),
            },
        }
    }

    /// Whether a value of this variant can hold another value. The match has
    /// no wildcard arm, so a new variant does not compile until it is placed
    /// here and, if it can hold a value, given a wrapper below. The placing
    /// itself is by reading: a native value holds values in its metadata. A
    /// number holds no value; a complex number nests numbers, which is cheap.
    fn holds_a_value(value: &OValue) -> bool {
        match value {
            OValue::Null
            | OValue::Bool { .. }
            | OValue::Number { .. }
            | OValue::Text { .. }
            | OValue::Char { .. }
            | OValue::Html { .. }
            | OValue::StorePath { .. }
            | OValue::Expr { .. }
            | OValue::Symbol { .. }
            | OValue::Keyword { .. }
            | OValue::Blob { .. }
            | OValue::Bytes { .. }
            | OValue::System { .. }
            | OValue::Error { .. } => false,
            OValue::List { .. }
            | OValue::Map { .. }
            | OValue::Seq { .. }
            | OValue::Object { .. }
            | OValue::EntriesMap { .. }
            | OValue::Set { .. }
            | OValue::Scope { .. }
            | OValue::Graph { .. }
            | OValue::NixExpr { .. }
            | OValue::Derivation { .. }
            | OValue::Request { .. }
            | OValue::Capability { .. }
            | OValue::Snapshot { .. }
            | OValue::Native { .. }
            | OValue::Thunk { .. }
            | OValue::Group { .. } => true,
        }
    }

    /// A name and a way to put a value inside a value.
    type ValueWrapper = (&'static str, fn(OValue) -> OValue);

    /// One wrapper for every variant that can hold a value.
    fn value_wrappers() -> Vec<ValueWrapper> {
        use crate::value::{
            CapabilityKind, GraphNode, GroupMode, NativeBoundary, NativeCodecSafety,
            NativeIdentity, ONative, RehydratePolicy, RequestKind, SeqKind, SetKind, SnapshotKind,
        };
        vec![
            ("list", |value| OValue::List { v: vec![value] }),
            ("map", |value| OValue::Map {
                v: [("k".to_owned(), value)].into_iter().collect(),
            }),
            ("seq", |value| OValue::Seq {
                kind: SeqKind::Tuple,
                items: vec![value],
            }),
            ("object", |value| OValue::Object {
                fields: [("k".to_owned(), value)].into_iter().collect(),
            }),
            ("entries_map", |value| OValue::EntriesMap {
                entries: vec![(OValue::Null, value)],
            }),
            ("set", |value| OValue::Set {
                kind: SetKind::Unordered,
                items: vec![value],
            }),
            ("scope", |value| OValue::Scope {
                bindings: [("k".to_owned(), value)].into_iter().collect(),
            }),
            ("graph", |value| OValue::Graph {
                root: 0,
                nodes: vec![GraphNode::Value {
                    value: Box::new(value),
                }],
            }),
            ("nix_expr", |value| OValue::NixExpr {
                body: String::new(),
                deps: vec![value],
                fingerprint: String::new(),
            }),
            ("derivation", |value| OValue::Derivation {
                drv_path: String::new(),
                outputs: Vec::new(),
                deps: vec![value],
            }),
            ("request", |value| OValue::Request {
                kind: RequestKind::Instantiate,
                source: Box::new(value),
                fingerprint: String::new(),
            }),
            ("capability", |value| OValue::Capability {
                kind: CapabilityKind::File,
                identity: String::new(),
                metadata: [("k".to_owned(), value)].into_iter().collect(),
            }),
            ("snapshot", |value| OValue::Snapshot {
                kind: SnapshotKind::System,
                identity: String::new(),
                state: [("k".to_owned(), value)].into_iter().collect(),
            }),
            ("native", |value| OValue::Native {
                v: ONative {
                    lang: String::new(),
                    implementation: None,
                    version: None,
                    type_name: String::new(),
                    identity: NativeIdentity {
                        stable: None,
                        live: None,
                    },
                    codec: String::new(),
                    payload: None,
                    boundary: NativeBoundary::Pure,
                    safety: NativeCodecSafety::DataOnly,
                    capabilities: Vec::new(),
                    metadata: [("k".to_owned(), value)].into_iter().collect(),
                    rehydrate: RehydratePolicy::Portable,
                },
            }),
            ("thunk", |value| OValue::Thunk {
                body: String::new(),
                deps: vec![value],
                fingerprint: String::new(),
            }),
            ("group", |value| OValue::Group {
                mode: GroupMode::Batch,
                members: vec![value],
                fingerprint: String::new(),
            }),
        ]
    }

    /// For every variant that can hold a value, the deepest chain of it the
    /// writer accepts is written, read back and hashed on a stack the size of
    /// a connection thread's. This is what the frame bound has to guarantee;
    /// the build the tests run in is the one that uses most stack. It shows
    /// that such a chain fits, not by how much, and it tries one variant in
    /// each chain, around a null.
    #[test]
    fn deepest_frame_of_every_value_shape_fits_a_connection_stack() {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let wrappers = value_wrappers();
                // Sixteen variants hold a value; each has exactly one wrapper.
                let mut seen = std::collections::HashSet::new();
                for (name, wrap) in &wrappers {
                    assert!(holds_a_value(&wrap(OValue::Null)), "{name}");
                    assert!(seen.insert(std::mem::discriminant(&wrap(OValue::Null))));
                }
                assert_eq!(seen.len(), 16);

                for (name, wrap) in &wrappers {
                    let nested = |levels: usize| {
                        let mut value = OValue::Null;
                        for _ in 0..levels {
                            value = wrap(value);
                        }
                        value
                    };
                    let deepest = (1..=MAX_HOSTED_FRAME_DEPTH)
                        .take_while(|levels| {
                            write_hosted_frame(&mut Vec::new(), &run_response(nested(*levels)))
                                .is_ok()
                        })
                        .last()
                        .unwrap();
                    // A request spends one level for each value, which is
                    // the most values any variant fits under the bound: the
                    // response spends three levels around the value and the
                    // null at the centre one.
                    if *name == "request" {
                        assert_eq!(deepest, MAX_HOSTED_FRAME_DEPTH - 4);
                    } else {
                        assert!(deepest <= (MAX_HOSTED_FRAME_DEPTH - 4) / 2, "{name}");
                    }
                    let response = run_response(nested(deepest));
                    let mut bytes = Vec::new();
                    write_hosted_frame(&mut bytes, &response).unwrap();
                    let decoded: HostedResponseV1 =
                        read_hosted_frame(&mut Cursor::new(bytes)).unwrap().unwrap();
                    assert_eq!(decoded, response, "{name}");
                    if let HostedResponseV1::Run { receipt } = &decoded {
                        receipt.validate().unwrap();
                    }
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// A peer's frame nested past the bound is refused. It used to overflow
    /// the reading thread's stack and abort the process.
    #[test]
    fn hosted_reader_refuses_nesting_past_the_bound_without_exhausting_the_stack() {
        // One-element arrays: one byte for each level.
        for depth in [
            MAX_HOSTED_FRAME_DEPTH + 1,
            100_000,
            MAX_HOSTED_FRAME_BYTES - 1,
        ] {
            let mut payload = vec![0x81_u8; depth];
            payload.push(0x00);
            let error = read_hosted_frame::<_, HostedRequestV1>(&mut Cursor::new(frame(&payload)))
                .unwrap_err();
            assert!(format!("{error:#}").contains("nesting depth"), "{error:#}");
        }
        // One-entry maps with the key "a": three bytes for each level.
        for depth in [MAX_HOSTED_FRAME_DEPTH + 1, 600_000] {
            let mut payload = [0xa1_u8, 0x61, 0x61].repeat(depth);
            payload.push(0x00);
            assert!(payload.len() <= MAX_HOSTED_FRAME_BYTES);
            let error = read_hosted_frame::<_, HostedResponseV1>(&mut Cursor::new(frame(&payload)))
                .unwrap_err();
            assert!(format!("{error:#}").contains("nesting depth"), "{error:#}");
        }
        // At the bound the frame is decoded; it is then refused only because
        // it is not a request.
        let mut payload = vec![0x81_u8; MAX_HOSTED_FRAME_DEPTH];
        payload.push(0x00);
        let error =
            read_hosted_frame::<_, HostedRequestV1>(&mut Cursor::new(frame(&payload))).unwrap_err();
        assert!(!format!("{error:#}").contains("nesting depth"), "{error:#}");
    }

    /// The reader and the writer agree on the bound: a message at it is
    /// written and read back, and one level deeper is refused by both.
    #[test]
    fn hosted_frame_depth_is_bounded_alike_for_reading_and_writing() {
        // The documentation states these numbers.
        assert_eq!(MAX_HOSTED_FRAME_DEPTH, 64);
        assert_eq!(MAX_HOSTED_VALUE_DEPTH, 56);

        let nested = |levels: usize| {
            let mut value = serde_json::Value::from(0);
            for _ in 0..levels {
                value = serde_json::Value::Array(vec![value]);
            }
            value
        };
        let at_bound = nested(MAX_HOSTED_FRAME_DEPTH);
        let mut bytes = Vec::new();
        write_hosted_frame(&mut bytes, &at_bound).unwrap();
        let decoded: serde_json::Value =
            read_hosted_frame(&mut Cursor::new(bytes)).unwrap().unwrap();
        assert_eq!(decoded, at_bound);

        let past_bound = nested(MAX_HOSTED_FRAME_DEPTH + 1);
        let error = write_hosted_frame(&mut Vec::new(), &past_bound).unwrap_err();
        assert!(format!("{error:#}").contains("nesting depth"), "{error:#}");
        let bytes = frame(&crate::wire::encode_message(&past_bound).unwrap());
        let error = read_hosted_frame::<_, serde_json::Value>(&mut Cursor::new(bytes)).unwrap_err();
        assert!(format!("{error:#}").contains("nesting depth"), "{error:#}");
    }

    /// A returned value is bounded so that the response carrying it can be
    /// written and read; a deeper one is refused where it is produced.
    #[test]
    fn returned_value_depth_is_bounded_so_its_response_can_be_read() {
        // How many containers of one kind fit inside one another around a
        // leaf. A list or a string-keyed map spends two levels, a map with
        // other keys three, and the leaf spends some itself.
        fn deepest(leaf: OValue, wrap: fn(OValue) -> OValue) -> usize {
            let nested = |levels: usize| {
                let mut value = leaf.clone();
                for _ in 0..levels {
                    value = wrap(value);
                }
                value
            };
            let deepest = (1..=MAX_HOSTED_VALUE_DEPTH)
                .take_while(|levels| canonical_hosted_len(&nested(*levels)).is_ok())
                .last()
                .unwrap();
            let error = canonical_hosted_len(&nested(deepest + 1)).unwrap_err();
            assert!(format!("{error:#}").contains("nesting depth"), "{error:#}");
            deepest
        }
        let list = |value| OValue::List { v: vec![value] };
        let map = |value| OValue::Map {
            v: [("k".to_owned(), value)].into_iter().collect(),
        };
        let entries_map = |value| OValue::EntriesMap {
            entries: vec![(OValue::Null, value)],
        };
        assert_eq!(deepest(OValue::Null, list), 27);
        assert_eq!(deepest(OValue::Null, map), 27);
        assert_eq!(deepest(OValue::Null, entries_map), 18);
        // A leaf that is itself a record of a record spends more levels.
        assert_eq!(deepest(OValue::float(1.5), list), 26);
        // What a leaf spends on its own: a null one level, a float three,
        // a complex number of two floats four.
        let levels = |leaf: &OValue| {
            (0..=MAX_HOSTED_VALUE_DEPTH)
                .find(|max| crate::canonical_cbor::encode_within_depth(leaf, *max).is_ok())
                .unwrap()
        };
        let float = || crate::value::ONumber::BinaryFloat {
            format: crate::value::FloatFormat::F64,
            bits: 1.5_f64.to_bits().to_be_bytes().to_vec(),
        };
        let complex = OValue::number(crate::value::ONumber::Complex {
            re: Box::new(float()),
            im: Box::new(float()),
        });
        assert_eq!(levels(&OValue::Null), 1);
        assert_eq!(levels(&OValue::float(1.5)), 3);
        assert_eq!(levels(&complex), 4);

        let response = run_response(nested_lists(27));
        let mut bytes = Vec::new();
        write_hosted_frame(&mut bytes, &response).unwrap();
        let decoded: HostedResponseV1 =
            read_hosted_frame(&mut Cursor::new(bytes)).unwrap().unwrap();
        assert_eq!(decoded, response);

        // The levels a response spends around its value stay within the
        // allowance: a null is a record with one field, one level deeper
        // than the value's own position.
        let v1 = (0..=MAX_HOSTED_FRAME_DEPTH)
            .find(|levels| {
                crate::canonical_cbor::encode_within_depth(&run_response(OValue::Null), *levels)
                    .is_ok()
            })
            .unwrap()
            - 1;
        assert_eq!(v1, 3);
        let v2 = (0..=MAX_HOSTED_FRAME_DEPTH)
            .find(|levels| {
                crate::canonical_cbor::encode_within_depth(
                    &v2_commit_response(OValue::Null),
                    *levels,
                )
                .is_ok()
            })
            .unwrap()
            - 1;
        assert_eq!(v2, 5);
        assert!(v1.max(v2) <= HOSTED_VALUE_ENVELOPE_DEPTH);
        // So a value at the value bound fits a frame in either response.
        write_hosted_frame(&mut Vec::new(), &v2_commit_response(nested_lists(27))).unwrap();

        // A response that nests past the frame bound cannot be written, and
        // its bytes are refused when a peer sends them anyway.
        let too_deep = run_response(nested_lists(MAX_HOSTED_FRAME_DEPTH / 2));
        let error = write_hosted_frame(&mut Vec::new(), &too_deep).unwrap_err();
        assert!(format!("{error:#}").contains("nesting depth"), "{error:#}");
        let bytes = frame(&crate::wire::encode_message(&too_deep).unwrap());
        let error =
            read_hosted_frame::<_, HostedResponseV1>(&mut Cursor::new(bytes.clone())).unwrap_err();
        assert!(format!("{error:#}").contains("nesting depth"), "{error:#}");

        // A record this node stored before the bound existed still reads.
        let stored: HostedResponseV1 = read_stored_hosted_frame(&mut Cursor::new(bytes))
            .unwrap()
            .unwrap();
        assert_eq!(stored, too_deep);

        // A server answers with an error instead of that response, so the
        // peer is not left with a closed connection.
        let mut answered = Vec::new();
        let refusal =
            write_hosted_response(&mut answered, &too_deep, |text| HostedResponseV1::Error {
                error: HostedProtocolErrorV1::new("response-unframeable", text),
            })
            .unwrap();
        assert!(refusal.unwrap().contains("nesting depth"));
        let answer: HostedResponseV1 = read_hosted_frame(&mut Cursor::new(answered))
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                answer,
                HostedResponseV1::Error { ref error }
                    if error.code == "response-unframeable"
                        && error.message.contains("the request was handled")
                        && error.message.contains("nesting depth")
            ),
            "{answer:?}"
        );
        // A response within the bounds is written unchanged.
        let mut direct = Vec::new();
        write_hosted_frame(&mut direct, &response).unwrap();
        let mut through = Vec::new();
        let refusal = write_hosted_response(&mut through, &response, |_| unreachable!()).unwrap();
        assert_eq!(refusal, None);
        assert_eq!(through, direct);
    }
}
