//! Wire protocol between a guest supervisor and a host that decides for it.
//!
//! The enforcement half of the supervisor (seccomp user-notify handling, path
//! reads, fd injection) must stay on the kernel that runs the sandboxed child.
//! The policy, the decisions and the audit record can live elsewhere: a guest
//! supervisor in a microVM talks to a host-side component over a byte stream
//! such as vsock. This module defines the messages and their framing; it does
//! not open connections.
//!
//! # Versions
//!
//! - 1: [`RemoteApprovalRequest`] and [`RemoteApprovalResponse`].
//! - 2: the requester sends a [`RemoteApprovalAck`] for each response it
//!   accepts.
//! - 3: every message is tagged ([`GuestMessage`], [`HostMessage`]), so policy
//!   fetch and decisions share one connection. The guest fetches its profile
//!   ([`RemotePolicyRequest`]) before starting the sandbox, states its session
//!   and policy version in each request, and reports the outcome of each
//!   decision ([`RemoteApprovalOutcome`]) after acknowledging it.
//!
//! A host accepts any version from [`REMOTE_PROTOCOL_MIN_VERSION`] to
//! [`REMOTE_PROTOCOL_VERSION`] and refuses anything else by closing the
//! connection. Messages reject unknown fields, so a field is never added
//! within a version.
//!
//! # Framing
//!
//! The same encoding as [`SupervisorSocket`](super::SupervisorSocket): a
//! 4-byte big-endian length followed by a JSON payload. Decision messages are
//! capped at [`MAX_DECISION_MESSAGE_SIZE`]; a policy response, which carries a
//! whole profile, at [`MAX_POLICY_MESSAGE_SIZE`]. No file descriptors are
//! passed.
//!
//! # Security
//!
//! Each side treats the other's messages as untrusted. A host must not take
//! anything in a message (path, PID, session) as proof of who sent it: it
//! derives the caller's identity from the transport, and treats the session as
//! a claim scoped to that identity. A guest accepts a response only for the
//! request in flight, and a profile only if it matches its digest.

use crate::capability::AccessMode;
use crate::error::{NonoError, Result};
use crate::supervisor::socket::{LENGTH_PREFIX_SIZE, MAX_MESSAGE_SIZE};
use crate::supervisor::types::{ApprovalDecision, ApprovalRequest};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::PathBuf;

/// Newest protocol version this build speaks.
pub const REMOTE_PROTOCOL_VERSION: u32 = 3;

/// Oldest protocol version a host still answers.
pub const REMOTE_PROTOCOL_MIN_VERSION: u32 = 1;

/// First version with tagged messages, policy fetch and outcomes.
pub const TAGGED_PROTOCOL_VERSION: u32 = 3;

/// Largest decision message (request, response, ack, outcome, policy request).
pub const MAX_DECISION_MESSAGE_SIZE: u32 = MAX_MESSAGE_SIZE;

/// Largest policy response.
pub const MAX_POLICY_MESSAGE_SIZE: u32 = 1024 * 1024;

/// Prefix of a [`RemotePolicyResponse::policy_version`].
const POLICY_VERSION_PREFIX: &str = "sha256:";

/// An approval request from the guest supervisor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteApprovalRequest {
    /// Protocol version the guest speaks.
    pub version: u32,
    /// Host-assigned session identifier (version 3 and later). Absent when the
    /// VM runs a single session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The `policy_version` the host served this session (version 3 and later).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
    /// The approval request, exactly as the guest supervisor built it.
    pub request: ApprovalRequest,
}

/// The host's answer to a [`RemoteApprovalRequest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteApprovalResponse {
    /// The `request_id` of the request this answers.
    pub request_id: String,
    /// The decision.
    pub decision: ApprovalDecision,
}

/// Sent by the guest after it accepts a [`RemoteApprovalResponse`]
/// (version 2 and later).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteApprovalAck {
    /// The `request_id` of the response being acknowledged.
    pub request_id: String,
}

/// What became of a decision once the guest supervisor acted on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    /// The grant was applied (for example the fd was injected), or the
    /// denial was delivered to the sandboxed process.
    Applied,
    /// The trapped operation was no longer pending, so nothing was applied.
    Expired,
}

/// Sent by the guest after its acknowledgement, once it has acted on a
/// decision (version 3 and later). Best effort: a missing outcome means the
/// host does not know, not that nothing happened.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteApprovalOutcome {
    /// The `request_id` of the decision.
    pub request_id: String,
    /// What happened.
    pub outcome: DecisionOutcome,
}

/// A grant the launcher added on the guest's command line, reported to the
/// host with the policy fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LaunchGrant {
    /// Filesystem access to a path.
    Path {
        /// The path, as given to the guest supervisor.
        path: PathBuf,
        /// The access granted.
        access: AccessMode,
        /// Whether the grant covers a single file rather than a directory.
        is_file: bool,
    },
}

/// The guest's request for the profile it must enforce (version 3 and later).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePolicyRequest {
    /// Protocol version the guest speaks.
    pub version: u32,
    /// Host-assigned session identifier. Absent when the VM runs a single
    /// session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Grants the launcher added on the command line.
    #[serde(default)]
    pub launch_grants: Vec<LaunchGrant>,
}

/// The profile the host serves to a session (version 3 and later).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePolicyResponse {
    /// `sha256:` followed by the lowercase hex SHA-256 of `profile`.
    pub policy_version: String,
    /// The profile, as JSON text.
    pub profile: String,
}

impl RemotePolicyResponse {
    /// Build a response for `profile`, computing its `policy_version`.
    #[must_use]
    pub fn new(profile: String) -> Self {
        Self {
            policy_version: policy_version_of(&profile),
            profile,
        }
    }

    /// Check that `policy_version` is the digest of `profile`.
    ///
    /// # Errors
    ///
    /// Returns an error if the digest does not match.
    pub fn verify(&self) -> Result<()> {
        if self.policy_version == policy_version_of(&self.profile) {
            Ok(())
        } else {
            Err(NonoError::SandboxInit(
                "Served profile does not match its policy version".to_string(),
            ))
        }
    }
}

/// The `policy_version` of a profile: `sha256:` and its lowercase hex digest.
#[must_use]
pub fn policy_version_of(profile: &str) -> String {
    let digest = Sha256::digest(profile.as_bytes());
    let mut version = String::with_capacity(POLICY_VERSION_PREFIX.len() + digest.len() * 2);
    version.push_str(POLICY_VERSION_PREFIX);
    for byte in digest {
        // Writing to a String cannot fail.
        let _ = write!(version, "{byte:02x}");
    }
    version
}

/// A message from the guest (version 3 and later).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestMessage {
    /// Fetch the profile to enforce.
    PolicyRequest(RemotePolicyRequest),
    /// Ask for a decision.
    ApprovalRequest(Box<RemoteApprovalRequest>),
    /// Acknowledge a decision.
    Ack(RemoteApprovalAck),
    /// Report what became of a decision.
    Outcome(RemoteApprovalOutcome),
}

/// A message from the host (version 3 and later).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostMessage {
    /// The profile to enforce.
    PolicyResponse(RemotePolicyResponse),
    /// A decision.
    ApprovalResponse(RemoteApprovalResponse),
}

/// The first message of an exchange, as a host receives it.
#[derive(Debug, Clone)]
pub enum IncomingGuestMessage {
    /// An untagged request from a version 1 or 2 guest. Answer with an
    /// untagged [`RemoteApprovalResponse`], then read an untagged
    /// [`RemoteApprovalAck`] if the version is 2.
    Legacy(Box<RemoteApprovalRequest>),
    /// A tagged message from a version 3 guest. Answer with a [`HostMessage`].
    Tagged(GuestMessage),
}

/// Decode the first message of an exchange and check its version.
///
/// # Errors
///
/// Returns an error if the payload is not a valid message, or its version is
/// outside the range this build supports or does not match its encoding. The
/// host should then close the connection.
pub fn decode_guest_message(payload: &[u8]) -> Result<IncomingGuestMessage> {
    let tagged = serde_json::from_slice::<serde_json::Value>(payload)
        .map_err(|e| protocol_error(format!("invalid JSON: {e}")))?
        .get("type")
        .is_some();
    if tagged {
        let message: GuestMessage = serde_json::from_slice(payload)
            .map_err(|e| protocol_error(format!("invalid message: {e}")))?;
        match &message {
            GuestMessage::PolicyRequest(request) => check_tagged_version(request.version)?,
            GuestMessage::ApprovalRequest(request) => check_tagged_version(request.version)?,
            GuestMessage::Ack(_) | GuestMessage::Outcome(_) => {}
        }
        return Ok(IncomingGuestMessage::Tagged(message));
    }
    let request: RemoteApprovalRequest = serde_json::from_slice(payload)
        .map_err(|e| protocol_error(format!("invalid request: {e}")))?;
    if !(REMOTE_PROTOCOL_MIN_VERSION..TAGGED_PROTOCOL_VERSION).contains(&request.version) {
        return Err(protocol_error(format!(
            "untagged request with protocol version {}",
            request.version
        )));
    }
    if request.session.is_some() || request.policy_version.is_some() {
        return Err(protocol_error(
            "version 1 and 2 requests carry no session or policy version".to_string(),
        ));
    }
    Ok(IncomingGuestMessage::Legacy(Box::new(request)))
}

fn check_tagged_version(version: u32) -> Result<()> {
    if (TAGGED_PROTOCOL_VERSION..=REMOTE_PROTOCOL_VERSION).contains(&version) {
        Ok(())
    } else {
        Err(protocol_error(format!(
            "unsupported protocol version {version} (supported: {TAGGED_PROTOCOL_VERSION} to {REMOTE_PROTOCOL_VERSION} for tagged messages)"
        )))
    }
}

fn protocol_error(reason: String) -> NonoError {
    NonoError::SandboxInit(format!("Remote supervisor protocol error: {reason}"))
}

/// Write one length-prefixed frame of at most `max_len` bytes.
///
/// # Errors
///
/// Returns an error if the payload is too large or the write fails.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8], max_len: u32) -> Result<()> {
    let len = u32::try_from(payload.len())
        .ok()
        .filter(|len| *len <= max_len)
        .ok_or_else(|| {
            protocol_error(format!(
                "message too large: {} bytes (max: {max_len})",
                payload.len()
            ))
        })?;
    writer
        .write_all(&len.to_be_bytes())
        .and_then(|()| writer.write_all(payload))
        .and_then(|()| writer.flush())
        .map_err(|e| {
            NonoError::SandboxInit(format!("Failed to write remote supervisor frame: {e}"))
        })
}

/// Read one length-prefixed frame of at most `max_len` bytes.
///
/// # Errors
///
/// Returns an error if the stream fails or ends, or the announced length
/// exceeds `max_len`. Nothing is allocated for an oversized frame.
pub fn read_frame<R: Read>(reader: &mut R, max_len: u32) -> Result<Vec<u8>> {
    let mut len_bytes = [0u8; LENGTH_PREFIX_SIZE];
    reader.read_exact(&mut len_bytes).map_err(|e| {
        NonoError::SandboxInit(format!(
            "Failed to read remote supervisor frame length: {e}"
        ))
    })?;
    let len = u32::from_be_bytes(len_bytes);
    if len > max_len {
        return Err(protocol_error(format!(
            "message too large: {len} bytes (max: {max_len})"
        )));
    }
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload).map_err(|e| {
        NonoError::SandboxInit(format!("Failed to read remote supervisor frame: {e}"))
    })?;
    Ok(payload)
}

/// Serialize `message` as JSON and write it as one frame of at most `max_len`
/// bytes.
///
/// # Errors
///
/// Returns an error if serialization or the write fails.
pub fn write_message<W: Write, T: Serialize>(
    writer: &mut W,
    message: &T,
    max_len: u32,
) -> Result<()> {
    let payload = serde_json::to_vec(message)
        .map_err(|e| protocol_error(format!("failed to encode message: {e}")))?;
    write_frame(writer, &payload, max_len)
}

/// Read one frame of at most `max_len` bytes and decode it as JSON.
///
/// # Errors
///
/// Returns an error if the read fails or the payload is not a valid `T`.
pub fn read_message<R: Read, T: DeserializeOwned>(reader: &mut R, max_len: u32) -> Result<T> {
    let payload = read_frame(reader, max_len)?;
    serde_json::from_slice(&payload)
        .map_err(|e| protocol_error(format!("failed to decode message: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn capability_request(id: &str) -> ApprovalRequest {
        ApprovalRequest::Capability {
            request_id: id.to_string(),
            path: PathBuf::from("/srv/extra/allowed.txt"),
            access: AccessMode::Read,
            reason: None,
            child_pid: 42,
            session_id: "s".to_string(),
        }
    }

    fn legacy_request(version: u32) -> RemoteApprovalRequest {
        RemoteApprovalRequest {
            version,
            session: None,
            policy_version: None,
            request: capability_request("seccomp-1"),
        }
    }

    fn encode<T: Serialize>(message: &T) -> Vec<u8> {
        let mut buf = Vec::new();
        write_message(&mut buf, message, MAX_DECISION_MESSAGE_SIZE).expect("encode");
        buf
    }

    fn decode_first(buf: Vec<u8>) -> Result<IncomingGuestMessage> {
        let payload = read_frame(&mut Cursor::new(buf), MAX_DECISION_MESSAGE_SIZE)?;
        decode_guest_message(&payload)
    }

    #[test]
    fn legacy_requests_decode_for_versions_one_and_two() {
        for version in [1, 2] {
            let decoded = decode_first(encode(&legacy_request(version))).expect("decode");
            let IncomingGuestMessage::Legacy(request) = decoded else {
                panic!("expected a legacy request");
            };
            assert_eq!(request.version, version);
            assert_eq!(request.request.request_id(), "seccomp-1");
        }
    }

    #[test]
    fn legacy_encoding_is_unchanged() {
        // A version 2 host must still read what a version 3 host sends to a
        // legacy guest, and vice versa: no new keys in untagged messages.
        let json = serde_json::to_value(legacy_request(2)).expect("json");
        let mut keys: Vec<_> = json.as_object().expect("object").keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["request", "version"]);
    }

    #[test]
    fn untagged_request_must_be_version_one_or_two() {
        for version in [0, 3, 4] {
            assert!(decode_first(encode(&legacy_request(version))).is_err());
        }
    }

    #[test]
    fn untagged_request_cannot_carry_session_or_policy_version() {
        let mut request = legacy_request(2);
        request.session = Some("s1".to_string());
        assert!(decode_first(encode(&request)).is_err());
        let mut request = legacy_request(2);
        request.policy_version = Some(policy_version_of("{}"));
        assert!(decode_first(encode(&request)).is_err());
    }

    #[test]
    fn tagged_messages_round_trip() {
        let messages = [
            GuestMessage::PolicyRequest(RemotePolicyRequest {
                version: 3,
                session: Some("s1".to_string()),
                launch_grants: vec![LaunchGrant::Path {
                    path: PathBuf::from("/workspace"),
                    access: AccessMode::ReadWrite,
                    is_file: false,
                }],
            }),
            GuestMessage::ApprovalRequest(Box::new(RemoteApprovalRequest {
                version: 3,
                session: Some("s1".to_string()),
                policy_version: Some(policy_version_of("{}")),
                request: capability_request("seccomp-2"),
            })),
            GuestMessage::Ack(RemoteApprovalAck {
                request_id: "seccomp-2".to_string(),
            }),
            GuestMessage::Outcome(RemoteApprovalOutcome {
                request_id: "seccomp-2".to_string(),
                outcome: DecisionOutcome::Expired,
            }),
        ];
        for message in messages {
            let decoded = decode_first(encode(&message)).expect("decode");
            let IncomingGuestMessage::Tagged(decoded) = decoded else {
                panic!("expected a tagged message");
            };
            assert_eq!(
                serde_json::to_value(&decoded).expect("json"),
                serde_json::to_value(&message).expect("json")
            );
        }
    }

    #[test]
    fn tagged_request_must_be_version_three_or_later() {
        for version in [1, 2, REMOTE_PROTOCOL_VERSION + 1] {
            let request = GuestMessage::PolicyRequest(RemotePolicyRequest {
                version,
                session: None,
                launch_grants: Vec::new(),
            });
            assert!(decode_first(encode(&request)).is_err());
            let request = GuestMessage::ApprovalRequest(Box::new(RemoteApprovalRequest {
                version,
                ..legacy_request(1)
            }));
            assert!(decode_first(encode(&request)).is_err());
        }
    }

    #[test]
    fn unknown_fields_and_types_are_rejected() {
        let payloads: [&[u8]; 4] = [
            br#"{"type":"ack","request_id":"x","extra":1}"#,
            br#"{"type":"policy_request","version":3,"launch_grants":[],"extra":1}"#,
            br#"{"type":"relay","version":3}"#,
            br#"{"version":2,"request_id":"x","request":{}}"#,
        ];
        for payload in payloads {
            assert!(decode_guest_message(payload).is_err(), "{payload:?}");
        }
    }

    #[test]
    fn host_messages_round_trip() {
        let response = HostMessage::PolicyResponse(RemotePolicyResponse::new(
            r#"{"extends":"default"}"#.to_string(),
        ));
        let mut buf = Vec::new();
        write_message(&mut buf, &response, MAX_POLICY_MESSAGE_SIZE).expect("encode");
        let decoded: HostMessage =
            read_message(&mut Cursor::new(buf), MAX_POLICY_MESSAGE_SIZE).expect("decode");
        let HostMessage::PolicyResponse(decoded) = decoded else {
            panic!("expected a policy response");
        };
        decoded.verify().expect("digest matches");
    }

    #[test]
    fn policy_response_with_wrong_digest_fails_verification() {
        let mut response = RemotePolicyResponse::new("{}".to_string());
        response.profile = r#"{"extends":"default"}"#.to_string();
        assert!(response.verify().is_err());
    }

    #[test]
    fn policy_version_is_a_sha256_digest() {
        // SHA-256 of the empty string.
        assert_eq!(
            policy_version_of(""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn policy_response_may_exceed_the_decision_cap() {
        let profile = "x".repeat(MAX_DECISION_MESSAGE_SIZE as usize);
        let response = HostMessage::PolicyResponse(RemotePolicyResponse::new(profile));
        let mut buf = Vec::new();
        assert!(write_message(&mut buf, &response, MAX_DECISION_MESSAGE_SIZE).is_err());
        assert!(buf.is_empty());
        write_message(&mut buf, &response, MAX_POLICY_MESSAGE_SIZE).expect("encode");
        assert!(
            read_message::<_, HostMessage>(
                &mut Cursor::new(buf.clone()),
                MAX_DECISION_MESSAGE_SIZE
            )
            .is_err()
        );
        assert!(
            read_message::<_, HostMessage>(&mut Cursor::new(buf), MAX_POLICY_MESSAGE_SIZE).is_ok()
        );
    }

    #[test]
    fn oversized_announced_length_is_rejected() {
        let mut buf = (MAX_DECISION_MESSAGE_SIZE + 1).to_be_bytes().to_vec();
        buf.extend_from_slice(&[0u8; 8]);
        assert!(read_frame(&mut Cursor::new(buf), MAX_DECISION_MESSAGE_SIZE).is_err());
    }

    #[test]
    fn truncated_frame_is_an_error() {
        let mut buf = 10u32.to_be_bytes().to_vec();
        buf.extend_from_slice(b"abc");
        assert!(read_frame(&mut Cursor::new(buf), MAX_DECISION_MESSAGE_SIZE).is_err());
    }
}
