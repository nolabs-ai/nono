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
//!   fetch and decisions share one connection. The guest fetches its policy
//!   ([`RemotePolicyRequest`]) before starting the sandbox, states its session
//!   and policy version in each request, and reports the outcome of each
//!   decision ([`RemoteApprovalOutcome`]) after acknowledging it.
//!
//! # Policy
//!
//! The host serves a nono bundle (`nono-bundle-v1`): an inventory of files,
//! the policy and everything it depends on, so nothing is resolved from the
//! guest's own image. The [`RemotePolicyResponse`] carries the assignment and
//! the inventory; the files follow as [`RemoteBundleChunk`]s, each small
//! enough for a decision-sized frame. [`BundleReceiver`] checks the transfer
//! against the inventory. The bundle may be signed, for example when a host
//! relays one a platform published; verifying that signature, and loading the
//! policy, is left to the caller. The connection, not the signature, is what
//! makes a served bundle authoritative for the guest.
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
//! bundle's inventory and signature, at [`MAX_POLICY_MESSAGE_SIZE`]. No file descriptors are
//! passed.
//!
//! # Security
//!
//! Each side treats the other's messages as untrusted. A host must not take
//! anything in a message (path, PID, session) as proof of who sent it: it
//! derives the caller's identity from the transport, and treats the session as
//! a claim scoped to that identity. A guest accepts a response only for the
//! request in flight, and a bundle only if its inventory matches the
//! assignment's content digest and every file matches the inventory.

use crate::error::{NonoError, Result};
use crate::supervisor::socket::{LENGTH_PREFIX_SIZE, MAX_MESSAGE_SIZE};
use crate::supervisor::types::{ApprovalDecision, ApprovalRequest};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read, Write};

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

/// Largest file chunk of a bundle transfer, before base64 encoding.
pub const MAX_BUNDLE_CHUNK_BYTES: usize = 32 * 1024;

/// Most files a served bundle may list, as in `nono-bundle-v1`.
pub const MAX_BUNDLE_FILES: usize = 1_000;

/// Largest total size of a served bundle's files, as in `nono-bundle-v1`.
pub const MAX_BUNDLE_BYTES: u64 = 32 * 1024 * 1024;

/// Largest bundle inventory, as in `nono-bundle-v1`.
pub const MAX_BUNDLE_MANIFEST_BYTES: usize = 256 * 1024;

/// Prefix of a bundle content digest.
const DIGEST_PREFIX: &str = "sha256:";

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
    /// The `content_digest` of the bundle the host served this session
    /// (version 3 and later).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
    /// The approval backend the session's policy names for this request, if
    /// it names one. The host runs that backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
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

/// Where a launch option the guest was started with came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchInputSource {
    /// The command line.
    CommandLine,
    /// An environment variable.
    Environment,
}

/// The guest's request for the policy it must enforce (version 3 and later).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePolicyRequest {
    /// Protocol version the guest speaks.
    pub version: u32,
    /// Host-assigned session identifier. Absent when the VM runs a single
    /// session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The launch options the guest was started with that affect policy, by
    /// long name, and where each came from. Values are not sent. The host
    /// accepts or refuses them, as managed policy does for overrides.
    #[serde(default)]
    pub policy_inputs: BTreeMap<String, LaunchInputSource>,
    /// The content digest of a bundle the guest already holds. The host may
    /// then answer without the bundle if it is still current.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_digest: Option<String>,
}

/// What the host assigned to a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteAssignment {
    /// Identifier of the assigned profile, chosen by whoever publishes it.
    pub profile_id: String,
    /// Display name, if the publisher gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Revision of the assigned profile.
    pub revision: i64,
    /// `sha256:` and the lowercase hex SHA-256 of the bundle inventory: the
    /// policy version of every decision in the session.
    pub content_digest: String,
}

/// A policy signing key, as managed policy pins it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteTrustRoot {
    /// Signature algorithm.
    pub algorithm: String,
    /// Key identifier, matched against the signature's key hint.
    pub key_id: String,
    /// Encoded public key.
    pub public_key: String,
}

/// A publisher's signature over a served bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteBundleSignature {
    /// The bundle's `bundle.sig`, unchanged.
    pub bundle_sig: serde_json::Value,
    /// The key it was signed with. A signature verified against it shows who
    /// published the bundle; it does not make the host more or less trusted.
    pub trust_root: RemoteTrustRoot,
}

/// The inventory of a served bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteBundleHeader {
    /// Standard base64 of the exact inventory bytes: an in-toto statement
    /// whose subjects are the bundle's files.
    pub manifest: String,
    /// Present when the bundle is signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<RemoteBundleSignature>,
}

/// The host's answer to a [`RemotePolicyRequest`] (version 3 and later).
///
/// When `bundle` is present, its files follow as [`RemoteBundleChunk`]s.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePolicyResponse {
    /// What the session is assigned.
    pub assignment: RemoteAssignment,
    /// The bundle, or absent when the guest already holds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<RemoteBundleHeader>,
    /// A credential proxy the host runs for this session. When present the
    /// guest starts no proxy of its own: it bridges the sandboxed process's
    /// proxy traffic to the host, which holds the credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<RemoteEgress>,
}

/// A credential proxy the host runs for one session.
///
/// The host's proxy listens on its own loopback. The guest listens on a local
/// port of its own and forwards each connection to the host's vsock `port`,
/// opening it with a [`RemoteEgressHello`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteEgress {
    /// The host vsock port that accepts bridged connections.
    pub port: u32,
    /// The loopback port the host's proxy listens on. Every
    /// `127.0.0.1:<proxy_port>` in `env` names the proxy; the guest replaces
    /// it with its own bridge address.
    pub proxy_port: u16,
    /// Environment for the sandboxed process: proxy URLs, base URLs and
    /// placeholder credentials. Never a real credential.
    pub env: BTreeMap<String, String>,
    /// The CA certificate, as PEM, the host's proxy signs intercepted TLS
    /// with. The guest gives it to the sandboxed process as its trust bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    /// Variables the proxy points at its CA file, beyond the common trust
    /// variables, such as a client's own CA setting. Their values would be
    /// host paths, so `env` leaves them out and the guest points them at its
    /// copy of `ca_pem`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca_env: Vec<String>,
}

/// The first frame on a bridged egress connection, before the proxied bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteEgressHello {
    /// Protocol version the guest speaks.
    pub version: u32,
    /// The session the connection belongs to, as in [`RemotePolicyRequest`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

impl RemotePolicyResponse {
    /// Whether the guest should keep the bundle it holds.
    ///
    /// # Errors
    ///
    /// Returns an error if the host sent no bundle and the guest does not hold
    /// the assigned one.
    pub fn is_unchanged(&self, held_digest: Option<&str>) -> Result<bool> {
        if self.bundle.is_some() {
            return Ok(false);
        }
        if held_digest == Some(self.assignment.content_digest.as_str()) {
            Ok(true)
        } else {
            Err(protocol_error(
                "host sent no bundle, and the assigned one is not held".to_string(),
            ))
        }
    }
}

/// Part of one file of a served bundle. A file's chunks arrive together and
/// in order; a file of zero bytes is sent as one empty chunk.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteBundleChunk {
    /// The file's path in the inventory.
    pub path: String,
    /// Standard base64 of at most [`MAX_BUNDLE_CHUNK_BYTES`] bytes.
    pub data: String,
}

/// The content digest of a bundle inventory: `sha256:` and its lowercase hex
/// SHA-256.
#[must_use]
pub fn content_digest_of(manifest: &[u8]) -> String {
    let digest = Sha256::digest(manifest);
    let mut version = String::with_capacity(DIGEST_PREFIX.len() + digest.len() * 2);
    version.push_str(DIGEST_PREFIX);
    for byte in digest {
        // Writing to a String cannot fail.
        let _ = write!(version, "{byte:02x}");
    }
    version
}

/// Split a bundle's files into the chunks a host sends, in path order.
#[must_use]
pub fn bundle_chunks(files: &BTreeMap<String, Vec<u8>>) -> Vec<RemoteBundleChunk> {
    let mut chunks = Vec::new();
    for (path, bytes) in files {
        if bytes.is_empty() {
            chunks.push(RemoteBundleChunk {
                path: path.clone(),
                data: String::new(),
            });
        }
        for part in bytes.chunks(MAX_BUNDLE_CHUNK_BYTES) {
            chunks.push(RemoteBundleChunk {
                path: path.clone(),
                data: crate::trust::base64::base64_encode(part),
            });
        }
    }
    chunks
}

/// A served bundle, received in full.
#[derive(Debug, Clone)]
pub struct ReceivedBundle {
    /// The exact inventory bytes.
    pub manifest: Vec<u8>,
    /// The publisher's signature, if any.
    pub signature: Option<RemoteBundleSignature>,
    /// Each file in the inventory, by path.
    pub files: BTreeMap<String, Vec<u8>>,
}

/// Receives a served bundle on the guest.
///
/// It checks the transfer: the inventory matches the assignment's content
/// digest and the bundle limits, every chunk belongs to a listed file, and
/// every file arrives whole and at its listed size. It does not check file
/// digests, the signature or the policy itself: the caller verifies the
/// complete bundle as it verifies any other.
#[derive(Debug)]
pub struct BundleReceiver {
    manifest: Vec<u8>,
    signature: Option<RemoteBundleSignature>,
    sizes: BTreeMap<String, u64>,
    files: BTreeMap<String, Vec<u8>>,
    current: Option<String>,
}

impl BundleReceiver {
    /// Start receiving the bundle a [`RemotePolicyResponse`] announced.
    ///
    /// # Errors
    ///
    /// Returns an error if the inventory does not match the content digest,
    /// cannot be read, or exceeds the bundle limits.
    pub fn new(assignment: &RemoteAssignment, bundle: &RemoteBundleHeader) -> Result<Self> {
        let manifest = crate::trust::base64::base64_decode(&bundle.manifest)
            .map_err(|e| bundle_error(format!("inventory is not base64: {e}")))?;
        if manifest.len() > MAX_BUNDLE_MANIFEST_BYTES {
            return Err(bundle_error("inventory is too large".to_string()));
        }
        if content_digest_of(&manifest) != assignment.content_digest {
            return Err(bundle_error(
                "inventory does not match the assigned content digest".to_string(),
            ));
        }
        let sizes = inventory_sizes(&manifest)?;
        Ok(Self {
            manifest,
            signature: bundle.signature.clone(),
            sizes,
            files: BTreeMap::new(),
            current: None,
        })
    }

    /// Accept the next chunk.
    ///
    /// # Errors
    ///
    /// Returns an error if the chunk is for a file that is not listed, already
    /// received, or not the one in progress, or would make it larger than
    /// listed. The guest should then abandon the transfer.
    pub fn accept(&mut self, chunk: &RemoteBundleChunk) -> Result<()> {
        let bytes = crate::trust::base64::base64_decode(&chunk.data)
            .map_err(|e| bundle_error(format!("chunk for {:?} is not base64: {e}", chunk.path)))?;
        if bytes.len() > MAX_BUNDLE_CHUNK_BYTES {
            return Err(bundle_error(format!(
                "chunk for {:?} is too large",
                chunk.path
            )));
        }
        let size = *self
            .sizes
            .get(&chunk.path)
            .ok_or_else(|| bundle_error(format!("{:?} is not in the inventory", chunk.path)))?;
        if self.current.as_deref() != Some(chunk.path.as_str()) {
            if let Some(current) = &self.current {
                return Err(bundle_error(format!(
                    "{:?} started before {current:?} was complete",
                    chunk.path
                )));
            }
            if self.files.contains_key(&chunk.path) {
                return Err(bundle_error(format!("{:?} was sent twice", chunk.path)));
            }
            self.files.insert(chunk.path.clone(), Vec::new());
            self.current = Some(chunk.path.clone());
        } else if bytes.is_empty() {
            return Err(bundle_error(format!("empty chunk for {:?}", chunk.path)));
        }
        let file = self
            .files
            .get_mut(&chunk.path)
            .ok_or_else(|| bundle_error(format!("{:?} is not in progress", chunk.path)))?;
        if (file.len() + bytes.len()) as u64 > size {
            return Err(bundle_error(format!(
                "{:?} is larger than the inventory lists",
                chunk.path
            )));
        }
        file.extend_from_slice(&bytes);
        if file.len() as u64 == size {
            self.current = None;
        }
        Ok(())
    }

    /// Whether every listed file has arrived.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.current.is_none() && self.files.len() == self.sizes.len()
    }

    /// The received bundle.
    ///
    /// # Errors
    ///
    /// Returns an error if a listed file has not arrived in full.
    pub fn finish(self) -> Result<ReceivedBundle> {
        if !self.is_complete() {
            return Err(bundle_error(
                "transfer ended before every file arrived".to_string(),
            ));
        }
        Ok(ReceivedBundle {
            manifest: self.manifest,
            signature: self.signature,
            files: self.files,
        })
    }
}

/// Each file's listed size, from a `nono-bundle-v1` inventory.
fn inventory_sizes(manifest: &[u8]) -> Result<BTreeMap<String, u64>> {
    let statement: serde_json::Value = serde_json::from_slice(manifest)
        .map_err(|e| bundle_error(format!("inventory is not JSON: {e}")))?;
    let subjects = statement["subject"]
        .as_array()
        .filter(|subjects| !subjects.is_empty())
        .ok_or_else(|| bundle_error("inventory lists no files".to_string()))?;
    if subjects.len() > MAX_BUNDLE_FILES {
        return Err(bundle_error(format!(
            "inventory lists more than {MAX_BUNDLE_FILES} files"
        )));
    }
    let mut sizes = BTreeMap::new();
    let mut total = 0u64;
    for subject in subjects {
        let name = subject["name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| bundle_error("inventory entry has no path".to_string()))?;
        let size = subject["annotations"]["size"]
            .as_str()
            .and_then(|size| size.parse::<u64>().ok())
            .ok_or_else(|| bundle_error(format!("{name:?} has no listed size")))?;
        total = total
            .checked_add(size)
            .filter(|total| *total <= MAX_BUNDLE_BYTES)
            .ok_or_else(|| bundle_error("bundle is too large".to_string()))?;
        if sizes.insert(name.to_string(), size).is_some() {
            return Err(bundle_error(format!("{name:?} is listed twice")));
        }
    }
    Ok(sizes)
}

fn bundle_error(reason: String) -> NonoError {
    protocol_error(format!("served bundle: {reason}"))
}

/// A message from the guest (version 3 and later).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestMessage {
    /// Fetch the policy to enforce.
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
    /// The policy to enforce.
    PolicyResponse(Box<RemotePolicyResponse>),
    /// Part of a bundle file, after a [`RemotePolicyResponse`] with a bundle.
    BundleChunk(RemoteBundleChunk),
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

/// Check that a tagged message's `version` is one this build speaks.
///
/// # Errors
///
/// Returns an error if the version is outside the supported range.
pub fn check_tagged_version(version: u32) -> Result<()> {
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
    use crate::capability::AccessMode;
    use crate::trust::base64::base64_encode;
    use std::io::Cursor;
    use std::path::PathBuf;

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
            backend: None,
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
        request.policy_version = Some(content_digest_of(b"{}"));
        assert!(decode_first(encode(&request)).is_err());
    }

    #[test]
    fn tagged_messages_round_trip() {
        let messages = [
            GuestMessage::PolicyRequest(RemotePolicyRequest {
                version: 3,
                session: Some("s1".to_string()),
                policy_inputs: BTreeMap::from([(
                    "allow".to_string(),
                    LaunchInputSource::CommandLine,
                )]),
                held_digest: Some(content_digest_of(b"{}")),
            }),
            GuestMessage::ApprovalRequest(Box::new(RemoteApprovalRequest {
                version: 3,
                session: Some("s1".to_string()),
                policy_version: Some(content_digest_of(b"{}")),
                backend: None,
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
                policy_inputs: BTreeMap::new(),
                held_digest: None,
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
            br#"{"type":"policy_request","version":3,"policy_inputs":{},"extra":1}"#,
            br#"{"type":"relay","version":3}"#,
            br#"{"version":2,"request_id":"x","request":{}}"#,
        ];
        for payload in payloads {
            assert!(decode_guest_message(payload).is_err(), "{payload:?}");
        }
    }

    /// A `nono-bundle-v1`-shaped inventory for `files`, and its assignment.
    fn bundle(files: &BTreeMap<String, Vec<u8>>) -> (RemoteAssignment, RemoteBundleHeader) {
        let subjects: Vec<_> = files
            .iter()
            .map(|(name, bytes)| {
                serde_json::json!({
                    "name": name,
                    "digest": {"sha256": "00"},
                    "annotations": {"size": bytes.len().to_string()},
                })
            })
            .collect();
        let manifest = serde_json::to_vec(&serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": subjects,
            "predicateType": "https://nono.sh/attestation/bundle/v1",
            "predicate": {},
        }))
        .expect("manifest");
        let assignment = RemoteAssignment {
            profile_id: "agent".to_string(),
            name: None,
            revision: 1,
            content_digest: content_digest_of(&manifest),
        };
        let header = RemoteBundleHeader {
            manifest: base64_encode(&manifest),
            signature: None,
        };
        (assignment, header)
    }

    fn sample_files() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([
            ("empty.json".to_string(), Vec::new()),
            ("groups.json".to_string(), b"{}".to_vec()),
            (
                "packs/big/data".to_string(),
                vec![7u8; MAX_BUNDLE_CHUNK_BYTES * 2 + 5],
            ),
            (
                "policy.json".to_string(),
                br#"{"extends":"default"}"#.to_vec(),
            ),
        ])
    }

    #[test]
    fn bundle_transfers_through_decision_sized_frames() {
        let files = sample_files();
        let (assignment, header) = bundle(&files);
        let mut buf = Vec::new();
        let response = HostMessage::PolicyResponse(Box::new(RemotePolicyResponse {
            assignment: assignment.clone(),
            bundle: Some(header),
            egress: None,
        }));
        write_message(&mut buf, &response, MAX_POLICY_MESSAGE_SIZE).expect("encode");
        for chunk in bundle_chunks(&files) {
            write_message(
                &mut buf,
                &HostMessage::BundleChunk(chunk),
                MAX_DECISION_MESSAGE_SIZE,
            )
            .expect("chunk fits a decision frame");
        }

        let mut reader = Cursor::new(buf);
        let HostMessage::PolicyResponse(response) =
            read_message(&mut reader, MAX_POLICY_MESSAGE_SIZE).expect("response")
        else {
            panic!("expected a policy response");
        };
        assert!(!response.is_unchanged(None).expect("bundle sent"));
        let header = response.bundle.as_ref().expect("bundle");
        let mut receiver = BundleReceiver::new(&response.assignment, header).expect("receiver");
        while !receiver.is_complete() {
            let HostMessage::BundleChunk(chunk) =
                read_message(&mut reader, MAX_DECISION_MESSAGE_SIZE).expect("chunk")
            else {
                panic!("expected a chunk");
            };
            receiver.accept(&chunk).expect("accept");
        }
        let received = receiver.finish().expect("complete");
        assert_eq!(received.files, files);
        assert_eq!(
            content_digest_of(&received.manifest),
            assignment.content_digest
        );
    }

    #[test]
    fn inventory_must_match_the_content_digest() {
        let (mut assignment, header) = bundle(&sample_files());
        assignment.content_digest = content_digest_of(b"other");
        assert!(BundleReceiver::new(&assignment, &header).is_err());
    }

    #[test]
    fn inventory_limits_are_enforced() {
        let many: BTreeMap<_, _> = (0..=MAX_BUNDLE_FILES)
            .map(|i| (format!("f{i}"), Vec::new()))
            .collect();
        let (assignment, header) = bundle(&many);
        assert!(BundleReceiver::new(&assignment, &header).is_err());

        let empty = BTreeMap::new();
        let (assignment, header) = bundle(&empty);
        assert!(BundleReceiver::new(&assignment, &header).is_err());
    }

    #[test]
    fn chunks_outside_the_inventory_or_out_of_order_are_rejected() {
        let files = sample_files();
        let (assignment, header) = bundle(&files);
        let chunk = |path: &str, data: &[u8]| RemoteBundleChunk {
            path: path.to_string(),
            data: base64_encode(data),
        };

        let mut receiver = BundleReceiver::new(&assignment, &header).expect("receiver");
        assert!(receiver.accept(&chunk("extra.json", b"{}")).is_err());

        let mut receiver = BundleReceiver::new(&assignment, &header).expect("receiver");
        assert!(receiver.accept(&chunk("groups.json", b"{}x")).is_err());

        let mut receiver = BundleReceiver::new(&assignment, &header).expect("receiver");
        receiver
            .accept(&chunk("packs/big/data", &[7u8; 10]))
            .expect("start");
        assert!(receiver.accept(&chunk("groups.json", b"{}")).is_err());

        let mut receiver = BundleReceiver::new(&assignment, &header).expect("receiver");
        receiver
            .accept(&chunk("groups.json", b"{}"))
            .expect("whole file");
        assert!(receiver.accept(&chunk("groups.json", b"{}")).is_err());

        let mut receiver = BundleReceiver::new(&assignment, &header).expect("receiver");
        receiver
            .accept(&chunk("packs/big/data", &[7u8; 10]))
            .expect("start");
        assert!(receiver.accept(&chunk("packs/big/data", b"")).is_err());

        let mut receiver = BundleReceiver::new(&assignment, &header).expect("receiver");
        let oversized = vec![7u8; MAX_BUNDLE_CHUNK_BYTES + 1];
        assert!(
            receiver
                .accept(&chunk("packs/big/data", &oversized))
                .is_err()
        );
    }

    #[test]
    fn incomplete_transfer_does_not_finish() {
        let files = sample_files();
        let (assignment, header) = bundle(&files);
        let mut receiver = BundleReceiver::new(&assignment, &header).expect("receiver");
        let chunks = bundle_chunks(&files);
        for chunk in &chunks[..chunks.len() - 1] {
            receiver.accept(chunk).expect("accept");
        }
        assert!(!receiver.is_complete());
        assert!(receiver.finish().is_err());
    }

    #[test]
    fn unchanged_answer_needs_the_assigned_bundle_held() {
        let (assignment, _) = bundle(&sample_files());
        let response = RemotePolicyResponse {
            assignment: assignment.clone(),
            bundle: None,
            egress: None,
        };
        assert!(
            response
                .is_unchanged(Some(&assignment.content_digest))
                .expect("held")
        );
        assert!(response.is_unchanged(None).is_err());
        assert!(response.is_unchanged(Some("sha256:00")).is_err());
    }

    #[test]
    fn content_digest_is_a_sha256_digest() {
        // SHA-256 of the empty string.
        assert_eq!(
            content_digest_of(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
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
