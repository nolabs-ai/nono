//! Append-only audit log primitives.
//!
//! The alpha scheme records each event as an NDJSON envelope containing a
//! monotonic sequence number, a rolling chain hash, and a Merkle leaf hash.
//! A final [`AuditIntegritySummary`] commits to the event count, chain head,
//! and Merkle root.

use crate::supervisor::{AuditEntry, UrlOpenRequest};
use crate::trust;
use crate::undo::{
    AuditAttestationSummary, AuditIntegritySummary, COMMAND_POLICY_SUMMARY_MAX_COMMANDS,
    CommandPolicyCommandSummary, CommandPolicyOutcome, CommandPolicySummary, ContentHash,
    NetworkAuditEvent, SessionMetadata,
};
use crate::{NonoError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sigstore_verify::types::bundle::SignatureContent;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Filename used for per-session audit event logs.
pub const AUDIT_EVENTS_FILENAME: &str = "audit-events.ndjson";

/// Domain separator for alpha event leaf hashes.
pub const EVENT_DOMAIN_ALPHA: &[u8] = b"nono.audit.event.alpha\n";
/// Domain separator for alpha rolling chain hashes.
pub const CHAIN_DOMAIN_ALPHA: &[u8] = b"nono.audit.chain.alpha\n";
/// Domain separator for alpha Merkle internal-node hashes.
pub const MERKLE_NODE_DOMAIN_ALPHA: &[u8] = b"nono.audit.merkle.alpha\n";
/// Merkle scheme label emitted by alpha verification.
pub const MERKLE_SCHEME_ALPHA: &str = "alpha";
/// Hash algorithm label emitted by alpha verification.
pub const AUDIT_HASH_ALGORITHM: &str = "sha256";
/// Domain separator for alpha session digests.
pub const SESSION_DIGEST_DOMAIN_ALPHA: &[u8] = b"nono.audit.session-digest.alpha\n";
/// Domain separator for alpha ledger chain links.
pub const LEDGER_CHAIN_DOMAIN_ALPHA: &[u8] = b"nono.audit.ledger.chain.alpha\n";
/// Default filename used for audit attestation bundles in session directories.
pub const AUDIT_ATTESTATION_BUNDLE_FILENAME: &str = "audit-attestation.bundle";
/// Predicate type for alpha audit session attestations.
pub const AUDIT_ATTESTATION_PREDICATE_TYPE_ALPHA: &str =
    "https://nono.sh/attestation/audit-session/alpha";

/// Domain separator for beta event leaf hashes.
///
/// Beta leaf hash: `SHA-256(EVENT_DOMAIN_BETA || nonce || event_bytes)`.
/// The 16-byte random nonce prevents inferring event content from the leaf
/// hash alone and enables selective disclosure: a prover reveals `leaf_nonce`
/// and `event_json` only for events they choose to disclose.
pub const EVENT_DOMAIN_BETA: &[u8] = b"nono.audit.event.beta\n";
/// Merkle scheme label emitted by beta verification.
pub const MERKLE_SCHEME_BETA: &str = "beta";
/// Filename used for per-session beta-scheme audit event logs.
pub const AUDIT_EVENTS_BETA_FILENAME: &str = "audit-events-beta.ndjson";

/// Event payloads written into the alpha audit log.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuditEventPayload {
    /// Session start event.
    SessionStarted {
        /// ISO-8601 start timestamp.
        started: String,
        /// Redacted command line.
        command: Vec<String>,
        /// Redaction policy delta from the secure default, when configured.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        redaction_policy: Option<crate::ScrubPolicyDiff>,
    },
    /// Session end event.
    SessionEnded {
        /// ISO-8601 end timestamp.
        ended: String,
        /// Child process exit code.
        exit_code: i32,
    },
    /// Capability approval decision.
    CapabilityDecision {
        /// Supervisor audit entry.
        entry: AuditEntry,
    },
    /// URL-open request result.
    UrlOpen {
        /// URL-open request.
        request: UrlOpenRequest,
        /// Whether the request succeeded.
        success: bool,
        /// Error message, when the request failed.
        error: Option<String>,
    },
    /// Network audit event.
    Network {
        /// Network audit event emitted by the proxy or sandbox supervisor.
        event: Box<NetworkAuditEvent>,
    },
    /// Sandbox runtime metadata.
    SandboxRuntime {
        /// Sandbox runtime event emitted when execution starts.
        event: SandboxRuntimeAuditEvent,
    },
    /// Command policy decision.
    CommandPolicy {
        /// Command policy decision event.
        event: Box<CommandPolicyAuditEvent>,
    },
    /// Whether the guest supervisor that asked a host for a decision
    /// acknowledged receiving it. A host writes this after the decision
    /// itself, which it audits before sending. `acknowledged: false` means
    /// delivery is unknown, not that the decision was not applied.
    DecisionAcknowledgement {
        /// The request the decision answered.
        request_id: String,
        /// Whether the requester confirmed receipt.
        acknowledged: bool,
        /// Who decided, for example the host and the identity it served.
        decider: String,
    },
    /// What the guest supervisor reported doing with a decision it
    /// acknowledged. A claim by the guest, recorded by the host.
    DecisionOutcome {
        /// The request the decision answered.
        request_id: String,
        /// What the guest reported.
        outcome: crate::supervisor::remote::DecisionOutcome,
    },
    /// A payload type this build does not know: written by a newer nono, or
    /// an extension event recorded with
    /// [`AuditRecorder::record_extension_event`].
    ///
    /// Readers keep these records so that such logs still verify: the record's leaf hash covers its stored `event_json` bytes, so
    /// its integrity is checked without understanding its content. Known types
    /// with malformed fields still fail to parse. This variant is never
    /// serialized, so the recorder cannot write one.
    #[serde(other, skip_serializing)]
    Unrecognized,
}

impl AuditEventPayload {
    /// Whether this payload is a type this build does not know.
    #[must_use]
    pub fn is_unrecognized(&self) -> bool {
        matches!(self, Self::Unrecognized)
    }
}

/// Sandbox runtime metadata captured in the audit log.
#[derive(Clone, Serialize, Deserialize)]
pub struct SandboxRuntimeAuditEvent {
    /// RFC3339 timestamp.
    pub timestamp: String,
    /// Runtime platform name.
    pub platform: String,
    /// Landlock ABI version when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock_abi: Option<String>,
    /// Whether Landlock execute restrictions were enforced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock_execute_enforced: Option<bool>,
    /// Whether command mediation was active.
    pub tool_sandbox_active: bool,
}

/// Command policy decision captured in the audit log.
#[derive(Clone, Serialize, Deserialize)]
pub struct CommandPolicyAuditEvent {
    /// RFC3339 timestamp.
    pub timestamp: String,
    /// Session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Command name being mediated.
    pub command: String,
    /// Caller label.
    pub caller: String,
    /// Caller kind, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_kind: Option<String>,
    /// Caller command, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_command: Option<String>,
    /// Caller process id, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_pid: Option<u32>,
    /// Shim process id, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shim_pid: Option<u32>,
    /// Session root process id, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_root_pid: Option<u32>,
    /// Policy decision.
    pub decision: String,
    /// Decision reason.
    pub reason: Option<String>,
    /// Stdio mode used for the launched command.
    pub stdio_mode: String,
    /// Hash of argv bytes.
    pub argv_hash: String,
    /// Hash of environment variable names.
    pub env_name_hash: String,
    /// Hash of current working directory bytes.
    pub cwd_hash: String,
    /// Redacted argv display.
    pub argv_display: Vec<String>,
    /// Redacted environment variable names.
    pub env_names_display: Vec<String>,
    /// Redacted environment entries selected for display.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_display: Vec<CommandPolicyEnvAuditEntry>,
    /// Redacted current working directory display.
    pub cwd_display: String,
    /// Command exit code, when a command was launched.
    pub exit_code: Option<i32>,
    /// Captured stdio accounting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdio: Option<CommandPolicyStdioAudit>,
}

/// Redacted command policy environment entry.
#[derive(Clone, Serialize, Deserialize)]
pub struct CommandPolicyEnvAuditEntry {
    /// Environment variable name.
    pub name: String,
    /// Redacted display value.
    pub value_display: String,
}

/// Command policy stdio audit metadata.
#[derive(Clone, Serialize, Deserialize)]
pub struct CommandPolicyStdioAudit {
    /// Stdout accounting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<CommandPolicyStdioStreamAudit>,
    /// Stderr accounting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<CommandPolicyStdioStreamAudit>,
}

/// Command policy stdio stream accounting.
#[derive(Clone, Serialize, Deserialize)]
pub struct CommandPolicyStdioStreamAudit {
    /// Total observed bytes.
    pub total_bytes: u64,
    /// Bytes forwarded to the caller.
    pub forwarded_bytes: u64,
    /// Configured byte limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Whether the configured limit was exceeded.
    pub limit_exceeded: bool,
    /// Action taken when the limit was exceeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_limit: Option<String>,
}

/// One line of `audit-events.ndjson`.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuditEventRecord {
    /// Monotonic sequence number, starting at 0.
    pub sequence: u64,
    /// Previous record's chain hash, or `None` for the first record.
    pub prev_chain: Option<ContentHash>,
    /// Hash of the canonical event JSON bytes.
    pub leaf_hash: ContentHash,
    /// Rolling chain hash over the previous chain hash and this leaf.
    pub chain_hash: ContentHash,
    /// Canonical event JSON bytes used to derive `leaf_hash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_json: Option<String>,
    /// Parsed event payload.
    pub event: AuditEventPayload,
}

/// One line of `audit-events-beta.ndjson`.
///
/// Beta records include a per-leaf random nonce so that event content cannot
/// be inferred from the leaf hash alone.  For selective disclosure, a prover
/// reveals `leaf_nonce` and `event_json` only for events they choose to share;
/// undisclosed records carry only `leaf_hash` and `chain_hash`, letting a
/// verifier check chain continuity without learning event content.
#[derive(Clone, Serialize, Deserialize)]
pub struct BetaAuditEventRecord {
    /// Monotonic sequence number, starting at 0.
    pub sequence: u64,
    /// Previous record's chain hash, or `None` for the first record.
    pub prev_chain: Option<ContentHash>,
    /// Hash of the beta leaf: `SHA-256(EVENT_DOMAIN_BETA || nonce || event_bytes)`.
    pub leaf_hash: ContentHash,
    /// Rolling chain hash over the previous chain hash and this leaf.
    pub chain_hash: ContentHash,
    /// Hex-encoded 16-byte random nonce used to derive `leaf_hash`.
    /// Absent for undisclosed leaves; must be present together with `event_json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_nonce: Option<String>,
    /// Canonical event JSON bytes used to derive `leaf_hash`.
    /// Absent for undisclosed leaves; must be present together with `leaf_nonce`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_json: Option<String>,
    /// Parsed event payload; absent for undisclosed leaves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<AuditEventPayload>,
}

/// Result of verifying an alpha audit log.
#[derive(Serialize)]
pub struct AuditVerificationResult {
    /// Hash algorithm used for event leaves and chain/root derivation.
    pub hash_algorithm: String,
    /// Merkle scheme label.
    pub merkle_scheme: String,
    /// Number of verified events.
    pub event_count: u64,
    /// Recomputed rolling chain head.
    pub computed_chain_head: Option<ContentHash>,
    /// Recomputed Merkle root over ordered event leaves.
    pub computed_merkle_root: Option<ContentHash>,
    /// Stored event count from session metadata, when supplied.
    pub stored_event_count: Option<u64>,
    /// Stored chain head from session metadata, when supplied.
    pub stored_chain_head: Option<ContentHash>,
    /// Stored Merkle root from session metadata, when supplied.
    pub stored_merkle_root: Option<ContentHash>,
    /// Whether the stored event count matches the recomputed count.
    pub event_count_matches: bool,
    /// True when all record-level checks passed.
    pub records_verified: bool,
}

#[derive(Serialize)]
struct SessionDigestPayload<'a> {
    session_id: &'a str,
    started: &'a str,
    ended: &'a Option<String>,
    command: &'a [String],
    executable_identity: Option<ExecutableIdentityDigestPayload>,
    tracked_paths: Vec<Vec<u8>>,
    snapshot_count: u32,
    exit_code: &'a Option<i32>,
    merkle_roots: &'a [ContentHash],
    network_events: &'a [NetworkAuditEvent],
    audit_event_count: u64,
    audit_integrity: &'a Option<AuditIntegritySummary>,
    audit_attestation: &'a Option<AuditAttestationSummary>,
    // Skipped when absent so that sessions written before the summary existed
    // still hash to the digest they were committed to the ledger under.
    #[serde(skip_serializing_if = "Option::is_none")]
    command_policy_summary: &'a Option<CommandPolicySummary>,
}

#[derive(Serialize)]
struct ExecutableIdentityDigestPayload {
    resolved_path: Vec<u8>,
    sha256: ContentHash,
}

/// One line of the append-only session ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerRecord {
    /// Monotonic ledger sequence number.
    pub sequence: u64,
    /// Previous ledger record's chain hash, or `None` for the first record.
    pub prev_chain: Option<ContentHash>,
    /// Session ID committed by this ledger entry.
    pub session_id: String,
    /// Digest over protected session metadata fields.
    pub session_digest: ContentHash,
    /// Session completion timestamp used in the ledger link payload.
    pub completed_at: String,
    /// Rolling ledger chain hash.
    pub chain_hash: ContentHash,
}

#[derive(Serialize)]
struct LedgerLinkPayload<'a> {
    sequence: u64,
    session_id: &'a str,
    session_digest: ContentHash,
    completed_at: &'a str,
}

/// Result of checking a session against an append-only ledger.
#[derive(Debug, Clone, Serialize)]
pub struct LedgerVerificationResult {
    /// Hash algorithm used by the ledger.
    pub hash_algorithm: String,
    /// Number of verified ledger entries.
    pub entry_count: u64,
    /// Expected digest for the provided session metadata.
    pub session_digest: ContentHash,
    /// Whether the session ID was present in the ledger.
    pub session_found: bool,
    /// Whether the ledger digest matched the current session metadata digest.
    pub session_digest_matches: bool,
    /// Whether every ledger chain link verified.
    pub ledger_chain_verified: bool,
    /// Final ledger chain head.
    pub ledger_head: Option<ContentHash>,
}

/// Result of checking a signed audit attestation bundle against session metadata.
#[derive(Debug, Clone, Serialize)]
pub struct AuditAttestationVerificationResult {
    /// Whether session metadata referenced an audit attestation.
    pub present: bool,
    /// Predicate type recorded in metadata or the verified bundle.
    pub predicate_type: Option<String>,
    /// Signer key identifier from the attestation metadata.
    pub key_id: Option<String>,
    /// Whether metadata, bundle signer identity, and public key digest agree.
    pub key_id_matches: bool,
    /// Whether the DSSE signature verified with the attested public key.
    pub signature_verified: bool,
    /// Whether the signed Merkle root matches the session integrity summary.
    pub merkle_root_matches: bool,
    /// Whether the signed predicate session ID matches the session metadata.
    pub session_id_matches: bool,
    /// Whether an externally provided public key matches the attested public key.
    pub expected_public_key_matches: Option<bool>,
    /// Human-readable verification failure, if verification did not succeed.
    pub verification_error: Option<String>,
}

#[derive(Serialize)]
struct AuditAttestationPredicate<'a> {
    version: u32,
    session_id: &'a str,
    started: &'a str,
    ended: &'a Option<String>,
    command: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    redaction_policy: Option<crate::ScrubPolicyDiff>,
    audit_log: AuditLogPredicate<'a>,
    signer: AuditSignerPredicate<'a>,
}

#[derive(Serialize)]
struct AuditLogPredicate<'a> {
    hash_algorithm: &'a str,
    event_count: u64,
    chain_head: &'a ContentHash,
    merkle_root: &'a ContentHash,
}

#[derive(Serialize)]
struct AuditSignerPredicate<'a> {
    kind: &'static str,
    key_id: &'a str,
}

/// Position of a sibling hash in an audit Merkle inclusion proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditProofDirection {
    /// The sibling hash is the left input to this Merkle node.
    Left,
    /// The sibling hash is the right input to this Merkle node.
    Right,
}

/// One sibling step in an audit Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditProofNode {
    /// Which side of the current hash this sibling occupies.
    pub direction: AuditProofDirection,
    /// Sibling hash.
    pub hash: ContentHash,
}

/// Compact proof that one audit leaf is included in an alpha Merkle root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditInclusionProof {
    /// Zero-based leaf index.
    pub leaf_index: u64,
    /// Total number of leaves in the tree.
    pub leaf_count: u64,
    /// Included audit leaf hash.
    pub leaf_hash: ContentHash,
    /// Claimed alpha Merkle root.
    pub merkle_root: ContentHash,
    /// Sibling path from leaf to root.
    pub siblings: Vec<AuditProofNode>,
}

/// Stateful writer for alpha-scheme audit records.
pub struct AuditRecorder {
    file: File,
    next_sequence: u64,
    previous_chain: Option<ContentHash>,
    leaf_hashes: Vec<ContentHash>,
    redaction_policy: crate::ScrubPolicy,
    command_policy_summary: CommandPolicySummaryBuilder,
    /// Set once `session_ended` is recorded; later appends are refused so the
    /// log cannot grow past the integrity summary computed at session end.
    ended: bool,
    /// Set when other processes may append to the same log.
    #[cfg(unix)]
    shared: Option<SharedLog>,
}

/// Read position in a log that other writers may also append to.
#[cfg(unix)]
struct SharedLog {
    path: PathBuf,
    /// Bytes of the log already verified and folded into the chain state.
    offset: u64,
}

fn open_log(path: &Path, read: bool) -> Result<File> {
    OpenOptions::new()
        .create(true)
        .read(read)
        .append(true)
        .open(path)
        .map_err(|e| {
            NonoError::Snapshot(format!(
                "Failed to open audit event log {}: {e}",
                path.display()
            ))
        })
}

impl AuditRecorder {
    /// Create a recorder with the secure default redaction policy.
    pub fn new(session_dir: PathBuf) -> Result<Self> {
        Self::new_with_policy(session_dir, crate::ScrubPolicy::secure_default())
    }

    /// Create a recorder using a caller-supplied redaction policy.
    pub fn new_with_policy(
        session_dir: PathBuf,
        redaction_policy: crate::ScrubPolicy,
    ) -> Result<Self> {
        let path = session_dir.join(AUDIT_EVENTS_FILENAME);
        let file = open_log(&path, false)?;
        Ok(Self::with_file(file, redaction_policy))
    }

    fn with_file(file: File, redaction_policy: crate::ScrubPolicy) -> Self {
        Self {
            file,
            next_sequence: 0,
            previous_chain: None,
            leaf_hashes: Vec::new(),
            redaction_policy,
            command_policy_summary: CommandPolicySummaryBuilder::new(),
            ended: false,
            #[cfg(unix)]
            shared: None,
        }
    }

    /// Open a log that several processes may append to, continuing its chain.
    ///
    /// Existing records are verified and become the chain head. Before every
    /// append the recorder takes an exclusive `flock` on the log and verifies
    /// and folds in any records other writers appended since its last append,
    /// so writers on one host extend a single linear chain. A record that does
    /// not continue the chain (sequence, previous chain hash, leaf hash or
    /// chain hash), or a truncated record, is an error, and nothing is
    /// appended after it.
    ///
    /// The integrity summary from [`finalize`](Self::finalize) covers the
    /// whole log. The command policy summary covers only events this recorder
    /// wrote. Recording `session_ended` closes this recorder only, not the
    /// log.
    ///
    /// # Errors
    ///
    /// Returns an error if the log cannot be opened, locked or read, if an
    /// existing record fails verification, or if the log's path has been
    /// replaced by another file since this recorder opened it.
    #[cfg(unix)]
    pub fn open_shared(session_dir: PathBuf) -> Result<Self> {
        let path = session_dir.join(AUDIT_EVENTS_FILENAME);
        // Records other writers appended are read through this same open
        // file, so they are always read from the file the lock covers and
        // this recorder appends to.
        let file = open_log(&path, true)?;
        let mut recorder = Self::with_file(file, crate::ScrubPolicy::secure_default());
        recorder.shared = Some(SharedLog { path, offset: 0 });
        let _lock = recorder.lock_and_catch_up()?;
        Ok(recorder)
    }

    /// Take the exclusive log lock and fold in records other writers
    /// appended. The lock is held until the returned guard is dropped.
    #[cfg(unix)]
    fn lock_and_catch_up(&mut self) -> Result<nix::fcntl::Flock<File>> {
        let handle = self.file.try_clone().map_err(|e| {
            NonoError::Snapshot(format!("Failed to duplicate audit log handle: {e}"))
        })?;
        let lock = nix::fcntl::Flock::lock(handle, nix::fcntl::FlockArg::LockExclusive)
            .map_err(|(_, e)| NonoError::Snapshot(format!("Failed to lock audit log: {e}")))?;
        self.check_not_replaced(&lock)?;
        self.catch_up(&lock)?;
        Ok(lock)
    }

    /// Refuse a log whose path now names a different file than the one this
    /// recorder holds. Writers that opened the old and new files would not
    /// exclude each other, and a replaced log is rotation or tampering, so
    /// nothing more is appended to either.
    #[cfg(unix)]
    fn check_not_replaced(&self, held: &File) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let Some(shared) = self.shared.as_ref() else {
            return Ok(());
        };
        let held = held
            .metadata()
            .map_err(|e| NonoError::Snapshot(format!("Failed to read audit log: {e}")))?;
        let current = std::fs::metadata(&shared.path).map_err(|e| {
            NonoError::Snapshot(format!(
                "Audit log {} is no longer readable: {e}",
                shared.path.display()
            ))
        })?;
        if (held.dev(), held.ino()) != (current.dev(), current.ino()) {
            return Err(NonoError::Snapshot(format!(
                "Audit log {} was replaced by another file",
                shared.path.display()
            )));
        }
        Ok(())
    }

    #[cfg(unix)]
    fn catch_up(&mut self, held: &File) -> Result<()> {
        let Some(shared) = self.shared.as_ref() else {
            return Ok(());
        };
        let mut handle = held;
        handle
            .seek(SeekFrom::Start(shared.offset))
            .map_err(|e| NonoError::Snapshot(format!("Failed to read audit log: {e}")))?;
        let mut reader = BufReader::new(handle);
        let mut offset = shared.offset;
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = reader
                .read_until(b'\n', &mut line)
                .map_err(|e| NonoError::Snapshot(format!("Failed to read audit log: {e}")))?;
            if read == 0 {
                break;
            }
            let corrupt = |reason: String| NonoError::AuditLedgerCorrupt {
                line: usize::try_from(self.next_sequence)
                    .unwrap_or(usize::MAX)
                    .saturating_add(1),
                reason,
            };
            let Some(record_bytes) = line.strip_suffix(b"\n") else {
                return Err(corrupt("truncated record".to_string()));
            };
            let record: AuditEventRecord = serde_json::from_slice(record_bytes)
                .map_err(|e| corrupt(format!("invalid record: {e}")))?;
            self.check_continues_chain(&record).map_err(corrupt)?;
            self.next_sequence = self.next_sequence.saturating_add(1);
            self.previous_chain = Some(record.chain_hash);
            self.leaf_hashes.push(record.leaf_hash);
            offset = offset.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        }
        if let Some(shared) = self.shared.as_mut() {
            shared.offset = offset;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn check_continues_chain(&self, record: &AuditEventRecord) -> std::result::Result<(), String> {
        if record.sequence != self.next_sequence {
            return Err(format!(
                "sequence {} where {} was expected",
                record.sequence, self.next_sequence
            ));
        }
        if record.prev_chain != self.previous_chain {
            return Err("previous chain hash does not match the chain head".to_string());
        }
        let event_json = record
            .event_json
            .as_ref()
            .ok_or_else(|| "missing canonical event JSON".to_string())?;
        if hash_event(event_json.as_bytes()) != record.leaf_hash {
            return Err("leaf hash does not match the event".to_string());
        }
        if hash_chain(record.prev_chain.as_ref(), &record.leaf_hash) != record.chain_hash {
            return Err("chain hash does not match".to_string());
        }
        Ok(())
    }

    /// Record a session start event.
    pub fn record_session_started(&mut self, started: String, command: Vec<String>) -> Result<()> {
        self.append_event(AuditEventPayload::SessionStarted {
            started,
            command: crate::scrub_argv_with_policy(&command, &self.redaction_policy),
            redaction_policy: self
                .redaction_policy
                .diff_from_secure_default()
                .into_option(),
        })
    }

    /// Record a session end event.
    ///
    /// The recorder accepts no further events afterwards.
    pub fn record_session_ended(&mut self, ended: String, exit_code: i32) -> Result<()> {
        self.append_event(AuditEventPayload::SessionEnded { ended, exit_code })?;
        self.ended = true;
        Ok(())
    }

    /// Record a capability approval decision.
    pub fn record_capability_decision(&mut self, entry: AuditEntry) -> Result<()> {
        self.append_event(AuditEventPayload::CapabilityDecision { entry })
    }

    /// Record whether a host's decision was acknowledged by its requester.
    pub fn record_decision_acknowledgement(
        &mut self,
        request_id: String,
        acknowledged: bool,
        decider: String,
    ) -> Result<()> {
        self.append_event(AuditEventPayload::DecisionAcknowledgement {
            request_id,
            acknowledged,
            decider,
        })
    }

    /// Record what the guest reported doing with a decision.
    pub fn record_decision_outcome(
        &mut self,
        request_id: String,
        outcome: crate::supervisor::remote::DecisionOutcome,
    ) -> Result<()> {
        self.append_event(AuditEventPayload::DecisionOutcome {
            request_id,
            outcome,
        })
    }

    /// Record a URL-open request result.
    pub fn record_open_url(
        &mut self,
        request: UrlOpenRequest,
        success: bool,
        error: Option<String>,
    ) -> Result<()> {
        self.append_event(AuditEventPayload::UrlOpen {
            request,
            success,
            error,
        })
    }

    /// Record a network event.
    pub fn record_network_event(&mut self, event: NetworkAuditEvent) -> Result<()> {
        self.append_event(AuditEventPayload::Network {
            event: Box::new(event),
        })
    }

    /// Record sandbox runtime metadata.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn record_sandbox_runtime_event(&mut self, event: SandboxRuntimeAuditEvent) -> Result<()> {
        let mediation_active = event.tool_sandbox_active;
        self.append_event(AuditEventPayload::SandboxRuntime { event })?;
        if mediation_active {
            self.command_policy_summary.observe_mediation_active();
        }
        Ok(())
    }

    /// Record a command-policy decision.
    ///
    /// `outcome` is how the event's `decision` folds into the session rollup;
    /// the caller owns that vocabulary and so owns the classification.
    ///
    /// The rollup is folded only after the record reaches the log: a failed
    /// append refuses one command but leaves the session alive to finalize, so
    /// folding first would commit a `session.json` rollup claiming events the
    /// log does not hold.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn record_command_policy_event(
        &mut self,
        event: CommandPolicyAuditEvent,
        outcome: CommandPolicyOutcome,
    ) -> Result<()> {
        let event = Box::new(event);
        self.append_event(AuditEventPayload::CommandPolicy {
            event: event.clone(),
        })?;
        self.command_policy_summary.observe(&event, outcome);
        Ok(())
    }

    /// Rollup of the command policy events recorded so far.
    #[must_use]
    pub fn command_policy_summary(&self) -> Option<CommandPolicySummary> {
        self.command_policy_summary.clone().finish()
    }

    /// Record an event whose payload type the caller defines.
    ///
    /// The event is written as `{"type": event_type, ...payload fields}`, hash
    /// linked like every other record, and read back by this library as
    /// [`AuditEventPayload::Unrecognized`]: the chain verifies it without
    /// interpreting it, and the caller parses its own type from the record's
    /// `event_json`.
    ///
    /// `event_type` must be a lowercase `snake_case` name that this library
    /// does not itself define, so an extension can never be taken for one of
    /// the library's own events (such as `session_ended`). A type the library
    /// adds later would make older extension records of that name
    /// ambiguous, so the library must not add a type an extension uses.
    /// `payload` must serialize to a JSON object without a `type` field.
    ///
    /// # Errors
    ///
    /// Returns an error if the name or payload is not allowed, or if the
    /// event cannot be written.
    pub fn record_extension_event<T: Serialize>(
        &mut self,
        event_type: &str,
        payload: &T,
    ) -> Result<()> {
        validate_extension_event_type(event_type)?;
        let fields = serde_json::to_value(payload).map_err(|e| {
            NonoError::Snapshot(format!("Failed to serialize audit extension event: {e}"))
        })?;
        match fields.as_object() {
            Some(object) if !object.contains_key("type") => {}
            _ => {
                return Err(NonoError::Snapshot(format!(
                    "Audit extension event '{event_type}' must be a JSON object without a `type` field"
                )));
            }
        }
        self.append_serialized(&ExtensionEvent {
            event_type,
            payload,
        })
    }

    /// Sequence number the next appended record will receive.
    #[must_use]
    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Number of events appended by this recorder.
    #[must_use]
    pub fn event_count(&self) -> u64 {
        self.leaf_hashes.len() as u64
    }

    /// Final integrity summary for the current log, if at least one event exists.
    #[must_use]
    pub fn finalize(&self) -> Option<AuditIntegritySummary> {
        let chain_head = self.previous_chain?;
        let merkle_root = merkle_root(&self.leaf_hashes);
        Some(AuditIntegritySummary {
            hash_algorithm: AUDIT_HASH_ALGORITHM.to_string(),
            event_count: self.event_count(),
            chain_head,
            merkle_root,
        })
    }

    fn append_event(&mut self, event: AuditEventPayload) -> Result<()> {
        self.append_serialized(&event)
    }

    /// Append one record for `event`, which serializes to the canonical event
    /// JSON. The record line has the same shape as [`AuditEventRecord`].
    fn append_serialized<E: Serialize>(&mut self, event: &E) -> Result<()> {
        if self.ended {
            return Err(NonoError::Snapshot(
                "Audit log is closed: session already ended".to_string(),
            ));
        }
        #[cfg(unix)]
        let _lock = if self.shared.is_some() {
            Some(self.lock_and_catch_up()?)
        } else {
            None
        };
        let event_bytes = serde_json::to_vec(event)
            .map_err(|e| NonoError::Snapshot(format!("Failed to serialize audit event: {e}")))?;
        let leaf_hash = hash_event(&event_bytes);
        let chain_hash = hash_chain(self.previous_chain.as_ref(), &leaf_hash);
        let event_json = String::from_utf8(event_bytes).map_err(|e| {
            NonoError::Snapshot(format!(
                "Failed to encode canonical audit event JSON as UTF-8: {e}"
            ))
        })?;
        let record = RecordLine {
            sequence: self.next_sequence,
            prev_chain: self.previous_chain,
            leaf_hash,
            chain_hash,
            event_json: &event_json,
            event,
        };
        let line = serde_json::to_vec(&record)
            .map_err(|e| NonoError::Snapshot(format!("Failed to serialize audit record: {e}")))?;
        self.file
            .write_all(&line)
            .and_then(|_| self.file.write_all(b"\n"))
            .and_then(|_| self.file.flush())
            .map_err(|e| NonoError::Snapshot(format!("Failed to append audit record: {e}")))?;
        #[cfg(unix)]
        if let Some(shared) = self.shared.as_mut() {
            shared.offset = shared
                .offset
                .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX))
                .saturating_add(1);
        }
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.previous_chain = Some(chain_hash);
        self.leaf_hashes.push(leaf_hash);
        Ok(())
    }
}

/// The serialized form of an [`AuditEventRecord`], borrowing its event so
/// library and extension events share one writer.
#[derive(Serialize)]
struct RecordLine<'a, E: Serialize> {
    sequence: u64,
    prev_chain: Option<ContentHash>,
    leaf_hash: ContentHash,
    chain_hash: ContentHash,
    event_json: &'a str,
    event: &'a E,
}

/// An extension event: its type first, then the payload's fields, the same
/// layout the library's own internally tagged events have.
#[derive(Serialize)]
struct ExtensionEvent<'a, T: Serialize> {
    #[serde(rename = "type")]
    event_type: &'a str,
    #[serde(flatten)]
    payload: &'a T,
}

/// Longest extension event type name.
const EXTENSION_EVENT_TYPE_MAX_LEN: usize = 64;

/// An extension event type must be a `snake_case` name the library does not
/// define. Whether the library defines it is decided by the library's own
/// parser, so every current and future library type is refused.
fn validate_extension_event_type(event_type: &str) -> Result<()> {
    let well_formed = !event_type.is_empty()
        && event_type.len() <= EXTENSION_EVENT_TYPE_MAX_LEN
        && event_type.starts_with(|c: char| c.is_ascii_lowercase())
        && event_type
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !well_formed {
        return Err(NonoError::Snapshot(format!(
            "Invalid audit extension event type '{event_type}'"
        )));
    }
    let probe = serde_json::json!({ "type": event_type });
    match serde_json::from_value::<AuditEventPayload>(probe) {
        Ok(payload) if payload.is_unrecognized() => Ok(()),
        _ => Err(NonoError::Snapshot(format!(
            "Audit extension event type '{event_type}' is reserved by the audit log"
        ))),
    }
}

/// Running rollup of command policy events, folded one event at a time.
///
/// Memory is bounded by the number of distinct mediated commands rather than by
/// the number of events, so an endlessly mediating session stays fixed-size.
#[derive(Debug, Default, Clone)]
pub struct CommandPolicySummaryBuilder {
    mediation_active: bool,
    event_count: u64,
    invocation_count: u64,
    commands: BTreeMap<String, CommandPolicyCommandSummary>,
    truncated: bool,
}

impl CommandPolicySummaryBuilder {
    /// Create an empty builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Note that command mediation was configured for this session.
    ///
    /// Separate from [`Self::observe`] because a session can configure mediation
    /// without ever invoking a command, and the two must not read alike.
    pub fn observe_mediation_active(&mut self) {
        self.mediation_active = true;
    }

    /// Fold one command policy event into the rollup.
    ///
    /// The caller classifies: the `decision` vocabulary is authored by whoever
    /// writes the events, so only they can say which strings are terminal.
    pub fn observe(&mut self, event: &CommandPolicyAuditEvent, outcome: CommandPolicyOutcome) {
        self.event_count = self.event_count.saturating_add(1);

        if outcome == CommandPolicyOutcome::Pending {
            return;
        }
        self.invocation_count = self.invocation_count.saturating_add(1);

        let entry = match self.commands.get_mut(&event.command) {
            Some(entry) => entry,
            None => {
                if self.commands.len() >= COMMAND_POLICY_SUMMARY_MAX_COMMANDS {
                    self.truncated = true;
                    return;
                }
                self.commands
                    .entry(event.command.clone())
                    .or_insert(CommandPolicyCommandSummary {
                        command: event.command.clone(),
                        allowed: 0,
                        denied: 0,
                        other: 0,
                    })
            }
        };
        match outcome {
            CommandPolicyOutcome::Allowed => entry.allowed = entry.allowed.saturating_add(1),
            CommandPolicyOutcome::Denied => entry.denied = entry.denied.saturating_add(1),
            CommandPolicyOutcome::Other => entry.other = entry.other.saturating_add(1),
            CommandPolicyOutcome::Pending => {}
        }
    }

    /// Finish the rollup, or `None` when the session neither configured
    /// mediation nor recorded a command policy event.
    #[must_use]
    pub fn finish(self) -> Option<CommandPolicySummary> {
        if !self.mediation_active && self.event_count == 0 {
            return None;
        }
        Some(CommandPolicySummary {
            mediation_active: self.mediation_active,
            event_count: self.event_count,
            invocation_count: self.invocation_count,
            commands: self.commands.into_values().collect(),
            truncated: self.truncated,
        })
    }
}

/// Hash canonical event JSON bytes into an alpha event leaf.
#[must_use]
pub fn hash_event(event_bytes: &[u8]) -> ContentHash {
    let mut hasher = Sha256::new();
    hasher.update(EVENT_DOMAIN_ALPHA);
    hasher.update(event_bytes);
    ContentHash::from_bytes(hasher.finalize().into())
}

/// Stateful writer for beta-scheme audit records.
pub struct BetaAuditRecorder {
    file: File,
    next_sequence: u64,
    previous_chain: Option<ContentHash>,
    leaf_hashes: Vec<ContentHash>,
    redaction_policy: crate::ScrubPolicy,
}

impl BetaAuditRecorder {
    /// Create a recorder with the secure default redaction policy.
    pub fn new(session_dir: PathBuf) -> Result<Self> {
        Self::new_with_policy(session_dir, crate::ScrubPolicy::secure_default())
    }

    /// Create a recorder using a caller-supplied redaction policy.
    pub fn new_with_policy(
        session_dir: PathBuf,
        redaction_policy: crate::ScrubPolicy,
    ) -> Result<Self> {
        let path = session_dir.join(AUDIT_EVENTS_BETA_FILENAME);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| {
                NonoError::Snapshot(format!(
                    "Failed to open beta audit event log {}: {e}",
                    path.display()
                ))
            })?;
        Ok(Self {
            file,
            next_sequence: 0,
            previous_chain: None,
            leaf_hashes: Vec::new(),
            redaction_policy,
        })
    }

    /// Record a session start event.
    pub fn record_session_started(&mut self, started: String, command: Vec<String>) -> Result<()> {
        self.append_event(AuditEventPayload::SessionStarted {
            started,
            command: crate::scrub_argv_with_policy(&command, &self.redaction_policy),
            redaction_policy: self
                .redaction_policy
                .diff_from_secure_default()
                .into_option(),
        })
    }

    /// Record a session end event.
    pub fn record_session_ended(&mut self, ended: String, exit_code: i32) -> Result<()> {
        self.append_event(AuditEventPayload::SessionEnded { ended, exit_code })
    }

    /// Record a capability approval decision.
    pub fn record_capability_decision(&mut self, entry: AuditEntry) -> Result<()> {
        self.append_event(AuditEventPayload::CapabilityDecision { entry })
    }

    /// Record a URL-open request result.
    pub fn record_open_url(
        &mut self,
        request: UrlOpenRequest,
        success: bool,
        error: Option<String>,
    ) -> Result<()> {
        self.append_event(AuditEventPayload::UrlOpen {
            request,
            success,
            error,
        })
    }

    /// Record a network event.
    pub fn record_network_event(&mut self, event: NetworkAuditEvent) -> Result<()> {
        self.append_event(AuditEventPayload::Network {
            event: Box::new(event),
        })
    }

    /// Record sandbox runtime metadata.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn record_sandbox_runtime_event(&mut self, event: SandboxRuntimeAuditEvent) -> Result<()> {
        self.append_event(AuditEventPayload::SandboxRuntime { event })
    }

    /// Record a tool sandbox command policy decision.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn record_command_policy_event(&mut self, event: CommandPolicyAuditEvent) -> Result<()> {
        self.append_event(AuditEventPayload::CommandPolicy {
            event: Box::new(event),
        })
    }

    /// Number of events appended by this recorder.
    #[must_use]
    pub fn event_count(&self) -> u64 {
        self.leaf_hashes.len() as u64
    }

    /// Final integrity summary for the current log, if at least one event exists.
    #[must_use]
    pub fn finalize(&self) -> Option<AuditIntegritySummary> {
        let chain_head = self.previous_chain?;
        let merkle_root_hash = merkle_root(&self.leaf_hashes);
        Some(AuditIntegritySummary {
            hash_algorithm: AUDIT_HASH_ALGORITHM.to_string(),
            event_count: self.event_count(),
            chain_head,
            merkle_root: merkle_root_hash,
        })
    }

    fn append_event(&mut self, event: AuditEventPayload) -> Result<()> {
        let event_bytes = serde_json::to_vec(&event).map_err(|e| {
            NonoError::Snapshot(format!("Failed to serialize beta audit event: {e}"))
        })?;

        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| {
            NonoError::Snapshot(format!("Failed to generate beta audit nonce: {e}"))
        })?;

        let leaf_hash = hash_event_beta(&nonce, &event_bytes);
        let chain_hash = hash_chain(self.previous_chain.as_ref(), &leaf_hash);

        let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();

        let event_json = String::from_utf8(event_bytes).map_err(|e| {
            NonoError::Snapshot(format!(
                "Failed to encode canonical beta audit event JSON as UTF-8: {e}"
            ))
        })?;

        let record = BetaAuditEventRecord {
            sequence: self.next_sequence,
            prev_chain: self.previous_chain,
            leaf_hash,
            chain_hash,
            leaf_nonce: Some(nonce_hex),
            event_json: Some(event_json.clone()),
            event: Some(event),
        };
        let line = serde_json::to_vec(&record).map_err(|e| {
            NonoError::Snapshot(format!("Failed to serialize beta audit record: {e}"))
        })?;
        self.file
            .write_all(&line)
            .and_then(|_| self.file.write_all(b"\n"))
            .and_then(|_| self.file.flush())
            .map_err(|e| NonoError::Snapshot(format!("Failed to append beta audit record: {e}")))?;

        self.next_sequence = self.next_sequence.saturating_add(1);
        self.previous_chain = Some(chain_hash);
        self.leaf_hashes.push(leaf_hash);
        Ok(())
    }
}

/// Hash a beta event leaf.
///
/// Computes `SHA-256(EVENT_DOMAIN_BETA || nonce || event_bytes)`.
/// The nonce must be 16 cryptographically random bytes generated at append
/// time; callers must supply a distinct nonce for every record.
#[must_use]
pub fn hash_event_beta(nonce: &[u8; 16], event_bytes: &[u8]) -> ContentHash {
    let mut hasher = Sha256::new();
    hasher.update(EVENT_DOMAIN_BETA);
    hasher.update(nonce.as_ref());
    hasher.update(event_bytes);
    ContentHash::from_bytes(hasher.finalize().into())
}

/// Hash one alpha rolling-chain link.
#[must_use]
pub fn hash_chain(previous: Option<&ContentHash>, leaf_hash: &ContentHash) -> ContentHash {
    let mut hasher = Sha256::new();
    hasher.update(CHAIN_DOMAIN_ALPHA);
    if let Some(prev) = previous {
        hasher.update(prev.as_bytes());
    } else {
        hasher.update([0u8; 32]);
    }
    hasher.update(leaf_hash.as_bytes());
    ContentHash::from_bytes(hasher.finalize().into())
}

/// Compute the alpha Merkle root over ordered leaves.
#[must_use]
pub fn merkle_root(leaves: &[ContentHash]) -> ContentHash {
    if leaves.is_empty() {
        return ContentHash::from_bytes(Sha256::digest(b"").into());
    }

    let mut level: Vec<[u8; 32]> = leaves.iter().map(|leaf| *leaf.as_bytes()).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            if pair.len() == 1 {
                next.push(left);
                continue;
            }

            let right = pair[1];
            next.push(hash_merkle_node(left, right));
        }
        level = next;
    }
    ContentHash::from_bytes(level[0])
}

/// Build an alpha Merkle inclusion proof for one audit leaf.
pub fn build_inclusion_proof(
    leaves: &[ContentHash],
    leaf_index: usize,
) -> Result<AuditInclusionProof> {
    if leaves.is_empty() {
        return Err(NonoError::Snapshot(
            "Cannot build an audit inclusion proof for an empty log".to_string(),
        ));
    }
    if leaf_index >= leaves.len() {
        return Err(NonoError::Snapshot(format!(
            "Audit inclusion proof leaf index {} is out of range for {} leaves",
            leaf_index,
            leaves.len()
        )));
    }

    let mut siblings = Vec::new();
    let mut index = leaf_index;
    let mut level: Vec<[u8; 32]> = leaves.iter().map(|leaf| *leaf.as_bytes()).collect();
    while level.len() > 1 {
        let sibling_index = if index.is_multiple_of(2) {
            index.saturating_add(1)
        } else {
            index.saturating_sub(1)
        };
        if let Some(sibling) = level.get(sibling_index) {
            siblings.push(AuditProofNode {
                direction: if sibling_index < index {
                    AuditProofDirection::Left
                } else {
                    AuditProofDirection::Right
                },
                hash: ContentHash::from_bytes(*sibling),
            });
        }

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            if pair.len() == 1 {
                next.push(left);
                continue;
            }
            next.push(hash_merkle_node(left, pair[1]));
        }
        index /= 2;
        level = next;
    }

    Ok(AuditInclusionProof {
        leaf_index: leaf_index as u64,
        leaf_count: leaves.len() as u64,
        leaf_hash: leaves[leaf_index],
        merkle_root: ContentHash::from_bytes(level[0]),
        siblings,
    })
}

/// Verify an alpha Merkle inclusion proof.
#[must_use]
pub fn verify_inclusion_proof(proof: &AuditInclusionProof) -> bool {
    if proof.leaf_count == 0 || proof.leaf_index >= proof.leaf_count {
        return false;
    }

    let mut computed = *proof.leaf_hash.as_bytes();
    let mut index = proof.leaf_index;
    let mut width = proof.leaf_count;
    let mut siblings = proof.siblings.iter();

    while width > 1 {
        let expected_direction = if index.is_multiple_of(2) {
            if index.saturating_add(1) < width {
                Some(AuditProofDirection::Right)
            } else {
                None
            }
        } else {
            Some(AuditProofDirection::Left)
        };

        if let Some(direction) = expected_direction {
            let Some(node) = siblings.next() else {
                return false;
            };
            if node.direction != direction {
                return false;
            }
            computed = match node.direction {
                AuditProofDirection::Left => hash_merkle_node(*node.hash.as_bytes(), computed),
                AuditProofDirection::Right => hash_merkle_node(computed, *node.hash.as_bytes()),
            };
        }

        index /= 2;
        width = width.div_ceil(2);
    }

    if siblings.next().is_some() {
        return false;
    }

    computed == *proof.merkle_root.as_bytes()
}

fn hash_merkle_node(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MERKLE_NODE_DOMAIN_ALPHA);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Encode the canonical alpha payload committed by the session digest.
///
/// The returned bytes are suitable for transport to an independent verifier.
/// Consumers must hash these exact bytes with [`SESSION_DIGEST_DOMAIN_ALPHA`]
/// rather than reserializing a parsed representation.
pub fn canonical_session_digest_payload(metadata: &SessionMetadata) -> Result<Vec<u8>> {
    let payload = SessionDigestPayload {
        session_id: &metadata.session_id,
        started: &metadata.started,
        ended: &metadata.ended,
        command: &metadata.command,
        executable_identity: metadata.executable_identity.as_ref().map(|identity| {
            ExecutableIdentityDigestPayload {
                resolved_path: path_bytes(&identity.resolved_path),
                sha256: identity.sha256,
            }
        }),
        tracked_paths: metadata
            .tracked_paths
            .iter()
            .map(|path| path_bytes(path))
            .collect(),
        snapshot_count: metadata.snapshot_count,
        exit_code: &metadata.exit_code,
        merkle_roots: &metadata.merkle_roots,
        network_events: &metadata.network_events,
        audit_event_count: metadata.audit_event_count,
        audit_integrity: &metadata.audit_integrity,
        audit_attestation: &metadata.audit_attestation,
        command_policy_summary: &metadata.command_policy_summary,
    };
    serde_json::to_vec(&payload).map_err(|e| {
        NonoError::Snapshot(format!("Failed to serialize session digest payload: {e}"))
    })
}

/// Compute the alpha session digest used by the append-only ledger.
pub fn compute_session_digest(metadata: &SessionMetadata) -> Result<ContentHash> {
    let bytes = canonical_session_digest_payload(metadata)?;
    let mut hasher = Sha256::new();
    hasher.update(SESSION_DIGEST_DOMAIN_ALPHA);
    hasher.update(bytes);
    Ok(ContentHash::from_bytes(hasher.finalize().into()))
}

#[cfg(unix)]
fn path_bytes(path: &std::path::Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

#[cfg(not(unix))]
fn path_bytes(path: &std::path::Path) -> Vec<u8> {
    path.to_string_lossy().into_owned().into_bytes()
}

/// Validate a session ID before committing it to the global audit ledger.
pub fn validate_ledger_session_id(session_id: &str) -> Result<()> {
    let valid = !session_id.is_empty()
        && session_id.len() <= 64
        && session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if valid {
        Ok(())
    } else {
        Err(NonoError::ConfigParse(format!(
            "invalid audit session id: {session_id}"
        )))
    }
}

/// Append one session to an already opened and locked ledger file.
///
/// The caller owns storage decisions: where the ledger lives, whether the
/// file is locked, and how the parent directory is created.
pub fn append_session_to_ledger_file(
    file: &mut std::fs::File,
    metadata: &SessionMetadata,
) -> Result<LedgerRecord> {
    validate_ledger_session_id(&metadata.session_id)?;

    file.seek(SeekFrom::Start(0))
        .map_err(|e| NonoError::Snapshot(format!("Failed to seek audit ledger: {e}")))?;

    let mut previous_chain = None;
    let mut next_sequence = 0u64;
    {
        let reader = BufReader::new(&mut *file);
        for (index, line) in reader.lines().enumerate() {
            let line =
                line.map_err(|e| NonoError::Snapshot(format!("Failed to read audit ledger: {e}")))?;
            if line.trim().is_empty() {
                continue;
            }
            let record: LedgerRecord =
                serde_json::from_str(&line).map_err(|e| NonoError::AuditLedgerCorrupt {
                    line: index.saturating_add(1),
                    reason: e.to_string(),
                })?;
            previous_chain = Some(record.chain_hash);
            next_sequence = record.sequence.saturating_add(1);
        }
    }

    let session_digest = compute_session_digest(metadata)?;
    let completed_at = metadata
        .ended
        .clone()
        .unwrap_or_else(|| metadata.started.clone());
    let chain_hash = hash_ledger_link(
        previous_chain.as_ref(),
        next_sequence,
        &metadata.session_id,
        &session_digest,
        &completed_at,
    )?;
    let record = LedgerRecord {
        sequence: next_sequence,
        prev_chain: previous_chain,
        session_id: metadata.session_id.clone(),
        session_digest,
        completed_at,
        chain_hash,
    };

    file.seek(SeekFrom::End(0))
        .map_err(|e| NonoError::Snapshot(format!("Failed to seek audit ledger for append: {e}")))?;
    let line = serde_json::to_vec(&record).map_err(|e| {
        NonoError::Snapshot(format!("Failed to serialize audit ledger record: {e}"))
    })?;
    file.write_all(&line)
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_data())
        .map_err(|e| NonoError::Snapshot(format!("Failed to append audit ledger record: {e}")))?;

    Ok(record)
}

/// Verification result for a missing ledger file.
pub fn missing_ledger_verification_result(
    metadata: &SessionMetadata,
) -> Result<LedgerVerificationResult> {
    Ok(LedgerVerificationResult {
        hash_algorithm: AUDIT_HASH_ALGORITHM.to_string(),
        entry_count: 0,
        session_digest: compute_session_digest(metadata)?,
        session_found: false,
        session_digest_matches: false,
        ledger_chain_verified: false,
        ledger_head: None,
    })
}

/// Verify an opened ledger reader and check whether it contains `metadata`.
pub fn verify_session_in_ledger_reader<R: BufRead>(
    reader: R,
    metadata: &SessionMetadata,
) -> Result<LedgerVerificationResult> {
    let expected_digest = compute_session_digest(metadata)?;

    let mut previous_chain = None;
    let mut entry_count = 0u64;
    let mut ledger_head = None;
    let mut session_found = false;
    let mut session_digest_matches = false;

    for (index, line) in reader.lines().enumerate() {
        let line =
            line.map_err(|e| NonoError::Snapshot(format!("Failed to read audit ledger: {e}")))?;
        if line.trim().is_empty() {
            continue;
        }
        let record: LedgerRecord =
            serde_json::from_str(&line).map_err(|e| NonoError::AuditLedgerCorrupt {
                line: index.saturating_add(1),
                reason: e.to_string(),
            })?;
        if record.sequence != entry_count {
            return Err(NonoError::Snapshot(format!(
                "Audit ledger sequence mismatch at line {}",
                index.saturating_add(1)
            )));
        }
        if record.prev_chain != previous_chain {
            return Err(NonoError::Snapshot(format!(
                "Audit ledger prev_chain mismatch at line {}",
                index.saturating_add(1)
            )));
        }
        let chain_hash = hash_ledger_link(
            previous_chain.as_ref(),
            record.sequence,
            &record.session_id,
            &record.session_digest,
            &record.completed_at,
        )?;
        if chain_hash != record.chain_hash {
            return Err(NonoError::Snapshot(format!(
                "Audit ledger chain hash mismatch at line {}",
                index.saturating_add(1)
            )));
        }

        if record.session_id == metadata.session_id {
            session_found = true;
            session_digest_matches = record.session_digest == expected_digest;
        }

        previous_chain = Some(record.chain_hash);
        ledger_head = Some(record.chain_hash);
        entry_count = entry_count.saturating_add(1);
    }

    Ok(LedgerVerificationResult {
        hash_algorithm: AUDIT_HASH_ALGORITHM.to_string(),
        entry_count,
        session_digest: expected_digest,
        session_found,
        session_digest_matches,
        ledger_chain_verified: true,
        ledger_head,
    })
}

/// Build and sign an alpha audit attestation bundle for a completed session.
///
/// The caller owns key loading and bundle storage. This primitive commits to
/// the audit Merkle root, rolling chain head, event count, session identity,
/// and scrubbed command context, then signs the in-toto statement as DSSE.
pub fn sign_audit_attestation_bundle(
    metadata: &SessionMetadata,
    key_pair: &trust::KeyPair,
    key_id: &str,
    public_key_b64: &str,
    redaction_policy: &crate::ScrubPolicy,
) -> Result<(String, AuditAttestationSummary)> {
    let integrity = metadata
        .audit_integrity
        .as_ref()
        .ok_or_else(|| NonoError::TrustSigning {
            path: metadata.session_id.clone(),
            reason: "audit attestation requires audit integrity to be enabled".to_string(),
        })?;

    let scrubbed_command = crate::scrub_argv_with_policy(&metadata.command, redaction_policy);
    let predicate = serde_json::to_value(AuditAttestationPredicate {
        version: 1,
        session_id: &metadata.session_id,
        started: &metadata.started,
        ended: &metadata.ended,
        command: &scrubbed_command,
        redaction_policy: redaction_policy.diff_from_secure_default().into_option(),
        audit_log: AuditLogPredicate {
            hash_algorithm: &integrity.hash_algorithm,
            event_count: integrity.event_count,
            chain_head: &integrity.chain_head,
            merkle_root: &integrity.merkle_root,
        },
        signer: AuditSignerPredicate {
            kind: "keyed",
            key_id,
        },
    })
    .map_err(|e| NonoError::TrustSigning {
        path: metadata.session_id.clone(),
        reason: format!("failed to serialize audit attestation predicate: {e}"),
    })?;

    let statement = trust::new_statement(
        &format!("audit-session:{}", metadata.session_id),
        &integrity.merkle_root.to_string(),
        predicate,
        AUDIT_ATTESTATION_PREDICATE_TYPE_ALPHA,
    );
    let bundle_json = trust::sign_statement_bundle(&statement, key_pair)?;

    Ok((
        bundle_json,
        AuditAttestationSummary {
            predicate_type: AUDIT_ATTESTATION_PREDICATE_TYPE_ALPHA.to_string(),
            key_id: key_id.to_string(),
            public_key: public_key_b64.to_string(),
            bundle_filename: AUDIT_ATTESTATION_BUNDLE_FILENAME.to_string(),
        },
    ))
}

/// Verify an alpha audit attestation bundle against session metadata.
///
/// The caller is responsible for loading the bundle and any externally pinned
/// public key. This function validates the keyed DSSE signature, key identity,
/// signed Merkle root, and signed session ID. Supplying `expected_public_key`
/// is what gives the result an external trust anchor; without it, verification
/// proves only that the bundle, metadata summary, and embedded public key are
/// internally self-consistent.
pub fn verify_audit_attestation_bundle(
    bundle: &trust::Bundle,
    bundle_path: &Path,
    metadata: &SessionMetadata,
    expected_public_key: Option<&[u8]>,
) -> Result<AuditAttestationVerificationResult> {
    let Some(summary) = metadata.audit_attestation.as_ref() else {
        return Ok(AuditAttestationVerificationResult {
            present: false,
            predicate_type: None,
            key_id: None,
            key_id_matches: false,
            signature_verified: false,
            merkle_root_matches: false,
            session_id_matches: false,
            expected_public_key_matches: expected_public_key.map(|_| false),
            verification_error: expected_public_key.map(|_| {
                "session has no audit attestation to verify against provided public key".to_string()
            }),
        });
    };

    let mut expected_public_key_matches = None;

    let Some(integrity) = metadata.audit_integrity.as_ref() else {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            "session has audit attestation metadata but no audit integrity summary".to_string(),
        ));
    };

    let predicate_type = match trust::extract_predicate_type(bundle, bundle_path) {
        Ok(predicate_type) => predicate_type,
        Err(err) => {
            return Ok(attestation_failure(
                summary,
                expected_public_key_matches,
                err.to_string(),
            ));
        }
    };
    if predicate_type != AUDIT_ATTESTATION_PREDICATE_TYPE_ALPHA {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            format!(
                "wrong bundle type: expected {}, got {}",
                AUDIT_ATTESTATION_PREDICATE_TYPE_ALPHA, predicate_type
            ),
        ));
    }

    let signer_identity = match trust::extract_signer_identity(bundle, bundle_path) {
        Ok(identity) => identity,
        Err(err) => {
            return Ok(attestation_failure(
                summary,
                expected_public_key_matches,
                err.to_string(),
            ));
        }
    };
    let signer_key_id = match signer_identity {
        trust::SignerIdentity::Keyed { key_id } => key_id,
        trust::SignerIdentity::Keyless { .. } => {
            return Ok(attestation_failure(
                summary,
                expected_public_key_matches,
                "audit attestation must be keyed".to_string(),
            ));
        }
    };
    let public_key_der = match trust::base64::base64_decode(&summary.public_key) {
        Ok(public_key_der) => public_key_der,
        Err(err) => {
            return Ok(attestation_failure(
                summary,
                expected_public_key_matches,
                format!("invalid attested public key encoding: {err}"),
            ));
        }
    };
    let recomputed_key_id = trust::public_key_id_hex(&public_key_der);
    if recomputed_key_id != summary.key_id {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            format!(
                "audit attestation metadata key mismatch: expected {}, got {}",
                summary.key_id, recomputed_key_id
            ),
        ));
    }
    if signer_key_id != summary.key_id {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            format!(
                "audit attestation signer key mismatch: expected {}, got {}",
                summary.key_id, signer_key_id
            ),
        ));
    }
    if let Some(expected_public_key) = expected_public_key
        && expected_public_key != public_key_der.as_slice()
    {
        return Ok(attestation_failure(
            summary,
            Some(false),
            "provided public key does not match the attested signer key".to_string(),
        ));
    }
    if expected_public_key.is_some() {
        expected_public_key_matches = Some(true);
    }
    if let Err(err) = trust::verify_keyed_signature(bundle, &public_key_der, bundle_path) {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            err.to_string(),
        ));
    }

    let attested_root = match trust::extract_bundle_digest(bundle, bundle_path) {
        Ok(attested_root) => attested_root,
        Err(err) => {
            return Ok(attestation_failure(
                summary,
                expected_public_key_matches,
                err.to_string(),
            ));
        }
    };
    if attested_root != integrity.merkle_root.to_string() {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            "audit attestation Merkle root does not match session integrity summary".to_string(),
        ));
    }

    let statement = match extract_audit_attestation_statement(bundle) {
        Ok(statement) => statement,
        Err(err) => {
            return Ok(attestation_failure(
                summary,
                expected_public_key_matches,
                err.to_string(),
            ));
        }
    };
    let Some(statement_session_id) = statement
        .predicate
        .get("session_id")
        .and_then(|value| value.as_str())
    else {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            "audit attestation predicate missing session_id".to_string(),
        ));
    };
    if statement_session_id != metadata.session_id {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            format!(
                "audit attestation session_id mismatch: expected {}, got {}",
                metadata.session_id, statement_session_id
            ),
        ));
    }

    let Some(audit_log) = statement
        .predicate
        .get("audit_log")
        .and_then(|value| value.as_object())
    else {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            "audit attestation predicate missing audit_log".to_string(),
        ));
    };
    if audit_log
        .get("hash_algorithm")
        .and_then(|value| value.as_str())
        != Some(integrity.hash_algorithm.as_str())
    {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            "audit attestation hash_algorithm does not match session integrity summary".to_string(),
        ));
    }
    if audit_log
        .get("event_count")
        .and_then(|value| value.as_u64())
        != Some(integrity.event_count)
    {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            "audit attestation event_count does not match session integrity summary".to_string(),
        ));
    }
    let chain_head = integrity.chain_head.to_string();
    if audit_log.get("chain_head").and_then(|value| value.as_str()) != Some(chain_head.as_str()) {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            "audit attestation chain_head does not match session integrity summary".to_string(),
        ));
    }
    if statement
        .predicate
        .get("started")
        .and_then(|value| value.as_str())
        != Some(metadata.started.as_str())
        || statement
            .predicate
            .get("ended")
            .and_then(|value| value.as_str())
            != metadata.ended.as_deref()
    {
        return Ok(attestation_failure(
            summary,
            expected_public_key_matches,
            "audit attestation timestamps do not match session metadata".to_string(),
        ));
    }

    Ok(AuditAttestationVerificationResult {
        present: true,
        predicate_type: Some(predicate_type),
        key_id: Some(summary.key_id.clone()),
        key_id_matches: true,
        signature_verified: true,
        merkle_root_matches: true,
        session_id_matches: true,
        expected_public_key_matches,
        verification_error: None,
    })
}

fn attestation_failure(
    summary: &AuditAttestationSummary,
    expected_public_key_matches: Option<bool>,
    verification_error: String,
) -> AuditAttestationVerificationResult {
    AuditAttestationVerificationResult {
        present: true,
        predicate_type: Some(summary.predicate_type.clone()),
        key_id: Some(summary.key_id.clone()),
        key_id_matches: false,
        signature_verified: false,
        merkle_root_matches: false,
        session_id_matches: false,
        expected_public_key_matches,
        verification_error: Some(verification_error),
    }
}

fn extract_audit_attestation_statement(bundle: &trust::Bundle) -> Result<trust::InTotoStatement> {
    let envelope = match &bundle.content {
        SignatureContent::DsseEnvelope(envelope) => envelope,
        _ => {
            return Err(NonoError::TrustVerification {
                path: String::new(),
                reason: "audit attestation bundle missing dsseEnvelope".to_string(),
            });
        }
    };

    serde_json::from_slice(envelope.payload.as_bytes()).map_err(|e| NonoError::TrustVerification {
        path: String::new(),
        reason: format!("invalid audit attestation statement JSON: {e}"),
    })
}

fn hash_ledger_link(
    previous: Option<&ContentHash>,
    sequence: u64,
    session_id: &str,
    session_digest: &ContentHash,
    completed_at: &str,
) -> Result<ContentHash> {
    let payload = LedgerLinkPayload {
        sequence,
        session_id,
        session_digest: *session_digest,
        completed_at,
    };
    let payload_bytes = serde_json::to_vec(&payload).map_err(|e| {
        NonoError::Snapshot(format!(
            "Failed to serialize audit ledger link payload: {e}"
        ))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(LEDGER_CHAIN_DOMAIN_ALPHA);
    if let Some(prev) = previous {
        hasher.update(prev.as_bytes());
    } else {
        hasher.update([0u8; 32]);
    }
    hasher.update(payload_bytes);
    Ok(ContentHash::from_bytes(hasher.finalize().into()))
}

/// Leaf bytes for a record whose payload type this build does not know.
///
/// The record cannot be re-serialized canonically, so its stored
/// `event_json` bytes are hashed as written. They must be present, must also
/// be an unknown type, and must be the same JSON value as the record's
/// `event` object, so the readable payload cannot diverge from the hashed one.
fn unrecognized_event_bytes(line: &str, raw: Option<&str>, index: usize) -> Result<Vec<u8>> {
    let line_number = index.saturating_add(1);
    let raw = raw.ok_or_else(|| {
        NonoError::Snapshot(format!(
            "Audit event at line {line_number} has an unrecognized type and no canonical event_json"
        ))
    })?;
    let raw_payload: AuditEventPayload = serde_json::from_str(raw).map_err(|e| {
        NonoError::Snapshot(format!(
            "Failed to parse canonical audit event JSON at line {line_number}: {e}"
        ))
    })?;
    if !raw_payload.is_unrecognized() {
        return Err(NonoError::Snapshot(format!(
            "Audit event JSON mismatch at line {line_number}"
        )));
    }
    let raw_value: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
        NonoError::Snapshot(format!(
            "Failed to parse canonical audit event JSON at line {line_number}: {e}"
        ))
    })?;
    let line_value: serde_json::Value = serde_json::from_str(line).map_err(|e| {
        NonoError::Snapshot(format!(
            "Failed to parse audit event record at line {line_number}: {e}"
        ))
    })?;
    if line_value.get("event") != Some(&raw_value) {
        return Err(NonoError::Snapshot(format!(
            "Audit event JSON mismatch at line {line_number}"
        )));
    }
    Ok(raw.as_bytes().to_vec())
}

/// Verify an alpha audit log and optionally cross-check stored metadata.
pub fn verify_audit_log(
    session_dir: &Path,
    stored: Option<&AuditIntegritySummary>,
) -> Result<AuditVerificationResult> {
    let path = session_dir.join(AUDIT_EVENTS_FILENAME);
    let file = File::open(&path).map_err(|e| {
        NonoError::Snapshot(format!(
            "Failed to open audit event log {}: {e}",
            path.display()
        ))
    })?;

    let reader = BufReader::new(file);
    let mut previous_chain: Option<ContentHash> = None;
    let mut leaf_hashes = Vec::new();
    let mut computed_chain_head: Option<ContentHash> = None;
    let mut missing_canonical_event_json = false;

    for (index, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| {
            NonoError::Snapshot(format!(
                "Failed to read audit event log {}: {e}",
                path.display()
            ))
        })?;
        if line.trim().is_empty() {
            continue;
        }

        let record: AuditEventRecord = serde_json::from_str(&line).map_err(|e| {
            NonoError::Snapshot(format!(
                "Failed to parse audit event record {} line {}: {e}",
                path.display(),
                index.saturating_add(1)
            ))
        })?;

        let expected_sequence = leaf_hashes.len() as u64;
        if record.sequence != expected_sequence {
            return Err(NonoError::Snapshot(format!(
                "Audit event record sequence mismatch at line {}: expected {}, got {}",
                index.saturating_add(1),
                expected_sequence,
                record.sequence
            )));
        }

        if record.prev_chain != previous_chain {
            return Err(NonoError::Snapshot(format!(
                "Audit event record prev_chain mismatch at line {}",
                index.saturating_add(1)
            )));
        }

        let event_bytes = if record.event.is_unrecognized() {
            unrecognized_event_bytes(&line, record.event_json.as_deref(), index)?
        } else if let Some(raw) = record.event_json.as_ref() {
            serde_json::from_str::<AuditEventPayload>(raw).map_err(|e| {
                NonoError::Snapshot(format!(
                    "Failed to parse canonical audit event JSON at line {}: {e}",
                    index.saturating_add(1)
                ))
            })?;
            let canonical_event_bytes = serde_json::to_vec(&record.event).map_err(|e| {
                NonoError::Snapshot(format!(
                    "Failed to serialize audit event payload at line {}: {e}",
                    index.saturating_add(1)
                ))
            })?;
            if raw.as_bytes() != canonical_event_bytes.as_slice() {
                return Err(NonoError::Snapshot(format!(
                    "Audit event JSON mismatch at line {}",
                    index.saturating_add(1)
                )));
            }
            raw.as_bytes().to_vec()
        } else {
            missing_canonical_event_json = true;
            serde_json::to_vec(&record.event).map_err(|e| {
                NonoError::Snapshot(format!(
                    "Failed to serialize audit event for verification at line {}: {e}",
                    index.saturating_add(1)
                ))
            })?
        };
        let leaf_hash = hash_event(&event_bytes);
        if record.leaf_hash != leaf_hash {
            return Err(NonoError::Snapshot(format!(
                "Audit event leaf hash mismatch at line {}",
                index.saturating_add(1)
            )));
        }

        let chain_hash = hash_chain(previous_chain.as_ref(), &leaf_hash);
        if record.chain_hash != chain_hash {
            return Err(NonoError::Snapshot(format!(
                "Audit event chain hash mismatch at line {}",
                index.saturating_add(1)
            )));
        }

        previous_chain = Some(chain_hash);
        computed_chain_head = Some(chain_hash);
        leaf_hashes.push(leaf_hash);
    }

    let computed_merkle_root = if leaf_hashes.is_empty() {
        None
    } else {
        Some(merkle_root(&leaf_hashes))
    };

    if stored.is_some() && !leaf_hashes.is_empty() && missing_canonical_event_json {
        return Err(NonoError::Snapshot(
            "Alpha audit log is missing canonical event_json bytes".to_string(),
        ));
    }

    let stored_event_count = stored.map(|s| s.event_count);
    let stored_chain_head = stored.map(|s| s.chain_head);
    let stored_merkle_root = stored.map(|s| s.merkle_root);
    let event_count = leaf_hashes.len() as u64;
    let event_count_matches = stored_event_count
        .map(|count| count == event_count)
        .unwrap_or(true);

    if let Some(stored_head) = stored_chain_head
        && Some(stored_head) != computed_chain_head
    {
        return Err(NonoError::Snapshot(
            "Alpha audit log chain head mismatch".to_string(),
        ));
    }

    if let Some(stored_root) = stored_merkle_root
        && Some(stored_root) != computed_merkle_root
    {
        return Err(NonoError::Snapshot(
            "Alpha audit log Merkle root mismatch".to_string(),
        ));
    }

    Ok(AuditVerificationResult {
        hash_algorithm: AUDIT_HASH_ALGORITHM.to_string(),
        merkle_scheme: MERKLE_SCHEME_ALPHA.to_string(),
        event_count,
        computed_chain_head,
        computed_merkle_root,
        stored_event_count,
        stored_chain_head,
        stored_merkle_root,
        event_count_matches,
        records_verified: true,
    })
}

/// Verify a beta audit log and optionally cross-check stored metadata.
///
/// Records with both `leaf_nonce` and `event_json` present have their leaf
/// hash re-derived and verified.  Records with both absent are treated as
/// undisclosed leaves: chain continuity is verified using the stored
/// `leaf_hash`, but event content is not re-derived.  Any other combination
/// (one present, one absent) is rejected as inconsistent.
pub fn verify_beta_audit_log(
    session_dir: &Path,
    stored: Option<&AuditIntegritySummary>,
) -> Result<AuditVerificationResult> {
    let path = session_dir.join(AUDIT_EVENTS_BETA_FILENAME);
    let file = File::open(&path).map_err(|e| {
        NonoError::Snapshot(format!(
            "Failed to open beta audit event log {}: {e}",
            path.display()
        ))
    })?;

    let reader = BufReader::new(file);
    let mut previous_chain: Option<ContentHash> = None;
    let mut leaf_hashes = Vec::new();
    let mut computed_chain_head: Option<ContentHash> = None;

    for (index, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| {
            NonoError::Snapshot(format!(
                "Failed to read beta audit event log {}: {e}",
                path.display()
            ))
        })?;
        if line.trim().is_empty() {
            continue;
        }

        let record: BetaAuditEventRecord = serde_json::from_str(&line).map_err(|e| {
            NonoError::Snapshot(format!(
                "Failed to parse beta audit event record {} line {}: {e}",
                path.display(),
                index.saturating_add(1)
            ))
        })?;

        let expected_sequence = leaf_hashes.len() as u64;
        if record.sequence != expected_sequence {
            return Err(NonoError::Snapshot(format!(
                "Beta audit event record sequence mismatch at line {}: expected {}, got {}",
                index.saturating_add(1),
                expected_sequence,
                record.sequence
            )));
        }

        if record.prev_chain != previous_chain {
            return Err(NonoError::Snapshot(format!(
                "Beta audit event record prev_chain mismatch at line {}",
                index.saturating_add(1)
            )));
        }

        match (&record.leaf_nonce, &record.event_json) {
            (Some(nonce_hex), Some(event_json_str)) => {
                if nonce_hex.len() != 32 {
                    return Err(NonoError::Snapshot(format!(
                        "Beta audit event leaf_nonce has wrong length at line {} \
                         (expected 32 hex chars, got {})",
                        index.saturating_add(1),
                        nonce_hex.len()
                    )));
                }
                let mut nonce = [0u8; 16];
                for (i, chunk) in nonce_hex.as_bytes().chunks(2).enumerate() {
                    let hex_str = std::str::from_utf8(chunk).map_err(|e| {
                        NonoError::Snapshot(format!(
                            "Invalid beta nonce hex at line {}: {e}",
                            index.saturating_add(1)
                        ))
                    })?;
                    nonce[i] = u8::from_str_radix(hex_str, 16).map_err(|e| {
                        NonoError::Snapshot(format!(
                            "Invalid beta nonce hex at line {}: {e}",
                            index.saturating_add(1)
                        ))
                    })?;
                }

                serde_json::from_str::<AuditEventPayload>(event_json_str).map_err(|e| {
                    NonoError::Snapshot(format!(
                        "Failed to parse canonical beta audit event JSON at line {}: {e}",
                        index.saturating_add(1)
                    ))
                })?;
                if let Some(ref parsed_event) = record.event {
                    let canonical_bytes = serde_json::to_vec(parsed_event).map_err(|e| {
                        NonoError::Snapshot(format!(
                            "Failed to serialize beta audit event payload at line {}: {e}",
                            index.saturating_add(1)
                        ))
                    })?;
                    if event_json_str.as_bytes() != canonical_bytes.as_slice() {
                        return Err(NonoError::Snapshot(format!(
                            "Beta audit event JSON mismatch at line {}",
                            index.saturating_add(1)
                        )));
                    }
                }

                let leaf_hash = hash_event_beta(&nonce, event_json_str.as_bytes());
                if record.leaf_hash != leaf_hash {
                    return Err(NonoError::Snapshot(format!(
                        "Beta audit event leaf hash mismatch at line {}",
                        index.saturating_add(1)
                    )));
                }
            }
            (None, None) => {
                // Undisclosed leaf: chain continuity is verified below using the
                // stored leaf_hash; event content cannot be re-derived.
            }
            _ => {
                return Err(NonoError::Snapshot(format!(
                    "Beta audit event has inconsistent disclosure at line {}: \
                     leaf_nonce and event_json must both be present or both absent",
                    index.saturating_add(1)
                )));
            }
        }

        let chain_hash = hash_chain(previous_chain.as_ref(), &record.leaf_hash);
        if record.chain_hash != chain_hash {
            return Err(NonoError::Snapshot(format!(
                "Beta audit event chain hash mismatch at line {}",
                index.saturating_add(1)
            )));
        }

        previous_chain = Some(chain_hash);
        computed_chain_head = Some(chain_hash);
        leaf_hashes.push(record.leaf_hash);
    }

    let computed_merkle_root = if leaf_hashes.is_empty() {
        None
    } else {
        Some(merkle_root(&leaf_hashes))
    };

    let stored_event_count = stored.map(|s| s.event_count);
    let stored_chain_head = stored.map(|s| s.chain_head);
    let stored_merkle_root = stored.map(|s| s.merkle_root);
    let event_count = leaf_hashes.len() as u64;
    let event_count_matches = stored_event_count
        .map(|count| count == event_count)
        .unwrap_or(true);

    if let Some(stored_head) = stored_chain_head
        && Some(stored_head) != computed_chain_head
    {
        return Err(NonoError::Snapshot(
            "Beta audit log chain head mismatch".to_string(),
        ));
    }

    if let Some(stored_root) = stored_merkle_root
        && Some(stored_root) != computed_merkle_root
    {
        return Err(NonoError::Snapshot(
            "Beta audit log Merkle root mismatch".to_string(),
        ));
    }

    Ok(AuditVerificationResult {
        hash_algorithm: AUDIT_HASH_ALGORITHM.to_string(),
        merkle_scheme: MERKLE_SCHEME_BETA.to_string(),
        event_count,
        computed_chain_head,
        computed_merkle_root,
        stored_event_count,
        stored_chain_head,
        stored_merkle_root,
        event_count_matches,
        records_verified: true,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::AccessMode;
    use crate::supervisor::{ApprovalDecision, ApprovalRequest};
    use crate::undo::{ExecutableIdentity, NetworkAuditDecision, NetworkAuditMode};
    use std::io::BufReader;
    use std::time::{Duration, UNIX_EPOCH};

    #[derive(Serialize)]
    struct ExampleExtension {
        value: u64,
        note: &'static str,
    }

    #[test]
    fn extension_events_are_chained_verified_and_read_back_unrecognized() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started("2026-04-21T00:00:00Z".to_string(), vec!["pwd".to_string()])
            .unwrap();
        recorder
            .record_extension_event(
                "example_extension",
                &ExampleExtension {
                    value: 7,
                    note: "z",
                },
            )
            .unwrap();
        recorder
            .record_session_ended("2026-04-21T00:00:01Z".to_string(), 0)
            .unwrap();
        let summary = recorder.finalize().unwrap();
        let result = verify_audit_log(dir.path(), Some(&summary)).unwrap();
        assert_eq!(result.event_count, 3);

        let text = std::fs::read_to_string(dir.path().join(AUDIT_EVENTS_FILENAME)).unwrap();
        let line = text.lines().nth(1).unwrap();
        let record: AuditEventRecord = serde_json::from_str(line).unwrap();
        assert!(record.event.is_unrecognized());
        // The type comes first, then the payload's fields in their order.
        assert_eq!(
            record.event_json.as_deref(),
            Some(r#"{"type":"example_extension","value":7,"note":"z"}"#)
        );
    }

    #[test]
    fn extension_events_cannot_take_a_library_event_type() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        let payload = ExampleExtension {
            value: 1,
            note: "x",
        };
        for reserved in [
            "session_started",
            "session_ended",
            "capability_decision",
            "url_open",
            "network",
            "sandbox_runtime",
            "command_policy",
        ] {
            let err = recorder
                .record_extension_event(reserved, &payload)
                .err()
                .unwrap_or_else(|| panic!("{reserved} was accepted"));
            assert!(err.to_string().contains("reserved"), "{reserved}: {err}");
        }
        for malformed in [
            "",
            "Upper",
            "1st",
            "with-dash",
            "space here",
            &"a".repeat(65),
        ] {
            assert!(
                recorder
                    .record_extension_event(malformed, &payload)
                    .is_err(),
                "{malformed:?} was accepted"
            );
        }
        // Nothing was written.
        assert_eq!(recorder.event_count(), 0);
    }

    #[test]
    fn extension_payloads_must_be_objects_without_a_type_field() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        assert!(
            recorder
                .record_extension_event("example_extension", &5u32)
                .is_err()
        );
        assert!(
            recorder
                .record_extension_event(
                    "example_extension",
                    &serde_json::json!({ "type": "session_ended" })
                )
                .is_err()
        );
        assert_eq!(recorder.event_count(), 0);
    }

    #[test]
    fn extension_events_are_refused_after_the_session_ends() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_ended("2026-04-21T00:00:01Z".to_string(), 0)
            .unwrap();
        let payload = ExampleExtension {
            value: 1,
            note: "x",
        };
        assert!(
            recorder
                .record_extension_event("example_extension", &payload)
                .is_err()
        );
    }

    #[cfg(unix)]
    fn shared_event(recorder: &mut AuditRecorder, n: u64) {
        recorder
            .record_decision_acknowledgement(format!("req-{n}"), true, "host".to_string())
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn shared_recorders_extend_one_chain() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = AuditRecorder::open_shared(dir.path().to_path_buf()).unwrap();
        let mut b = AuditRecorder::open_shared(dir.path().to_path_buf()).unwrap();
        for n in 0..6 {
            let recorder = if n % 2 == 0 { &mut a } else { &mut b };
            shared_event(recorder, n);
        }
        let summary = b.finalize().unwrap();
        let result = verify_audit_log(dir.path(), Some(&summary)).unwrap();
        assert!(result.records_verified);
        assert_eq!(result.event_count, 6);
    }

    #[cfg(unix)]
    #[test]
    fn shared_recorder_continues_an_existing_chain() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut first = AuditRecorder::open_shared(dir.path().to_path_buf()).unwrap();
            shared_event(&mut first, 0);
            shared_event(&mut first, 1);
        }
        let mut second = AuditRecorder::open_shared(dir.path().to_path_buf()).unwrap();
        assert_eq!(second.next_sequence(), 2);
        shared_event(&mut second, 2);
        let summary = second.finalize().unwrap();
        let result = verify_audit_log(dir.path(), Some(&summary)).unwrap();
        assert!(result.records_verified);
        assert_eq!(result.event_count, 3);
    }

    #[cfg(unix)]
    #[test]
    fn shared_recorder_continues_a_chain_written_by_a_plain_recorder() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut plain = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
            shared_event(&mut plain, 0);
        }
        let mut shared = AuditRecorder::open_shared(dir.path().to_path_buf()).unwrap();
        shared_event(&mut shared, 1);
        let result = verify_audit_log(dir.path(), None).unwrap();
        assert!(result.records_verified);
        assert_eq!(result.event_count, 2);
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_shared_writers_keep_the_chain_linear() {
        let dir = tempfile::tempdir().unwrap();
        let writers: Vec<_> = (0..4)
            .map(|_| {
                let path = dir.path().to_path_buf();
                std::thread::spawn(move || {
                    let mut recorder = AuditRecorder::open_shared(path).unwrap();
                    for n in 0..25 {
                        shared_event(&mut recorder, n);
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        let result = verify_audit_log(dir.path(), None).unwrap();
        assert!(result.records_verified);
        assert_eq!(result.event_count, 100);
    }

    #[cfg(unix)]
    #[test]
    fn shared_recorder_refuses_a_tampered_log() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut recorder = AuditRecorder::open_shared(dir.path().to_path_buf()).unwrap();
            shared_event(&mut recorder, 0);
            shared_event(&mut recorder, 1);
        }
        let path = dir.path().join(AUDIT_EVENTS_FILENAME);
        let original = std::fs::read_to_string(&path).unwrap();
        let tampered = original.replacen("req-0", "req-9", 2);
        assert_ne!(original, tampered);
        std::fs::write(&path, tampered).unwrap();
        assert!(matches!(
            AuditRecorder::open_shared(dir.path().to_path_buf()),
            Err(NonoError::AuditLedgerCorrupt { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn shared_recorder_refuses_a_log_replaced_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = AuditRecorder::open_shared(dir.path().to_path_buf()).unwrap();
        shared_event(&mut writer, 0);
        let path = dir.path().join(AUDIT_EVENTS_FILENAME);
        // Replace the log the way `sed -i` or a rotation would: write a new
        // file and rename it over the path.
        let replacement = dir.path().join("replacement.ndjson");
        std::fs::copy(&path, &replacement).unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(matches!(
            writer.record_decision_acknowledgement("req-1".to_string(), true, "host".to_string()),
            Err(NonoError::Snapshot(message)) if message.contains("replaced")
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn shared_recorder_refuses_to_append_after_a_truncated_record() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = AuditRecorder::open_shared(dir.path().to_path_buf()).unwrap();
        shared_event(&mut writer, 0);
        let path = dir.path().join(AUDIT_EVENTS_FILENAME);
        // Another writer appends half a record.
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(br#"{"sequence":1,"prev_chain""#).unwrap();
        drop(file);
        let before = std::fs::read(&path).unwrap();
        assert!(matches!(
            writer.record_decision_acknowledgement("req-1".to_string(), true, "host".to_string()),
            Err(NonoError::AuditLedgerCorrupt { .. })
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn recorder_produces_integrity_summary() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started("2026-04-21T00:00:00Z".to_string(), vec!["pwd".to_string()])
            .unwrap();
        recorder
            .record_session_ended("2026-04-21T00:00:01Z".to_string(), 0)
            .unwrap();

        let summary = recorder.finalize().unwrap();
        assert_eq!(summary.event_count, 2);
        assert_eq!(summary.hash_algorithm, AUDIT_HASH_ALGORITHM);
    }

    #[test]
    fn record_session_started_scrubs_command_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started(
                "2026-04-21T00:00:00Z".to_string(),
                vec![
                    "curl".to_string(),
                    "--password".to_string(),
                    "real-password".to_string(),
                    "-H".to_string(),
                    "Authorization: Bearer real-token".to_string(),
                    "https://example.com/api?token=query-secret".to_string(),
                ],
            )
            .unwrap();

        let contents = std::fs::read_to_string(dir.path().join(AUDIT_EVENTS_FILENAME)).unwrap();

        assert!(contents.contains("[REDACTED]"));
        assert!(!contents.contains("real-password"));
        assert!(!contents.contains("real-token"));
        assert!(!contents.contains("query-secret"));
    }

    #[test]
    fn verifier_round_trips_all_current_audit_event_payload_variants() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started(
                "2026-04-21T00:00:00Z".to_string(),
                vec!["claude".to_string(), "--debug".to_string()],
            )
            .unwrap();
        recorder
            .record_capability_decision(AuditEntry {
                timestamp: UNIX_EPOCH + Duration::from_secs(5),
                request: ApprovalRequest::Capability {
                    request_id: "req-1".to_string(),
                    path: PathBuf::from("/tmp/example"),
                    access: AccessMode::ReadWrite,
                    reason: Some("need scratch space".to_string()),
                    child_pid: 42,
                    session_id: "sess-1".to_string(),
                },
                decision: ApprovalDecision::Denied {
                    reason: "outside policy".to_string(),
                },
                backend: "terminal".to_string(),
                duration_ms: 12,
            })
            .unwrap();
        recorder
            .record_open_url(
                UrlOpenRequest {
                    request_id: "open-1".to_string(),
                    url: "https://example.com/callback".to_string(),
                    child_pid: 42,
                    session_id: "sess-1".to_string(),
                },
                false,
                Some("blocked".to_string()),
            )
            .unwrap();
        recorder
            .record_network_event(NetworkAuditEvent {
                timestamp_unix_ms: 123,
                mode: NetworkAuditMode::Reverse,
                decision: NetworkAuditDecision::Deny,
                route_id: None,
                auth_mechanism: None,
                auth_outcome: None,
                managed_credential_active: None,
                injection_mode: None,
                denial_category: None,
                endpoint_policy_action: None,
                endpoint_policy_rule: None,
                endpoint_operation: None,
                endpoint_protocol: None,
                approval_backend: None,
                credential_capture_action: None,
                credential_capture_name: None,
                credential_capture_command: None,
                credential_capture_argv: None,
                credential_capture_exit_status: None,
                credential_capture_duration_ms: None,
                credential_capture_stdout_bytes: None,
                credential_capture_stderr: None,
                credential_capture_cache_scope: None,
                credential_capture_output_format: None,
                credential_capture_header_names: None,
                credential_capture_stdin_mode: None,
                credential_capture_interactive: None,
                spiffe_context: None,
                target: "api.example.com".to_string(),
                upstream: None,
                port: Some(443),
                method: Some("POST".to_string()),
                path: Some("/v1/chat".to_string()),
                status: Some(403),
                reason: Some("policy".to_string()),
            })
            .unwrap();
        recorder
            .record_decision_acknowledgement("req-1".to_string(), true, "host".to_string())
            .unwrap();
        recorder
            .record_decision_outcome(
                "req-1".to_string(),
                crate::supervisor::remote::DecisionOutcome::Applied,
            )
            .unwrap();
        recorder
            .record_session_ended("2026-04-21T00:00:01Z".to_string(), 7)
            .unwrap();

        let summary = recorder.finalize().unwrap();
        let verified = verify_audit_log(dir.path(), Some(&summary)).unwrap();
        assert_eq!(verified.event_count, 7);
        assert_eq!(verified.merkle_scheme, "alpha");
        assert!(verified.records_verified);
    }

    /// A payload a newer nono might write, unknown to this build.
    const FUTURE_EVENT_JSON: &str =
        r#"{"type":"future_kind","index":3,"detail":{"sha256":"abc","note":"x"}}"#;

    /// Write `session_started`, then one raw record carrying `event_json` with
    /// `event` as its readable payload, chained as a newer recorder would.
    /// Returns the integrity summary for the two-record log.
    fn write_log_with_raw_record(
        dir: &Path,
        event_json: Option<&str>,
        event: &str,
    ) -> AuditIntegritySummary {
        let mut recorder = AuditRecorder::new(dir.to_path_buf()).unwrap();
        recorder
            .record_session_started("2026-04-21T00:00:00Z".to_string(), vec!["pwd".to_string()])
            .unwrap();
        let first = recorder.finalize().unwrap();
        drop(recorder);

        let hashed = event_json.unwrap_or(event);
        let leaf = hash_event(hashed.as_bytes());
        let chain = hash_chain(Some(&first.chain_head), &leaf);
        let mut record = serde_json::json!({
            "sequence": 1,
            "prev_chain": first.chain_head,
            "leaf_hash": leaf,
            "chain_hash": chain,
            "event": serde_json::from_str::<serde_json::Value>(event).unwrap(),
        });
        if let Some(raw) = event_json {
            record["event_json"] = serde_json::Value::String(raw.to_string());
        }
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join(AUDIT_EVENTS_FILENAME))
            .unwrap();
        writeln!(file, "{}", serde_json::to_string(&record).unwrap()).unwrap();

        let first_leaf = hash_event(
            &serde_json::to_vec(&AuditEventPayload::SessionStarted {
                started: "2026-04-21T00:00:00Z".to_string(),
                command: vec!["pwd".to_string()],
                redaction_policy: None,
            })
            .unwrap(),
        );
        AuditIntegritySummary {
            hash_algorithm: AUDIT_HASH_ALGORITHM.to_string(),
            event_count: 2,
            chain_head: chain,
            merkle_root: merkle_root(&[first_leaf, leaf]),
        }
    }

    #[test]
    fn verifier_accepts_payload_types_from_newer_releases() {
        let dir = tempfile::tempdir().unwrap();
        let summary =
            write_log_with_raw_record(dir.path(), Some(FUTURE_EVENT_JSON), FUTURE_EVENT_JSON);

        let verified = verify_audit_log(dir.path(), Some(&summary)).unwrap();
        assert!(verified.records_verified);
        assert_eq!(verified.event_count, 2);
        assert_eq!(verified.computed_chain_head, Some(summary.chain_head));
    }

    #[test]
    fn verifier_accepts_unknown_payload_with_reordered_event_object() {
        // `event` and `event_json` are compared as JSON values, so key order in
        // the readable copy does not matter; the hash covers `event_json`.
        let dir = tempfile::tempdir().unwrap();
        let reordered = r#"{"detail":{"note":"x","sha256":"abc"},"index":3,"type":"future_kind"}"#;
        let summary = write_log_with_raw_record(dir.path(), Some(FUTURE_EVENT_JSON), reordered);

        assert!(verify_audit_log(dir.path(), Some(&summary)).is_ok());
    }

    #[test]
    fn verifier_rejects_unknown_payload_whose_event_diverges_from_event_json() {
        let dir = tempfile::tempdir().unwrap();
        let tampered = r#"{"type":"future_kind","index":4,"detail":{"sha256":"abc","note":"x"}}"#;
        write_log_with_raw_record(dir.path(), Some(FUTURE_EVENT_JSON), tampered);

        let err = verify_audit_log(dir.path(), None).err().unwrap();
        assert!(err.to_string().contains("JSON mismatch"), "{err}");
    }

    #[test]
    fn verifier_rejects_unknown_payload_without_event_json() {
        let dir = tempfile::tempdir().unwrap();
        write_log_with_raw_record(dir.path(), None, FUTURE_EVENT_JSON);

        let err = verify_audit_log(dir.path(), None).err().unwrap();
        assert!(err.to_string().contains("no canonical event_json"), "{err}");
    }

    #[test]
    fn verifier_rejects_unknown_event_json_under_known_event() {
        // A known readable payload must not hide an unknown hashed one.
        let dir = tempfile::tempdir().unwrap();
        let known = r#"{"type":"session_ended","ended":"2026-04-21T00:00:01Z","exit_code":0}"#;
        write_log_with_raw_record(dir.path(), Some(FUTURE_EVENT_JSON), known);

        let err = verify_audit_log(dir.path(), None).err().unwrap();
        assert!(err.to_string().contains("JSON mismatch"), "{err}");
    }

    #[test]
    fn verifier_rejects_known_event_json_under_unknown_event() {
        let dir = tempfile::tempdir().unwrap();
        let known = r#"{"type":"session_ended","ended":"2026-04-21T00:00:01Z","exit_code":0}"#;
        write_log_with_raw_record(dir.path(), Some(known), FUTURE_EVENT_JSON);

        let err = verify_audit_log(dir.path(), None).err().unwrap();
        assert!(err.to_string().contains("JSON mismatch"), "{err}");
    }

    #[test]
    fn known_payload_type_with_malformed_fields_still_fails_to_parse() {
        let malformed = r#"{"type":"session_ended","ended":"2026-04-21T00:00:01Z"}"#;
        assert!(serde_json::from_str::<AuditEventPayload>(malformed).is_err());
        let unknown = serde_json::from_str::<AuditEventPayload>(FUTURE_EVENT_JSON).unwrap();
        assert!(unknown.is_unrecognized());
    }

    #[test]
    fn unrecognized_payload_cannot_be_serialized() {
        assert!(serde_json::to_vec(&AuditEventPayload::Unrecognized).is_err());
    }

    #[test]
    fn recorder_refuses_events_after_session_ended() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started("2026-04-21T00:00:00Z".to_string(), vec!["pwd".to_string()])
            .unwrap();
        recorder
            .record_session_ended("2026-04-21T00:00:01Z".to_string(), 0)
            .unwrap();
        let summary = recorder.finalize().unwrap();

        assert!(
            recorder
                .record_session_ended("2026-04-21T00:00:02Z".to_string(), 0)
                .is_err()
        );
        assert_eq!(recorder.event_count(), 2);
        let verified = verify_audit_log(dir.path(), Some(&summary)).unwrap();
        assert_eq!(verified.event_count, 2);
    }

    #[test]
    fn verifier_rejects_alpha_records_missing_event_json() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started("2026-04-21T00:00:00Z".to_string(), vec!["pwd".to_string()])
            .unwrap();
        recorder
            .record_session_ended("2026-04-21T00:00:01Z".to_string(), 0)
            .unwrap();

        let path = dir.path().join(AUDIT_EVENTS_FILENAME);
        let contents = std::fs::read_to_string(&path).unwrap();
        let rewritten = contents
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let mut record: AuditEventRecord = serde_json::from_str(line).unwrap();
                record.event_json = None;
                serde_json::to_string(&record).unwrap()
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, format!("{rewritten}\n")).unwrap();

        let summary = recorder.finalize().unwrap();
        let err = match verify_audit_log(dir.path(), Some(&summary)) {
            Ok(_) => panic!("alpha verification should reject records missing event_json"),
            Err(err) => err,
        };
        assert!(
            err.to_string()
                .contains("missing canonical event_json bytes")
        );
    }

    #[test]
    fn inclusion_proof_round_trips_each_leaf() {
        let leaves = vec![
            ContentHash::from_bytes([1; 32]),
            ContentHash::from_bytes([2; 32]),
            ContentHash::from_bytes([3; 32]),
            ContentHash::from_bytes([4; 32]),
            ContentHash::from_bytes([5; 32]),
        ];
        let root = merkle_root(&leaves);

        for index in 0..leaves.len() {
            let proof = build_inclusion_proof(&leaves, index).unwrap();
            assert_eq!(proof.merkle_root, root);
            assert_eq!(proof.leaf_hash, leaves[index]);
            assert!(verify_inclusion_proof(&proof));
        }
    }

    #[test]
    fn inclusion_proof_rejects_tampered_leaf() {
        let leaves = vec![
            ContentHash::from_bytes([1; 32]),
            ContentHash::from_bytes([2; 32]),
            ContentHash::from_bytes([3; 32]),
        ];
        let mut proof = build_inclusion_proof(&leaves, 1).unwrap();
        proof.leaf_hash = ContentHash::from_bytes([9; 32]);

        assert!(!verify_inclusion_proof(&proof));
    }

    fn command_policy_event(command: &str, decision: &str) -> CommandPolicyAuditEvent {
        CommandPolicyAuditEvent {
            timestamp: "2026-04-21T00:00:00Z".to_string(),
            session_id: Some("sess-1".to_string()),
            command: command.to_string(),
            caller: "session".to_string(),
            caller_kind: Some("session".to_string()),
            caller_command: None,
            caller_pid: Some(41),
            shim_pid: Some(42),
            session_root_pid: Some(41),
            decision: decision.to_string(),
            reason: None,
            stdio_mode: "direct_fds".to_string(),
            argv_hash: "argv-hash".to_string(),
            env_name_hash: "env-hash".to_string(),
            cwd_hash: "cwd-hash".to_string(),
            argv_display: vec![command.to_string()],
            env_names_display: Vec::new(),
            env_display: Vec::new(),
            cwd_display: "/work".to_string(),
            exit_code: None,
            stdio: None,
        }
    }

    #[test]
    fn summary_counts_one_invocation_per_terminal_decision() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        // One invocation passes the gate and runs; a second is refused at it.
        // Three events, two invocations.
        recorder
            .record_command_policy_event(
                command_policy_event("gh", "invocation_allowed"),
                CommandPolicyOutcome::Pending,
            )
            .unwrap();
        recorder
            .record_command_policy_event(
                command_policy_event("gh", "allowed"),
                CommandPolicyOutcome::Allowed,
            )
            .unwrap();
        recorder
            .record_command_policy_event(
                command_policy_event("gh", "invocation_denied"),
                CommandPolicyOutcome::Denied,
            )
            .unwrap();

        let summary = recorder.command_policy_summary().unwrap();
        assert_eq!(summary.event_count, 3);
        assert_eq!(summary.invocation_count, 2);
        assert_eq!(summary.commands.len(), 1);
        assert_eq!(summary.commands[0].command, "gh");
        assert_eq!(summary.commands[0].allowed, 1);
        assert_eq!(summary.commands[0].denied, 1);
        assert_eq!(summary.commands[0].other, 0);
    }

    #[test]
    fn mediation_active_is_summarized_without_any_invocation() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started("2026-04-21T00:00:00Z".to_string(), vec!["pwd".to_string()])
            .unwrap();
        recorder
            .record_sandbox_runtime_event(SandboxRuntimeAuditEvent {
                timestamp: "2026-04-21T00:00:00Z".to_string(),
                platform: "linux".to_string(),
                landlock_abi: Some("v5".to_string()),
                landlock_execute_enforced: Some(true),
                tool_sandbox_active: true,
            })
            .unwrap();

        let summary = recorder.command_policy_summary().unwrap();
        assert!(summary.mediation_active);
        assert_eq!(summary.event_count, 0);
        assert!(summary.commands.is_empty());
    }

    #[test]
    fn a_session_without_mediation_has_no_summary() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started("2026-04-21T00:00:00Z".to_string(), vec!["pwd".to_string()])
            .unwrap();
        recorder
            .record_sandbox_runtime_event(SandboxRuntimeAuditEvent {
                timestamp: "2026-04-21T00:00:00Z".to_string(),
                platform: "linux".to_string(),
                landlock_abi: Some("v5".to_string()),
                landlock_execute_enforced: Some(true),
                tool_sandbox_active: false,
            })
            .unwrap();

        assert!(recorder.command_policy_summary().is_none());
    }

    /// A failed append refuses one command but leaves the session running to
    /// finalize, and `session.json` presents its rollup as a digest-covered
    /// claim about the log. Counting an event the log never received would
    /// make that claim unverifiable against a refold of the log.
    #[test]
    fn an_append_failure_is_left_out_of_the_rollup() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = AuditRecorder::new(dir.path().to_path_buf()).unwrap();
        // A read-only handle to the same log fails every write without
        // disturbing the rest of the recorder's state.
        recorder.file = File::open(dir.path().join(AUDIT_EVENTS_FILENAME)).unwrap();

        assert!(
            recorder
                .record_sandbox_runtime_event(SandboxRuntimeAuditEvent {
                    timestamp: "2026-04-21T00:00:00Z".to_string(),
                    platform: "linux".to_string(),
                    landlock_abi: Some("v5".to_string()),
                    landlock_execute_enforced: Some(true),
                    tool_sandbox_active: true,
                })
                .is_err()
        );
        assert!(
            recorder
                .record_command_policy_event(
                    command_policy_event("gh", "allowed"),
                    CommandPolicyOutcome::Allowed,
                )
                .is_err()
        );

        assert!(recorder.command_policy_summary().is_none());
    }

    #[test]
    fn summary_bounds_distinct_commands() {
        let mut builder = CommandPolicySummaryBuilder::new();
        let overflow = COMMAND_POLICY_SUMMARY_MAX_COMMANDS.saturating_add(10);
        for index in 0..overflow {
            builder.observe(
                &command_policy_event(&format!("cmd-{index:04}"), "denied"),
                CommandPolicyOutcome::Denied,
            );
        }
        let summary = builder.finish().unwrap();

        assert_eq!(summary.commands.len(), COMMAND_POLICY_SUMMARY_MAX_COMMANDS);
        assert_eq!(summary.event_count, overflow as u64);
        // Totals stay honest even for commands dropped from the rollup.
        assert_eq!(summary.invocation_count, overflow as u64);
        assert!(summary.truncated);
    }

    #[test]
    fn session_digest_covers_the_command_policy_summary() {
        let baseline = sample_metadata("20260421-200000-11111");
        let baseline_digest = compute_session_digest(&baseline).unwrap();

        let mut with_summary = baseline.clone();
        with_summary.command_policy_summary = Some(CommandPolicySummary {
            mediation_active: true,
            event_count: 2,
            invocation_count: 1,
            commands: vec![CommandPolicyCommandSummary {
                command: "gh".to_string(),
                allowed: 0,
                denied: 1,
                other: 0,
            }],
            truncated: false,
        });
        let with_summary_digest = compute_session_digest(&with_summary).unwrap();
        assert_ne!(baseline_digest, with_summary_digest);

        let mut tampered = with_summary.clone();
        if let Some(summary) = tampered.command_policy_summary.as_mut() {
            summary.commands[0].denied = 0;
            summary.commands[0].allowed = 1;
        }
        assert_ne!(
            compute_session_digest(&tampered).unwrap(),
            with_summary_digest
        );
    }

    fn sample_metadata(id: &str) -> SessionMetadata {
        SessionMetadata {
            session_id: id.to_string(),
            started: "2026-04-21T20:00:00Z".to_string(),
            ended: Some("2026-04-21T20:00:01Z".to_string()),
            command: vec!["/bin/pwd".to_string()],
            executable_identity: None,
            tracked_paths: vec![PathBuf::from("/tmp/work")],
            snapshot_count: 0,
            exit_code: Some(0),
            merkle_roots: Vec::new(),
            network_events: Vec::new(),
            audit_event_count: 2,
            audit_integrity: None,
            audit_attestation: None,
            command_policy_summary: None,
        }
    }

    #[test]
    fn ledger_appends_and_verifies_session_digest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.ndjson");
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .unwrap();

        let meta = sample_metadata("20260421-200000-11111");
        append_session_to_ledger_file(&mut file, &meta).unwrap();

        let reader = BufReader::new(std::fs::File::open(&path).unwrap());
        let verified = verify_session_in_ledger_reader(reader, &meta).unwrap();
        assert!(verified.session_found);
        assert!(verified.session_digest_matches);
        assert!(verified.ledger_chain_verified);
        assert_eq!(verified.entry_count, 1);
    }

    #[test]
    fn ledger_rejects_malformed_session_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.ndjson");
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        let meta = sample_metadata("real-token\\|real-key");

        let err = match append_session_to_ledger_file(&mut file, &meta) {
            Ok(_) => panic!("malformed session id should be rejected"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("invalid audit session id"));
    }

    #[test]
    fn session_digest_changes_when_protected_fields_change() {
        let base = SessionMetadata {
            session_id: "20260421-200000-11111".to_string(),
            started: "2026-04-21T20:00:00Z".to_string(),
            ended: Some("2026-04-21T20:00:01Z".to_string()),
            command: vec!["/bin/pwd".to_string()],
            executable_identity: Some(ExecutableIdentity {
                resolved_path: PathBuf::from("/bin/pwd"),
                sha256: ContentHash::from_bytes([9; 32]),
            }),
            tracked_paths: vec![PathBuf::from("/tmp/work")],
            snapshot_count: 3,
            exit_code: Some(7),
            merkle_roots: vec![ContentHash::from_bytes([1; 32])],
            network_events: vec![NetworkAuditEvent {
                timestamp_unix_ms: 5,
                mode: NetworkAuditMode::Connect,
                decision: NetworkAuditDecision::Allow,
                route_id: None,
                auth_mechanism: None,
                auth_outcome: None,
                managed_credential_active: None,
                injection_mode: None,
                denial_category: None,
                endpoint_policy_action: None,
                endpoint_policy_rule: None,
                endpoint_operation: None,
                endpoint_protocol: None,
                approval_backend: None,
                credential_capture_action: None,
                credential_capture_name: None,
                credential_capture_command: None,
                credential_capture_argv: None,
                credential_capture_exit_status: None,
                credential_capture_duration_ms: None,
                credential_capture_stdout_bytes: None,
                credential_capture_stderr: None,
                credential_capture_cache_scope: None,
                credential_capture_output_format: None,
                credential_capture_header_names: None,
                credential_capture_stdin_mode: None,
                credential_capture_interactive: None,
                spiffe_context: None,
                target: "example.com".to_string(),
                upstream: None,
                port: Some(443),
                method: Some("GET".to_string()),
                path: Some("/".to_string()),
                status: Some(200),
                reason: None,
            }],
            audit_event_count: 9,
            audit_integrity: Some(AuditIntegritySummary {
                hash_algorithm: "sha256".to_string(),
                event_count: 9,
                chain_head: ContentHash::from_bytes([2; 32]),
                merkle_root: ContentHash::from_bytes([3; 32]),
            }),
            audit_attestation: None,
            command_policy_summary: None,
        };
        let base_digest = compute_session_digest(&base).unwrap();

        let mut changed = base.clone();
        changed.session_id.push('x');
        assert_ne!(base_digest, compute_session_digest(&changed).unwrap());

        let mut changed = base.clone();
        changed.network_events[0].target = "other.example.com".to_string();
        assert_ne!(base_digest, compute_session_digest(&changed).unwrap());

        let mut changed = base.clone();
        changed.audit_integrity = Some(AuditIntegritySummary {
            hash_algorithm: "sha256".to_string(),
            event_count: 9,
            chain_head: ContentHash::from_bytes([8; 32]),
            merkle_root: ContentHash::from_bytes([3; 32]),
        });
        assert_ne!(base_digest, compute_session_digest(&changed).unwrap());
    }

    #[test]
    fn audit_attestation_bundle_round_trips_in_core() {
        let key_pair = crate::trust::generate_signing_key().unwrap();
        let key_id = crate::trust::key_id_hex(&key_pair).unwrap();
        let public_key = crate::trust::export_public_key(&key_pair).unwrap();
        let public_key_b64 = crate::trust::base64::base64_encode(public_key.as_bytes());

        let mut meta = sample_metadata("20260421-200000-11111");
        meta.audit_integrity = Some(AuditIntegritySummary {
            hash_algorithm: AUDIT_HASH_ALGORITHM.to_string(),
            event_count: 2,
            chain_head: ContentHash::from_bytes([0x11; 32]),
            merkle_root: ContentHash::from_bytes([0x22; 32]),
        });

        let (bundle_json, summary) = sign_audit_attestation_bundle(
            &meta,
            &key_pair,
            &key_id,
            &public_key_b64,
            &crate::ScrubPolicy::secure_default(),
        )
        .unwrap();
        meta.audit_attestation = Some(summary);

        let bundle_path = Path::new("audit-attestation.bundle");
        let bundle = crate::trust::load_bundle_from_str(&bundle_json, bundle_path).unwrap();
        let verified = verify_audit_attestation_bundle(
            &bundle,
            bundle_path,
            &meta,
            Some(public_key.as_bytes()),
        )
        .unwrap();

        assert!(verified.present);
        assert!(verified.key_id_matches);
        assert!(verified.signature_verified);
        assert!(verified.merkle_root_matches);
        assert!(verified.session_id_matches);
        assert_eq!(verified.expected_public_key_matches, Some(true));
        assert!(verified.verification_error.is_none());

        let mut tampered_bundle_value: serde_json::Value =
            serde_json::from_str(&bundle_json).unwrap();
        tampered_bundle_value["dsseEnvelope"]["payload"] =
            serde_json::Value::String(crate::trust::base64::base64_encode(b"tampered"));
        let tampered_bundle = crate::trust::load_bundle_from_str(
            &serde_json::to_string(&tampered_bundle_value).unwrap(),
            bundle_path,
        )
        .unwrap();
        let verified = verify_audit_attestation_bundle(
            &tampered_bundle,
            bundle_path,
            &meta,
            Some(public_key.as_bytes()),
        )
        .unwrap();
        assert!(!verified.signature_verified);
        assert_eq!(verified.expected_public_key_matches, None);

        let mut changed = meta.clone();
        changed.audit_integrity = Some(AuditIntegritySummary {
            hash_algorithm: AUDIT_HASH_ALGORITHM.to_string(),
            event_count: 3,
            chain_head: ContentHash::from_bytes([0x11; 32]),
            merkle_root: ContentHash::from_bytes([0x22; 32]),
        });
        let verified = verify_audit_attestation_bundle(
            &bundle,
            bundle_path,
            &changed,
            Some(public_key.as_bytes()),
        )
        .unwrap();
        assert!(!verified.signature_verified);
        assert_eq!(verified.expected_public_key_matches, Some(true));
        assert!(
            verified
                .verification_error
                .as_deref()
                .is_some_and(|err| err.contains("event_count"))
        );
    }

    /// Golden vectors shared with the Python port in
    /// nono-py/tests/test_audit.py (TestRustGoldenVectors keeps the same
    /// values). If this test fails, the wire format diverged across
    /// language bindings — fix the divergence, never the vector.
    #[test]
    fn rust_compatibility_golden_vectors() {
        let meta = sample_metadata("20260421-200000-11111");
        assert_eq!(
            compute_session_digest(&meta).unwrap().to_string(),
            "3a1ed53d426d6ea2544cec6cf6b95ccdc31fda4570d86931239ee0f7d7d39012"
        );

        // A summary is skipped when absent, so the vector above pins only the
        // encoding every session written before the field existed still hashes
        // under. Without this second vector a port could omit the field
        // entirely and match on every pre-existing session.
        let mut mediated = sample_metadata("20260421-200000-11111");
        mediated.command_policy_summary = Some(CommandPolicySummary {
            mediation_active: true,
            event_count: 3,
            invocation_count: 2,
            commands: vec![CommandPolicyCommandSummary {
                command: "gh".to_string(),
                allowed: 1,
                denied: 1,
                other: 0,
            }],
            truncated: false,
        });
        assert_eq!(
            compute_session_digest(&mediated).unwrap().to_string(),
            "20ed86fc30467af40a12f1b9d70b77f1bf3b11f24bcf7cf1fed094fe84f01b37"
        );

        let dir = tempfile::tempdir().unwrap();
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(dir.path().join("ledger.ndjson"))
            .unwrap();
        let record = append_session_to_ledger_file(&mut file, &meta).unwrap();
        assert_eq!(
            record.chain_hash.to_string(),
            "8b6dbc155d44df05e6b5e9948fb8fff142222b4b41fb37284fb0d1217000e9bb"
        );

        let leaves = vec![
            ContentHash::from_bytes([1; 32]),
            ContentHash::from_bytes([2; 32]),
            ContentHash::from_bytes([3; 32]),
            ContentHash::from_bytes([4; 32]),
            ContentHash::from_bytes([5; 32]),
        ];
        let proof = build_inclusion_proof(&leaves, 2).unwrap();
        assert_eq!(
            serde_json::to_string(&proof).unwrap(),
            concat!(
                r#"{"leaf_index":2,"leaf_count":5,"#,
                r#""leaf_hash":"0303030303030303030303030303030303030303030303030303030303030303","#,
                r#""merkle_root":"87f9319b8dbb3d3fd55d419aabf3c218aafd2dfd82d5e30fb22e8e89c10c0160","#,
                r#""siblings":[{"direction":"right","hash":"0404040404040404040404040404040404040404040404040404040404040404"},"#,
                r#"{"direction":"left","hash":"85fb11ff61817c3aa118af30f054a3ea63c042902722cf8ae35e704fff9624fe"},"#,
                r#"{"direction":"right","hash":"0505050505050505050505050505050505050505050505050505050505050505"}]}"#
            )
        );
    }

    /// Golden vectors for each `AuditEventPayload` variant, shared with nono-py.
    ///
    /// Each case pins the exact JSON emitted by `serde_json::to_string` and the
    /// corresponding alpha leaf hash.  If this test fails the wire format diverged
    /// across language bindings -- fix the divergence, never the vector.
    ///
    /// Companion test in nono-py: `tests/test_audit.py::TestAuditEventPayloadGoldenVectors`
    #[test]
    fn audit_event_payload_golden_vectors() {
        use crate::AccessMode;
        use crate::supervisor::{ApprovalDecision, ApprovalRequest, UrlOpenRequest};
        use crate::undo::{NetworkAuditDecision, NetworkAuditEvent, NetworkAuditMode};
        use std::path::PathBuf;
        use std::time::{Duration, UNIX_EPOCH};

        fn check(
            label: &str,
            payload: &AuditEventPayload,
            expected_json: &str,
            expected_leaf: &str,
        ) {
            let json = serde_json::to_string(payload).unwrap();
            assert_eq!(json, expected_json, "{label}: JSON mismatch");
            let leaf = hash_event(json.as_bytes());
            assert_eq!(
                leaf.to_string(),
                expected_leaf,
                "{label}: leaf hash mismatch"
            );
        }

        check(
            "SessionStarted",
            &AuditEventPayload::SessionStarted {
                started: "2026-04-21T20:00:00Z".to_string(),
                command: vec!["claude".to_string()],
                redaction_policy: None,
            },
            r#"{"type":"session_started","started":"2026-04-21T20:00:00Z","command":["claude"]}"#,
            "c33fec3894d439b2cb313e7b24d142d8a87ce4e839e8c8e66851d14ad7595c69",
        );

        check(
            "SessionEnded",
            &AuditEventPayload::SessionEnded {
                ended: "2026-04-21T20:00:01Z".to_string(),
                exit_code: 0,
            },
            r#"{"type":"session_ended","ended":"2026-04-21T20:00:01Z","exit_code":0}"#,
            "076e559e44135ff9a3d27403d1d6ad389bb04542956a064fc23acb37824c70bb",
        );

        // Note: AuditEntry.timestamp (SystemTime) serializes as
        // {"secs_since_epoch":N,"nanos_since_epoch":M}.  ApprovalDecision uses
        // untagged enum serialization, producing {"Denied":{"reason":"..."}}.
        check(
            "CapabilityDecision",
            &AuditEventPayload::CapabilityDecision {
                entry: crate::supervisor::AuditEntry {
                    timestamp: UNIX_EPOCH + Duration::from_secs(5),
                    request: ApprovalRequest::Capability {
                        request_id: "req-1".to_string(),
                        path: PathBuf::from("/tmp/example"),
                        access: AccessMode::ReadWrite,
                        reason: Some("need scratch space".to_string()),
                        child_pid: 42,
                        session_id: "sess-1".to_string(),
                    },
                    decision: ApprovalDecision::Denied {
                        reason: "outside policy".to_string(),
                    },
                    backend: "terminal".to_string(),
                    duration_ms: 12,
                },
            },
            concat!(
                r#"{"type":"capability_decision","entry":{"timestamp":{"secs_since_epoch":5,"nanos_since_epoch":0},"#,
                r#""request":{"capability_type":"capability","request_id":"req-1","path":"/tmp/example","#,
                r#""access":"ReadWrite","reason":"need scratch space","child_pid":42,"session_id":"sess-1"},"#,
                r#""decision":{"Denied":{"reason":"outside policy"}},"backend":"terminal","duration_ms":12}}"#,
            ),
            "fb0ff01abb9de69f3c50deb6b828a25d941d7541856d81b8fa3da84b95aa125a",
        );

        // Note: UrlOpen.error has no skip_serializing_if, so None serializes as null.
        check(
            "UrlOpen",
            &AuditEventPayload::UrlOpen {
                request: UrlOpenRequest {
                    request_id: "open-1".to_string(),
                    url: "https://example.com/callback".to_string(),
                    child_pid: 42,
                    session_id: "sess-1".to_string(),
                },
                success: true,
                error: None,
            },
            concat!(
                r#"{"type":"url_open","request":{"request_id":"open-1","#,
                r#""url":"https://example.com/callback","child_pid":42,"session_id":"sess-1"},"#,
                r#""success":true,"error":null}"#,
            ),
            "ce74e0fa39cd9c9f74ba3eaf509cf88d2b39b771360f646fae3e385c1ca37f2d",
        );

        check(
            "Network",
            &AuditEventPayload::Network {
                event: Box::new(NetworkAuditEvent {
                    timestamp_unix_ms: 5,
                    mode: NetworkAuditMode::Reverse,
                    decision: NetworkAuditDecision::Deny,
                    route_id: None,
                    auth_mechanism: None,
                    auth_outcome: None,
                    managed_credential_active: None,
                    injection_mode: None,
                    denial_category: None,
                    endpoint_policy_action: None,
                    endpoint_policy_rule: None,
                    endpoint_operation: None,
                    endpoint_protocol: None,
                    approval_backend: None,
                    credential_capture_action: None,
                    credential_capture_name: None,
                    credential_capture_command: None,
                    credential_capture_argv: None,
                    credential_capture_exit_status: None,
                    credential_capture_duration_ms: None,
                    credential_capture_stdout_bytes: None,
                    credential_capture_stderr: None,
                    credential_capture_cache_scope: None,
                    credential_capture_output_format: None,
                    credential_capture_header_names: None,
                    credential_capture_stdin_mode: None,
                    credential_capture_interactive: None,
                    spiffe_context: None,
                    target: "api.example.com".to_string(),
                    upstream: None,
                    port: Some(443),
                    method: Some("POST".to_string()),
                    path: Some("/v1/chat".to_string()),
                    status: Some(403),
                    reason: Some("policy".to_string()),
                }),
            },
            concat!(
                r#"{"type":"network","event":{"timestamp_unix_ms":5,"mode":"reverse","decision":"deny","#,
                r#""target":"api.example.com","port":443,"method":"POST","path":"/v1/chat","status":403,"reason":"policy"}}"#,
            ),
            "629b456dfbf72482f4c68050d40978bdd644947584605f1df4d39346b67875f8",
        );

        check(
            "SandboxRuntime",
            &AuditEventPayload::SandboxRuntime {
                event: SandboxRuntimeAuditEvent {
                    timestamp: "2026-04-21T20:00:00Z".to_string(),
                    platform: "macOS".to_string(),
                    landlock_abi: None,
                    landlock_execute_enforced: None,
                    tool_sandbox_active: false,
                },
            },
            concat!(
                r#"{"type":"sandbox_runtime","event":{"timestamp":"2026-04-21T20:00:00Z","#,
                r#""platform":"macOS","tool_sandbox_active":false}}"#,
            ),
            "de97a52ba94e3201c97dc53ebc51e901ef7b3c965c6bb336365e2fa367522109",
        );

        // Note: CommandPolicy.reason has no skip_serializing_if, so None -> null.
        // env_display uses skip_serializing_if = "Vec::is_empty" so [] is omitted.
        check(
            "CommandPolicy",
            &AuditEventPayload::CommandPolicy {
                event: Box::new(CommandPolicyAuditEvent {
                    timestamp: "2026-04-21T20:00:00Z".to_string(),
                    session_id: Some("sess-1".to_string()),
                    command: "git".to_string(),
                    caller: "session".to_string(),
                    caller_kind: None,
                    caller_command: None,
                    caller_pid: None,
                    shim_pid: None,
                    session_root_pid: None,
                    decision: "allow".to_string(),
                    reason: None,
                    stdio_mode: "piped".to_string(),
                    argv_hash: "aabbcc".to_string(),
                    env_name_hash: "ddeeff".to_string(),
                    cwd_hash: "001122".to_string(),
                    argv_display: vec!["git".to_string(), "status".to_string()],
                    env_names_display: vec![],
                    env_display: vec![],
                    cwd_display: "/home/user".to_string(),
                    exit_code: Some(0),
                    stdio: None,
                }),
            },
            concat!(
                r#"{"type":"command_policy","event":{"timestamp":"2026-04-21T20:00:00Z","session_id":"sess-1","#,
                r#""command":"git","caller":"session","decision":"allow","reason":null,"stdio_mode":"piped","#,
                r#""argv_hash":"aabbcc","env_name_hash":"ddeeff","cwd_hash":"001122","#,
                r#""argv_display":["git","status"],"env_names_display":[],"cwd_display":"/home/user","exit_code":0}}"#,
            ),
            "ae7caf84865bfd686729a67a04fc3fd6af72dbd700eb77403d9f338491c4815d",
        );
    }

    #[test]
    fn beta_recorder_produces_integrity_summary() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = BetaAuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started("2026-04-21T00:00:00Z".to_string(), vec!["pwd".to_string()])
            .unwrap();
        recorder
            .record_session_ended("2026-04-21T00:00:01Z".to_string(), 0)
            .unwrap();

        let summary = recorder.finalize().unwrap();
        assert_eq!(summary.event_count, 2);
        assert_eq!(summary.hash_algorithm, AUDIT_HASH_ALGORITHM);
    }

    #[test]
    fn beta_verifier_round_trips_full_log() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = BetaAuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started(
                "2026-04-21T00:00:00Z".to_string(),
                vec!["claude".to_string(), "--debug".to_string()],
            )
            .unwrap();
        recorder
            .record_session_ended("2026-04-21T00:00:01Z".to_string(), 0)
            .unwrap();

        let summary = recorder.finalize().unwrap();
        let verified = verify_beta_audit_log(dir.path(), Some(&summary)).unwrap();
        assert_eq!(verified.event_count, 2);
        assert_eq!(verified.merkle_scheme, MERKLE_SCHEME_BETA);
        assert!(verified.records_verified);
        assert!(verified.event_count_matches);
    }

    #[test]
    fn beta_verifier_rejects_tampered_leaf_hash() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = BetaAuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started("2026-04-21T00:00:00Z".to_string(), vec!["pwd".to_string()])
            .unwrap();
        recorder
            .record_session_ended("2026-04-21T00:00:01Z".to_string(), 0)
            .unwrap();

        let path = dir.path().join(AUDIT_EVENTS_BETA_FILENAME);
        let contents = std::fs::read_to_string(&path).unwrap();
        let rewritten = contents
            .lines()
            .filter(|line| !line.trim().is_empty())
            .enumerate()
            .map(|(i, line)| {
                let mut record: BetaAuditEventRecord = serde_json::from_str(line).unwrap();
                if i == 0 {
                    // Flip one byte in the leaf hash to simulate tampering.
                    let mut bytes = *record.leaf_hash.as_bytes();
                    bytes[0] ^= 0xff;
                    record.leaf_hash = ContentHash::from_bytes(bytes);
                }
                serde_json::to_string(&record).unwrap()
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, format!("{rewritten}\n")).unwrap();

        let err = match verify_beta_audit_log(dir.path(), None) {
            Ok(_) => panic!("beta verification should reject tampered leaf hash"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("leaf hash mismatch")
                || err.to_string().contains("chain hash mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn beta_verifier_accepts_undisclosed_leaves() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = BetaAuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started("2026-04-21T00:00:00Z".to_string(), vec!["pwd".to_string()])
            .unwrap();
        recorder
            .record_session_ended("2026-04-21T00:00:01Z".to_string(), 0)
            .unwrap();

        let path = dir.path().join(AUDIT_EVENTS_BETA_FILENAME);
        let contents = std::fs::read_to_string(&path).unwrap();
        // Strip leaf_nonce, event_json, and event from the first record to
        // simulate selective disclosure (only the second event is disclosed).
        let rewritten = contents
            .lines()
            .filter(|line| !line.trim().is_empty())
            .enumerate()
            .map(|(i, line)| {
                let mut record: BetaAuditEventRecord = serde_json::from_str(line).unwrap();
                if i == 0 {
                    record.leaf_nonce = None;
                    record.event_json = None;
                    record.event = None;
                }
                serde_json::to_string(&record).unwrap()
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, format!("{rewritten}\n")).unwrap();

        let verified = verify_beta_audit_log(dir.path(), None).unwrap();
        assert_eq!(verified.event_count, 2);
        assert_eq!(verified.merkle_scheme, MERKLE_SCHEME_BETA);
        assert!(verified.records_verified);
    }

    #[test]
    fn beta_verifier_rejects_inconsistent_disclosure() {
        let dir = tempfile::tempdir().unwrap();
        let mut recorder = BetaAuditRecorder::new(dir.path().to_path_buf()).unwrap();
        recorder
            .record_session_started("2026-04-21T00:00:00Z".to_string(), vec!["pwd".to_string()])
            .unwrap();

        let path = dir.path().join(AUDIT_EVENTS_BETA_FILENAME);
        let contents = std::fs::read_to_string(&path).unwrap();
        // Remove leaf_nonce but keep event_json — inconsistent disclosure.
        let rewritten = contents
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let mut record: BetaAuditEventRecord = serde_json::from_str(line).unwrap();
                record.leaf_nonce = None;
                serde_json::to_string(&record).unwrap()
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, format!("{rewritten}\n")).unwrap();

        let err = match verify_beta_audit_log(dir.path(), None) {
            Ok(_) => panic!("beta verification should reject inconsistent disclosure"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("inconsistent disclosure"),
            "unexpected error: {err}"
        );
    }

    /// Golden vectors for the beta event leaf hash, one per `AuditEventPayload`
    /// variant, using a fixed all-zero nonce for reproducibility.
    ///
    /// Each case pins the exact JSON emitted by `serde_json::to_string` and the
    /// corresponding beta leaf hash (nonce = `[0u8; 16]`).  If this test fails
    /// the wire format diverged — fix the divergence, never the vector.
    ///
    /// Companion test in nono-py: `tests/test_audit.py::TestBetaAuditEventPayloadGoldenVectors`
    #[test]
    fn beta_audit_event_payload_golden_vectors() {
        use crate::AccessMode;
        use crate::supervisor::{ApprovalDecision, ApprovalRequest, UrlOpenRequest};
        use crate::undo::{NetworkAuditDecision, NetworkAuditEvent, NetworkAuditMode};
        use std::path::PathBuf;
        use std::time::{Duration, UNIX_EPOCH};

        // Fixed 16-byte all-zero nonce for deterministic golden output.
        let nonce = [0u8; 16];

        fn check_beta(
            label: &str,
            nonce: &[u8; 16],
            payload: &AuditEventPayload,
            expected_json: &str,
            expected_leaf: &str,
        ) {
            let json = serde_json::to_string(payload).unwrap();
            assert_eq!(json, expected_json, "{label}: JSON mismatch");
            let leaf = hash_event_beta(nonce, json.as_bytes());
            assert_eq!(
                leaf.to_string(),
                expected_leaf,
                "{label}: beta leaf hash mismatch"
            );
        }

        check_beta(
            "SessionStarted",
            &nonce,
            &AuditEventPayload::SessionStarted {
                started: "2026-04-21T20:00:00Z".to_string(),
                command: vec!["claude".to_string()],
                redaction_policy: None,
            },
            r#"{"type":"session_started","started":"2026-04-21T20:00:00Z","command":["claude"]}"#,
            "4f235c08aec2888b4e955e1dc7ef9b781a0ce8a1db7216362c5348613b94b43f",
        );

        check_beta(
            "SessionEnded",
            &nonce,
            &AuditEventPayload::SessionEnded {
                ended: "2026-04-21T20:00:01Z".to_string(),
                exit_code: 0,
            },
            r#"{"type":"session_ended","ended":"2026-04-21T20:00:01Z","exit_code":0}"#,
            "1c88edae937a6b3d343b3ceaf6559a1b32a1835bb17d55821d0e3104352d456e",
        );

        check_beta(
            "CapabilityDecision",
            &nonce,
            &AuditEventPayload::CapabilityDecision {
                entry: crate::supervisor::AuditEntry {
                    timestamp: UNIX_EPOCH + Duration::from_secs(5),
                    request: ApprovalRequest::Capability {
                        request_id: "req-1".to_string(),
                        path: PathBuf::from("/tmp/example"),
                        access: AccessMode::ReadWrite,
                        reason: Some("need scratch space".to_string()),
                        child_pid: 42,
                        session_id: "sess-1".to_string(),
                    },
                    decision: ApprovalDecision::Denied {
                        reason: "outside policy".to_string(),
                    },
                    backend: "terminal".to_string(),
                    duration_ms: 12,
                },
            },
            concat!(
                r#"{"type":"capability_decision","entry":{"timestamp":{"secs_since_epoch":5,"nanos_since_epoch":0},"#,
                r#""request":{"capability_type":"capability","request_id":"req-1","path":"/tmp/example","#,
                r#""access":"ReadWrite","reason":"need scratch space","child_pid":42,"session_id":"sess-1"},"#,
                r#""decision":{"Denied":{"reason":"outside policy"}},"backend":"terminal","duration_ms":12}}"#,
            ),
            "f513e29144bf2fa0694d309b0b6fd5e2f355f8dc46e7122b5618ee6ee6c82df2",
        );

        check_beta(
            "UrlOpen",
            &nonce,
            &AuditEventPayload::UrlOpen {
                request: UrlOpenRequest {
                    request_id: "open-1".to_string(),
                    url: "https://example.com/callback".to_string(),
                    child_pid: 42,
                    session_id: "sess-1".to_string(),
                },
                success: true,
                error: None,
            },
            concat!(
                r#"{"type":"url_open","request":{"request_id":"open-1","#,
                r#""url":"https://example.com/callback","child_pid":42,"session_id":"sess-1"},"#,
                r#""success":true,"error":null}"#,
            ),
            "1a5c73fa0cf91dec33f7a577d4f2449c2e9434e29b1a37c23aa6f8d566bb1268",
        );

        check_beta(
            "Network",
            &nonce,
            &AuditEventPayload::Network {
                event: Box::new(NetworkAuditEvent {
                    timestamp_unix_ms: 5,
                    mode: NetworkAuditMode::Reverse,
                    decision: NetworkAuditDecision::Deny,
                    route_id: None,
                    auth_mechanism: None,
                    auth_outcome: None,
                    managed_credential_active: None,
                    injection_mode: None,
                    denial_category: None,
                    endpoint_policy_action: None,
                    endpoint_policy_rule: None,
                    approval_backend: None,
                    credential_capture_action: None,
                    credential_capture_name: None,
                    credential_capture_command: None,
                    credential_capture_argv: None,
                    credential_capture_exit_status: None,
                    credential_capture_duration_ms: None,
                    credential_capture_stdout_bytes: None,
                    credential_capture_stderr: None,
                    credential_capture_cache_scope: None,
                    credential_capture_output_format: None,
                    credential_capture_header_names: None,
                    credential_capture_stdin_mode: None,
                    credential_capture_interactive: None,
                    spiffe_context: None,
                    target: "api.example.com".to_string(),
                    upstream: None,
                    port: Some(443),
                    method: Some("POST".to_string()),
                    path: Some("/v1/chat".to_string()),
                    status: Some(403),
                    reason: Some("policy".to_string()),
                }),
            },
            concat!(
                r#"{"type":"network","event":{"timestamp_unix_ms":5,"mode":"reverse","decision":"deny","#,
                r#""target":"api.example.com","port":443,"method":"POST","path":"/v1/chat","status":403,"reason":"policy"}}"#,
            ),
            "2438ddc67fc2759485421ee771296fa2908fe7fc69a420ba46bb52d48f1666a9",
        );

        check_beta(
            "SandboxRuntime",
            &nonce,
            &AuditEventPayload::SandboxRuntime {
                event: SandboxRuntimeAuditEvent {
                    timestamp: "2026-04-21T20:00:00Z".to_string(),
                    platform: "macOS".to_string(),
                    landlock_abi: None,
                    landlock_execute_enforced: None,
                    tool_sandbox_active: false,
                },
            },
            concat!(
                r#"{"type":"sandbox_runtime","event":{"timestamp":"2026-04-21T20:00:00Z","#,
                r#""platform":"macOS","tool_sandbox_active":false}}"#,
            ),
            "6c3ae67761102a34b79529dc04f7b9965aaa3f22331856778f7fe2b38394b62d",
        );

        check_beta(
            "CommandPolicy",
            &nonce,
            &AuditEventPayload::CommandPolicy {
                event: Box::new(CommandPolicyAuditEvent {
                    timestamp: "2026-04-21T20:00:00Z".to_string(),
                    session_id: Some("sess-1".to_string()),
                    command: "git".to_string(),
                    caller: "session".to_string(),
                    caller_kind: None,
                    caller_command: None,
                    caller_pid: None,
                    shim_pid: None,
                    session_root_pid: None,
                    decision: "allow".to_string(),
                    reason: None,
                    stdio_mode: "piped".to_string(),
                    argv_hash: "aabbcc".to_string(),
                    env_name_hash: "ddeeff".to_string(),
                    cwd_hash: "001122".to_string(),
                    argv_display: vec!["git".to_string(), "status".to_string()],
                    env_names_display: vec![],
                    env_display: vec![],
                    cwd_display: "/home/user".to_string(),
                    exit_code: Some(0),
                    stdio: None,
                }),
            },
            concat!(
                r#"{"type":"command_policy","event":{"timestamp":"2026-04-21T20:00:00Z","session_id":"sess-1","#,
                r#""command":"git","caller":"session","decision":"allow","reason":null,"stdio_mode":"piped","#,
                r#""argv_hash":"aabbcc","env_name_hash":"ddeeff","cwd_hash":"001122","#,
                r#""argv_display":["git","status"],"env_names_display":[],"cwd_display":"/home/user","exit_code":0}}"#,
            ),
            "5484d9af7c405633ccc407291a72d03435f655b4fdf5cf8cd30fac5d07e0f1cf",
        );
    }
}
