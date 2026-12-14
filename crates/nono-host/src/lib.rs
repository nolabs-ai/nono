//! The host side of a split nono supervisor (NEP-0007).
//!
//! A guest runs `nono run --host vsock://2:<port>`: enforcement stays in the
//! guest, while the policy, the decisions and the audit record live here, on
//! the host. With hybrid vsock (Cloud Hypervisor, Firecracker) the host end of
//! each VM's port is a Unix socket, so this crate serves Unix listeners and
//! never opens `AF_VSOCK` itself.
//!
//! A platform embeds [`VmHost`], one per VM, and supplies:
//!
//! - the VM's identity, derived from the socket it accepted on, never from
//!   anything the guest sends;
//! - a [`PolicySource`] that returns the bundle a session must enforce;
//! - a [`Decider`] that answers approval requests;
//! - a directory for the VM's audit log.
//!
//! The crate contains no platform-specific code.

#![cfg(unix)]

use nono::audit::AuditRecorder;
use nono::supervisor::remote::{
    GuestMessage, HostMessage, IncomingGuestMessage, MAX_DECISION_MESSAGE_SIZE,
    MAX_POLICY_MESSAGE_SIZE, RemoteApprovalAck, RemoteApprovalOutcome, RemoteApprovalRequest,
    RemoteApprovalResponse, RemoteAssignment, RemoteBundleHeader, RemoteBundleSignature,
    RemotePolicyRequest, RemotePolicyResponse, bundle_chunks, content_digest_of,
    decode_guest_message, read_frame, read_message, write_message,
};
use nono::supervisor::{ApprovalDecision, ApprovalRequest, AuditEntry};
use nono::{NonoError, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime};

/// Most connections one VM may hold open at once.
pub const MAX_CONNECTIONS_PER_VM: usize = 64;

/// Audit extension event recording each bundle served to a session.
const POLICY_SERVED_EVENT: &str = "host_policy_served";

/// Who is asking: the VM, established by the platform from the socket the
/// connection arrived on, and the session the guest claims within that VM.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Identity {
    /// The VM, as the platform names it (for example a workload ID).
    pub vm: String,
    /// The host-assigned session the guest claims, scoped to `vm`.
    pub session: Option<String>,
}

/// A bundle to serve to a session.
#[derive(Debug, Clone)]
pub struct ServedBundle {
    /// What the session is assigned. `content_digest` must be the digest of
    /// `manifest`.
    pub assignment: RemoteAssignment,
    /// The exact inventory bytes.
    pub manifest: Vec<u8>,
    /// Each file in the inventory, by path.
    pub files: BTreeMap<String, Vec<u8>>,
    /// The publisher's signature, when relaying a signed bundle.
    pub signature: Option<RemoteBundleSignature>,
}

impl ServedBundle {
    /// An unsigned bundle from the output of
    /// `nono profile show <profile> --format bundle`.
    ///
    /// # Errors
    ///
    /// Returns an error if the document is not such a bundle.
    pub fn from_unsigned_export(
        document: &[u8],
        profile_id: String,
        revision: i64,
    ) -> Result<Self> {
        use base64::Engine as _;
        let export: serde_json::Value = serde_json::from_slice(document)
            .map_err(|e| config_error(format!("bundle is not JSON: {e}")))?;
        let manifest = serde_json::to_vec(&export["statement"])
            .map_err(|e| config_error(format!("bundle inventory: {e}")))?;
        let files = export["files"]
            .as_object()
            .ok_or_else(|| config_error("bundle has no files".to_string()))?
            .iter()
            .map(|(path, data)| {
                let data = data
                    .as_str()
                    .and_then(|data| base64::engine::general_purpose::STANDARD.decode(data).ok())
                    .ok_or_else(|| config_error(format!("bundle file {path:?} is not base64")))?;
                Ok((path.clone(), data))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            assignment: RemoteAssignment {
                profile_id,
                name: export["statement"]["predicate"]["name"]
                    .as_str()
                    .map(str::to_owned),
                revision,
                content_digest: content_digest_of(&manifest),
            },
            manifest,
            files,
            signature: None,
        })
    }
}

/// Where a VM's policy comes from.
pub trait PolicySource: Send + Sync {
    /// The bundle `identity` must enforce. The request carries the launch
    /// options the guest reported; return an error to refuse the session.
    ///
    /// # Errors
    ///
    /// An error refuses the session: the guest does not start.
    fn policy(&self, identity: &Identity, request: &RemotePolicyRequest) -> Result<ServedBundle>;
}

/// Who answers a VM's approval requests.
pub trait Decider: Send + Sync {
    /// Decide `request` for `identity`, whose session enforces `policy`.
    fn decide(
        &self,
        identity: &Identity,
        policy: &RemoteAssignment,
        request: &ApprovalRequest,
    ) -> ApprovalDecision;

    /// Name recorded in the audit log.
    fn name(&self) -> &str;
}

/// Serves one VM: its policy, its decisions and its audit log.
pub struct VmHost {
    vm: String,
    policy: Arc<dyn PolicySource>,
    decider: Arc<dyn Decider>,
    audit: Mutex<AuditRecorder>,
    /// The assignment served to each session of this VM.
    sessions: Mutex<HashMap<Option<String>, RemoteAssignment>>,
    connections: AtomicUsize,
}

impl VmHost {
    /// Start serving `vm`, appending to the audit log in `audit_dir`.
    ///
    /// # Errors
    ///
    /// Returns an error if the audit log cannot be opened or does not verify.
    pub fn new(
        vm: String,
        audit_dir: PathBuf,
        policy: Arc<dyn PolicySource>,
        decider: Arc<dyn Decider>,
    ) -> Result<Self> {
        std::fs::create_dir_all(&audit_dir).map_err(|e| {
            config_error(format!(
                "cannot create audit directory {}: {e}",
                audit_dir.display()
            ))
        })?;
        Ok(Self {
            vm,
            policy,
            decider,
            audit: Mutex::new(AuditRecorder::open_shared(audit_dir)?),
            sessions: Mutex::new(HashMap::new()),
            connections: AtomicUsize::new(0),
        })
    }

    /// Accept connections on `listener` until it fails, each on its own
    /// thread.
    pub fn serve(self: Arc<Self>, listener: UnixListener) {
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(stream) => stream,
                Err(e) => {
                    tracing::warn!(vm = %self.vm, "accept failed: {e}");
                    break;
                }
            };
            if self.connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS_PER_VM {
                self.connections.fetch_sub(1, Ordering::SeqCst);
                tracing::warn!(vm = %self.vm, "connection limit reached; refusing");
                continue;
            }
            let host = Arc::clone(&self);
            std::thread::spawn(move || {
                if let Err(e) = host.handle_connection(stream) {
                    tracing::debug!(vm = %host.vm, "connection ended: {e}");
                }
                host.connections.fetch_sub(1, Ordering::SeqCst);
            });
        }
    }

    /// Answer one connection until the guest closes it.
    ///
    /// # Errors
    ///
    /// Returns an error when the connection ends abnormally or the guest
    /// breaks the protocol; the connection is then closed.
    pub fn handle_connection<S: Read + Write>(&self, mut stream: S) -> Result<()> {
        let mut unacknowledged = HashSet::new();
        let result = self.exchange(&mut stream, &mut unacknowledged);
        for request_id in unacknowledged {
            self.audit(|audit| {
                audit.record_decision_acknowledgement(
                    request_id.clone(),
                    false,
                    self.decider.name().to_string(),
                )
            });
        }
        result
    }

    fn exchange<S: Read + Write>(
        &self,
        stream: &mut S,
        unacknowledged: &mut HashSet<String>,
    ) -> Result<()> {
        loop {
            let payload = match read_frame(stream, MAX_DECISION_MESSAGE_SIZE) {
                Ok(payload) => payload,
                // The guest closed the connection, or it broke.
                Err(_) => return Ok(()),
            };
            match decode_guest_message(&payload)? {
                IncomingGuestMessage::Legacy(request) => {
                    return self.answer_legacy(stream, *request);
                }
                IncomingGuestMessage::Tagged(GuestMessage::PolicyRequest(request)) => {
                    self.serve_policy(stream, &request)?;
                }
                IncomingGuestMessage::Tagged(GuestMessage::ApprovalRequest(request)) => {
                    let response = self.decide(&request);
                    unacknowledged.insert(response.request_id.clone());
                    write_message(
                        stream,
                        &HostMessage::ApprovalResponse(response),
                        MAX_DECISION_MESSAGE_SIZE,
                    )?;
                }
                IncomingGuestMessage::Tagged(GuestMessage::Ack(RemoteApprovalAck {
                    request_id,
                })) => {
                    if unacknowledged.remove(&request_id) {
                        self.audit(|audit| {
                            audit.record_decision_acknowledgement(
                                request_id.clone(),
                                true,
                                self.decider.name().to_string(),
                            )
                        });
                    }
                }
                IncomingGuestMessage::Tagged(GuestMessage::Outcome(RemoteApprovalOutcome {
                    request_id,
                    outcome,
                })) => {
                    self.audit(|audit| audit.record_decision_outcome(request_id.clone(), outcome));
                }
            }
        }
    }

    fn serve_policy<S: Write>(&self, stream: &mut S, request: &RemotePolicyRequest) -> Result<()> {
        let identity = Identity {
            vm: self.vm.clone(),
            session: request.session.clone(),
        };
        let bundle = self.policy.policy(&identity, request)?;
        if content_digest_of(&bundle.manifest) != bundle.assignment.content_digest {
            return Err(config_error(
                "policy source returned a bundle that does not match its digest".to_string(),
            ));
        }
        let unchanged =
            request.held_digest.as_deref() == Some(bundle.assignment.content_digest.as_str());
        self.audit(|audit| {
            audit.record_extension_event(
                POLICY_SERVED_EVENT,
                &serde_json::json!({
                    "session": identity.session,
                    "profile_id": bundle.assignment.profile_id,
                    "revision": bundle.assignment.revision,
                    "content_digest": bundle.assignment.content_digest,
                    "signed": bundle.signature.is_some(),
                    "policy_inputs": request.policy_inputs,
                    "reused": unchanged,
                }),
            )
        });
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.insert(identity.session.clone(), bundle.assignment.clone());
        }
        let header = (!unchanged).then(|| RemoteBundleHeader {
            manifest: nono::trust::base64::base64_encode(&bundle.manifest),
            signature: bundle.signature.clone(),
        });
        write_message(
            stream,
            &HostMessage::PolicyResponse(RemotePolicyResponse {
                assignment: bundle.assignment.clone(),
                bundle: header,
            }),
            MAX_POLICY_MESSAGE_SIZE,
        )?;
        if !unchanged {
            for chunk in bundle_chunks(&bundle.files) {
                write_message(
                    stream,
                    &HostMessage::BundleChunk(chunk),
                    MAX_DECISION_MESSAGE_SIZE,
                )?;
            }
        }
        tracing::info!(
            vm = %self.vm,
            session = identity.session.as_deref().unwrap_or("-"),
            digest = %bundle.assignment.content_digest,
            reused = unchanged,
            "served policy"
        );
        Ok(())
    }

    /// The assignment a session enforces: the one served to it, or, for a
    /// session this host never served (the VM resumed here after running on
    /// another host), the policy source's current one if the guest still
    /// enforces it.
    fn session_policy(
        &self,
        identity: &Identity,
        claimed: Option<&str>,
    ) -> Option<RemoteAssignment> {
        if let Some(assignment) = self
            .sessions
            .lock()
            .ok()
            .and_then(|sessions| sessions.get(&identity.session).cloned())
        {
            return Some(assignment);
        }
        let claimed = claimed?;
        let probe = RemotePolicyRequest {
            version: nono::supervisor::remote::REMOTE_PROTOCOL_VERSION,
            session: identity.session.clone(),
            policy_inputs: BTreeMap::new(),
            held_digest: Some(claimed.to_string()),
        };
        let bundle = self.policy.policy(identity, &probe).ok()?;
        (bundle.assignment.content_digest == claimed).then(|| {
            if let Ok(mut sessions) = self.sessions.lock() {
                sessions.insert(identity.session.clone(), bundle.assignment.clone());
            }
            tracing::info!(vm = %self.vm, session = identity.session.as_deref().unwrap_or("-"), "adopted a session served elsewhere");
            bundle.assignment
        })
    }

    fn decide(&self, request: &RemoteApprovalRequest) -> RemoteApprovalResponse {
        let started = Instant::now();
        let identity = Identity {
            vm: self.vm.clone(),
            session: request.session.clone(),
        };
        let claimed = request.policy_version.as_deref();
        let mut decision = match self.session_policy(&identity, claimed) {
            Some(policy) if Some(policy.content_digest.as_str()) == claimed => {
                self.decider.decide(&identity, &policy, &request.request)
            }
            Some(_) => ApprovalDecision::Denied {
                reason: "request carries a policy version this session was not given".to_string(),
            },
            None => ApprovalDecision::Denied {
                reason: "no policy was served to this session".to_string(),
            },
        };
        if !self.record_decision(&request.request, &decision, started) {
            decision = ApprovalDecision::Denied {
                reason: "the host could not audit this decision".to_string(),
            };
        }
        RemoteApprovalResponse {
            request_id: request.request.request_id().to_string(),
            decision,
        }
    }

    /// Answer a version 1 or 2 guest, which fetches no policy: there is no
    /// served policy to decide against, so every request is denied.
    fn answer_legacy<S: Read + Write>(
        &self,
        stream: &mut S,
        request: RemoteApprovalRequest,
    ) -> Result<()> {
        let started = Instant::now();
        let decision = ApprovalDecision::Denied {
            reason: "the guest fetched no policy from this host".to_string(),
        };
        self.record_decision(&request.request, &decision, started);
        let request_id = request.request.request_id().to_string();
        write_message(
            stream,
            &RemoteApprovalResponse {
                request_id: request_id.clone(),
                decision,
            },
            MAX_DECISION_MESSAGE_SIZE,
        )?;
        if request.version >= 2 {
            let acknowledged =
                read_message::<_, RemoteApprovalAck>(stream, MAX_DECISION_MESSAGE_SIZE)
                    .is_ok_and(|ack| ack.request_id == request_id);
            self.audit(|audit| {
                audit.record_decision_acknowledgement(
                    request_id.clone(),
                    acknowledged,
                    self.decider.name().to_string(),
                )
            });
        }
        Ok(())
    }

    /// Record a decision. Returns `false` if it could not be recorded, in
    /// which case the caller must not grant.
    fn record_decision(
        &self,
        request: &ApprovalRequest,
        decision: &ApprovalDecision,
        started: Instant,
    ) -> bool {
        let entry = AuditEntry {
            timestamp: SystemTime::now(),
            request: request.clone(),
            decision: decision.clone(),
            backend: self.decider.name().to_string(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
        self.audit(|audit| audit.record_capability_decision(entry))
    }

    /// Append to the VM's audit log. Returns `false`, after logging, if the
    /// append failed.
    fn audit(&self, record: impl FnOnce(&mut AuditRecorder) -> Result<()>) -> bool {
        let result = self
            .audit
            .lock()
            .map_err(|_| config_error("audit log lock poisoned".to_string()))
            .and_then(|mut audit| record(&mut audit));
        if let Err(e) = &result {
            tracing::error!(vm = %self.vm, "audit append failed: {e}");
        }
        result.is_ok()
    }
}

fn config_error(reason: String) -> NonoError {
    NonoError::ConfigParse(format!("nono-host: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nono::AccessMode;
    use nono::supervisor::remote::{
        BundleReceiver, DecisionOutcome, REMOTE_PROTOCOL_VERSION, TAGGED_PROTOCOL_VERSION,
    };
    use std::os::unix::net::UnixStream;
    use std::path::Path;

    /// A one-file bundle in the `nono-bundle-v1` inventory shape.
    fn bundle(revision: i64) -> ServedBundle {
        let policy = format!(r#"{{"meta":{{"name":"agent-r{revision}"}}}}"#).into_bytes();
        let manifest = serde_json::to_vec(&serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{
                "name": "policy.json",
                "digest": {"sha256": "00"},
                "annotations": {"size": policy.len().to_string()},
            }],
            "predicateType": "https://nono.sh/attestation/bundle/v1",
            "predicate": {"revision": revision},
        }))
        .expect("manifest");
        ServedBundle {
            assignment: RemoteAssignment {
                profile_id: "agent".into(),
                name: None,
                revision,
                content_digest: content_digest_of(&manifest),
            },
            manifest,
            files: BTreeMap::from([("policy.json".to_string(), policy)]),
            signature: None,
        }
    }

    struct Static(Mutex<ServedBundle>);

    impl PolicySource for Static {
        fn policy(&self, _: &Identity, _: &RemotePolicyRequest) -> Result<ServedBundle> {
            self.0
                .lock()
                .map(|bundle| bundle.clone())
                .map_err(|_| config_error("poisoned".into()))
        }
    }

    struct Refusing;

    impl PolicySource for Refusing {
        fn policy(&self, _: &Identity, _: &RemotePolicyRequest) -> Result<ServedBundle> {
            Err(config_error("no policy for this workload".into()))
        }
    }

    /// Grants reads under `/srv/allowed`, and counts what it was asked.
    #[derive(Default)]
    struct Paths(AtomicUsize);

    impl Decider for Paths {
        fn decide(
            &self,
            _: &Identity,
            _: &RemoteAssignment,
            request: &ApprovalRequest,
        ) -> ApprovalDecision {
            self.0.fetch_add(1, Ordering::SeqCst);
            match request {
                ApprovalRequest::Capability { path, .. } if path.starts_with("/srv/allowed") => {
                    ApprovalDecision::Granted
                }
                _ => ApprovalDecision::Denied {
                    reason: "not allowed".into(),
                },
            }
        }

        fn name(&self) -> &str {
            "paths"
        }
    }

    struct Host {
        host: Arc<VmHost>,
        decider: Arc<Paths>,
        policy: Arc<Static>,
        audit_dir: tempfile::TempDir,
    }

    fn fixture() -> Host {
        let audit_dir = tempfile::tempdir().expect("audit dir");
        let decider = Arc::new(Paths::default());
        let policy = Arc::new(Static(Mutex::new(bundle(1))));
        let host = Arc::new(
            VmHost::new(
                "vm-1".into(),
                audit_dir.path().to_path_buf(),
                Arc::clone(&policy) as Arc<dyn PolicySource>,
                Arc::clone(&decider) as Arc<dyn Decider>,
            )
            .expect("host"),
        );
        Host {
            host,
            decider,
            policy,
            audit_dir,
        }
    }

    /// Open a connection to `host`, served on its own thread.
    fn connect(host: &Arc<VmHost>) -> (UnixStream, std::thread::JoinHandle<Result<()>>) {
        let (guest, theirs) = UnixStream::pair().expect("socket pair");
        let host = Arc::clone(host);
        (
            guest,
            std::thread::spawn(move || host.handle_connection(theirs)),
        )
    }

    fn send(stream: &mut UnixStream, message: &GuestMessage) {
        write_message(stream, message, MAX_DECISION_MESSAGE_SIZE).expect("send");
    }

    fn fetch(stream: &mut UnixStream, held: Option<String>) -> RemotePolicyResponse {
        send(
            stream,
            &GuestMessage::PolicyRequest(RemotePolicyRequest {
                version: REMOTE_PROTOCOL_VERSION,
                session: Some("s1".into()),
                policy_inputs: BTreeMap::new(),
                held_digest: held,
            }),
        );
        let HostMessage::PolicyResponse(response) =
            read_message(stream, MAX_POLICY_MESSAGE_SIZE).expect("response")
        else {
            panic!("expected a policy response");
        };
        if let Some(header) = &response.bundle {
            let mut receiver = BundleReceiver::new(&response.assignment, header).expect("receiver");
            while !receiver.is_complete() {
                let HostMessage::BundleChunk(chunk) =
                    read_message(stream, MAX_DECISION_MESSAGE_SIZE).expect("chunk")
                else {
                    panic!("expected a chunk");
                };
                receiver.accept(&chunk).expect("accept");
            }
            receiver.finish().expect("complete");
        }
        response
    }

    fn ask(
        stream: &mut UnixStream,
        id: &str,
        path: &str,
        policy_version: &str,
    ) -> ApprovalDecision {
        send(
            stream,
            &GuestMessage::ApprovalRequest(Box::new(RemoteApprovalRequest {
                version: REMOTE_PROTOCOL_VERSION,
                session: Some("s1".into()),
                policy_version: Some(policy_version.into()),
                request: ApprovalRequest::Capability {
                    request_id: id.into(),
                    path: path.into(),
                    access: AccessMode::Read,
                    reason: None,
                    child_pid: 7,
                    session_id: "guest".into(),
                },
            })),
        );
        let HostMessage::ApprovalResponse(response) =
            read_message(stream, MAX_DECISION_MESSAGE_SIZE).expect("decision")
        else {
            panic!("expected a decision");
        };
        assert_eq!(response.request_id, id);
        response.decision
    }

    fn ack(stream: &mut UnixStream, id: &str) {
        send(
            stream,
            &GuestMessage::Ack(RemoteApprovalAck {
                request_id: id.into(),
            }),
        );
    }

    /// The event types in the VM's audit log, after checking its chain.
    fn audit_events(dir: &Path) -> Vec<String> {
        let verified = nono::audit::verify_audit_log(dir, None).expect("verify");
        assert!(verified.records_verified, "audit chain must verify");
        std::fs::read_to_string(dir.join(nono::audit::AUDIT_EVENTS_FILENAME))
            .expect("audit log")
            .lines()
            .map(|line| {
                let record: serde_json::Value = serde_json::from_str(line).expect("record");
                record["event"]["type"]
                    .as_str()
                    .or_else(|| record["type"].as_str())
                    .unwrap_or_default()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn serves_policy_then_decides_against_it() {
        let fixture = fixture();
        let (mut guest, served) = connect(&fixture.host);
        let digest = fetch(&mut guest, None).assignment.content_digest;

        assert!(ask(&mut guest, "r1", "/srv/allowed/a.txt", &digest).is_granted());
        ack(&mut guest, "r1");
        assert!(ask(&mut guest, "r2", "/etc/shadow", &digest).is_denied());
        send(
            &mut guest,
            &GuestMessage::Outcome(RemoteApprovalOutcome {
                request_id: "r1".into(),
                outcome: DecisionOutcome::Applied,
            }),
        );
        drop(guest);
        served.join().expect("host thread").expect("clean close");

        let events = audit_events(fixture.audit_dir.path());
        for expected in [
            POLICY_SERVED_EVENT,
            "capability_decision",
            "decision_acknowledgement",
            "decision_outcome",
        ] {
            assert!(
                events.iter().any(|e| e == expected),
                "{expected} in {events:?}"
            );
        }
        // r2 was never acknowledged: recorded at close.
        assert_eq!(
            events
                .iter()
                .filter(|e| *e == "decision_acknowledgement")
                .count(),
            2
        );
    }

    #[test]
    fn request_with_another_policy_version_is_denied_without_asking() {
        let fixture = fixture();
        let (mut guest, _served) = connect(&fixture.host);
        fetch(&mut guest, None);
        let stale = content_digest_of(b"an older bundle");
        assert!(ask(&mut guest, "r1", "/srv/allowed/a.txt", &stale).is_denied());
        assert_eq!(fixture.decider.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn session_served_elsewhere_is_adopted_if_its_policy_is_current() {
        // A VM resumed on this host after another served its policy.
        let resumed = fixture();
        let current = bundle(1).assignment.content_digest;
        let (mut guest, _served) = connect(&resumed.host);
        assert!(ask(&mut guest, "r1", "/srv/allowed/a.txt", &current).is_granted());

        // After a policy change, a session holding the old one is not adopted.
        let changed = fixture();
        if let Ok(mut policy) = changed.policy.0.lock() {
            *policy = bundle(2);
        }
        let (mut guest, _served) = connect(&changed.host);
        assert!(ask(&mut guest, "r2", "/srv/allowed/a.txt", &current).is_denied());
        assert_eq!(changed.decider.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn held_bundle_is_not_sent_again() {
        let fixture = fixture();
        let (mut guest, _served) = connect(&fixture.host);
        let digest = bundle(1).assignment.content_digest;
        let response = fetch(&mut guest, Some(digest.clone()));
        assert!(response.bundle.is_none());
        assert!(response.is_unchanged(Some(&digest)).expect("held"));
    }

    #[test]
    fn refused_session_gets_no_policy() {
        let audit_dir = tempfile::tempdir().expect("audit dir");
        let host = Arc::new(
            VmHost::new(
                "vm-1".into(),
                audit_dir.path().to_path_buf(),
                Arc::new(Refusing),
                Arc::new(Paths::default()),
            )
            .expect("host"),
        );
        let (mut guest, served) = connect(&host);
        send(
            &mut guest,
            &GuestMessage::PolicyRequest(RemotePolicyRequest {
                version: REMOTE_PROTOCOL_VERSION,
                session: None,
                policy_inputs: BTreeMap::new(),
                held_digest: None,
            }),
        );
        assert!(served.join().expect("host thread").is_err());
        assert!(read_message::<_, HostMessage>(&mut guest, MAX_POLICY_MESSAGE_SIZE).is_err());
    }

    #[test]
    fn legacy_guest_is_answered_and_denied() {
        let fixture = fixture();
        let (mut guest, served) = connect(&fixture.host);
        let request = RemoteApprovalRequest {
            version: TAGGED_PROTOCOL_VERSION - 1,
            session: None,
            policy_version: None,
            request: ApprovalRequest::Capability {
                request_id: "old-1".into(),
                path: "/srv/allowed/a.txt".into(),
                access: AccessMode::Read,
                reason: None,
                child_pid: 7,
                session_id: "guest".into(),
            },
        };
        write_message(&mut guest, &request, MAX_DECISION_MESSAGE_SIZE).expect("send");
        let response: RemoteApprovalResponse =
            read_message(&mut guest, MAX_DECISION_MESSAGE_SIZE).expect("response");
        assert!(response.decision.is_denied());
        write_message(
            &mut guest,
            &RemoteApprovalAck {
                request_id: "old-1".into(),
            },
            MAX_DECISION_MESSAGE_SIZE,
        )
        .expect("ack");
        served.join().expect("host thread").expect("clean close");
    }

    #[test]
    fn unsigned_export_round_trips_to_a_guest() {
        let export = serde_json::json!({
            "statement": {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "policy.json", "digest": {"sha256": "00"},
                             "annotations": {"size": "2"}}],
                "predicateType": "https://nono.sh/attestation/bundle/v1",
                "predicate": {"name": "agent"},
            },
            "files": {"policy.json": "e30="},
        });
        let bundle = ServedBundle::from_unsigned_export(
            &serde_json::to_vec(&export).expect("json"),
            "agent".into(),
            4,
        )
        .expect("bundle");
        assert_eq!(bundle.assignment.name.as_deref(), Some("agent"));
        assert_eq!(bundle.files["policy.json"], b"{}");
        assert_eq!(
            content_digest_of(&bundle.manifest),
            bundle.assignment.content_digest
        );
    }
}
