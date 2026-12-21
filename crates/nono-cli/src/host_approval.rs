//! Approval backend that sends every decision to the host supervisor
//! (`nono run --host`, NEP-0007).
//!
//! The guest supervisor keeps every enforcement step (seccomp user-notify,
//! path reads, `notif_id_valid` checks, fd injection) and sends only the final
//! [`ApprovalRequest`]. The host decides with the policy it served, so no
//! approval backend runs in the guest.
//!
//! Each request in flight uses its own connection, taken from a small pool of
//! idle ones, so the backend can answer concurrently. Connections are opened
//! lazily and dropped on any failure. A VM suspend and resume, possibly on
//! another host, breaks them; the request in flight is re-sent with the same
//! `request_id` until the deadline. Every failure ends in a non-`Granted`
//! decision, which the supervisor turns into a denial.

use crate::host_client::HostSession;
use nono::supervisor::remote::{
    GuestMessage, HostMessage, MAX_DECISION_MESSAGE_SIZE, REMOTE_PROTOCOL_VERSION,
    RemoteApprovalAck, RemoteApprovalRequest, read_message, write_message,
};
use nono::{ApprovalBackend, ApprovalDecision, ApprovalRequest, NonoError, Result};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long the host may take to decide before the request is denied.
const DECISION_TIMEOUT: Duration = Duration::from_secs(60);
const INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const MAX_BACKOFF: Duration = Duration::from_secs(2);
/// Responses for other request IDs (late answers to an earlier attempt) that
/// may be skipped before the connection is treated as broken.
const MAX_STALE_RESPONSES: usize = 8;
/// Idle connections kept for reuse.
const MAX_IDLE_CONNECTIONS: usize = 4;

/// Opens a fresh connection to the host.
type Connector = Box<dyn Fn() -> Result<std::fs::File> + Send + Sync>;

pub(crate) struct HostApproval {
    session: Option<String>,
    policy_version: String,
    timeout: Duration,
    connect: Connector,
    idle: Mutex<Vec<std::fs::File>>,
}

impl HostApproval {
    pub(crate) fn new(host: &HostSession) -> Self {
        let address = host.address;
        Self::with_connector(
            host,
            DECISION_TIMEOUT,
            Box::new(move || crate::host_client::connect(address)),
        )
    }

    fn with_connector(host: &HostSession, timeout: Duration, connect: Connector) -> Self {
        Self {
            session: host.session.clone(),
            policy_version: host.policy_version.clone(),
            timeout,
            connect,
            idle: Mutex::new(Vec::new()),
        }
    }

    fn take_idle(&self) -> Option<std::fs::File> {
        self.idle.lock().ok().and_then(|mut idle| idle.pop())
    }

    fn return_idle(&self, stream: std::fs::File) {
        if let Ok(mut idle) = self.idle.lock()
            && idle.len() < MAX_IDLE_CONNECTIONS
        {
            idle.push(stream);
        }
    }

    fn exchange(
        stream: &mut std::fs::File,
        request: &GuestMessage,
        request_id: &str,
        remaining: Duration,
    ) -> Result<ApprovalDecision> {
        crate::host_client::set_timeouts(stream, remaining)?;
        write_message(stream, request, MAX_DECISION_MESSAGE_SIZE)?;
        for _ in 0..=MAX_STALE_RESPONSES {
            let HostMessage::ApprovalResponse(response) =
                read_message(stream, MAX_DECISION_MESSAGE_SIZE)?
            else {
                return Err(NonoError::SandboxInit(
                    "host supervisor sent an unexpected message; expected a decision".to_string(),
                ));
            };
            if response.request_id == request_id {
                // Best effort: the decision stands either way, and the host
                // records a missing acknowledgement as unknown.
                let ack = GuestMessage::Ack(RemoteApprovalAck {
                    request_id: response.request_id,
                });
                if let Err(e) = write_message(stream, &ack, MAX_DECISION_MESSAGE_SIZE) {
                    tracing::debug!(
                        "host approval: acknowledgement for '{request_id}' failed: {e}"
                    );
                }
                return Ok(response.decision);
            }
            tracing::debug!(
                "host approval: skipping a response for '{}' while waiting for '{request_id}'",
                response.request_id
            );
        }
        Err(NonoError::SandboxInit(
            "host approval: too many responses for other requests".to_string(),
        ))
    }
}

impl HostApproval {
    /// Ask the host to decide `request` with the policy's backend `backend`,
    /// or with the backend the host's policy picks when `None`.
    pub(crate) fn request_with_backend(
        &self,
        backend: Option<&str>,
        request: &ApprovalRequest,
    ) -> Result<ApprovalDecision> {
        let request_id = request.request_id().to_string();
        let message = GuestMessage::ApprovalRequest(Box::new(RemoteApprovalRequest {
            version: REMOTE_PROTOCOL_VERSION,
            session: self.session.clone(),
            policy_version: Some(self.policy_version.clone()),
            backend: backend.map(str::to_owned),
            request: request.clone(),
        }));
        let deadline = Instant::now() + self.timeout;
        let mut backoff = INITIAL_BACKOFF;
        let mut attempt = 0u32;
        let mut stream = self.take_idle();

        loop {
            if crate::approval_runtime::approval_cancelled() {
                return Ok(ApprovalDecision::Denied {
                    reason: "approval cancelled: session ended before a decision".to_string(),
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                tracing::warn!(
                    "host approval: no decision for '{request_id}' within {:?}; denying",
                    self.timeout
                );
                return Ok(ApprovalDecision::Timeout);
            }
            attempt = attempt.saturating_add(1);

            let mut current = match stream.take() {
                Some(current) => current,
                None => match (self.connect)() {
                    Ok(fresh) => fresh,
                    Err(e) => {
                        tracing::warn!(
                            "host approval: connecting for '{request_id}' failed (attempt {attempt}): {e}"
                        );
                        std::thread::sleep(backoff.min(remaining));
                        backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
                        continue;
                    }
                },
            };
            match Self::exchange(&mut current, &message, &request_id, remaining) {
                Ok(decision) => {
                    self.return_idle(current);
                    if attempt > 1 {
                        tracing::info!(
                            "host approval: '{request_id}' decided after {attempt} attempts"
                        );
                    }
                    return Ok(decision);
                }
                Err(e) => {
                    // The host may have gone away (VM resumed on another
                    // host, host restarted). Reconnect and re-send.
                    tracing::warn!(
                        "host approval: exchange for '{request_id}' failed (attempt {attempt}): {e}; reconnecting"
                    );
                    std::thread::sleep(
                        backoff.min(deadline.saturating_duration_since(Instant::now())),
                    );
                    backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
                }
            }
        }
    }
}

impl ApprovalBackend for HostApproval {
    fn request_approval(&self, request: &ApprovalRequest) -> Result<ApprovalDecision> {
        self.request_with_backend(None, request)
    }

    fn backend_name(&self) -> &str {
        "host"
    }

    fn approval_timeout(&self) -> Option<Duration> {
        Some(self.timeout)
    }
}

/// The host's backend under the name of one of the policy's backends, so the
/// host runs the backend the policy names.
#[cfg(target_os = "linux")]
pub(crate) struct NamedHostApproval {
    host: std::sync::Arc<HostApproval>,
    name: String,
}

#[cfg(target_os = "linux")]
impl NamedHostApproval {
    pub(crate) fn new(host: std::sync::Arc<HostApproval>, name: &str) -> Self {
        Self {
            host,
            name: name.to_owned(),
        }
    }
}

#[cfg(target_os = "linux")]
impl ApprovalBackend for NamedHostApproval {
    fn request_approval(&self, request: &ApprovalRequest) -> Result<ApprovalDecision> {
        self.host.request_with_backend(Some(&self.name), request)
    }

    fn backend_name(&self) -> &str {
        &self.name
    }

    fn approval_timeout(&self) -> Option<Duration> {
        self.host.approval_timeout()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_client::HostAddress;
    use nono::AccessMode;
    use nono::supervisor::remote::RemoteApprovalResponse;
    use std::collections::VecDeque;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn host() -> HostSession {
        HostSession {
            address: HostAddress { cid: 2, port: 1 },
            session: Some("s1".to_string()),
            policy_version: "sha256:abc".to_string(),
            egress: None,
        }
    }

    fn request(id: &str) -> ApprovalRequest {
        ApprovalRequest::Capability {
            request_id: id.to_string(),
            path: PathBuf::from("/srv/extra/allowed/a.txt"),
            access: AccessMode::Read,
            reason: None,
            child_pid: 1,
            session_id: "s".to_string(),
        }
    }

    fn respond(stream: &mut UnixStream, id: &str, decision: ApprovalDecision) {
        let _ = write_message(
            stream,
            &HostMessage::ApprovalResponse(RemoteApprovalResponse {
                request_id: id.to_string(),
                decision,
            }),
            MAX_DECISION_MESSAGE_SIZE,
        );
    }

    fn read_request(stream: &mut UnixStream) -> Option<RemoteApprovalRequest> {
        match read_message(stream, MAX_DECISION_MESSAGE_SIZE).ok()? {
            GuestMessage::ApprovalRequest(request) => Some(*request),
            _ => None,
        }
    }

    /// A connector that hands out these streams in order, then fails.
    fn streams(streams: Vec<UnixStream>) -> Connector {
        let streams = Mutex::new(VecDeque::from(streams));
        Box::new(move || {
            streams
                .lock()
                .map_err(|_| NonoError::SandboxInit("poisoned".to_string()))?
                .pop_front()
                .map(|stream| std::fs::File::from(OwnedFd::from(stream)))
                .ok_or_else(|| NonoError::SandboxInit("no host".to_string()))
        })
    }

    fn pair() -> (UnixStream, UnixStream) {
        UnixStream::pair().expect("socket pair")
    }

    #[test]
    fn request_carries_session_and_policy_version_and_is_acknowledged() {
        let (ours, mut theirs) = pair();
        let peer = std::thread::spawn(move || {
            let request = read_request(&mut theirs).expect("request");
            respond(&mut theirs, "seccomp-1", ApprovalDecision::Granted);
            let ack: GuestMessage =
                read_message(&mut theirs, MAX_DECISION_MESSAGE_SIZE).expect("ack");
            (request, ack)
        });
        let backend =
            HostApproval::with_connector(&host(), Duration::from_secs(5), streams(vec![ours]));
        let decision = backend
            .request_approval(&request("seccomp-1"))
            .expect("decision");
        assert!(decision.is_granted());
        let (request, ack) = peer.join().expect("peer");
        assert_eq!(request.version, REMOTE_PROTOCOL_VERSION);
        assert_eq!(request.session.as_deref(), Some("s1"));
        assert_eq!(request.policy_version.as_deref(), Some("sha256:abc"));
        assert!(matches!(ack, GuestMessage::Ack(ack) if ack.request_id == "seccomp-1"));
    }

    #[test]
    fn resends_the_same_request_after_the_host_goes_away() {
        let (first, mut first_peer) = pair();
        let (second, mut second_peer) = pair();
        let hang_up = std::thread::spawn(move || read_request(&mut first_peer).map(|r| r.request));
        let answer = std::thread::spawn(move || {
            let request = read_request(&mut second_peer).expect("request");
            respond(&mut second_peer, "seccomp-7", ApprovalDecision::Granted);
            request.request
        });
        let backend = HostApproval::with_connector(
            &host(),
            Duration::from_secs(10),
            streams(vec![first, second]),
        );
        let decision = backend
            .request_approval(&request("seccomp-7"))
            .expect("decision");
        assert!(decision.is_granted());
        assert_eq!(
            hang_up
                .join()
                .expect("peer")
                .map(|r| r.request_id().to_string())
                .as_deref(),
            Some("seccomp-7")
        );
        assert_eq!(answer.join().expect("peer").request_id(), "seccomp-7");
    }

    #[test]
    fn skips_responses_for_other_requests() {
        let (ours, mut theirs) = pair();
        let peer = std::thread::spawn(move || {
            let _ = read_request(&mut theirs);
            respond(&mut theirs, "seccomp-old", ApprovalDecision::Granted);
            respond(
                &mut theirs,
                "seccomp-8",
                ApprovalDecision::Denied {
                    reason: "policy".to_string(),
                },
            );
        });
        let backend =
            HostApproval::with_connector(&host(), Duration::from_secs(5), streams(vec![ours]));
        let decision = backend
            .request_approval(&request("seccomp-8"))
            .expect("decision");
        assert!(decision.is_denied(), "a stale grant must not be applied");
        let _ = peer.join();
    }

    #[test]
    fn concurrent_requests_do_not_wait_for_each_other() {
        let (slow, mut slow_peer) = pair();
        let (fast, mut fast_peer) = pair();
        let slow_host = std::thread::spawn(move || {
            let _ = read_request(&mut slow_peer);
            std::thread::sleep(Duration::from_secs(2));
        });
        let fast_host = std::thread::spawn(move || {
            if let Some(request) = read_request(&mut fast_peer) {
                respond(
                    &mut fast_peer,
                    request.request.request_id(),
                    ApprovalDecision::Granted,
                );
            }
        });
        let backend = Arc::new(HostApproval::with_connector(
            &host(),
            Duration::from_secs(1),
            streams(vec![slow, fast]),
        ));
        let blocked = {
            let backend = Arc::clone(&backend);
            std::thread::spawn(move || backend.request_approval(&request("seccomp-slow")))
        };
        std::thread::sleep(Duration::from_millis(100));
        let started = Instant::now();
        assert!(
            backend
                .request_approval(&request("seccomp-fast"))
                .expect("decision")
                .is_granted()
        );
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(matches!(
            blocked.join().expect("thread").expect("decision"),
            ApprovalDecision::Timeout
        ));
        let _ = (slow_host.join(), fast_host.join());
    }

    #[test]
    fn unreachable_host_times_out_without_granting() {
        let backend =
            HostApproval::with_connector(&host(), Duration::from_millis(300), streams(Vec::new()));
        assert!(matches!(
            backend
                .request_approval(&request("seccomp-9"))
                .expect("decision"),
            ApprovalDecision::Timeout
        ));
    }

    #[test]
    fn silent_host_times_out_without_granting() {
        let (ours, mut theirs) = pair();
        let peer = std::thread::spawn(move || {
            let _ = read_request(&mut theirs);
            std::thread::sleep(Duration::from_secs(1));
        });
        let backend =
            HostApproval::with_connector(&host(), Duration::from_millis(500), streams(vec![ours]));
        assert!(matches!(
            backend
                .request_approval(&request("seccomp-10"))
                .expect("decision"),
            ApprovalDecision::Timeout
        ));
        let _ = peer.join();
    }
}
