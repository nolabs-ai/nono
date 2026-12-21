//! Check-ins run only in the supervisor after fork. Only the supervisor's
//! normal child-management loop can act on a verified stop.
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::platform_client::{self, PlatformState};
use crate::platform_policy::{self, PolicySession, protocol::PolicyTrustRoot};

const PATH: &str = "/api/v1/policy/session-control";
const PROTOCOL: &str = "nono-session-stop-v1";
pub(crate) const DETAILS_HEADER: &str = "x-nono-session-control-details";
const INTERVAL: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Serialize)]
struct CheckIn {
    session_id: String,
    approval_session_id: String,
    program: String,
    policy: LaunchPolicy,
    ended: bool,
    stopped_by: Option<Uuid>,
}

#[derive(Clone, Serialize)]
struct LaunchPolicy {
    management_mode: String,
    policy_source: String,
    assigned_profile: Option<String>,
    assigned_revision: Option<i64>,
}

#[derive(Deserialize)]
struct SignedStop {
    algorithm: String,
    key_id: String,
    payload: String,
    signature: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StopClaims {
    protocol: String,
    tenant_id: String,
    subject_id: String,
    session_id: String,
    request_id: String,
    action_id: Uuid,
    issued_at: DateTime<Utc>,
    details: Option<StopDetails>,
}

#[derive(Debug, PartialEq, Eq)]
struct VerifiedStop {
    action_id: Uuid,
    details: Option<StopDetails>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct StopDetails {
    reason: Option<String>,
    deployment: Option<PolicyDeployment>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct PolicyDeployment {
    profile_id: String,
    revision: i64,
}

pub(crate) fn with_reason(message: &str, reason: Option<&str>) -> String {
    let reason = reason.map(single_line).unwrap_or_default();
    if reason.is_empty() {
        message.to_owned()
    } else {
        format!("{message} Reason: {reason}")
    }
}

fn single_line(text: &str) -> String {
    let sanitized = crate::terminal_approval::sanitize_for_terminal(text);
    // Drop bidi formatting controls and collapse Unicode line separators too.
    let text: String = sanitized
        .chars()
        .filter(|c| !matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(500)
        .collect();
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn stop_notice(details: Option<&StopDetails>, launch: &LaunchPolicy) -> String {
    if let Some(deployment) = details.and_then(|details| details.deployment.as_ref()) {
        let profile = single_line(&deployment.profile_id);
        let revision = deployment.revision;
        let change = match launch.assigned_revision {
            Some(previous)
                if launch.assigned_profile.as_deref() == Some(&deployment.profile_id) =>
            {
                format!("{profile} r{previous} → r{revision}")
            }
            _ => format!("{profile} r{revision}"),
        };
        return format!(
            "[platform_policy_revision_deployed] Session stopped for a policy update ({change}). Start a new session to use the current policy."
        );
    }
    with_reason(
        "[platform_session_stopped] Session stopped by a Platform administrator.",
        details.and_then(|details| details.reason.as_deref()),
    )
}

#[derive(Default)]
struct StopState {
    received: Option<VerifiedStop>,
    applied: Option<VerifiedStop>,
}

// A supervised CLI process owns one session. Its approval backends can run
// on other threads, so keep their stop receiver with the check-in worker.
struct ApprovalReceiver {
    state: PlatformState,
    trust: PolicyTrustRoot,
    session_id: String,
    stop: Arc<Mutex<StopState>>,
}

static APPROVAL_RECEIVER: Mutex<Option<ApprovalReceiver>> = Mutex::new(None);

pub(crate) fn receive_approval_stop(state: &PlatformState, request: &str, body: &str) {
    let Ok(registration) = APPROVAL_RECEIVER.lock() else {
        return;
    };
    let Some(receiver) = registration.as_ref() else {
        return;
    };
    if receiver.state.platform_url != state.platform_url
        || receiver.state.tenant_id != state.tenant_id
        || receiver.state.subject_id != state.subject_id
    {
        return;
    }
    let Ok(request_id) = Uuid::parse_str(request) else {
        return;
    };
    let Ok(reply) = serde_json::from_str(body) else {
        return;
    };
    if let Some(action) = verify(
        reply,
        &receiver.state,
        &receiver.trust,
        &receiver.session_id,
        request_id,
        Utc::now(),
    ) && let Ok(mut stop) = receiver.stop.lock()
        && stop.applied.is_none()
    {
        stop.received = Some(action);
    }
}

pub(crate) struct SessionControl {
    state: PlatformState,
    trust: PolicyTrustRoot,
    check_in: CheckIn,
    stop: Arc<Mutex<StopState>>,
}

impl SessionControl {
    pub(crate) fn prepare(
        policy: &PolicySession,
        session: &str,
        approval_session: &str,
        program: &str,
    ) -> Option<Self> {
        if !matches!(policy.management_mode.as_str(), "enforced" | "advisory") {
            return None;
        }
        let state = platform_client::load_active_state().ok()??;
        let trust = platform_policy::pinned_trust_root(&state).ok()??;
        let program = Path::new(program)
            .file_name()
            .and_then(|value| value.to_str())
            .filter(|value| {
                !value.is_empty() && value.len() <= 200 && !value.chars().any(char::is_control)
            })
            .unwrap_or("agent")
            .to_string();
        Some(Self {
            state,
            trust,
            check_in: CheckIn {
                session_id: session.into(),
                approval_session_id: approval_session.into(),
                program,
                policy: LaunchPolicy {
                    management_mode: policy.management_mode.clone(),
                    policy_source: policy.policy_source.clone(),
                    assigned_profile: policy.assigned_profile.clone(),
                    assigned_revision: policy.assigned_revision,
                },
                ended: false,
                stopped_by: None,
            },
            stop: Arc::default(),
        })
    }

    pub(crate) fn start(&self) -> Option<CheckInWorker> {
        let state = self.state.clone();
        let trust = self.trust.clone();
        let check_in = self.check_in.clone();
        let stop = Arc::clone(&self.stop);
        let (shutdown, receiver) = mpsc::channel();
        let join = thread::Builder::new()
            .name("platform-session-check".into())
            .spawn(move || {
                let agent = platform_client::http_agent(TIMEOUT);
                loop {
                    if let Some(CheckInReply::Stop(action)) =
                        request(&agent, &state, &trust, &check_in)
                        && let Ok(mut stop) = stop.lock()
                        && stop.applied.is_none()
                    {
                        stop.received = Some(action);
                    }
                    match receiver.recv_timeout(INTERVAL) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
                let mut ended = check_in;
                ended.ended = true;
                ended.stopped_by = stop
                    .lock()
                    .ok()
                    .and_then(|state| state.applied.as_ref().map(|action| action.action_id));
                if request(&agent, &state, &trust, &ended).is_none() && ended.stopped_by.is_some() {
                    request(&agent, &state, &trust, &ended);
                }
            });
        match join {
            Ok(join) => {
                if let Ok(mut receiver) = APPROVAL_RECEIVER.lock() {
                    *receiver = Some(ApprovalReceiver {
                        state: self.state.clone(),
                        trust: self.trust.clone(),
                        session_id: self.check_in.session_id.clone(),
                        stop: Arc::clone(&self.stop),
                    });
                }
                Some(CheckInWorker {
                    shutdown,
                    join: Some(join),
                })
            }
            Err(error) => {
                tracing::warn!(%error, "could not start Platform session check-in");
                None
            }
        }
    }

    pub(crate) fn take_stop(&self) -> bool {
        let Ok(mut stop) = self.stop.lock() else {
            return false;
        };
        if let Some(action) = stop.received.take() {
            stop.applied = Some(action);
            return true;
        }
        false
    }

    pub(crate) fn applied_stop_notice(&self) -> Option<String> {
        let stop = self.stop.lock().ok()?;
        Some(stop_notice(
            stop.applied.as_ref()?.details.as_ref(),
            &self.check_in.policy,
        ))
    }
}

pub(crate) struct CheckInWorker {
    shutdown: mpsc::Sender<()>,
    join: Option<thread::JoinHandle<()>>,
}

impl Drop for CheckInWorker {
    fn drop(&mut self) {
        let _ = self.shutdown.send(());
        if let Ok(mut receiver) = APPROVAL_RECEIVER.lock() {
            *receiver = None;
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn verify(
    reply: SignedStop,
    state: &PlatformState,
    root: &PolicyTrustRoot,
    session: &str,
    request_id: Uuid,
    now: DateTime<Utc>,
) -> Option<VerifiedStop> {
    if reply.algorithm != root.algorithm || reply.key_id != root.key_id {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(reply.payload).ok()?;
    UnparsedPublicKey::new(
        &ECDSA_P256_SHA256_FIXED,
        URL_SAFE_NO_PAD.decode(&root.public_key).ok()?,
    )
    .verify(&bytes, &URL_SAFE_NO_PAD.decode(reply.signature).ok()?)
    .ok()?;
    let claims: StopClaims = serde_json::from_slice(&bytes).ok()?;
    if claims.protocol != PROTOCOL
        || claims.tenant_id != state.tenant_id
        || claims.subject_id != state.subject_id
        || claims.session_id != session
        || Uuid::parse_str(&claims.request_id).ok()? != request_id
        || (now - claims.issued_at).num_milliseconds().unsigned_abs() > 60_000
    {
        return None;
    }
    Some(VerifiedStop {
        action_id: claims.action_id,
        details: claims.details,
    })
}

enum CheckInReply {
    Recorded,
    Stop(VerifiedStop),
}

fn request(
    agent: &ureq::Agent,
    state: &PlatformState,
    trust: &PolicyTrustRoot,
    check_in: &CheckIn,
) -> Option<CheckInReply> {
    let url = platform_client::endpoint_url(&state.platform_url, PATH).ok()?;
    let parsed = url::Url::parse(&url).ok()?;
    let body = serde_json::to_vec(check_in).ok()?;
    let request_id = Uuid::new_v4();
    let signed =
        platform_client::sign_request_v1(state, "POST", parsed.path(), request_id, &body).ok()?;
    let mut response = agent
        .post(url)
        .config()
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .header("x-nono-protocol-version", "1")
        .header(DETAILS_HEADER, "1")
        .header("x-nono-subject-id", &state.subject_id)
        .header("x-nono-timestamp", signed.timestamp)
        .header("x-nono-request-id", signed.request_id)
        .header("x-nono-content-sha256", signed.body_digest)
        .header("x-nono-signature", signed.signature)
        .header("content-type", "application/json")
        .send(body.as_slice())
        .ok()?;
    match response.status().as_u16() {
        204 => return Some(CheckInReply::Recorded),
        200 => {}
        _ => return None,
    }
    let bytes = response
        .body_mut()
        .with_config()
        .limit(8192)
        .read_to_vec()
        .ok()?;
    let reply = serde_json::from_slice(&bytes).ok()?;
    verify(
        reply,
        state,
        trust,
        &check_in.session_id,
        request_id,
        Utc::now(),
    )
    .map(CheckInReply::Stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::TcpListener;
    use std::time::Instant;

    #[test]
    fn stop_notices_use_distinct_codes_and_safe_single_line_reasons() {
        let launch = LaunchPolicy {
            management_mode: "enforced".into(),
            policy_source: "platform".into(),
            assigned_profile: Some("engineering".into()),
            assigned_revision: Some(3),
        };
        let mut details = StopDetails {
            reason: Some(" Incident\r\n\x1b[31mreview\u{2028}in \u{202e}progress ".into()),
            deployment: None,
        };
        let notice = stop_notice(Some(&details), &launch);
        assert!(notice.contains("[platform_session_stopped]"));
        assert!(notice.ends_with("Reason: Incident review in progress"));
        assert!(!stop_notice(None, &launch).contains("Reason:"));

        details.deployment = Some(PolicyDeployment {
            profile_id: "engineering".into(),
            revision: 4,
        });
        let notice = stop_notice(Some(&details), &launch);
        assert!(notice.contains("[platform_policy_revision_deployed]"));
        assert!(notice.contains("engineering r3 → r4"));
    }

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;

    fn read_check_in(listener: &TcpListener) -> serde_json::Value {
        let deadline = Instant::now() + TIMEOUT;
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("missing check-in: {error}"),
            }
        };
        stream.set_nonblocking(false).expect("blocking connection");
        stream
            .set_read_timeout(Some(TIMEOUT))
            .expect("read timeout");
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        assert_ne!(reader.read_line(&mut line).expect("request line"), 0);
        assert_eq!(line.trim_end(), format!("POST {PATH} HTTP/1.1"));
        let mut content_length = None;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).expect("request header"), 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                content_length = Some(value.trim().parse::<usize>().expect("content length"));
            }
        }
        let mut body = vec![0; content_length.expect("check-in body length")];
        reader.read_exact(&mut body).expect("read body");
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .expect("acknowledge check-in");
        serde_json::from_slice(&body).expect("check-in JSON")
    }

    #[test]
    fn dropping_the_worker_reports_session_end() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let temp = tempfile::tempdir().expect("device identity directory");
        let key_file = temp.path().join("device-key");
        let key =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .expect("generate fixture key");
        nono::store_secret_file(&key_file, &STANDARD.encode(key.as_ref()))
            .expect("store fixture key");
        let control = SessionControl {
            state: PlatformState {
                protocol_version: "1".into(),
                platform_url: format!("http://{}", listener.local_addr().expect("fixture address")),
                tenant_id: "tenant".into(),
                subject_id: "subject".into(),
                subject_kind: "device".into(),
                management_mode: "enforced".into(),
                key_algorithm: platform_client::KEY_ALGORITHM.into(),
                key_ref: format!("file://{}", key_file.display()),
                enrolled_at: "2026-12-07T01:00:00Z".into(),
            },
            trust: PolicyTrustRoot {
                algorithm: platform_client::KEY_ALGORITHM.into(),
                key_id: "unused".into(),
                public_key: "unused".into(),
            },
            check_in: CheckIn {
                session_id: "session".into(),
                approval_session_id: "approval".into(),
                program: "agent".into(),
                policy: LaunchPolicy {
                    management_mode: "enforced".into(),
                    policy_source: "platform".into(),
                    assigned_profile: None,
                    assigned_revision: None,
                },
                ended: false,
                stopped_by: None,
            },
            stop: Arc::default(),
        };
        let worker = control.start().expect("start check-in worker");
        assert_eq!(read_check_in(&listener)["ended"], false);
        thread::scope(|scope| {
            scope.spawn(move || drop(worker));
            let ended = read_check_in(&listener);
            assert_eq!(ended["session_id"], "session");
            assert_eq!(ended["ended"], true);
            assert!(ended["stopped_by"].is_null());
        });
    }

    #[test]
    fn only_a_fresh_stop_for_this_platform_request_is_accepted() {
        let rng = SystemRandom::new();
        let private = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("generate fixture key");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, private.as_ref())
            .expect("load fixture key");
        let state = PlatformState {
            protocol_version: "1".into(),
            platform_url: "http://localhost:8090".into(),
            tenant_id: "tenant".into(),
            subject_id: "subject".into(),
            subject_kind: "device".into(),
            management_mode: "enforced".into(),
            key_algorithm: platform_client::KEY_ALGORITHM.into(),
            key_ref: "unused".into(),
            enrolled_at: "2026-12-07T01:00:00Z".into(),
        };
        let root = PolicyTrustRoot {
            public_key: URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
            key_id: "test-key".into(),
            algorithm: state.key_algorithm.clone(),
        };
        let request_id = Uuid::new_v4();
        let action_id = Uuid::new_v4();
        let timestamp = Utc::now();
        let sign = |payload: serde_json::Value| {
            let bytes = payload.to_string();
            let signature = key.sign(&rng, bytes.as_bytes()).expect("sign fixture");
            SignedStop {
                algorithm: root.algorithm.clone(),
                key_id: root.key_id.clone(),
                payload: URL_SAFE_NO_PAD.encode(bytes.as_bytes()),
                signature: URL_SAFE_NO_PAD.encode(signature.as_ref()),
            }
        };
        let claims = json!({
            "protocol": PROTOCOL,
            "tenant_id": state.tenant_id,
            "subject_id": state.subject_id,
            "session_id": "session",
            "request_id": request_id,
            "action_id": action_id,
            "issued_at": timestamp,
        });
        let check = |reply, session, id, now| verify(reply, &state, &root, session, id, now);
        assert_eq!(
            check(sign(claims.clone()), "session", request_id, timestamp)
                .map(|stop| stop.action_id),
            Some(action_id)
        );
        let mut detailed = claims.clone();
        detailed["details"] = json!({"reason": "Incident review", "deployment": null});
        assert_eq!(
            check(sign(detailed), "session", request_id, timestamp)
                .and_then(|stop| stop.details?.reason)
                .as_deref(),
            Some("Incident review")
        );
        assert_eq!(
            check(sign(claims.clone()), "wrong-session", request_id, timestamp),
            None
        );
        assert_eq!(
            check(sign(claims.clone()), "session", Uuid::new_v4(), timestamp),
            None
        );
        assert_eq!(
            check(
                sign(claims.clone()),
                "session",
                request_id,
                timestamp + chrono::TimeDelta::minutes(2)
            ),
            None
        );
        for (field, value) in [
            ("tenant_id", "other"),
            ("subject_id", "other"),
            ("protocol", "other"),
        ] {
            let mut other = claims.clone();
            other[field] = json!(value);
            assert_eq!(check(sign(other), "session", request_id, timestamp), None);
        }
        let mut tampered = sign(claims.clone());
        let mut changed = claims;
        changed["action_id"] = json!(Uuid::new_v4());
        tampered.payload = URL_SAFE_NO_PAD.encode(changed.to_string());
        assert_eq!(check(tampered, "session", request_id, timestamp), None);
    }
}
