use crate::command_policy::{
    ApprovalBackendConfig, ApprovalBackendType, ApprovalChainMode, CommandPoliciesConfig,
    WebhookTarget, parse_webhook_target,
};
use crate::terminal_approval::{TERMINAL_APPROVAL_TIMEOUT, TerminalApproval};
use nono::{ApprovalBackend, ApprovalDecision, ApprovalRequest, NonoError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

const WEBHOOK_RESPONSE_LIMIT_BYTES: u64 = 64 * 1024;

#[cfg(unix)]
#[path = "approval_unix_transport.rs"]
mod unix_transport;

/// Build the endpoint-approval registry for a session's proxy. Requests routed
/// through it carry `session_id`, so a backend can attribute them to the
/// sandbox session rather than to the proxy.
///
/// `command_policies` backends answer endpoint `approve` decisions when the
/// profile declares them. Otherwise `network_fallback` (the profile's
/// `network.approval_backends` and default) does, so a credential endpoint
/// policy on `network.custom_credentials` can ask without a command policy,
/// which nono only accepts when it names a command.
pub(crate) fn build_proxy_approval_registry(
    config: Option<&CommandPoliciesConfig>,
    network_fallback: Option<(&BTreeMap<String, ApprovalBackendConfig>, Option<&str>)>,
    session_id: &str,
) -> Result<Option<nono_proxy::approval::ApprovalBackendRegistry>> {
    let Some((backends, default_backend)) = proxy_approval_config(config, network_fallback) else {
        return Ok(None);
    };
    Ok(Some(
        build_approval_registry_from(backends, default_backend.map(str::to_owned))?
            .with_session_id(session_id),
    ))
}

pub(crate) fn proxy_approval_config<'a>(
    config: Option<&'a CommandPoliciesConfig>,
    network_fallback: Option<(&'a BTreeMap<String, ApprovalBackendConfig>, Option<&'a str>)>,
) -> Option<(&'a BTreeMap<String, ApprovalBackendConfig>, Option<&'a str>)> {
    match config {
        Some(config) if !config.approval_backends.is_empty() => Some((
            &config.approval_backends,
            config.approval_defaults.backend.as_deref(),
        )),
        _ => network_fallback.filter(|(backends, _)| !backends.is_empty()),
    }
}

pub(crate) fn build_approval_registry(
    config: &CommandPoliciesConfig,
) -> Result<nono_proxy::approval::ApprovalBackendRegistry> {
    build_approval_registry_from(
        &config.approval_backends,
        config.approval_defaults.backend.clone(),
    )
}

/// A registry with an entry for each backend the policy configures, built by
/// `route`: with `nono run --host`, each sends its approvals to the host under
/// its own name, so the host runs the backend the policy named.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn host_routed_registry(
    backends: &BTreeMap<String, ApprovalBackendConfig>,
    default_backend: Option<String>,
    route: impl Fn(&str) -> std::sync::Arc<dyn nono::ApprovalBackend>,
) -> nono_proxy::approval::ApprovalBackendRegistry {
    let routed = backends
        .keys()
        .map(|name| (name.clone(), route(name)))
        .collect();
    nono_proxy::approval::ApprovalBackendRegistry::new(default_backend, routed)
}

/// Build an approval registry from a raw backend map and an optional default
/// backend name. Shared by the `command_policies` path and the profile
/// `security.approval_backends` path so both surfaces resolve backends through
/// the same builder (including chain-cycle detection and webhook construction).
pub(crate) fn build_approval_registry_from(
    backends: &BTreeMap<String, ApprovalBackendConfig>,
    default_backend_name: Option<String>,
) -> Result<nono_proxy::approval::ApprovalBackendRegistry> {
    let built = build_approval_backends_from(backends)?;
    Ok(nono_proxy::approval::ApprovalBackendRegistry::new(
        default_backend_name,
        built,
    ))
}

/// Work out which approval backend should answer supervised-mode file and
/// capability prompts, based on the profile `security` section.
///
/// Returns `Ok(None)` when nothing is configured, so the caller keeps the
/// interactive terminal prompt (existing behavior is unchanged). When a backend
/// IS configured, any failure to build it or pick the default is a hard error —
/// we never quietly fall back to the weaker terminal prompt.
pub(crate) fn resolve_supervised_approval_backend(
    backends: &BTreeMap<String, ApprovalBackendConfig>,
    default_backend_name: Option<String>,
) -> Result<Option<Arc<dyn ApprovalBackend>>> {
    if backends.is_empty() {
        return Ok(None);
    }
    let registry = build_approval_registry_from(backends, default_backend_name)?;
    let (_name, backend) = registry.resolve(None)?;
    Ok(Some(backend))
}

thread_local! {
    static APPROVAL_CANCELLED: std::cell::RefCell<Option<Arc<std::sync::atomic::AtomicBool>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `decide` with `cancelled` as this thread's approval cancellation flag.
///
/// Set the flag once nobody will apply the decision (the supervisor gave up
/// on it). The backends in this module check it before each request they
/// send, chain step or platform poll, and stop contacting reviewers.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn with_approval_cancellation<T>(
    cancelled: Arc<std::sync::atomic::AtomicBool>,
    decide: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<Arc<std::sync::atomic::AtomicBool>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            APPROVAL_CANCELLED.with(|flag| *flag.borrow_mut() = previous);
        }
    }
    let _restore = Restore(APPROVAL_CANCELLED.with(|flag| flag.replace(Some(cancelled))));
    decide()
}

/// True once the caller of the approval running on this thread has
/// cancelled it.
pub(crate) fn approval_cancelled() -> bool {
    APPROVAL_CANCELLED.with(|flag| {
        flag.borrow()
            .as_ref()
            .is_some_and(|f| f.load(std::sync::atomic::Ordering::SeqCst))
    })
}

/// The decision a backend returns, without contacting anyone, once its
/// caller has cancelled the request. Nobody applies it.
fn cancelled_decision() -> Option<ApprovalDecision> {
    approval_cancelled().then(|| ApprovalDecision::Denied {
        reason: "approval cancelled: session ended before a decision".to_string(),
    })
}

/// Whether the backend [`resolve_supervised_approval_backend`] picks for
/// `default_backend_name` may decide several requests at once.
///
/// True only when that backend cannot reach the terminal prompt: prompts
/// share one TTY and pause the PTY relay, so they must stay serial. A
/// webhook, or a chain made only of webhooks, can answer concurrently.
pub(crate) fn supervised_backend_is_concurrent(
    backends: &BTreeMap<String, ApprovalBackendConfig>,
    default_backend_name: Option<&str>,
) -> bool {
    default_backend_name.is_some_and(|name| {
        backends.contains_key(name) && !backend_reaches_terminal(backends, name)
    })
}

/// Whether the backend `name` is the terminal prompt or a chain that can
/// reach it. Used to warn when there is no terminal to prompt on.
pub(crate) fn backend_reaches_terminal(
    backends: &BTreeMap<String, ApprovalBackendConfig>,
    name: &str,
) -> bool {
    let mut pending = vec![name];
    let mut seen = BTreeSet::new();
    while let Some(current) = pending.pop() {
        if !seen.insert(current) {
            continue;
        }
        match backends.get(current) {
            Some(backend) if backend.backend_type == ApprovalBackendType::Terminal => {
                return true;
            }
            Some(backend) => pending.extend(backend.backends.iter().map(String::as_str)),
            None => {}
        }
    }
    false
}

/// Every `unix://` webhook socket configured in `backend_maps`, as
/// `(backend name, socket path)`. Malformed URLs are skipped here; profile
/// validation and the backend builder reject them.
pub(crate) fn approval_socket_paths<'a>(
    backend_maps: impl IntoIterator<Item = &'a BTreeMap<String, ApprovalBackendConfig>>,
) -> Vec<(String, std::path::PathBuf)> {
    let mut sockets = Vec::new();
    for backends in backend_maps {
        for (name, backend) in backends {
            if backend.backend_type != ApprovalBackendType::Webhook {
                continue;
            }
            if let Some(Ok(WebhookTarget::Unix { socket })) =
                backend.url.as_deref().map(parse_webhook_target)
            {
                sockets.push((name.clone(), socket));
            }
        }
    }
    sockets
}

/// Refuse to launch when the sandboxed child could stand in for a `unix://`
/// approval helper: by writing to the socket or any directory above it
/// (replacing or recreating the socket), or by holding a grant to bind it.
/// An impostor socket would answer every approval itself.
///
/// `sockets` comes from [`approval_socket_paths`]. The same check applies to
/// the agent's sandbox at launch and to each mediated command's sandbox.
pub(crate) fn reject_child_replaceable_approval_sockets(
    caps: &nono::CapabilitySet,
    sockets: &[(String, std::path::PathBuf)],
) -> Result<()> {
    for (name, socket) in sockets {
        let canonical = nono::try_canonicalize(socket);
        let bindable = [socket, &canonical]
            .into_iter()
            .any(|path| caps.unix_socket_allowed(path, nono::UnixSocketOp::Bind));
        if bindable || nono::path_writable_by(socket, caps) {
            return Err(NonoError::ConfigParse(format!(
                "approval backend '{name}' uses unix socket {} but the sandbox could {} it; \
                 move the socket to a directory the sandbox cannot write to",
                socket.display(),
                if bindable { "bind" } else { "replace" },
            )));
        }
    }
    Ok(())
}

fn build_approval_backends_from(
    backends: &BTreeMap<String, ApprovalBackendConfig>,
) -> Result<BTreeMap<String, Arc<dyn ApprovalBackend>>> {
    let mut built = BTreeMap::new();
    let mut visiting = BTreeSet::new();
    for name in backends.keys() {
        build_approval_backend(name, backends, &mut built, &mut visiting)?;
    }
    Ok(built)
}

fn build_approval_backend(
    name: &str,
    backends: &BTreeMap<String, ApprovalBackendConfig>,
    built: &mut BTreeMap<String, Arc<dyn ApprovalBackend>>,
    visiting: &mut BTreeSet<String>,
) -> Result<Arc<dyn ApprovalBackend>> {
    if let Some(backend) = built.get(name) {
        return Ok(Arc::clone(backend));
    }
    if !visiting.insert(name.to_string()) {
        return Err(NonoError::ConfigParse(format!(
            "approval backend chain contains a cycle at '{name}'"
        )));
    }

    let backend_config = backends
        .get(name)
        .ok_or_else(|| NonoError::ConfigParse(format!("unknown approval backend '{name}'")))?;
    let backend: Arc<dyn ApprovalBackend> = match backend_config.backend_type {
        ApprovalBackendType::Terminal => Arc::new(NamedTerminalApproval {
            name: name.to_string(),
            timeout: backend_config
                .timeout_secs
                .map(Duration::from_secs)
                .unwrap_or(TERMINAL_APPROVAL_TIMEOUT),
        }),
        ApprovalBackendType::Webhook => Arc::new(WebhookApproval::new(name, backend_config)?),
        ApprovalBackendType::Chain => {
            let mode = backend_config.mode.ok_or_else(|| {
                NonoError::ConfigParse(format!("approval backend '{name}' chain missing mode"))
            })?;
            let mut children = Vec::with_capacity(backend_config.backends.len());
            for child in &backend_config.backends {
                children.push(build_approval_backend(child, backends, built, visiting)?);
            }
            Arc::new(ChainApproval {
                name: name.to_string(),
                mode,
                backends: children,
            })
        }
    };

    visiting.remove(name);
    built.insert(name.to_string(), Arc::clone(&backend));
    Ok(backend)
}

struct NamedTerminalApproval {
    name: String,
    timeout: Duration,
}

impl ApprovalBackend for NamedTerminalApproval {
    fn request_approval_with_deadline(
        &self,
        request: &ApprovalRequest,
        deadline: Instant,
    ) -> Result<ApprovalDecision> {
        TerminalApproval.request_approval_with_timeout(request, self.timeout, Some(deadline))
    }

    fn request_approval(&self, request: &ApprovalRequest) -> Result<ApprovalDecision> {
        TerminalApproval.request_approval_with_timeout(request, self.timeout, None)
    }

    fn backend_name(&self) -> &str {
        &self.name
    }

    fn approval_timeout(&self) -> Option<Duration> {
        Some(self.timeout)
    }
}

/// Path of the platform's enrolled approval ingest, relative to the enrolled
/// platform URL. The poll route is `<this>/{request_id}`.
pub(crate) const PLATFORM_APPROVALS_PATH: &str = "/api/v1/approvals";
/// Pause between polls when the server answers `pending` immediately instead
/// of holding the request open.
const PLATFORM_POLL_BACKOFF: Duration = Duration::from_millis(250);
/// Longest a webhook query waits for the PTY relay to pause so it can print a
/// status notice. Past this the notice is skipped.
const BACKEND_NOTICE_PAUSE_WAIT: Duration = Duration::from_secs(1);
/// Header carrying the client's remaining patience so the server-side hold and
/// deadline match this backend's `timeout_secs`.
const HEADER_TIMEOUT_SECS: &str = "X-Nono-Timeout-Secs";
const HEADER_APPROVAL_RESPONSE: &str = "X-Nono-Approval-Response";

#[derive(Clone)]
struct WebhookApproval {
    name: String,
    url: String,
    timeout: Duration,
    http: ureq::Agent,
    /// Present when `auth: "platform"`: sign each request with the enrolled
    /// key and follow the platform's submit-and-poll contract.
    platform: Option<crate::platform_client::PlatformState>,
    poll_backoff: Duration,
}

#[derive(Serialize)]
struct WebhookApprovalRequest<'a> {
    backend: &'a str,
    request: &'a ApprovalRequest,
}

#[derive(Deserialize)]
struct WebhookDecisionResponse {
    decision: String,
    #[serde(default)]
    reason: Option<String>,
}

/// Platform submit/poll response (`platform-protocol::approvals::ApprovalStatus`).
#[derive(Deserialize)]
struct PlatformApprovalStatus {
    state: String,
    #[serde(default)]
    reason: Option<String>,
}

/// One hop of the platform exchange.
enum PlatformStep<'a> {
    Submit(&'a [u8]),
    Poll { request_id: &'a str },
}

struct HttpReply {
    status: u16,
    body: String,
}

/// HTTP agent for approval webhooks. Redirects are disabled: a decision must
/// come from the configured URL itself, otherwise a redirect (including HTTPS
/// to HTTP) could carry the signed `X-Nono-*` headers to another host and let
/// that host answer `granted`. A 3xx therefore surfaces as a non-2xx status
/// and is treated as a denial.
fn build_agent(timeout: Duration) -> ureq::Agent {
    agent_config(timeout).new_agent()
}

fn agent_config(timeout: Duration) -> ureq::config::Config {
    let tls_config = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .max_redirects_will_error(false)
        .tls_config(tls_config)
        .build()
}

/// Request URL for a `unix://` webhook. The connector dials the socket and
/// ignores the host, so this only fixes the request line and `Host` header.
const UNIX_WEBHOOK_REQUEST_URL: &str = "http://localhost/";

/// Agent and request URL for a webhook target.
fn agent_for_target(target: WebhookTarget, timeout: Duration) -> Result<(ureq::Agent, String)> {
    match target {
        WebhookTarget::Http(url) => Ok((build_agent(timeout), url)),
        #[cfg(unix)]
        WebhookTarget::Unix { socket } => Ok((
            unix_transport::build_agent(agent_config(timeout), socket),
            UNIX_WEBHOOK_REQUEST_URL.to_string(),
        )),
        #[cfg(not(unix))]
        WebhookTarget::Unix { .. } => Err(NonoError::ConfigParse(
            "unix socket approval webhooks are not supported on this platform".to_string(),
        )),
    }
}

impl WebhookApproval {
    fn new(name: &str, config: &ApprovalBackendConfig) -> Result<Self> {
        let platform = match config.auth {
            Some(crate::command_policy::ApprovalBackendAuth::Platform) => Some(
                crate::platform_client::load_state()?.ok_or_else(|| {
                    NonoError::ConfigParse(format!(
                        "approval backend '{name}' uses auth platform but this client is not enrolled; run `nono platform enroll` first"
                    ))
                })?,
            ),
            None => None,
        };
        let url = match (&config.url, &platform) {
            (Some(url), _) => url.clone(),
            (None, Some(state)) => {
                crate::platform_client::endpoint_url(&state.platform_url, PLATFORM_APPROVALS_PATH)?
            }
            (None, None) => {
                return Err(NonoError::ConfigParse(format!(
                    "approval backend '{name}' webhook missing url"
                )));
            }
        };
        let target = parse_webhook_target(&url).map_err(|reason| {
            NonoError::ConfigParse(format!("approval backend '{name}' {reason}"))
        })?;
        if platform.is_some() {
            if matches!(target, WebhookTarget::Unix { .. }) {
                return Err(NonoError::ConfigParse(format!(
                    "approval backend '{name}' with auth platform cannot use a unix socket url"
                )));
            }
            if !crate::command_policy::is_platform_grade_url(&url) {
                return Err(NonoError::ConfigParse(format!(
                    "approval backend '{name}' with auth platform must use an https URL (plain http is allowed only for loopback)"
                )));
            }
        }
        let timeout = Duration::from_secs(config.timeout_secs.unwrap_or(60));
        let (http, url) = agent_for_target(target, timeout)?;
        Ok(Self {
            name: name.to_string(),
            url,
            timeout,
            http,
            platform,
            poll_backoff: PLATFORM_POLL_BACKOFF,
        })
    }

    fn parse_response(&self, body: &str) -> Result<ApprovalDecision> {
        if let Ok(decision) = serde_json::from_str::<ApprovalDecision>(body) {
            return Ok(decision);
        }

        let response: WebhookDecisionResponse = serde_json::from_str(body).map_err(|e| {
            NonoError::SandboxInit(format!(
                "approval webhook '{}' returned invalid JSON: {e}",
                self.name
            ))
        })?;
        match response.decision.trim().to_ascii_lowercase().as_str() {
            "grant" | "granted" | "approve" | "approved" | "allow" | "allowed" => {
                Ok(ApprovalDecision::Granted)
            }
            "grant_session" | "granted_session" | "allow_session" | "always_allow" => {
                Ok(ApprovalDecision::GrantedForSession)
            }
            "deny" | "denied" | "reject" | "rejected" | "block" | "blocked" => {
                Ok(ApprovalDecision::Denied {
                    reason: response.reason.unwrap_or_else(|| {
                        format!("approval webhook '{}' denied request", self.name)
                    }),
                })
            }
            "deny_session" | "denied_session" | "always_deny" => {
                Ok(ApprovalDecision::DeniedForSession)
            }
            "timeout" | "timed_out" => Ok(ApprovalDecision::Timeout),
            other => Err(NonoError::SandboxInit(format!(
                "approval webhook '{}' returned unknown decision '{other}'",
                self.name
            ))),
        }
    }

    fn http_status_denial(&self, status: u16, elapsed: Duration) -> ApprovalDecision {
        ApprovalDecision::Denied {
            reason: format!(
                "approval webhook '{}' returned HTTP {status} after {}s",
                self.name,
                elapsed.as_secs()
            ),
        }
    }

    fn read_body(&self, response: &mut ureq::http::Response<ureq::Body>) -> Result<String> {
        response
            .body_mut()
            .with_config()
            .limit(WEBHOOK_RESPONSE_LIMIT_BYTES)
            .read_to_string()
            .map_err(|e| {
                NonoError::SandboxInit(format!(
                    "failed to read approval webhook '{}' response: {e}",
                    self.name
                ))
            })
    }

    /// Print a status notice for the user, pausing the PTY relay only for
    /// the print itself so the agent's terminal stays live while the backend
    /// decides. Waiting for the pause is bounded by [`BACKEND_NOTICE_PAUSE_WAIT`]
    /// and the caller's deadline. Completion notices get their own deadline.
    /// Returns whether the notice was shown. Never affects the decision.
    fn show_notice(deadline: Instant, print: impl FnOnce() -> bool) -> bool {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let deadline = now
            .checked_add(BACKEND_NOTICE_PAUSE_WAIT)
            .unwrap_or(now)
            .min(deadline);
        crate::relay_prompt_gate::run_with_relay_paused(deadline, print).unwrap_or(false)
    }

    /// Unsigned contract: one blocking POST, the response body is the
    /// decision. Any approval endpoint that does not verify enrolled
    /// identities speaks this (`docs/protocols/approval-webhook-v1.md`).
    /// The request gets only what is left of this backend's timeout, both as
    /// its HTTP timeout and as the server hold hint.
    fn request_unsigned(&self, body: &[u8], started: Instant) -> Result<ApprovalDecision> {
        // Checked here as well as on entry: the status notice before this can
        // block on a redirected stderr while the session ends.
        if let Some(cancelled) = cancelled_decision() {
            return Ok(cancelled);
        }
        let remaining = self.timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Ok(ApprovalDecision::Timeout);
        }
        let mut response = self
            .http
            .post(&self.url)
            .config()
            .http_status_as_error(false)
            .timeout_global(Some(remaining))
            .build()
            .header("Content-Type", "application/json")
            .header(
                "User-Agent",
                &format!("nono-cli/{}", env!("CARGO_PKG_VERSION")),
            )
            .header(HEADER_TIMEOUT_SECS, &remaining.as_secs().max(1).to_string())
            .send(body)
            .map_err(|e| {
                NonoError::SandboxInit(format!("approval webhook '{}' failed: {e}", self.name))
            })?;

        let status = response.status().as_u16();
        let response_body = self.read_body(&mut response)?;
        if !(200..300).contains(&status) {
            return Ok(self.http_status_denial(status, started.elapsed()));
        }
        self.parse_response(&response_body)
    }

    /// Signed contract (`docs/protocols/approval-webhook-v1.md`): submit, then
    /// poll `GET <url>/{request_id}` with signed requests until a final state
    /// or this backend's timeout. Each hop is given only the remaining budget,
    /// both as the server hold hint and as its own HTTP timeout. The transport
    /// is injected so the state machine is testable without HTTP.
    fn drive_platform_approval(
        &self,
        request_id: &str,
        body: &[u8],
        started: Instant,
        on_pending: impl FnOnce(Duration),
        send: impl FnMut(PlatformStep<'_>, Duration) -> Result<HttpReply>,
    ) -> Result<ApprovalDecision> {
        self.drive_platform_approval_with_elapsed(
            request_id,
            body,
            || started.elapsed(),
            on_pending,
            send,
        )
    }

    /// The poll-loop state machine with an injected monotonic elapsed-time
    /// source. Keeping time separate from transport lets its deadline behavior
    /// be tested without wall-clock sleeps or scheduler-dependent assertions.
    fn drive_platform_approval_with_elapsed(
        &self,
        request_id: &str,
        body: &[u8],
        mut elapsed: impl FnMut() -> Duration,
        on_pending: impl FnOnce(Duration),
        mut send: impl FnMut(PlatformStep<'_>, Duration) -> Result<HttpReply>,
    ) -> Result<ApprovalDecision> {
        let mut submitted = false;
        let mut on_pending = Some(on_pending);
        loop {
            if let Some(cancelled) = cancelled_decision() {
                return Ok(cancelled);
            }
            let remaining = self.timeout.saturating_sub(elapsed());
            if remaining.is_zero() {
                return Ok(ApprovalDecision::Timeout);
            }
            let step = if submitted {
                PlatformStep::Poll { request_id }
            } else {
                PlatformStep::Submit(body)
            };
            let reply = send(step, remaining)?;
            // The deadline is checked again after the round trip: a decision
            // that arrives once this backend's timeout has elapsed is never
            // applied, however long the individual request took.
            let elapsed_after_reply = elapsed();
            if elapsed_after_reply >= self.timeout {
                return Ok(ApprovalDecision::Timeout);
            }
            if !(200..300).contains(&reply.status) {
                return Ok(self.http_status_denial(reply.status, elapsed_after_reply));
            }
            let status: PlatformApprovalStatus =
                serde_json::from_str(&reply.body).map_err(|e| {
                    NonoError::SandboxInit(format!(
                        "approval webhook '{}' returned invalid JSON: {e}",
                        self.name
                    ))
                })?;
            match status.state.as_str() {
                "pending" => {
                    let remaining = self.timeout - elapsed_after_reply;
                    if let Some(notify) = on_pending.take() {
                        notify(remaining);
                    }
                    submitted = true;
                    if !self.poll_backoff.is_zero() {
                        std::thread::sleep(self.poll_backoff.min(remaining));
                    }
                }
                "granted" => return Ok(ApprovalDecision::Granted),
                "denied" => {
                    return Ok(ApprovalDecision::Denied {
                        reason: status.reason.unwrap_or_else(|| {
                            format!("approval webhook '{}' denied request", self.name)
                        }),
                    });
                }
                "timeout" => return Ok(ApprovalDecision::Timeout),
                other => {
                    return Err(NonoError::SandboxInit(format!(
                        "approval webhook '{}' returned unknown state '{other}'",
                        self.name
                    )));
                }
            }
        }
    }

    /// Stamp the six `nono-request-v1` headers and transport hints for one
    /// platform request. `path` is the URL path as the server will see it.
    fn platform_headers(
        state: &crate::platform_client::PlatformState,
        method: &str,
        path: &str,
        body: &[u8],
        remaining: Duration,
    ) -> Result<Vec<(&'static str, String)>> {
        let signed = crate::platform_client::sign_request_v1(
            state,
            method,
            path,
            uuid::Uuid::now_v7(),
            body,
        )?;
        let mut headers = vec![
            (
                "X-Nono-Protocol-Version",
                crate::platform_client::REQUEST_PROTOCOL_V1.to_string(),
            ),
            ("X-Nono-Subject-Id", state.subject_id.clone()),
            ("X-Nono-Timestamp", signed.timestamp),
            ("X-Nono-Request-Id", signed.request_id),
            ("X-Nono-Content-SHA256", signed.body_digest),
            ("X-Nono-Signature", signed.signature),
            (crate::platform_session_control::DETAILS_HEADER, "1".into()),
            (HEADER_TIMEOUT_SECS, remaining.as_secs().max(1).to_string()),
        ];
        if method == "POST" {
            headers.push((HEADER_APPROVAL_RESPONSE, "immediate".to_string()));
        }
        Ok(headers)
    }

    fn send_platform(
        &self,
        state: &crate::platform_client::PlatformState,
        step: PlatformStep<'_>,
        remaining: Duration,
    ) -> Result<HttpReply> {
        let mut url = url::Url::parse(&self.url).map_err(|e| {
            NonoError::ConfigParse(format!(
                "approval backend '{}' has an invalid url: {e}",
                self.name
            ))
        })?;
        let (method, body) = match step {
            PlatformStep::Submit(body) => ("POST", body),
            PlatformStep::Poll { request_id } => {
                url.path_segments_mut()
                    .map_err(|_| {
                        NonoError::ConfigParse(format!(
                            "approval backend '{}' url cannot take a path",
                            self.name
                        ))
                    })?
                    .pop_if_empty()
                    .push(request_id);
                ("GET", &[][..])
            }
        };
        let headers = Self::platform_headers(state, method, url.path(), body, remaining)?;
        // Bound this hop by what is left of the backend timeout, not the whole
        // configured timeout, so a late poll cannot outlive the deadline.
        let hop_timeout = remaining.max(Duration::from_secs(1));
        let user_agent = format!("nono-cli/{}", env!("CARGO_PKG_VERSION"));
        let failed = |e: ureq::Error| {
            NonoError::SandboxInit(format!("approval webhook '{}' failed: {e}", self.name))
        };
        let mut response = if method == "POST" {
            let mut request = self
                .http
                .post(url.as_str())
                .config()
                .http_status_as_error(false)
                .timeout_global(Some(hop_timeout))
                .build()
                .header("Content-Type", "application/json")
                .header("User-Agent", &user_agent);
            for (name, value) in &headers {
                request = request.header(*name, value);
            }
            request.send(body).map_err(failed)?
        } else {
            let mut request = self
                .http
                .get(url.as_str())
                .config()
                .http_status_as_error(false)
                .timeout_global(Some(hop_timeout))
                .build()
                .header("User-Agent", &user_agent);
            for (name, value) in &headers {
                request = request.header(*name, value);
            }
            request.call().map_err(failed)?
        };
        let status = response.status().as_u16();
        let body = self.read_body(&mut response)?;
        if status == 403
            && let Some((_, request_id)) = headers
                .iter()
                .find(|(name, _)| *name == "X-Nono-Request-Id")
        {
            crate::platform_session_control::receive_approval_stop(state, request_id, &body);
        }
        Ok(HttpReply { status, body })
    }
}

impl ApprovalBackend for WebhookApproval {
    fn request_approval_with_deadline(
        &self,
        request: &ApprovalRequest,
        deadline: Instant,
    ) -> Result<ApprovalDecision> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(ApprovalDecision::Timeout);
        }
        Self {
            timeout: self.timeout.min(remaining),
            ..self.clone()
        }
        .request_approval(request)
    }

    fn request_approval(&self, request: &ApprovalRequest) -> Result<ApprovalDecision> {
        if let Some(cancelled) = cancelled_decision() {
            return Ok(cancelled);
        }
        let body = serde_json::to_vec(&WebhookApprovalRequest {
            backend: &self.name,
            request,
        })
        .map_err(|e| {
            NonoError::SandboxInit(format!(
                "failed to serialize approval webhook request '{}': {e}",
                self.name
            ))
        })?;
        let started = Instant::now();
        let deadline = started.checked_add(self.timeout).unwrap_or(started);
        let relay_active = crate::relay_prompt_gate::relay_active();
        let start_notice = |remaining| {
            crate::approval_status::PendingNotice::start(
                &self.name,
                request,
                remaining,
                self.platform.is_some(),
            )
        };
        let mut progress =
            (relay_active && self.platform.is_none()).then(|| start_notice(self.timeout));
        let announced = !relay_active
            && Self::show_notice(deadline, || {
                crate::terminal_approval::announce_backend_query(&self.name, request, self.timeout)
            });
        let decision = match &self.platform {
            None => self.request_unsigned(&body, started),
            Some(state) => self.drive_platform_approval(
                request.request_id(),
                &body,
                started,
                |remaining| {
                    if relay_active {
                        progress = Some(start_notice(remaining));
                    }
                },
                |step, remaining| self.send_platform(state, step, remaining),
            ),
        };
        drop(progress);
        if announced {
            let now = Instant::now();
            let deadline = now.checked_add(BACKEND_NOTICE_PAUSE_WAIT).unwrap_or(now);
            Self::show_notice(deadline, || {
                crate::terminal_approval::announce_backend_decision(&self.name, &decision);
                true
            });
        }
        decision
    }

    fn backend_name(&self) -> &str {
        &self.name
    }

    fn approval_timeout(&self) -> Option<Duration> {
        Some(self.timeout)
    }
}

struct ChainApproval {
    name: String,
    mode: ApprovalChainMode,
    backends: Vec<Arc<dyn ApprovalBackend>>,
}

impl ApprovalBackend for ChainApproval {
    fn request_approval_with_deadline(
        &self,
        request: &ApprovalRequest,
        deadline: Instant,
    ) -> Result<ApprovalDecision> {
        if Instant::now() >= deadline {
            return Ok(ApprovalDecision::Timeout);
        }
        match self.mode {
            ApprovalChainMode::All => self.request_all(request, Some(deadline)),
            ApprovalChainMode::Any => Ok(self.request_any(request, Some(deadline))),
        }
    }

    fn request_approval(&self, request: &ApprovalRequest) -> Result<ApprovalDecision> {
        match self.mode {
            ApprovalChainMode::All => self.request_all(request, None),
            ApprovalChainMode::Any => Ok(self.request_any(request, None)),
        }
    }

    fn backend_name(&self) -> &str {
        &self.name
    }

    fn approval_timeout(&self) -> Option<Duration> {
        // Backends are consulted sequentially in both modes, so the worst-case
        // wall-clock is the sum of their timeouts. Terminal prompts include
        // their queue wait in this bound. If any child is unbounded, so is
        // the chain — the caller applies its
        // own floor. Saturating on overflow keeps the hint total.
        let mut total = Duration::ZERO;
        for backend in &self.backends {
            total = total.saturating_add(backend.approval_timeout()?);
        }
        Some(total)
    }
}

impl ChainApproval {
    fn request_child(
        backend: &Arc<dyn ApprovalBackend>,
        request: &ApprovalRequest,
        deadline: Option<Instant>,
    ) -> Result<ApprovalDecision> {
        if let Some(cancelled) = cancelled_decision() {
            return Ok(cancelled);
        }
        match deadline {
            Some(end) if Instant::now() >= end => Ok(ApprovalDecision::Timeout),
            Some(end) => backend.request_approval_with_deadline(request, end),
            None => backend.request_approval(request),
        }
    }

    fn request_all(
        &self,
        request: &ApprovalRequest,
        deadline: Option<Instant>,
    ) -> Result<ApprovalDecision> {
        // A unanimous grant carries session scope only if every backend grants
        // for the session. A single-use grant must never be widened. A session
        // denial short-circuits and propagates so the denial is cached too.
        let mut grant_for_session = !self.backends.is_empty();
        for backend in &self.backends {
            match Self::request_child(backend, request, deadline)? {
                ApprovalDecision::Granted => grant_for_session = false,
                ApprovalDecision::GrantedForSession => {}
                ApprovalDecision::Denied { reason } => {
                    return Ok(ApprovalDecision::Denied {
                        reason: format!(
                            "{} denied via {}: {reason}",
                            self.name,
                            backend.backend_name()
                        ),
                    });
                }
                ApprovalDecision::DeniedForSession => {
                    return Ok(ApprovalDecision::DeniedForSession);
                }
                ApprovalDecision::Timeout => {
                    return Ok(ApprovalDecision::Denied {
                        reason: format!("{} timed out via {}", self.name, backend.backend_name()),
                    });
                }
            }
        }
        Ok(if grant_for_session {
            ApprovalDecision::GrantedForSession
        } else {
            ApprovalDecision::Granted
        })
    }

    fn request_any(
        &self,
        request: &ApprovalRequest,
        deadline: Option<Instant>,
    ) -> ApprovalDecision {
        let mut reasons = Vec::new();
        for backend in &self.backends {
            if let Some(cancelled) = cancelled_decision() {
                return cancelled;
            }
            match Self::request_child(backend, request, deadline) {
                Ok(ApprovalDecision::Granted) => return ApprovalDecision::Granted,
                Ok(ApprovalDecision::GrantedForSession) => {
                    return ApprovalDecision::GrantedForSession;
                }
                Ok(ApprovalDecision::Denied { reason }) => {
                    reasons.push(format!("{} denied: {reason}", backend.backend_name()));
                }
                Ok(ApprovalDecision::DeniedForSession) => {
                    reasons.push(format!("{} denied for session", backend.backend_name()));
                }
                Ok(ApprovalDecision::Timeout) => {
                    reasons.push(format!("{} timed out", backend.backend_name()));
                }
                Err(err) => {
                    reasons.push(format!("{} errored: {err}", backend.backend_name()));
                }
            }
        }
        ApprovalDecision::Denied {
            reason: format!(
                "{} had no granting backend ({})",
                self.name,
                reasons.join("; ")
            ),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use sha2::Digest as _;

    fn webhook_backends(url: &str) -> BTreeMap<String, ApprovalBackendConfig> {
        let mut backends = BTreeMap::new();
        backends.insert(
            "dialog".to_string(),
            ApprovalBackendConfig {
                backend_type: ApprovalBackendType::Webhook,
                url: Some(url.to_string()),
                timeout_secs: None,
                mode: None,
                backends: Vec::new(),
                auth: None,
            },
        );
        backends
    }

    #[test]
    fn backend_reaches_terminal_follows_chains() {
        let mut backends = webhook_backends("unix:///run/helper/approval.sock");
        let backend = |backend_type, children: &[&str]| ApprovalBackendConfig {
            backend_type,
            url: None,
            timeout_secs: None,
            mode: (backend_type == ApprovalBackendType::Chain).then_some(ApprovalChainMode::Any),
            backends: children.iter().map(|c| c.to_string()).collect(),
            auth: None,
        };
        backends.insert(
            "prompt".to_string(),
            backend(ApprovalBackendType::Terminal, &[]),
        );
        backends.insert(
            "either".to_string(),
            backend(ApprovalBackendType::Chain, &["dialog", "prompt"]),
        );
        backends.insert(
            "remote".to_string(),
            backend(ApprovalBackendType::Chain, &["dialog"]),
        );
        assert!(backend_reaches_terminal(&backends, "prompt"));
        assert!(backend_reaches_terminal(&backends, "either"));
        assert!(!backend_reaches_terminal(&backends, "dialog"));
        assert!(!backend_reaches_terminal(&backends, "remote"));

        assert!(supervised_backend_is_concurrent(&backends, Some("dialog")));
        assert!(supervised_backend_is_concurrent(&backends, Some("remote")));
        assert!(!supervised_backend_is_concurrent(&backends, Some("prompt")));
        assert!(!supervised_backend_is_concurrent(&backends, Some("either")));
        assert!(!supervised_backend_is_concurrent(
            &backends,
            Some("missing")
        ));
        assert!(!supervised_backend_is_concurrent(&backends, None));
    }

    #[test]
    fn approval_socket_paths_collects_unix_webhooks_only() {
        let unix = webhook_backends("unix:///run/helper/approval.sock");
        let http = webhook_backends("http://127.0.0.1:9000/hook");
        assert_eq!(
            approval_socket_paths([&unix, &http]),
            vec![(
                "dialog".to_string(),
                std::path::PathBuf::from("/run/helper/approval.sock")
            )]
        );
    }

    #[test]
    fn approval_socket_check_refuses_sockets_the_sandbox_could_replace() {
        let dir = tempfile::tempdir().unwrap();
        let socket_dir = dir.path().join("helper").join("s");
        std::fs::create_dir_all(&socket_dir).unwrap();
        let socket = socket_dir.join("approval.sock");
        let backends = webhook_backends(&format!("unix://{}", socket.display()));
        let sockets = approval_socket_paths([&backends]);
        let check = |caps: &nono::CapabilitySet| {
            reject_child_replaceable_approval_sockets(caps, &sockets)
                .err()
                .map(|e| e.to_string())
        };

        // Read-only access to the helper's directory is fine.
        let mut caps = nono::CapabilitySet::new();
        caps.add_fs(nono::FsCapability::new_dir(dir.path(), nono::AccessMode::Read).unwrap());
        assert_eq!(check(&caps), None);

        // Write access to the socket's directory, or any directory above it,
        // would let the sandbox put its own socket in the helper's place.
        for writable in [socket_dir.as_path(), dir.path()] {
            let mut caps = nono::CapabilitySet::new();
            caps.add_fs(nono::FsCapability::new_dir(writable, nono::AccessMode::Write).unwrap());
            let err = check(&caps).unwrap_or_default();
            assert!(err.contains("'dialog'") && err.contains("replace"), "{err}");
        }

        // So would a grant to bind the socket path itself.
        let mut caps = nono::CapabilitySet::new();
        caps.add_unix_socket(
            nono::UnixSocketCapability::new_file(&socket, nono::UnixSocketMode::ConnectBind)
                .unwrap(),
        );
        let err = check(&caps).unwrap_or_default();
        assert!(err.contains("bind"), "{err}");

        // Connecting to the socket is what the helper is for; that's allowed.
        let mut caps = nono::CapabilitySet::new();
        caps.add_unix_socket(
            nono::UnixSocketCapability::new_dir(&socket_dir, nono::UnixSocketMode::Connect)
                .unwrap(),
        );
        assert_eq!(check(&caps), None);
    }

    struct StaticBackend {
        name: &'static str,
        decision: ApprovalDecision,
    }

    impl ApprovalBackend for StaticBackend {
        fn request_approval(&self, _request: &ApprovalRequest) -> Result<ApprovalDecision> {
            Ok(self.decision.clone())
        }

        fn backend_name(&self) -> &str {
            self.name
        }
    }

    fn request() -> ApprovalRequest {
        ApprovalRequest::Endpoint {
            request_id: "req-1".to_string(),
            route_id: "internal-api".to_string(),
            credential_route: None,
            upstream: "https://api.internal.example".to_string(),
            method: "POST".to_string(),
            path: "/v1/tasks/1/comments".to_string(),
            rule_label: "endpoint_policy.approve[POST /v1/tasks/*/comments]".to_string(),
            operation: None,
            reason: None,
            child_pid: 0,
            session_id: "proxy".to_string(),
        }
    }

    #[test]
    fn chain_preserves_the_callers_absolute_deadline() {
        struct DeadlineBackend {
            seen: Arc<std::sync::Mutex<Vec<Instant>>>,
            decision: ApprovalDecision,
        }
        impl ApprovalBackend for DeadlineBackend {
            fn request_approval(&self, _: &ApprovalRequest) -> Result<ApprovalDecision> {
                panic!("chain must forward caller deadline")
            }
            fn request_approval_with_deadline(
                &self,
                _: &ApprovalRequest,
                deadline: Instant,
            ) -> Result<ApprovalDecision> {
                self.seen.lock().unwrap().push(deadline);
                Ok(self.decision.clone())
            }
            fn backend_name(&self) -> &str {
                "deadline-child"
            }
        }
        for mode in [ApprovalChainMode::All, ApprovalChainMode::Any] {
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let first = match mode {
                ApprovalChainMode::All => ApprovalDecision::GrantedForSession,
                ApprovalChainMode::Any => ApprovalDecision::Denied {
                    reason: "next".to_string(),
                },
            };
            let chain = ChainApproval {
                name: "deadline-chain".to_string(),
                mode,
                backends: vec![
                    Arc::new(DeadlineBackend {
                        seen: seen.clone(),
                        decision: first,
                    }),
                    Arc::new(DeadlineBackend {
                        seen: seen.clone(),
                        decision: ApprovalDecision::GrantedForSession,
                    }),
                ],
            };
            let deadline = Instant::now() + Duration::from_secs(5);
            assert!(
                chain
                    .request_approval_with_deadline(&request(), deadline)
                    .unwrap()
                    .is_granted()
            );
            assert_eq!(*seen.lock().unwrap(), [deadline, deadline]);
            assert!(matches!(
                chain
                    .request_approval_with_deadline(&request(), Instant::now())
                    .unwrap(),
                ApprovalDecision::Timeout
            ));
            assert_eq!(
                seen.lock().unwrap().len(),
                2,
                "expired chain starts no child prompt"
            );
        }
    }

    #[test]
    fn expired_named_terminal_does_not_open_a_prompt() {
        let backend = NamedTerminalApproval {
            name: "terminal".to_string(),
            timeout: Duration::from_secs(600),
        };
        assert!(matches!(
            backend
                .request_approval_with_deadline(&request(), Instant::now())
                .unwrap(),
            ApprovalDecision::Timeout
        ));
    }

    #[test]
    fn terminal_and_chain_advertise_their_enforced_timeouts() {
        let backends: BTreeMap<String, ApprovalBackendConfig> = serde_json::from_value(
            serde_json::json!({
                "default-terminal": {"type": "terminal"},
                "short-terminal": {"type": "terminal", "timeout_secs": 2},
                "chain": {"type": "chain", "mode": "all", "backends": ["default-terminal", "short-terminal"]}
            }),
        ).unwrap();
        let built = build_approval_backends_from(&backends).unwrap();
        assert_eq!(
            built["default-terminal"].approval_timeout(),
            Some(Duration::from_secs(600))
        );
        assert_eq!(
            built["short-terminal"].approval_timeout(),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            built["chain"].approval_timeout(),
            Some(Duration::from_secs(602))
        );
    }

    #[test]
    fn chain_all_requires_every_backend_to_grant() {
        let chain = ChainApproval {
            name: "all".to_string(),
            mode: ApprovalChainMode::All,
            backends: vec![
                Arc::new(StaticBackend {
                    name: "a",
                    decision: ApprovalDecision::Granted,
                }),
                Arc::new(StaticBackend {
                    name: "b",
                    decision: ApprovalDecision::Denied {
                        reason: "no".to_string(),
                    },
                }),
            ],
        };

        assert!(chain.request_approval(&request()).unwrap().is_denied());
    }

    #[test]
    fn chain_all_uses_the_narrowest_grant_scope_in_either_order() {
        for decisions in [
            [ApprovalDecision::Granted, ApprovalDecision::Granted],
            [
                ApprovalDecision::Granted,
                ApprovalDecision::GrantedForSession,
            ],
            [
                ApprovalDecision::GrantedForSession,
                ApprovalDecision::Granted,
            ],
            [
                ApprovalDecision::GrantedForSession,
                ApprovalDecision::GrantedForSession,
            ],
        ] {
            let all_session = decisions
                .iter()
                .all(|d| matches!(d, ApprovalDecision::GrantedForSession));
            let chain = ChainApproval {
                name: "all".to_string(),
                mode: ApprovalChainMode::All,
                backends: decisions
                    .into_iter()
                    .map(|decision| {
                        Arc::new(StaticBackend {
                            name: "child",
                            decision,
                        }) as Arc<dyn ApprovalBackend>
                    })
                    .collect(),
            };
            let decision = chain.request_approval(&request()).unwrap();
            assert!(decision.is_granted());
            assert_eq!(
                matches!(decision, ApprovalDecision::GrantedForSession),
                all_session
            );
        }
    }

    #[test]
    fn chain_all_propagates_session_denial() {
        // A session-scoped denial short-circuits and propagates so the caller
        // caches the deny for the rest of the session.
        let chain = ChainApproval {
            name: "all".to_string(),
            mode: ApprovalChainMode::All,
            backends: vec![
                Arc::new(StaticBackend {
                    name: "a",
                    decision: ApprovalDecision::Granted,
                }),
                Arc::new(StaticBackend {
                    name: "b",
                    decision: ApprovalDecision::DeniedForSession,
                }),
            ],
        };

        assert!(matches!(
            chain.request_approval(&request()).unwrap(),
            ApprovalDecision::DeniedForSession
        ));
    }

    #[test]
    fn chain_any_returns_first_session_grant() {
        let chain = ChainApproval {
            name: "any".to_string(),
            mode: ApprovalChainMode::Any,
            backends: vec![
                Arc::new(StaticBackend {
                    name: "a",
                    decision: ApprovalDecision::Denied {
                        reason: "no".to_string(),
                    },
                }),
                Arc::new(StaticBackend {
                    name: "b",
                    decision: ApprovalDecision::GrantedForSession,
                }),
            ],
        };

        assert!(matches!(
            chain.request_approval(&request()).unwrap(),
            ApprovalDecision::GrantedForSession
        ));
    }

    #[test]
    fn chain_any_grants_if_one_backend_grants() {
        let chain = ChainApproval {
            name: "any".to_string(),
            mode: ApprovalChainMode::Any,
            backends: vec![
                Arc::new(StaticBackend {
                    name: "a",
                    decision: ApprovalDecision::Denied {
                        reason: "no".to_string(),
                    },
                }),
                Arc::new(StaticBackend {
                    name: "b",
                    decision: ApprovalDecision::Granted,
                }),
            ],
        };

        assert!(chain.request_approval(&request()).unwrap().is_granted());
    }

    fn webhook(url: &str) -> ApprovalBackendConfig {
        ApprovalBackendConfig {
            backend_type: ApprovalBackendType::Webhook,
            url: Some(url.to_string()),
            timeout_secs: Some(5),
            mode: None,
            backends: Vec::new(),
            auth: None,
        }
    }

    #[test]
    fn host_routed_registry_sends_every_named_backend_to_the_host() {
        let backends = BTreeMap::from([
            ("console".to_string(), webhook("https://console.example")),
            ("slack".to_string(), webhook("https://slack.example")),
        ]);
        let registry = host_routed_registry(&backends, Some("console".to_string()), |name| {
            let name: &'static str = if name == "console" {
                "console"
            } else {
                "slack"
            };
            Arc::new(StaticBackend {
                name,
                decision: ApprovalDecision::Granted,
            })
        });

        for (asked, routed) in [
            (None, "console"),
            (Some("console"), "console"),
            (Some("slack"), "slack"),
        ] {
            let (_, backend) = registry.resolve(asked).unwrap();
            assert_eq!(backend.backend_name(), routed);
            assert!(backend.request_approval(&request()).unwrap().is_granted());
        }
        assert!(registry.resolve(Some("unconfigured")).is_err());
    }

    #[test]
    fn endpoint_registry_prefers_command_policies_then_network_backends() {
        let network = BTreeMap::from([("net".to_string(), webhook("https://net.example"))]);
        let fallback = Some((&network, Some("net")));

        let registry = build_proxy_approval_registry(None, fallback, "sess-1")
            .unwrap()
            .expect("network backends answer endpoint approvals without command policies");
        let (name, _) = registry.resolve(None).unwrap();
        assert_eq!(name, "net");
        assert_eq!(registry.session_id(), "sess-1");

        let mut commands = CommandPoliciesConfig::default();
        commands
            .approval_backends
            .insert("cmd".to_string(), webhook("https://cmd.example"));
        commands.approval_defaults.backend = Some("cmd".to_string());
        let registry = build_proxy_approval_registry(Some(&commands), fallback, "sess-1")
            .unwrap()
            .expect("command policy backends");
        assert_eq!(registry.resolve(None).unwrap().0, "cmd");

        assert!(
            build_proxy_approval_registry(None, None, "sess-1")
                .unwrap()
                .is_none()
        );
        assert!(
            build_proxy_approval_registry(None, Some((&BTreeMap::new(), None)), "sess-1")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn supervised_backend_resolves_configured_webhook() {
        let mut backends = BTreeMap::new();
        backends.insert(
            "security-review".to_string(),
            ApprovalBackendConfig {
                backend_type: ApprovalBackendType::Webhook,
                url: Some("https://approval.example".to_string()),
                timeout_secs: Some(5),
                mode: None,
                backends: Vec::new(),
                auth: None,
            },
        );

        let resolved =
            resolve_supervised_approval_backend(&backends, Some("security-review".to_string()))
                .unwrap();
        match resolved {
            Some(backend) => assert_eq!(backend.backend_name(), "security-review"),
            None => panic!("configured backend should resolve to Some"),
        }
    }

    #[test]
    fn supervised_backend_resolves_single_backend_without_explicit_default() {
        let mut backends = BTreeMap::new();
        backends.insert(
            "gate".to_string(),
            ApprovalBackendConfig {
                backend_type: ApprovalBackendType::Terminal,
                url: None,
                timeout_secs: None,
                mode: None,
                backends: Vec::new(),
                auth: None,
            },
        );

        // No default name given, but the registry default must be present for a
        // supervised resolve to succeed — a lone backend is not auto-selected,
        // so resolve(None) fails closed rather than guess. `Ok(Option<Arc<dyn
        // ApprovalBackend>>)` is not `Debug`, so assert on the `Err` arm directly.
        match resolve_supervised_approval_backend(&backends, None) {
            Ok(_) => panic!("a lone backend without a default must fail closed"),
            Err(err) => assert!(err.to_string().contains("missing approval backend")),
        }
    }

    #[test]
    fn supervised_backend_none_when_unconfigured() {
        let backends = BTreeMap::new();
        let resolved = resolve_supervised_approval_backend(&backends, None).unwrap();
        assert!(
            resolved.is_none(),
            "no configured backends must fall back to terminal (None)"
        );
    }

    #[test]
    fn supervised_backend_unknown_default_is_hard_error() {
        let mut backends = BTreeMap::new();
        backends.insert(
            "gate".to_string(),
            ApprovalBackendConfig {
                backend_type: ApprovalBackendType::Terminal,
                url: None,
                timeout_secs: None,
                mode: None,
                backends: Vec::new(),
                auth: None,
            },
        );

        match resolve_supervised_approval_backend(&backends, Some("missing".to_string())) {
            Ok(_) => panic!("an unknown default backend must be a hard error"),
            Err(err) => assert!(err.to_string().contains("unknown approval backend")),
        }
    }

    #[test]
    fn webhook_response_parser_accepts_simple_decision_shape() {
        let backend = test_webhook(Duration::from_secs(1));

        assert!(
            backend
                .parse_response(r#"{"decision":"granted"}"#)
                .unwrap()
                .is_granted()
        );
        assert!(
            backend
                .parse_response(r#"{"decision":"denied","reason":"policy"}"#)
                .unwrap()
                .is_denied()
        );
    }

    #[test]
    fn webhook_response_parser_accepts_session_scoped_decisions() {
        let backend = test_webhook(Duration::from_secs(1));

        // Friendly aliases map to the session-scoped variants.
        assert!(matches!(
            backend
                .parse_response(r#"{"decision":"allow_session"}"#)
                .unwrap(),
            ApprovalDecision::GrantedForSession
        ));
        assert!(matches!(
            backend
                .parse_response(r#"{"decision":"always_deny"}"#)
                .unwrap(),
            ApprovalDecision::DeniedForSession
        ));
        // The raw serde enum form also round-trips.
        assert!(matches!(
            backend.parse_response(r#""GrantedForSession""#).unwrap(),
            ApprovalDecision::GrantedForSession
        ));
    }

    fn test_webhook(timeout: Duration) -> WebhookApproval {
        WebhookApproval {
            name: "security-review".to_string(),
            url: "https://approval.example/api/v1/approvals".to_string(),
            timeout,
            http: ureq::Agent::new_with_defaults(),
            platform: None,
            poll_backoff: Duration::ZERO,
        }
    }

    #[test]
    fn unsigned_webhook_times_out_without_sending_once_budget_is_spent() {
        // The URL is unreachable; returning Timeout proves no request was made.
        let backend = test_webhook(Duration::from_secs(1));
        let started = Instant::now()
            .checked_sub(Duration::from_secs(2))
            .unwrap_or_else(Instant::now);
        assert!(matches!(
            backend.request_unsigned(b"{}", started).unwrap(),
            ApprovalDecision::Timeout
        ));
        // An initial notice cannot consume time after the query deadline.
        assert!(!WebhookApproval::show_notice(started, || panic!(
            "notice must be skipped"
        )));
    }

    #[test]
    fn completion_notices_have_a_fresh_deadline_after_the_query_expires() {
        let backend = test_webhook(Duration::from_secs(1));
        let started = Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
        let timeout = backend.request_unsigned(b"{}", started).unwrap();
        for decision in [
            timeout,
            ApprovalDecision::Granted,
            ApprovalDecision::DeniedForSession,
        ] {
            let now = Instant::now();
            let deadline = now.checked_add(BACKEND_NOTICE_PAUSE_WAIT).unwrap();
            assert!(WebhookApproval::show_notice(deadline, || {
                assert!(started.elapsed() >= backend.timeout);
                crate::terminal_approval::announce_backend_decision("test", &Ok(decision));
                true
            }));
        }
    }

    fn reply(status: u16, body: &str) -> HttpReply {
        HttpReply {
            status,
            body: body.to_string(),
        }
    }

    #[test]
    fn platform_poll_loop_submits_then_polls_until_granted() {
        let backend = test_webhook(Duration::from_secs(30));
        let mut steps = Vec::new();
        let mut pending = 0;
        let decision = backend
            .drive_platform_approval("req-1", b"{}", Instant::now(), |_| pending += 1, |step, remaining| {
                assert!(remaining <= Duration::from_secs(30));
                match step {
                    PlatformStep::Submit(body) => {
                        assert_eq!(body, b"{}");
                        steps.push("submit");
                        Ok(reply(202, r#"{"request_id":"req-1","state":"pending"}"#))
                    }
                    PlatformStep::Poll { request_id } => {
                        assert_eq!(request_id, "req-1");
                        steps.push("poll");
                        if steps.len() < 3 {
                            Ok(reply(202, r#"{"request_id":"req-1","state":"pending"}"#))
                        } else {
                            Ok(reply(
                                200,
                                r#"{"request_id":"req-1","state":"granted","decision":"granted"}"#,
                            ))
                        }
                    }
                }
            })
            .unwrap();
        assert!(decision.is_granted());
        assert_eq!(steps, vec!["submit", "poll", "poll"]);
        assert_eq!(pending, 1);
    }

    #[test]
    fn slow_automatic_platform_grant_never_starts_the_pending_notice() {
        let backend = test_webhook(Duration::from_secs(5));
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        let decision = backend
            .drive_platform_approval_with_elapsed(
                "req-auto",
                b"{}",
                || elapsed.get(),
                |_| panic!("an automatic grant does not need a pending notice"),
                |step, _| {
                    assert!(matches!(step, PlatformStep::Submit(_)));
                    elapsed.set(Duration::from_secs(1));
                    Ok(reply(200, r#"{"state":"granted"}"#))
                },
            )
            .unwrap();
        assert!(decision.is_granted());
    }

    #[test]
    fn platform_poll_loop_gives_up_at_the_configured_timeout() {
        let backend = test_webhook(Duration::from_millis(40));
        let elapsed = std::rc::Rc::new(std::cell::Cell::new(Duration::ZERO));
        let clock = std::rc::Rc::clone(&elapsed);
        let mut polls = 0;
        let decision = backend
            .drive_platform_approval_with_elapsed(
                "req-2",
                b"{}",
                || clock.get(),
                |_| {},
                |_step, _remaining| {
                    polls += 1;
                    elapsed.set(elapsed.get() + Duration::from_millis(10));
                    Ok(reply(202, r#"{"state":"pending"}"#))
                },
            )
            .unwrap();
        assert!(matches!(decision, ApprovalDecision::Timeout));
        assert_eq!(
            polls, 4,
            "the fourth 10 ms reply reaches the 40 ms deadline"
        );
    }

    fn is_cancellation(decision: &ApprovalDecision) -> bool {
        matches!(decision, ApprovalDecision::Denied { reason } if reason.contains("cancelled"))
    }

    #[test]
    fn cancelled_approvals_contact_no_one() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Webhook: the URL is unreachable, so a cancellation decision proves
        // no request was sent.
        let cancelled = Arc::new(AtomicBool::new(true));
        let decision = with_approval_cancellation(cancelled, || {
            test_webhook(Duration::from_secs(5)).request_approval(&request())
        })
        .unwrap();
        assert!(is_cancellation(&decision), "{decision:?}");

        // Unsigned send: cancelled after entry (during the status notice), so
        // the POST is never started.
        let decision = with_approval_cancellation(Arc::new(AtomicBool::new(true)), || {
            test_webhook(Duration::from_secs(5)).request_unsigned(b"{}", Instant::now())
        })
        .unwrap();
        assert!(is_cancellation(&decision), "{decision:?}");

        // Platform: cancelled after the submit, so no poll follows.
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancelled);
        let mut steps = 0;
        let decision = with_approval_cancellation(cancelled, || {
            test_webhook(Duration::from_secs(5)).drive_platform_approval_with_elapsed(
                "req-cancel",
                b"{}",
                || Duration::ZERO,
                |_| {},
                |_, _| {
                    steps += 1;
                    flag.store(true, Ordering::SeqCst);
                    Ok(reply(202, r#"{"state":"pending"}"#))
                },
            )
        })
        .unwrap();
        assert!(is_cancellation(&decision), "{decision:?}");
        assert_eq!(steps, 1, "no poll after cancellation");

        // Chains: cancelled during the first step, so the second never runs.
        struct Step {
            calls: Arc<std::sync::Mutex<u32>>,
            cancel: Arc<AtomicBool>,
            decision: ApprovalDecision,
        }
        impl ApprovalBackend for Step {
            fn request_approval(&self, _: &ApprovalRequest) -> Result<ApprovalDecision> {
                *self.calls.lock().unwrap() += 1;
                self.cancel.store(true, Ordering::SeqCst);
                Ok(self.decision.clone())
            }
            fn backend_name(&self) -> &str {
                "step"
            }
        }
        for (mode, first) in [
            (ApprovalChainMode::All, ApprovalDecision::Granted),
            (
                ApprovalChainMode::Any,
                ApprovalDecision::Denied {
                    reason: "next".to_string(),
                },
            ),
        ] {
            let cancelled = Arc::new(AtomicBool::new(false));
            let calls = Arc::new(std::sync::Mutex::new(0));
            let step = |decision| -> Arc<dyn ApprovalBackend> {
                Arc::new(Step {
                    calls: Arc::clone(&calls),
                    cancel: Arc::clone(&cancelled),
                    decision,
                })
            };
            let chain = ChainApproval {
                name: "cancel-chain".to_string(),
                mode,
                backends: vec![step(first), step(ApprovalDecision::Granted)],
            };
            let decision =
                with_approval_cancellation(cancelled, || chain.request_approval(&request()))
                    .unwrap();
            assert!(!decision.is_granted(), "{mode:?}: {decision:?}");
            assert_eq!(*calls.lock().unwrap(), 1, "{mode:?}: second step ran");
        }

        // The flag applies only inside `with_approval_cancellation`.
        assert!(!approval_cancelled());
    }

    #[test]
    fn platform_poll_loop_rejects_a_grant_that_arrives_after_the_deadline() {
        let backend = test_webhook(Duration::from_millis(40));
        let elapsed = std::rc::Rc::new(std::cell::Cell::new(Duration::ZERO));
        let clock = std::rc::Rc::clone(&elapsed);
        let decision = backend
            .drive_platform_approval_with_elapsed(
                "req-late",
                b"{}",
                || clock.get(),
                |_| {},
                |_, remaining| {
                    // The hop is handed only the remaining budget...
                    assert_eq!(remaining, Duration::from_millis(40));
                    // ...but a server response can still arrive after it.
                    elapsed.set(Duration::from_millis(60));
                    Ok(reply(200, r#"{"state":"granted","decision":"granted"}"#))
                },
            )
            .unwrap();
        assert!(
            matches!(decision, ApprovalDecision::Timeout),
            "a late grant must not be applied"
        );
    }

    #[test]
    fn approval_webhook_agent_never_follows_redirects() {
        let agent = build_agent(Duration::from_secs(5));
        assert_eq!(agent.config().max_redirects(), 0);
        assert!(!agent.config().max_redirects_will_error());
        assert_eq!(
            agent.config().timeouts().global,
            Some(Duration::from_secs(5))
        );
    }

    #[test]
    fn platform_poll_loop_reports_immediate_deny_and_server_timeout() {
        let backend = test_webhook(Duration::from_secs(5));
        let denied = backend
            .drive_platform_approval(
                "req-3",
                b"{}",
                Instant::now(),
                |_| {},
                |step, _| {
                    assert!(matches!(step, PlatformStep::Submit(_)));
                    Ok(reply(
                        200,
                        r#"{"state":"denied","decision":"denied","reason":"not today"}"#,
                    ))
                },
            )
            .unwrap();
        match denied {
            ApprovalDecision::Denied { reason } => assert_eq!(reason, "not today"),
            other => panic!("expected denial, got {other:?}"),
        }

        let timed_out = backend
            .drive_platform_approval(
                "req-4",
                b"{}",
                Instant::now(),
                |_| {},
                |_, _| Ok(reply(200, r#"{"state":"timeout","decision":"timeout"}"#)),
            )
            .unwrap();
        assert!(matches!(timed_out, ApprovalDecision::Timeout));
    }

    #[test]
    fn platform_poll_loop_reports_elapsed_time_on_http_errors() {
        let backend = test_webhook(Duration::from_secs(5));
        let decision = backend
            .drive_platform_approval(
                "req-5",
                b"{}",
                Instant::now(),
                |_| {},
                |_, _| Ok(reply(404, r#"{"error":"not_found"}"#)),
            )
            .unwrap();
        match decision {
            ApprovalDecision::Denied { reason } => {
                assert!(reason.contains("HTTP 404"), "{reason}");
                assert!(reason.contains("after 0s"), "{reason}");
            }
            other => panic!("expected denial, got {other:?}"),
        }
    }

    #[test]
    fn platform_headers_stamp_the_signed_request_contract() {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
        use base64::Engine as _;

        let dir =
            std::env::temp_dir().join(format!("nono-approval-headers-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("key");
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &aws_lc_rs::rand::SystemRandom::new(),
        )
        .unwrap();
        std::fs::write(
            &key_path,
            base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref()),
        )
        .unwrap();
        let state = crate::platform_client::PlatformState {
            protocol_version: "1".to_string(),
            platform_url: "https://platform.example.com".to_string(),
            tenant_id: "019f0000-0000-7000-8000-000000000001".to_string(),
            subject_id: "019f0000-0000-7000-8000-000000000002".to_string(),
            subject_kind: "workload".to_string(),
            management_mode: "audit_only".to_string(),
            key_algorithm: "ecdsa_p256_sha256_fixed".to_string(),
            key_ref: format!("file://{}", key_path.display()),
            enrolled_at: "2026-09-01T00:00:00Z".to_string(),
        };

        let headers = WebhookApproval::platform_headers(
            &state,
            "POST",
            "/api/v1/approvals",
            b"{\"request\":{}}",
            Duration::from_secs(90),
        )
        .unwrap();
        let names: Vec<&str> = headers.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            vec![
                "X-Nono-Protocol-Version",
                "X-Nono-Subject-Id",
                "X-Nono-Timestamp",
                "X-Nono-Request-Id",
                "X-Nono-Content-SHA256",
                "X-Nono-Signature",
                "x-nono-session-control-details",
                "X-Nono-Timeout-Secs",
                "X-Nono-Approval-Response",
            ]
        );
        let value = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        assert_eq!(value("x-nono-session-control-details"), "1");
        assert_eq!(value("X-Nono-Protocol-Version"), "1");
        assert_eq!(value("X-Nono-Subject-Id"), state.subject_id);
        assert_eq!(value("X-Nono-Timeout-Secs"), "90");
        assert_eq!(value(HEADER_APPROVAL_RESPONSE), "immediate");
        assert!(value("X-Nono-Signature").starts_with("p256-sha256="));
        // Body digest is the platform's `sha256:<hex>` shape over the exact bytes.
        assert_eq!(
            value("X-Nono-Content-SHA256"),
            format!(
                "sha256:{}",
                sha2::Sha256::digest(b"{\"request\":{}}")
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            )
        );
        uuid::Uuid::parse_str(&value("X-Nono-Request-Id")).unwrap();
        value("X-Nono-Timestamp").parse::<u128>().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[derive(Deserialize)]
    struct StatusFixture {
        name: String,
        http_status: u16,
        body: serde_json::Value,
        expected: String,
    }

    #[derive(Deserialize)]
    struct LegacyFixture {
        name: String,
        body: serde_json::Value,
        expected: String,
    }

    #[derive(Deserialize)]
    struct ApprovalStatusFixtures {
        signed: Vec<StatusFixture>,
        unsigned: Vec<LegacyFixture>,
    }

    fn decision_name(decision: &ApprovalDecision) -> &'static str {
        match decision {
            ApprovalDecision::Granted | ApprovalDecision::GrantedForSession => "granted",
            ApprovalDecision::Denied { .. } | ApprovalDecision::DeniedForSession => "denied",
            ApprovalDecision::Timeout => "timeout",
        }
    }

    /// The documented response shapes (`docs/protocols/approval-webhook-v1.md`)
    /// map to the decisions the protocol promises.
    #[test]
    fn approval_status_fixtures_match_protocol_document() {
        let fixtures: ApprovalStatusFixtures = serde_json::from_str(include_str!(
            "../../../tests/fixtures/approval-status-v1.json"
        ))
        .expect("valid approval status fixture");
        let backend = test_webhook(Duration::from_secs(30));

        for fixture in &fixtures.signed {
            let body = fixture.body.to_string();
            let mut polls = 0;
            let mut pending = 0;
            let decision = backend
                .drive_platform_approval(
                    "req-fixture",
                    b"{}",
                    Instant::now(),
                    |_| pending += 1,
                    |_, _| {
                        polls += 1;
                        if polls == 1 {
                            Ok(reply(fixture.http_status, &body))
                        } else {
                            // A pending fixture is followed by a grant so the loop ends.
                            Ok(reply(200, r#"{"state":"granted","decision":"granted"}"#))
                        }
                    },
                )
                .expect(&fixture.name);
            assert_eq!(pending, usize::from(fixture.expected == "pending"));
            if fixture.expected == "pending" {
                assert_eq!(polls, 2, "{}: pending must be polled again", fixture.name);
                assert!(decision.is_granted(), "{}", fixture.name);
            } else {
                assert_eq!(polls, 1, "{}: final states end the exchange", fixture.name);
                assert_eq!(
                    decision_name(&decision),
                    fixture.expected,
                    "{}",
                    fixture.name
                );
            }
        }

        for fixture in &fixtures.unsigned {
            let decision = backend
                .parse_response(&fixture.body.to_string())
                .expect(&fixture.name);
            assert_eq!(
                decision_name(&decision),
                fixture.expected,
                "{}",
                fixture.name
            );
        }
    }

    #[derive(Deserialize)]
    struct CanonicalFixture {
        method: String,
        path: String,
        subject_id: String,
        timestamp_ms: String,
        request_id: String,
        body_digest: String,
        canonical: String,
    }

    /// The poll is a bodiless GET: its content digest is the SHA-256 of zero
    /// bytes, and the canonical string follows `nono-request-v1` unchanged.
    #[test]
    fn approval_poll_canonical_request_matches_fixture() {
        let fixture: CanonicalFixture = serde_json::from_str(include_str!(
            "../../../tests/fixtures/approval-poll-request-v1.json"
        ))
        .expect("valid poll fixture");
        assert_eq!(
            crate::platform_client::canonical_request_v1(
                &fixture.method,
                &fixture.path,
                &fixture.subject_id,
                &fixture.timestamp_ms,
                &fixture.request_id,
                &fixture.body_digest,
            ),
            fixture.canonical
        );
        let empty_digest = format!(
            "sha256:{}",
            sha2::Sha256::digest(b"")
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        assert_eq!(fixture.body_digest, empty_digest);
    }
}

#[cfg(test)]
#[path = "approval_runtime_network_tests.rs"]
mod network_tests;
