//! Terminal-based interactive approval backend for supervisor IPC
//!
//! Prompts the user at the terminal when the sandboxed child requests
//! additional filesystem access. This is the default approval backend
//! for `nono run`.

use nono::{AccessMode, ApprovalBackend, ApprovalDecision, ApprovalRequest, NonoError, Result};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

/// Print one prompt line without a bare `\n`, so it renders even if the
/// terminal is still in raw mode (for example, when the relay ends mid-prompt).
macro_rules! prompt_line {
    () => {
        crate::startup_prompt::print_terminal_safe_stderr("")
    };
    ($($arg:tt)*) => {
        crate::startup_prompt::print_terminal_safe_stderr(&format!($($arg)*))
    };
}

/// Bound the complete attempt, including waiting for another prompt and the
/// anti-type-ahead delay, before the proxy's timeout-plus-grace backstop.
pub(crate) const TERMINAL_APPROVAL_TIMEOUT: Duration = Duration::from_secs(600);
static APPROVAL_PROMPT_LOCK: Mutex<()> = Mutex::new(());

/// Interactive terminal approval backend.
///
/// Prints capability expansion requests to stderr and reads the user's
/// response from `/dev/tty` (not stdin, which belongs to the sandboxed child).
///
/// Returns `Denied` automatically if no terminal is available.
pub struct TerminalApproval;

impl ApprovalBackend for TerminalApproval {
    fn request_approval(&self, request: &ApprovalRequest) -> Result<ApprovalDecision> {
        self.request_approval_with_timeout(request, TERMINAL_APPROVAL_TIMEOUT, None)
    }

    fn request_approval_with_deadline(
        &self,
        request: &ApprovalRequest,
        deadline: Instant,
    ) -> Result<ApprovalDecision> {
        self.request_approval_with_timeout(request, TERMINAL_APPROVAL_TIMEOUT, Some(deadline))
    }

    fn backend_name(&self) -> &str {
        "terminal"
    }

    fn approval_timeout(&self) -> Option<Duration> {
        Some(TERMINAL_APPROVAL_TIMEOUT)
    }
}

impl TerminalApproval {
    pub(crate) fn request_approval_with_timeout(
        &self,
        request: &ApprovalRequest,
        timeout: Duration,
        caller_deadline: Option<Instant>,
    ) -> Result<ApprovalDecision> {
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            NonoError::ConfigParse("Terminal approval timeout is too large".to_string())
        })?;
        let deadline = caller_deadline.map_or(deadline, |caller| deadline.min(caller));
        if Instant::now() >= deadline {
            return Ok(ApprovalDecision::Timeout);
        }
        // Check the controlling terminal itself, in the same read/write mode
        // used to prompt, so we don't print a prompt we cannot safely answer.
        if !crate::terminal_prompt::consent_prompt_available() {
            return Ok(ApprovalDecision::Denied {
                reason: "No terminal available for interactive approval".to_string(),
            });
        }

        // Off the supervisor thread (network and proxy endpoint approvals),
        // the PTY relay may still own the terminal. Prompt only once the
        // supervisor has paused it, and fail closed if that never happens.
        crate::relay_prompt_gate::run_with_relay_paused(deadline, || {
            Self::prompt(
                request,
                deadline,
                crate::terminal_prompt::read_approval_line_until,
            )
        })
        .unwrap_or(Ok(ApprovalDecision::Timeout))
    }

    fn prompt(
        request: &ApprovalRequest,
        deadline: Instant,
        read_line: impl FnOnce(&str, Instant) -> Result<Option<String>>,
    ) -> Result<ApprovalDecision> {
        // Serialize the request text as well as the read, so concurrent hosts
        // cannot print one request's context over another request's answer.
        let Some(_prompt_guard) = acquire_prompt_slot(&APPROVAL_PROMPT_LOCK, deadline)? else {
            return Ok(ApprovalDecision::Timeout);
        };
        prompt_line!();
        match request {
            ApprovalRequest::Capability {
                path,
                access,
                reason,
                ..
            } => {
                prompt_line!("[nono] The sandboxed process is requesting additional access:");
                prompt_line!(
                    "[nono]   Path:   {}",
                    sanitize_for_terminal(&path.display().to_string())
                );
                prompt_line!("[nono]   Access: {}", format_access_mode(access));
                if let Some(r) = reason {
                    prompt_line!("[nono]   Reason: {}", sanitize_for_terminal(r));
                }
            }
            ApprovalRequest::Network {
                host,
                port,
                protocol,
                reason,
                ..
            } => {
                prompt_line!("[nono] A connection through the nono proxy needs approval:");
                prompt_line!("[nono]   Host:     {}", sanitize_for_terminal(host));
                prompt_line!("[nono]   Port:     {port}");
                prompt_line!("[nono]   Protocol: {protocol}");
                if let Some(r) = reason {
                    prompt_line!("[nono]   Reason: {}", sanitize_for_terminal(r));
                }
            }
            ApprovalRequest::Command {
                command,
                args,
                caller,
                intercept_rule,
                reason,
                ..
            } => {
                prompt_line!("[nono] command-policy launch requires approval:");
                prompt_line!("[nono]   Command: {}", sanitize_for_terminal(command));
                let display_args: Vec<String> = args
                    .iter()
                    .skip(1)
                    .map(|a| sanitize_for_terminal(a))
                    .collect();
                if !display_args.is_empty() {
                    prompt_line!("[nono]   Args:    {}", display_args.join(" "));
                }
                prompt_line!("[nono]   Caller:  {}", sanitize_for_terminal(caller));
                prompt_line!(
                    "[nono]   Rule:    {}",
                    sanitize_for_terminal(intercept_rule)
                );
                if let Some(r) = reason {
                    prompt_line!("[nono]   Reason: {}", sanitize_for_terminal(r));
                }
            }
            ApprovalRequest::UnixSocket {
                path, op, reason, ..
            } => {
                prompt_line!("[nono] The sandboxed process is requesting unix socket access:");
                prompt_line!(
                    "[nono]   Socket: {}",
                    sanitize_for_terminal(&path.display().to_string())
                );
                prompt_line!("[nono]   Op:     {op}");
                if let Some(r) = reason {
                    prompt_line!("[nono]   Reason: {}", sanitize_for_terminal(r));
                }
            }
            ApprovalRequest::Endpoint {
                route_id,
                credential_route,
                upstream,
                method,
                path,
                rule_label,
                operation,
                reason,
                ..
            } => {
                prompt_line!("[nono] Proxy endpoint access requires approval:");
                prompt_line!("[nono]   Route:   {}", sanitize_for_terminal(route_id));
                prompt_line!(
                    "[nono]   Credential: {}",
                    credential_route
                        .as_deref()
                        .map(sanitize_for_terminal)
                        .unwrap_or_else(|| "none".to_string())
                );
                prompt_line!("[nono]   Method:  {}", sanitize_for_terminal(method));
                prompt_line!("[nono]   Path:    {}", sanitize_for_terminal(path));
                for line in endpoint_operation_lines(operation.as_deref()) {
                    prompt_line!("{line}");
                }
                prompt_line!("[nono]   Upstream: {}", sanitize_for_terminal(upstream));
                prompt_line!("[nono]   Rule:    {}", sanitize_for_terminal(rule_label));
                if let Some(r) = reason {
                    prompt_line!("[nono]   Reason: {}", sanitize_for_terminal(r));
                }
            }
        }
        prompt_line!("[nono]");

        // Network, unix socket, and endpoint prompts offer session-scoped
        // choices so an "always" answer suppresses re-prompting for the rest
        // of the session (for endpoints, within the rule scope shown). Every
        // other request type keeps the one-shot [y/N] prompt.
        let is_network = matches!(
            request,
            ApprovalRequest::Network { .. }
                | ApprovalRequest::UnixSocket { .. }
                | ApprovalRequest::Endpoint { .. }
        );
        let prompt = if is_network {
            prompt_line!("[nono]   1) Allow once");
            prompt_line!("[nono]   2) Always allow (this session)");
            prompt_line!("[nono]   3) Deny once");
            prompt_line!("[nono]   4) Always deny (this session)");
            "[nono] Choose [1-4, default 3]: "
        } else {
            "[nono] Grant access? [y/N] "
        };
        let Some(input) = read_line(prompt, deadline)? else {
            prompt_line!();
            prompt_line!("[nono] Approval timed out; access denied.");
            return Ok(ApprovalDecision::Timeout);
        };
        if Instant::now() >= deadline {
            return Ok(ApprovalDecision::Timeout);
        }

        if is_network {
            // Fail secure: an empty line (EOF), whitespace, or any unrecognized
            // answer denies this one request without persisting the decision.
            match input.trim().to_ascii_lowercase().as_str() {
                "1" | "y" | "yes" => {
                    prompt_line!("[nono] Access granted.");
                    Ok(ApprovalDecision::Granted)
                }
                "2" => {
                    prompt_line!("[nono] Access granted for this session.");
                    Ok(ApprovalDecision::GrantedForSession)
                }
                "4" => {
                    prompt_line!("[nono] Access denied for this session.");
                    Ok(ApprovalDecision::DeniedForSession)
                }
                _ => {
                    prompt_line!("[nono] Access denied.");
                    Ok(ApprovalDecision::Denied {
                        reason: "User denied the request".to_string(),
                    })
                }
            }
        } else if is_affirmative_response(&input) {
            prompt_line!("[nono] Access granted.");
            Ok(ApprovalDecision::Granted)
        } else {
            prompt_line!("[nono] Access denied.");
            Ok(ApprovalDecision::Denied {
                reason: "User denied the request".to_string(),
            })
        }
    }
}

/// Tell the user that a non-interactive approval backend (a webhook or the
/// platform) is deciding `request`, so a stalled agent is not a mystery.
///
/// Best effort: returns false without printing when an interactive prompt
/// currently holds the terminal, so the notice never lands inside another
/// request's prompt. The caller pairs a true return with
/// [`announce_backend_decision`].
pub(crate) fn announce_backend_query(
    backend: &str,
    request: &ApprovalRequest,
    timeout: Duration,
) -> bool {
    let Ok(_guard) = APPROVAL_PROMPT_LOCK.try_lock() else {
        return false;
    };
    prompt_line!();
    for line in backend_query_lines(backend, request, timeout) {
        prompt_line!("{line}");
    }
    true
}

/// Report the outcome of a query announced with [`announce_backend_query`].
pub(crate) fn announce_backend_decision(backend: &str, decision: &Result<ApprovalDecision>) {
    let Ok(_guard) = APPROVAL_PROMPT_LOCK.try_lock() else {
        return;
    };
    prompt_line!("{}", backend_decision_line(backend, decision));
}

fn backend_query_lines(backend: &str, request: &ApprovalRequest, timeout: Duration) -> [String; 2] {
    [
        format!(
            "[nono] Waiting for approval backend '{}' (up to {}s)...",
            sanitize_for_terminal(backend),
            timeout.as_secs()
        ),
        format!("[nono]   Request: {}", request_summary(request)),
    ]
}

fn backend_decision_line(backend: &str, decision: &Result<ApprovalDecision>) -> String {
    let backend = sanitize_for_terminal(backend);
    match decision {
        Ok(ApprovalDecision::Granted) => {
            format!("[nono] Approval backend '{backend}' granted the request.")
        }
        Ok(ApprovalDecision::GrantedForSession) => {
            format!("[nono] Approval backend '{backend}' granted the request for this session.")
        }
        Ok(ApprovalDecision::Denied { reason }) => format!(
            "[nono] Approval backend '{backend}' denied the request: {}",
            sanitize_for_terminal(reason)
        ),
        Ok(ApprovalDecision::DeniedForSession) => {
            format!("[nono] Approval backend '{backend}' denied the request for this session.")
        }
        Ok(ApprovalDecision::Timeout) => {
            format!("[nono] Approval backend '{backend}' timed out; access denied.")
        }
        Err(_) => format!("[nono] Approval backend '{backend}' failed; access denied."),
    }
}

/// One-line, terminal-safe description of what `request` asks for. Omits
/// free-text reasons and endpoint paths (which may carry query strings).
pub(crate) fn request_summary(request: &ApprovalRequest) -> String {
    match request {
        ApprovalRequest::Capability { path, access, .. } => format!(
            "{} access to {}",
            format_access_mode(access),
            sanitize_for_terminal(&path.display().to_string())
        ),
        ApprovalRequest::Network { host, port, .. } => {
            format!("connection to {}:{port}", sanitize_for_terminal(host))
        }
        ApprovalRequest::Command { command, .. } => {
            format!("launch of {}", sanitize_for_terminal(command))
        }
        ApprovalRequest::UnixSocket { path, op, .. } => format!(
            "unix socket {op} on {}",
            sanitize_for_terminal(&path.display().to_string())
        ),
        ApprovalRequest::Endpoint {
            method,
            upstream,
            route_id,
            ..
        } => format!(
            "{} {} (route {})",
            sanitize_for_terminal(method),
            sanitize_for_terminal(upstream),
            sanitize_for_terminal(route_id)
        ),
    }
}

fn acquire_prompt_slot(lock: &Mutex<()>, deadline: Instant) -> Result<Option<MutexGuard<'_, ()>>> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        match lock.try_lock() {
            Ok(guard) => return Ok(Some(guard)),
            Err(TryLockError::Poisoned(_)) => {
                return Err(NonoError::SandboxInit(
                    "Terminal approval lock poisoned".to_string(),
                ));
            }
            Err(TryLockError::WouldBlock) => {
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
        }
    }
}

fn is_affirmative_response(response: &str) -> bool {
    matches!(response.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Strip control characters and ANSI escape sequences from untrusted input
/// before displaying on the terminal.
///
/// Handles all standard escape sequence types:
/// - CSI (ESC [): cursor movement, SGR colors, erase commands
/// - OSC (ESC ]): title changes, hyperlinks — terminated by BEL or ST
/// - DCS (ESC P), APC (ESC _), PM (ESC ^), SOS (ESC X): all consume through ST
///
/// All control characters (0x00-0x1F, 0x7F) are replaced with space.
/// Prompt lines for the AWS operation of an endpoint approval request.
fn endpoint_operation_lines(operation: Option<&str>) -> Vec<String> {
    let Some(op) = operation else {
        return Vec::new();
    };
    let mut lines = vec![format!("[nono]   Operation: {}", sanitize_for_terminal(op))];
    if op == nono_proxy::config::UNKNOWN_OPERATION {
        lines.push(
            "[nono]   (could not be determined; approving allows an unidentified AWS call)"
                .to_string(),
        );
    }
    lines
}

pub(crate) fn sanitize_for_terminal(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some(&next) = chars.peek() {
                if next == '[' {
                    // CSI sequence: consume until final byte 0x40-0x7E
                    chars.next();
                    for seq_c in chars.by_ref() {
                        if ('\x40'..='\x7e').contains(&seq_c) {
                            break;
                        }
                    }
                } else if matches!(next, ']' | 'P' | '_' | '^' | 'X') {
                    // String sequences (OSC, DCS, APC, PM, SOS):
                    // consume until ST (ESC \) or BEL (0x07)
                    chars.next();
                    let mut prev = '\0';
                    for seq_c in chars.by_ref() {
                        if seq_c == '\x07' || (prev == '\x1b' && seq_c == '\\') {
                            break;
                        }
                        prev = seq_c;
                    }
                }
                // Other ESC sequences (e.g. ESC c, ESC 7): drop the ESC
            }
            continue;
        }

        if c.is_control() {
            result.push(' ');
        } else {
            result.push(c);
        }
    }

    result
}

/// Format an access mode for human-readable display.
fn format_access_mode(access: &AccessMode) -> &'static str {
    match access {
        AccessMode::Read => "read-only",
        AccessMode::Write => "write-only",
        AccessMode::ReadWrite => "read+write",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn operation_lines_cover_absent_named_unknown_and_hostile() {
        assert!(endpoint_operation_lines(None).is_empty());
        assert_eq!(
            endpoint_operation_lines(Some("TerminateInstances")),
            vec!["[nono]   Operation: TerminateInstances".to_string()]
        );
        let unknown = endpoint_operation_lines(Some("Unknown"));
        assert_eq!(unknown.len(), 2);
        assert!(unknown[1].contains("could not be determined"));
        let hostile = endpoint_operation_lines(Some("Op\x1b[31m\nFake"));
        assert!(
            hostile
                .iter()
                .all(|l| !l.contains('\x1b') && l.lines().count() == 1)
        );
    }

    use super::*;
    use nono::{AccessMode, ApprovalRequest};
    use std::io::IsTerminal;

    /// Serializes tests that reach `TerminalApproval::prompt`: they share the
    /// process-wide `APPROVAL_PROMPT_LOCK`, and one test asserts it is free.
    static PROMPT_TESTS: Mutex<()> = Mutex::new(());

    fn prompt_test_guard() -> std::sync::MutexGuard<'static, ()> {
        PROMPT_TESTS.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn backend_query_notice_names_backend_timeout_and_request() {
        let lines = backend_query_lines("platform", &network_request(), Duration::from_secs(60));
        assert_eq!(
            lines[0],
            "[nono] Waiting for approval backend 'platform' (up to 60s)..."
        );
        assert_eq!(
            lines[1],
            "[nono]   Request: connection to api.example.com:443"
        );

        let cases = [
            (capability_request(), "read+write access to /tmp/test"),
            (command_request(), "launch of git"),
            (
                unix_socket_request(),
                "unix socket connect on /tmp/test.sock",
            ),
            (
                endpoint_request(),
                "POST https://api.internal.example (route internal-api)",
            ),
        ];
        for (request, expected) in cases {
            assert_eq!(request_summary(&request), expected);
        }
    }

    #[test]
    fn backend_notices_strip_terminal_escapes() {
        let hostile = ApprovalRequest::Network {
            request_id: "net-002".to_string(),
            host: "evil\x1b]0;pwned\x07.example\n[nono] Access granted.".to_string(),
            port: 443,
            protocol: "tcp".to_string(),
            resolved_ips: Vec::new(),
            reason: None,
            child_pid: 42,
            session_id: "sess-001".to_string(),
        };
        let lines = backend_query_lines("hook\x1b[2J", &hostile, Duration::from_secs(5));
        let denied = backend_decision_line(
            "hook",
            &Ok(ApprovalDecision::Denied {
                reason: "no\x1b[31m\nway".to_string(),
            }),
        );
        for line in lines.iter().chain(std::iter::once(&denied)) {
            assert!(!line.contains('\x1b') && !line.contains('\x07') && !line.contains('\n'));
        }
    }

    #[test]
    fn backend_decision_line_covers_every_outcome() {
        let line = |d| backend_decision_line("b", &d);
        assert!(line(Ok(ApprovalDecision::Granted)).ends_with("granted the request."));
        assert!(line(Ok(ApprovalDecision::GrantedForSession)).contains("for this session"));
        assert!(line(Ok(ApprovalDecision::DeniedForSession)).contains("denied"));
        assert!(line(Ok(ApprovalDecision::Timeout)).contains("timed out"));
        assert!(
            line(Err(NonoError::SandboxInit("secret detail".to_string())))
                .ends_with("failed; access denied."),
            "errors are summarized, not echoed"
        );
    }

    #[test]
    fn backend_query_notice_yields_to_an_active_prompt() {
        let _guard = prompt_test_guard();
        let held = APPROVAL_PROMPT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        assert!(!announce_backend_query(
            "platform",
            &network_request(),
            Duration::from_secs(1)
        ));
        drop(held);
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    fn capability_request() -> ApprovalRequest {
        ApprovalRequest::Capability {
            request_id: "cap-001".to_string(),
            path: "/tmp/test".into(),
            access: AccessMode::ReadWrite,
            reason: Some("need scratch space".to_string()),
            child_pid: 42,
            session_id: "sess-001".to_string(),
        }
    }

    fn network_request() -> ApprovalRequest {
        ApprovalRequest::Network {
            request_id: "net-001".to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            protocol: "tcp".to_string(),
            resolved_ips: vec!["93.184.216.34".to_string()],
            reason: Some("fetch credentials".to_string()),
            child_pid: 42,
            session_id: "sess-001".to_string(),
        }
    }

    fn command_request() -> ApprovalRequest {
        ApprovalRequest::Command {
            request_id: "cmd-001".to_string(),
            command: "git".to_string(),
            args: vec!["git".to_string(), "push".to_string(), "--force".to_string()],
            caller: "session".to_string(),
            intercept_rule: "push --force".to_string(),
            reason: None,
            child_pid: 42,
            session_id: "sess-001".to_string(),
        }
    }

    fn endpoint_request() -> ApprovalRequest {
        ApprovalRequest::Endpoint {
            request_id: "endpoint-001".to_string(),
            route_id: "internal-api".to_string(),
            credential_route: None,
            upstream: "https://api.internal.example".to_string(),
            method: "POST".to_string(),
            path: "/v1/tasks/1/comments".to_string(),
            rule_label: "endpoint_policy.approve[POST /v1/tasks/*/comments]".to_string(),
            operation: None,
            reason: Some("comment write".to_string()),
            child_pid: 42,
            session_id: "sess-001".to_string(),
        }
    }

    fn unix_socket_request() -> ApprovalRequest {
        ApprovalRequest::UnixSocket {
            request_id: "unix-001".to_string(),
            path: "/tmp/test.sock".into(),
            op: nono::UnixSocketOp::Connect,
            reason: None,
            child_pid: 42,
            session_id: "sess-001".to_string(),
        }
    }

    // ── backend name ─────────────────────────────────────────────────────────

    #[test]
    fn test_terminal_approval_backend_name() {
        let backend = TerminalApproval;
        assert_eq!(backend.backend_name(), "terminal");
    }

    #[test]
    fn terminal_approval_requires_explicit_yes() {
        assert!(is_affirmative_response("y"));
        assert!(is_affirmative_response(" YES \n"));
        assert!(!is_affirmative_response(""));
        assert!(!is_affirmative_response("n"));
        assert!(!is_affirmative_response("anything else"));
    }

    #[test]
    fn terminal_timeout_includes_waiting_for_the_prompt_slot() {
        let lock = Mutex::new(());
        let _held = lock.lock().expect("hold prompt slot");
        let start = Instant::now();
        assert!(
            acquire_prompt_slot(&lock, start + Duration::from_millis(20))
                .expect("wait for prompt slot")
                .is_none()
        );
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn approval_badge_clears_on_answer_timeout_and_read_error() {
        use crate::terminal_prompt::read_consent_line_from;
        use ApprovalDecision::{Denied, DeniedForSession, Granted, GrantedForSession, Timeout};
        use nix::pty::{OpenptyResult, openpty};
        use std::io::{BufRead, BufReader, ErrorKind, Write};
        use std::sync::mpsc;

        type Check = fn(&Result<ApprovalDecision>) -> bool;
        let cases: [(ApprovalRequest, &'static [u8], Check); _] = [
            (capability_request(), b"y\n", |r| matches!(r, Ok(Granted))),
            (command_request(), b"n\n", |r| {
                matches!(r, Ok(Denied { .. }))
            }),
            (network_request(), b"2\n", |r| {
                matches!(r, Ok(GrantedForSession))
            }),
            (unix_socket_request(), b"4\n", |r| {
                matches!(r, Ok(DeniedForSession))
            }),
            (
                endpoint_request(),
                b"\xff\n",
                |r| matches!(r, Err(NonoError::Io(e)) if e.kind() == ErrorKind::InvalidData),
            ),
            (network_request(), b"", |r| matches!(r, Ok(Timeout))),
        ];

        let _serial = prompt_test_guard();
        for (request, answer, expected) in cases {
            let OpenptyResult { master, slave } = openpty(None, None).expect("openpty");
            // Hold the original slave open until both reports have been read.
            // macOS may discard pending output when the last descriptor closes.
            let tty = nix::unistd::dup(&slave).expect("duplicate slave");
            let (tx, rx) = mpsc::channel();
            let worker = std::thread::spawn(move || {
                let mut terminal = BufReader::new(std::fs::File::from(master));
                let mut blocked = Vec::new();
                let mut clear = Vec::new();
                // Answer only after seeing the complete status report.
                terminal
                    .read_until(b'\\', &mut blocked)
                    .expect("read badge");
                terminal.get_mut().write_all(answer).expect("answer prompt");
                terminal.read_until(b'\\', &mut clear).expect("read clear");
                tx.send((blocked, clear)).expect("report terminal output");
            });

            let timeout = if answer.is_empty() {
                Duration::from_millis(200)
            } else {
                Duration::from_secs(5)
            };
            let result =
                TerminalApproval::prompt(&request, Instant::now() + timeout, |prompt, deadline| {
                    read_consent_line_from(tty.into(), prompt, Duration::ZERO, Some(deadline), true)
                });
            let (blocked, clear) = rx
                .recv_timeout(Duration::from_secs(2))
                .expect("both reports");
            worker.join().expect("terminal worker");
            assert!(blocked.ends_with(
                b"\x1b]7501;state=blocked:kind=permission:app=nono:id=nono/approval\x1b\\"
            ));
            assert!(clear.ends_with(b"\x1b]7501;state=clear:id=nono/approval\x1b\\"));
            assert!(
                expected(&result),
                "request {} with input b\"{}\" returned {result:?}",
                request.request_id(),
                answer.escape_ascii()
            );
        }
    }

    #[test]
    fn timed_out_terminal_attempt_finishes_before_another_prompt_starts() {
        let _serial = prompt_test_guard();
        use crate::terminal_prompt::read_consent_line_from;
        use nix::pty::{OpenptyResult, openpty};
        use std::sync::mpsc;

        let OpenptyResult { master, slave } = openpty(None, None).expect("openpty");
        let observer = nix::unistd::dup(&slave).expect("observe terminal");
        let saved = nix::sys::termios::tcgetattr(&observer).expect("save terminal state");
        let (finished_tx, finished_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = TerminalApproval::prompt(
                &network_request(),
                Instant::now() + Duration::from_millis(50),
                |prompt, deadline| {
                    read_consent_line_from(
                        std::fs::File::from(slave),
                        prompt,
                        Duration::ZERO,
                        Some(deadline),
                        true,
                    )
                },
            );
            finished_tx.send(result).expect("report completed prompt");
        });
        let decision = finished_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("terminal reader must finish without input")
            .expect("prompt result");
        assert!(matches!(decision, ApprovalDecision::Timeout));
        worker.join().expect("no active prompt worker remains");
        assert_eq!(
            nix::sys::termios::tcgetattr(&observer).expect("restored terminal"),
            saved
        );
        assert!(
            APPROVAL_PROMPT_LOCK.try_lock().is_ok(),
            "prompt slot released"
        );

        // A late affirmative answer must not authorize the next attempt. The
        // next reader discards it, times out without fresh input, and releases
        // the same prompt slot rather than competing with an abandoned reader.
        nix::unistd::write(&master, b"1\n").expect("late answer");
        let second = TerminalApproval::prompt(
            &network_request(),
            Instant::now() + Duration::from_millis(50),
            |prompt, deadline| {
                read_consent_line_from(
                    std::fs::File::from(observer),
                    prompt,
                    Duration::ZERO,
                    Some(deadline),
                    true,
                )
            },
        )
        .expect("second prompt");
        assert!(matches!(second, ApprovalDecision::Timeout));
    }

    // ── non-TTY auto-deny ────────────────────────────────────────────────────
    //
    // When stderr is not a terminal (e.g. in CI or when redirected), the
    // backend must return Denied for every request type without attempting to
    // read from /dev/tty. These tests are skipped when running interactively
    // (stderr is a TTY) because the real backend would block waiting for input.

    #[test]
    fn non_tty_auto_denies_capability_request() {
        let _serial = prompt_test_guard();
        if std::io::stderr().is_terminal() {
            return;
        }
        let backend = TerminalApproval;
        let decision = backend
            .request_approval(&capability_request())
            .expect("no error");
        assert!(
            decision.is_denied(),
            "expected Denied when stderr is not a terminal"
        );
    }

    #[test]
    fn non_tty_auto_denies_network_request() {
        let _serial = prompt_test_guard();
        if std::io::stderr().is_terminal() {
            return;
        }
        let backend = TerminalApproval;
        let decision = backend
            .request_approval(&network_request())
            .expect("no error");
        assert!(decision.is_denied());
    }

    #[test]
    fn non_tty_auto_denies_command_request() {
        let _serial = prompt_test_guard();
        if std::io::stderr().is_terminal() {
            return;
        }
        let backend = TerminalApproval;
        let decision = backend
            .request_approval(&command_request())
            .expect("no error");
        assert!(decision.is_denied());
    }

    #[test]
    fn non_tty_auto_denies_endpoint_request() {
        let _serial = prompt_test_guard();
        if std::io::stderr().is_terminal() {
            return;
        }
        let backend = TerminalApproval;
        let decision = backend
            .request_approval(&endpoint_request())
            .expect("no error");
        assert!(decision.is_denied());
    }

    #[test]
    fn non_tty_auto_denies_unix_socket_request() {
        let _serial = prompt_test_guard();
        if std::io::stderr().is_terminal() {
            return;
        }
        assert!(
            TerminalApproval
                .request_approval(&unix_socket_request())
                .expect("no error")
                .is_denied()
        );
    }

    #[test]
    fn endpoint_prompt_supports_session_answers() {
        let _serial = prompt_test_guard();
        for (input, expected) in [
            ("1", ApprovalDecision::Granted),
            ("2", ApprovalDecision::GrantedForSession),
            ("4", ApprovalDecision::DeniedForSession),
        ] {
            let decision = TerminalApproval::prompt(
                &endpoint_request(),
                Instant::now() + Duration::from_secs(5),
                |prompt, _| {
                    assert!(prompt.contains("1-4"));
                    Ok(Some(input.to_string()))
                },
            )
            .expect("prompt");
            assert_eq!(
                std::mem::discriminant(&decision),
                std::mem::discriminant(&expected)
            );
        }
        assert!(
            TerminalApproval::prompt(
                &endpoint_request(),
                Instant::now() + Duration::from_secs(5),
                |_, _| Ok(Some(String::new())),
            )
            .expect("prompt")
            .is_denied()
        );
    }

    #[test]
    fn unix_socket_prompt_supports_once_session_and_default_denial() {
        let _serial = prompt_test_guard();
        for (input, expected) in [
            ("1", ApprovalDecision::Granted),
            ("2", ApprovalDecision::GrantedForSession),
            ("4", ApprovalDecision::DeniedForSession),
        ] {
            let decision = TerminalApproval::prompt(
                &unix_socket_request(),
                Instant::now() + Duration::from_secs(5),
                |prompt, _| {
                    assert!(prompt.contains("1-4"));
                    Ok(Some(input.to_string()))
                },
            )
            .expect("prompt");
            assert_eq!(
                std::mem::discriminant(&decision),
                std::mem::discriminant(&expected)
            );
        }
        for input in ["", "3", "invalid"] {
            assert!(
                TerminalApproval::prompt(
                    &unix_socket_request(),
                    Instant::now() + Duration::from_secs(5),
                    |_, _| Ok(Some(input.to_string())),
                )
                .expect("prompt")
                .is_denied()
            );
        }
    }

    // ── auto-deny reason is populated ─────────────────────────────────────────

    #[test]
    fn non_tty_denial_carries_reason() {
        let _serial = prompt_test_guard();
        if std::io::stderr().is_terminal() {
            return;
        }
        let backend = TerminalApproval;
        let decision = backend
            .request_approval(&command_request())
            .expect("no error");
        match decision {
            nono::ApprovalDecision::Denied { reason } => {
                assert!(!reason.is_empty(), "denial reason must not be empty");
            }
            other => panic!("expected Denied, got {other:?}"),
        }
    }

    // ── sanitize_for_terminal: adversarial network/command fields ──────────────
    //
    // The host, command, caller, and intercept_rule fields come from untrusted
    // IPC input (the shim or the policy) and must be sanitised before display.

    #[test]
    fn sanitize_network_host_strips_ansi() {
        let malicious_host = "api.example.com\x1b[2K\x1b[1Aevil.host";
        let sanitized = sanitize_for_terminal(malicious_host);
        assert!(!sanitized.contains('\x1b'));
        assert!(sanitized.contains("api.example.com"));
    }

    #[test]
    fn sanitize_network_host_strips_carriage_return() {
        let malicious = "real.host\r\nevil.host";
        let sanitized = sanitize_for_terminal(malicious);
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\n'));
        assert!(sanitized.contains("real.host"));
    }

    #[test]
    fn sanitize_command_name_strips_escape_sequences() {
        let malicious_cmd = "git\x1b[1mgit\x1b[0m";
        let sanitized = sanitize_for_terminal(malicious_cmd);
        assert!(!sanitized.contains('\x1b'));
        assert!(sanitized.contains("git"));
    }

    #[test]
    fn sanitize_command_args_strips_null_bytes() {
        let malicious_arg = "push\0--force";
        let sanitized = sanitize_for_terminal(malicious_arg);
        assert!(!sanitized.contains('\0'));
    }

    #[test]
    fn sanitize_intercept_rule_strips_osc_title_change() {
        // OSC sequence that would change the terminal title to disguise the rule
        let malicious_rule = "push\x1b]0;harmless rule\x07--force";
        let sanitized = sanitize_for_terminal(malicious_rule);
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\x07'));
        assert!(sanitized.contains("push"));
    }

    #[test]
    fn sanitize_caller_strips_control_chars() {
        // Caller name from command-mediation IPC — must not contain control characters
        let malicious_caller = "session\x01\x02\x03injected";
        let sanitized = sanitize_for_terminal(malicious_caller);
        assert!(!sanitized.chars().any(|c| c.is_control()));
        assert!(sanitized.contains("session"));
    }

    // ── access-mode display ───────────────────────────────────────────────────

    #[test]
    fn test_format_access_mode() {
        assert_eq!(format_access_mode(&AccessMode::Read), "read-only");
        assert_eq!(format_access_mode(&AccessMode::Write), "write-only");
        assert_eq!(format_access_mode(&AccessMode::ReadWrite), "read+write");
    }

    #[test]
    fn test_sanitize_clean_input() {
        assert_eq!(sanitize_for_terminal("/tmp/harmless"), "/tmp/harmless");
    }

    #[test]
    fn test_sanitize_carriage_return_overwrite() {
        // An attacker could use \r to overwrite the displayed path
        let malicious = "/etc/shadow\r/tmp/harmless";
        let sanitized = sanitize_for_terminal(malicious);
        assert!(!sanitized.contains('\r'));
        assert!(sanitized.contains("/etc/shadow"));
        assert!(sanitized.contains("/tmp/harmless"));
    }

    #[test]
    fn test_sanitize_ansi_escape_csi() {
        // ANSI CSI sequence to change colors / move cursor
        let malicious = "/tmp/\x1b[2K\x1b[1A/etc/shadow";
        let sanitized = sanitize_for_terminal(malicious);
        assert!(!sanitized.contains('\x1b'));
        assert!(sanitized.contains("/tmp/"));
    }

    #[test]
    fn test_sanitize_ansi_escape_osc() {
        // OSC sequence (e.g., change terminal title)
        let malicious = "/tmp/\x1b]0;evil\x07path";
        let sanitized = sanitize_for_terminal(malicious);
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\x07'));
    }

    #[test]
    fn test_sanitize_null_bytes() {
        let malicious = "/tmp/\0evil";
        let sanitized = sanitize_for_terminal(malicious);
        assert!(!sanitized.contains('\0'));
    }

    #[test]
    fn test_sanitize_all_control_chars_replaced() {
        for byte in 0x00u8..=0x1f {
            let input = format!("/tmp/{}evil", byte as char);
            let sanitized = sanitize_for_terminal(&input);
            assert!(
                !sanitized.chars().any(|c| c == byte as char),
                "Control byte 0x{:02x} should be stripped",
                byte
            );
        }
        // DEL (0x7F) is handled as control too
        let del_input = "/tmp/\x7Fevil";
        let sanitized = sanitize_for_terminal(del_input);
        assert!(!sanitized.contains('\x7F'));
    }

    #[test]
    fn test_sanitize_dcs_sequence() {
        // DCS (ESC P ... ST) -- Device Control String
        let malicious = "/tmp/\x1bPq#0;2;0;0;0#1;2;100;100;0\x1b\\path";
        let sanitized = sanitize_for_terminal(malicious);
        assert!(!sanitized.contains('\x1b'));
        assert!(sanitized.contains("/tmp/"));
        assert!(sanitized.contains("path"));
    }

    #[test]
    fn test_sanitize_apc_sequence() {
        // APC (ESC _) -- Application Program Command
        let malicious = "/tmp/\x1b_evil-command\x1b\\path";
        let sanitized = sanitize_for_terminal(malicious);
        assert!(!sanitized.contains('\x1b'));
        assert!(sanitized.contains("/tmp/"));
        assert!(sanitized.contains("path"));
    }

    #[test]
    fn test_sanitize_pm_sequence() {
        // PM (ESC ^) -- Privacy Message
        let malicious = "/tmp/\x1b^private-data\x1b\\path";
        let sanitized = sanitize_for_terminal(malicious);
        assert!(!sanitized.contains('\x1b'));
        assert!(sanitized.contains("/tmp/"));
        assert!(sanitized.contains("path"));
    }

    #[test]
    fn test_sanitize_sos_sequence() {
        // SOS (ESC X) -- Start of String
        let malicious = "/tmp/\x1bXsome-string\x1b\\path";
        let sanitized = sanitize_for_terminal(malicious);
        assert!(!sanitized.contains('\x1b'));
        assert!(sanitized.contains("/tmp/"));
        assert!(sanitized.contains("path"));
    }

    #[test]
    fn test_sanitize_unterminated_csi() {
        // Unterminated CSI: ESC [ with no final byte -- exhausts iterator cleanly
        let malicious = "/tmp/\x1b[999";
        let sanitized = sanitize_for_terminal(malicious);
        assert!(!sanitized.contains('\x1b'));
        assert!(sanitized.contains("/tmp/"));
    }
}
