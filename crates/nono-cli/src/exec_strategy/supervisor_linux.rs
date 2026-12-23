//! Linux seccomp-notify supervisor boundary.
//!
//! Threat model:
//! - The child process is sandboxed but untrusted.
//! - All seccomp notifications must be fail-closed on parse/validation errors.
//! - Path opens performed by the supervisor must re-validate policy boundaries.
//! - Security boundary: the supervisor's `open_path_for_access()` + `inject_fd()`
//!   is authoritative. `notif_id_valid()` only proves notification liveness.
//! - Instruction files undergo trust verification with TOCTOU protection via
//!   digest re-check at fd open time.

use super::*;
use crate::trust_intercept::TrustInterceptor;
use nono::{AccessMode, NonoRemediation, UnixSocketCapability, UnixSocketOp, try_canonicalize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InitialCapability {
    pub(super) path: std::path::PathBuf,
    pub(super) access: AccessMode,
    pub(super) is_file: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitialCapabilityMatch<'a> {
    Sufficient(&'a InitialCapability),
    Insufficient(&'a InitialCapability),
    None,
}

/// Token-bucket rate limiter for supervisor expansion requests.
///
/// Prevents a compromised agent from flooding the terminal with approval prompts.
/// Defaults to 10 requests/second with a burst of 5. It must only gate
/// decisions that can reach an interactive prompt: applying it to fixed policy
/// decisions makes allowed operations fail under bursty load.
pub(super) struct RateLimiter {
    /// Maximum tokens (burst capacity)
    capacity: u32,
    /// Current available tokens
    tokens: u32,
    /// Tokens added per second
    rate: u32,
    /// Last token refill time
    last_refill: std::time::Instant,
}

impl RateLimiter {
    pub(super) fn new(rate: u32, burst: u32) -> Self {
        Self {
            capacity: burst,
            tokens: burst,
            rate,
            last_refill: std::time::Instant::now(),
        }
    }

    /// Try to consume one token. Returns true if allowed, false if rate limited.
    pub(super) fn try_acquire(&mut self) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_refill);

        // Refill tokens based on elapsed time
        let new_tokens = (elapsed.as_millis() as u64)
            .saturating_mul(self.rate as u64)
            .saturating_div(1000);
        if new_tokens > 0 {
            self.tokens = self.capacity.min(
                self.tokens
                    .saturating_add(u32::try_from(new_tokens).unwrap_or(u32::MAX)),
            );
            self.last_refill = now;
        }

        if self.tokens > 0 {
            self.tokens -= 1;
            true
        } else {
            false
        }
    }
}

/// Bounds the bookkeeping a flood of policy-denied network syscalls can create.
///
/// This never influences enforcement: a denied syscall is always denied with
/// `EACCES`, and an allowed syscall never consumes budget. It only decides
/// whether a denial is recorded individually (audit event and AF_UNIX
/// diagnostics, both of which grow memory). Denials past the budget are
/// counted and reported as a single summary audit event, so suppression is
/// itself observable.
pub(super) struct NetworkDenialThrottle {
    limiter: RateLimiter,
    suppressed: u64,
}

impl NetworkDenialThrottle {
    pub(super) fn new(limits: crate::profile::NetworkDenialAuditLimits) -> Self {
        Self {
            limiter: RateLimiter::new(limits.rate_per_sec, limits.burst),
            suppressed: 0,
        }
    }

    /// Returns true if this denial should be recorded individually. Otherwise
    /// it is counted as suppressed.
    fn admit(&mut self) -> bool {
        if self.limiter.try_acquire() {
            true
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
            false
        }
    }

    fn take_suppressed(&mut self) -> u64 {
        std::mem::take(&mut self.suppressed)
    }
}

pub(super) struct SeccompNotificationState<'a> {
    pub(super) rate_limiter: &'a mut RateLimiter,
    pub(super) denials: &'a mut Vec<DenialRecord>,
    pub(super) trust_interceptor: Option<&'a mut TrustInterceptor>,
    pub(super) pty: Option<&'a mut crate::pty_proxy::PtyProxy>,
    pub(super) unix_socket_decisions: &'a mut UnixSocketSessionDecisions,
    /// Present when the approval backend can decide concurrently: file-open
    /// approvals are then decided on worker threads instead of this one.
    pub(super) approvals: Option<&'a mut ConcurrentApprovals>,
}

/// Most file-open approvals decided on worker threads at once. Past this, new
/// requests are denied: deciding them on the supervisor thread instead would
/// stall every other trapped open again.
pub(super) const MAX_CONCURRENT_APPROVALS: usize = 64;

/// A file-open approval sent to the backend. Everything needed to act on the
/// decision stays here, on the supervisor thread; a worker only gets a copy of
/// the request.
struct PendingFsApproval {
    notify_fd: std::os::fd::RawFd,
    notif_id: u64,
    path: std::path::PathBuf,
    canonicalized: std::path::PathBuf,
    access: AccessMode,
    procfs_context: ProcfsAccessContext,
    verified_digest: Option<String>,
    request: nono::supervisor::ApprovalRequest,
    decision_started: Instant,
}

type ApprovalOutcome = (u64, Result<ApprovalDecision>);

/// File-open approvals decided off the supervisor thread.
///
/// Only the backend call runs on a worker. The worker sends its result over a
/// channel and wakes the supervisor's `poll()` through a socket pair; the
/// supervisor thread then records, audits and acts on it in
/// [`finish_fs_approval`], exactly as for a synchronous decision. Workers never
/// touch the seccomp notify fd.
pub(super) struct ConcurrentApprovals {
    backend: Arc<dyn ApprovalBackend>,
    pending: std::collections::HashMap<u64, PendingFsApproval>,
    next_ticket: u64,
    results_tx: std::sync::mpsc::Sender<ApprovalOutcome>,
    results_rx: std::sync::mpsc::Receiver<ApprovalOutcome>,
    wake_rx: std::os::unix::net::UnixStream,
    wake_tx: Arc<std::os::unix::net::UnixStream>,
    /// Set once pending decisions are abandoned; workers still deciding stop
    /// contacting reviewers (see `with_approval_cancellation`).
    cancelled: Arc<std::sync::atomic::AtomicBool>,
}

impl ConcurrentApprovals {
    pub(super) fn new(backend: Arc<dyn ApprovalBackend>) -> Result<Self> {
        let wake_error =
            |e: std::io::Error| NonoError::SandboxInit(format!("approval wake socket: {e}"));
        let (wake_rx, wake_tx) = std::os::unix::net::UnixStream::pair().map_err(wake_error)?;
        // Neither end may block: the supervisor drains whatever is there, and
        // a worker facing a full buffer can skip its byte because a wake-up is
        // already queued.
        wake_rx.set_nonblocking(true).map_err(wake_error)?;
        wake_tx.set_nonblocking(true).map_err(wake_error)?;
        let (results_tx, results_rx) = std::sync::mpsc::channel();
        Ok(Self {
            backend,
            pending: std::collections::HashMap::new(),
            next_ticket: 0,
            results_tx,
            results_rx,
            wake_rx,
            wake_tx: Arc::new(wake_tx),
            cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// Readable when a worker has finished; poll it to apply decisions promptly.
    pub(super) fn wake_fd(&self) -> std::os::fd::RawFd {
        self.wake_rx.as_raw_fd()
    }

    /// Decide `pending` on a worker thread. Gives it back when the in-flight
    /// cap is reached or no worker can start; the caller must then deny it.
    fn submit(
        &mut self,
        pending: Box<PendingFsApproval>,
    ) -> std::result::Result<(), Box<PendingFsApproval>> {
        if self.pending.len() >= MAX_CONCURRENT_APPROVALS {
            return Err(pending);
        }
        let ticket = self.next_ticket;
        self.next_ticket = self.next_ticket.wrapping_add(1);
        let backend = Arc::clone(&self.backend);
        let request = pending.request.clone();
        let results = self.results_tx.clone();
        let wake = Arc::clone(&self.wake_tx);
        let cancelled = Arc::clone(&self.cancelled);
        let spawned = std::thread::Builder::new()
            .name("approval".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    crate::approval_runtime::with_approval_cancellation(cancelled, || {
                        backend.request_approval(&request)
                    })
                }))
                .unwrap_or_else(|_| {
                    Err(NonoError::SandboxInit(
                        "approval worker panicked".to_string(),
                    ))
                });
                // Both fail only once the supervisor has gone, and then no
                // one is left to apply the decision.
                let _ = results.send((ticket, result));
                let _ = std::io::Write::write(&mut &*wake, &[1]);
            });
        match spawned {
            Ok(_) => {
                self.pending.insert(ticket, *pending);
                Ok(())
            }
            Err(e) => {
                warn!("Cannot start approval worker: {}", e);
                Err(pending)
            }
        }
    }

    /// Apply every decision that has arrived. Supervisor thread only.
    pub(super) fn complete_ready(
        &mut self,
        config: &SupervisorConfig<'_>,
        denials: &mut Vec<DenialRecord>,
    ) {
        let mut buf = [0u8; 64];
        while matches!(std::io::Read::read(&mut &self.wake_rx, &mut buf), Ok(n) if n > 0) {}
        while let Ok((ticket, result)) = self.results_rx.try_recv() {
            let Some(pending) = self.pending.remove(&ticket) else {
                continue;
            };
            if let Err(e) = finish_fs_approval(config, denials, pending, result) {
                debug!("Error completing file-open approval: {}", e);
            }
        }
    }

    /// Deny and audit every decision still pending, for when the supervisor
    /// stops servicing notifications. A trapped open waits until the
    /// supervisor answers it, so leaving one unanswered would hang that
    /// process; the audit record shows the request was never decided.
    pub(super) fn abandon_pending(&mut self, config: &SupervisorConfig<'_>) {
        if self.pending.is_empty() {
            return;
        }
        self.cancel_workers();
        for (_, pending) in self.pending.drain() {
            let _ = nono::sandbox::deny_notif(pending.notify_fd, pending.notif_id);
            let decision = ApprovalDecision::Denied {
                reason: "session ended before a decision".to_string(),
            };
            if let Err(e) =
                record_capability_audit(config, pending.request, pending.decision_started, decision)
            {
                debug!("Error auditing abandoned file-open approval: {}", e);
            }
        }
    }
}

impl ConcurrentApprovals {
    /// Tell workers still deciding that nobody will apply their decision.
    fn cancel_workers(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for ConcurrentApprovals {
    fn drop(&mut self) {
        self.cancel_workers();
    }
}

/// Session-scoped answers to unix socket approvals, keyed by canonical path and operation.
pub(super) type UnixSocketSessionDecisions =
    std::collections::HashMap<(std::path::PathBuf, UnixSocketOp), ApprovalDecision>;

/// What the network handler needs to put a unix socket request to the
/// approval backend. Absent while draining after the child exits.
struct UnixSocketApproval<'a> {
    child: Pid,
    rate_limiter: &'a mut RateLimiter,
    pty: Option<&'a mut crate::pty_proxy::PtyProxy>,
    decisions: &'a mut UnixSocketSessionDecisions,
}

/// Read the TGID (thread group ID / process ID) of a thread from /proc/<tid>/status.
///
/// `seccomp_data.pid` is the TID of the requesting thread, not the TGID. `/proc/self`
/// is a symlink to `/proc/<tgid>`, so for correct procfs self-resolution we need the TGID.
/// This matters when a grandchild process (e.g. nono→sh→bun) makes an openat syscall:
/// `notif.pid` is bun's TID, not sh's PID, so we must look up bun's TGID to resolve
/// `/proc/self/maps` to `/proc/<bun_tgid>/maps` instead of `/proc/<sh_pid>/maps`.
///
/// Runs in the unsandboxed supervisor context. Falls back to `tid` if the status file
/// cannot be read (process already exited; the subsequent TOCTOU check will reject it).
fn read_tgid(tid: u32) -> u32 {
    std::fs::read_to_string(format!("/proc/{}/status", tid))
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Tgid:\t"))
                .and_then(|l| l["Tgid:\t".len()..].trim().parse::<u32>().ok())
        })
        .unwrap_or(tid)
}

/// Returns true when `path` matches `/proc/<tgid>/task/<tid>/comm` and the
/// tgid component equals `expected_tgid`.
fn is_proc_task_comm_for_tgid(path: &std::path::Path, expected_tgid: u32) -> bool {
    let mut it = path.components();
    let parse_u32 = |c: Option<std::path::Component<'_>>| -> Option<u32> {
        if let Some(std::path::Component::Normal(s)) = c {
            s.to_str()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse().ok())
        } else {
            None
        }
    };

    matches!(it.next(), Some(std::path::Component::RootDir))
        && matches!(it.next(), Some(std::path::Component::Normal(s)) if s == "proc")
        && parse_u32(it.next()) == Some(expected_tgid)
        && matches!(it.next(), Some(std::path::Component::Normal(s)) if s == "task")
        && parse_u32(it.next()).is_some()
        && matches!(it.next(), Some(std::path::Component::Normal(s)) if s == "comm")
        && it.next().is_none()
}

fn proc_comm_notify_allows_access(access: AccessMode) -> bool {
    matches!(access, AccessMode::Write | AccessMode::ReadWrite)
}

fn open_proc_comm_for_access(
    path: &std::path::Path,
    access: AccessMode,
) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    match access {
        AccessMode::Write => {
            options.write(true);
        }
        AccessMode::ReadWrite => {
            options.read(true).write(true);
        }
        AccessMode::Read => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "proc comm notify handles write-capable opens only",
            ));
        }
    }
    options.open(path)
}

/// Handle a seccomp notification on Linux.
///
/// Flow:
/// 1. Receive notification (blocking recv from kernel)
/// 2. Read path from child's /proc/PID/mem
/// 3. TOCTOU check: verify notification still valid
/// 4. Check protected nono state roots -> deny (BEFORE initial-set fast-path)
/// 5. Fast-path: if path is in initial set, open + inject fd immediately
/// 6. Rate limit check -> deny if exceeded
/// 7. Trust verification for instruction files (if trust_interceptor present)
/// 8. Delegate to approval backend
/// 9. Second TOCTOU check before inject/deny
/// 10. If approved: open path + inject fd (with TOCTOU digest re-check for
///     instruction files). If denied: deny notification.
///
/// TOCTOU boundary note:
/// - The child controls userspace pointers until syscall completion.
/// - We treat notification ID validation as a liveness guard only.
/// - Authorization is bound to the file descriptor opened by the supervisor.
/// - Instruction files undergo additional TOCTOU protection: the verified
///   digest is re-checked against the opened fd to detect races between
///   trust verification and file open.
///
/// The initial_caps parameter contains the static capabilities applied to the
/// sandbox, allowing the supervisor to distinguish "path not granted" from
/// "path granted, but only with a narrower access mode".
pub(super) fn handle_seccomp_notification(
    notify_fd: std::os::fd::RawFd,
    child: Pid,
    config: &SupervisorConfig<'_>,
    initial_caps: &[InitialCapability],
    state: SeccompNotificationState<'_>,
) -> Result<()> {
    let notif = nono::sandbox::recv_notif(notify_fd)?;
    handle_received_filesystem_notification(notify_fd, child, config, initial_caps, state, notif)
}

fn handle_received_filesystem_notification(
    notify_fd: std::os::fd::RawFd,
    child: Pid,
    config: &SupervisorConfig<'_>,
    initial_caps: &[InitialCapability],
    state: SeccompNotificationState<'_>,
    notif: nono::sandbox::SeccompNotif,
) -> Result<()> {
    use nono::sandbox::{
        SYS_OPENAT, SYS_OPENAT2, classify_access_from_flags, continue_notif, deny_notif, inject_fd,
        notif_id_valid, read_notif_path, read_open_how, resolve_notif_path, respond_notif_errno,
        validate_openat2_size,
    };
    let SeccompNotificationState {
        rate_limiter,
        denials,
        mut trust_interceptor,
        pty,
        unix_socket_decisions: _,
        approvals,
    } = state;

    // 1. Receive the notification

    // 2. Read the path from the child's memory (args[1] = pathname for openat/openat2)
    //    Then resolve dirfd-relative paths using /proc/PID/fd/DIRFD or /proc/PID/cwd.
    let path = match read_notif_path(notif.pid, notif.data.args[1]) {
        Ok(raw_path) => {
            // args[0] is dirfd for both openat and openat2
            match resolve_notif_path(notif.pid, notif.data.args[0], &raw_path) {
                Ok(resolved) => resolved,
                Err(e) => {
                    debug!(
                        "Failed to resolve dirfd-relative path '{}': {}",
                        raw_path.display(),
                        e
                    );
                    let _ = deny_notif(notify_fd, notif.id);
                    return Ok(());
                }
            }
        }
        Err(e) => {
            debug!("Failed to read path from seccomp notification: {}", e);
            let _ = deny_notif(notify_fd, notif.id);
            return Ok(());
        }
    };

    // 3. First TOCTOU check: verify notification still valid
    if !notif_id_valid(notify_fd, notif.id)? {
        debug!("Seccomp notification expired (first TOCTOU check)");
        return Ok(());
    }

    // Determine access mode from open flags. The two syscalls have different layouts:
    //   - openat(dirfd, pathname, flags, mode): args[2] is the flags integer
    //   - openat2(dirfd, pathname, how, size): args[2] is a pointer to struct open_how
    let access = match notif.data.nr {
        SYS_OPENAT => {
            // openat: args[2] is the flags integer directly
            classify_access_from_flags(notif.data.args[2] as i32)
        }
        SYS_OPENAT2 => {
            // openat2: args[2] is a pointer to struct open_how, args[3] is the size
            let how_size = notif.data.args[3] as usize;
            if !validate_openat2_size(how_size) {
                debug!(
                    "openat2 size {} outside accepted range, denying malformed request",
                    how_size
                );
                let _ = deny_notif(notify_fd, notif.id);
                return Ok(());
            }

            match read_open_how(notif.pid, notif.data.args[2]) {
                Ok(open_how) => classify_access_from_flags(open_how.flags as i32),
                Err(e) => {
                    // Fail closed: deny when flags cannot be determined
                    warn!("Failed to read open_how struct for openat2, denying: {}", e);
                    let _ = deny_notif(notify_fd, notif.id);
                    return Ok(());
                }
            }
        }
        other => {
            // Unexpected syscall (shouldn't happen with our BPF filter)
            warn!("Unexpected syscall {} in seccomp handler, denying", other);
            let _ = deny_notif(notify_fd, notif.id);
            return Ok(());
        }
    };

    // Use the requesting process's TGID (not TID) as process_pid so that /proc/self
    // resolves to /proc/<tgid>/... for grandchild processes (e.g. nono→sh→bun).
    // notif.pid is the TID; for single-threaded processes TID==TGID, but for
    // multithreaded or grandchild processes we need the actual process leader PID.
    let child_pid = child.as_raw() as u32;
    let notifying_tgid = if notif.pid == child_pid {
        child_pid
    } else {
        read_tgid(notif.pid)
    };
    let procfs_context = ProcfsAccessContext::new(notifying_tgid, Some(notif.pid));
    let resolved_path = match resolve_procfs_path_for_child(&path, Some(procfs_context)) {
        Ok(resolved) => resolved,
        Err(e) => {
            debug!("Failed to resolve procfs path '{}': {}", path.display(), e);
            let _ = deny_notif(notify_fd, notif.id);
            return Ok(());
        }
    };
    let canonicalized = try_canonicalize(&resolved_path);

    // For the initial capability match, map a grandchild's /proc/<tgid> path back to the
    // direct child's /proc/<child_pid>, because initial_caps are built from the direct
    // child's /proc/self remapping (remap_procfs_self_references uses child.as_raw()).
    // Any descendant process should benefit from the same proc-self read policy.
    //
    // Security note: this substitution only affects the policy LOOKUP KEY. The actual file
    // opened by open_path_for_access continues to use `procfs_context` with notifying_tgid,
    // so the correct /proc/<notifying_tgid>/... file is opened. validate_procfs_access also
    // uses notifying_tgid as allowed_pid, blocking cross-process procfs reads.
    let cap_check_path: std::borrow::Cow<std::path::Path> = if notifying_tgid != child_pid {
        let notifying_prefix = format!("/proc/{}", notifying_tgid);
        if let Ok(rel) = canonicalized.strip_prefix(&notifying_prefix) {
            let mut p = std::path::PathBuf::from(format!("/proc/{}", child_pid));
            p.push(rel);
            std::borrow::Cow::Owned(p)
        } else {
            std::borrow::Cow::Borrowed(canonicalized.as_path())
        }
    } else {
        std::borrow::Cow::Borrowed(canonicalized.as_path())
    };

    // 4. Check protected roots BEFORE initial-set fast-path. The one exception
    // is an exact file the initial set grants: grant construction rejects any
    // user or profile path inside a protected root, so such a grant is one nono
    // made itself (the TLS-intercept trust bundle under the session directory).
    // Without it, elevation would deny what Landlock allows.
    let protected_root = crate::protected_paths::overlapping_protected_root(
        &canonicalized,
        false,
        config.protected_roots,
    )
    .or_else(|| {
        crate::protected_paths::overlapping_protected_root(
            &resolved_path,
            false,
            config.protected_roots,
        )
    })
    .filter(|_| !grants_exact_file(&cap_check_path, access, initial_caps));
    if let Some(protected_root) = protected_root {
        debug!(
            "Seccomp: path {} blocked by protected root {}",
            canonicalized.display(),
            protected_root.display()
        );
        record_denial(
            denials,
            DenialRecord {
                path: canonicalized.clone(),
                access,
                reason: DenialReason::PolicyBlocked,
            },
        );
        let _ = deny_notif(notify_fd, notif.id);
        return Ok(());
    }

    // NVIDIA driver 570+ writes thread names through
    // /proc/<tgid>/task/<tid>/comm. Landlock keeps /proc/self/task read-only;
    // when proc_comm_notify is active, the supervisor opens this one validated
    // procfs target and injects the writable fd.
    if config.seccomp_policy.proc_comm_notify
        && proc_comm_notify_allows_access(access)
        && is_proc_task_comm_for_tgid(&canonicalized, notifying_tgid)
    {
        match open_proc_comm_for_access(&canonicalized, access) {
            Ok(file) => {
                if notif_id_valid(notify_fd, notif.id)?
                    && let Err(e) = inject_fd(notify_fd, notif.id, file.as_raw_fd())
                {
                    debug!(
                        "inject_fd failed for proc comm path {}: {}",
                        canonicalized.display(),
                        e
                    );
                    let _ = deny_notif(notify_fd, notif.id);
                }
            }
            Err(e) => {
                debug!(
                    "Failed to open proc comm path {} for writing: {}",
                    canonicalized.display(),
                    e
                );
                let _ =
                    respond_notif_errno(notify_fd, notif.id, e.raw_os_error().unwrap_or(libc::EIO));
            }
        }
        return Ok(());
    }

    // Fast-path: if the path is covered by the initial capability set and
    // the requested access mode is already granted, proceed immediately. If the
    // path matches but only with narrower access, record the denial here so the
    // footer can explain the near-miss precisely.
    match match_initial_capability(&cap_check_path, access, initial_caps) {
        InitialCapabilityMatch::Insufficient(cap) => {
            debug!(
                "Seccomp: path {} matched initial capability {} but {} access was requested",
                canonicalized.display(),
                cap.path.display(),
                access,
            );
            record_denial(
                denials,
                DenialRecord {
                    path: canonicalized.clone(),
                    access,
                    reason: DenialReason::InsufficientAccess,
                },
            );
            let _ = deny_notif(notify_fd, notif.id);
            return Ok(());
        }
        InitialCapabilityMatch::Sufficient(_) => {
            if canonicalized.starts_with("/proc") {
                match open_path_for_access(
                    &path,
                    &access,
                    config.protected_roots,
                    config.deny_paths,
                    None,
                    Some(procfs_context),
                ) {
                    Ok(file) => {
                        if notif_id_valid(notify_fd, notif.id)?
                            && let Err(e) = inject_fd(notify_fd, notif.id, file.as_raw_fd())
                        {
                            debug!(
                                "inject_fd failed for initial-set proc path {}: {}",
                                path.display(),
                                e
                            );
                            let _ = deny_notif(notify_fd, notif.id);
                        }
                    }
                    Err(e) => {
                        debug!(
                            "Failed to open initial-set proc path {}: {}",
                            path.display(),
                            e
                        );
                        if e.is_policy_blocked() {
                            record_denial(
                                denials,
                                DenialRecord {
                                    path: canonicalized.clone(),
                                    access,
                                    reason: DenialReason::PolicyBlocked,
                                },
                            );
                            let _ = deny_notif(notify_fd, notif.id);
                        } else {
                            let _ = respond_notif_errno(notify_fd, notif.id, e.errno());
                        }
                    }
                }
            } else if notif_id_valid(notify_fd, notif.id)?
                && let Err(e) = continue_notif(notify_fd, notif.id)
            {
                debug!(
                    "continue_notif failed for initial-set path {}: {}",
                    path.display(),
                    e
                );
                let _ = deny_notif(notify_fd, notif.id);
            }
            return Ok(());
        }
        InitialCapabilityMatch::None => {}
    }

    // Preserve native ENOENT/ENOTDIR behavior for nonexistent paths. Runtimes
    // frequently probe optional locations (e.g. Bun's /$bunfs assets) and
    // expect a normal "not found" result rather than a policy denial. This is
    // safe because Landlock will still block any path that appears after the
    // check but remains outside the initial allow-list.
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(libc::ENOTDIR) =>
        {
            if notif_id_valid(notify_fd, notif.id)?
                && let Err(send_err) = continue_notif(notify_fd, notif.id)
            {
                debug!(
                    "continue_notif failed for missing path {}: {}",
                    path.display(),
                    send_err
                );
                let _ = deny_notif(notify_fd, notif.id);
            }
            return Ok(());
        }
        Err(_) => {}
    }

    // The procfs deny rules re-run when a granted path is opened, so asking a
    // reviewer about another process's /proc entry can only end in a denial.
    // Deny it here instead of sending hundreds of unanswerable approvals.
    // Deny rules (deny groups and profile `filesystem.deny`) win over
    // approvals: never ask a reviewer to open a path the policy denies.
    if is_under_deny_path(&path, config.deny_paths)
        || is_under_deny_path(&resolved_path, config.deny_paths)
        || is_under_deny_path(&canonicalized, config.deny_paths)
    {
        debug!(
            "Seccomp: path {} is denied by policy; denied without approval",
            canonicalized.display()
        );
        record_denial(
            denials,
            DenialRecord {
                path: canonicalized.clone(),
                access,
                reason: DenialReason::PolicyBlocked,
            },
        );
        let _ = deny_notif(notify_fd, notif.id);
        return Ok(());
    }

    if procfs_access_never_grantable(&resolved_path, &canonicalized, procfs_context) {
        debug!(
            "Seccomp: procfs path {} is never grantable; denied without approval",
            resolved_path.display()
        );
        record_denial(
            denials,
            DenialRecord {
                path: canonicalized.clone(),
                access,
                reason: DenialReason::PolicyBlocked,
            },
        );
        let _ = deny_notif(notify_fd, notif.id);
        return Ok(());
    }

    if !config.seccomp_policy.capability_elevation {
        debug!(
            "Seccomp: path {} denied because runtime capability elevation is disabled",
            canonicalized.display()
        );
        record_denial(
            denials,
            DenialRecord {
                path: canonicalized.clone(),
                access,
                reason: DenialReason::PolicyBlocked,
            },
        );
        let _ = deny_notif(notify_fd, notif.id);
        return Ok(());
    }

    // 6. Rate limit check
    if !rate_limiter.try_acquire() {
        debug!("Rate limited seccomp notification for {}", path.display());
        record_denial(
            denials,
            DenialRecord {
                path: canonicalized.clone(),
                access,
                reason: DenialReason::RateLimited,
            },
        );
        let _ = deny_notif(notify_fd, notif.id);
        return Ok(());
    }

    // 7. Trust verification for instruction files (TOCTOU protection)
    // If the path is an instruction file, verify it and stash the digest
    // for re-verification at open time. Failed verification results in early denial.
    let verified_digest: Option<String> = if let Some(trust_result) = trust_interceptor
        .as_mut()
        .and_then(|ti| ti.check_path(&path))
    {
        match trust_result {
            Ok(verified) => {
                debug!(
                    "Seccomp: instruction file {} verified (publisher: {})",
                    path.display(),
                    verified.publisher,
                );
                Some(verified.digest)
            }
            Err(reason) => {
                // Instruction file failed trust verification — auto-deny
                debug!(
                    "Seccomp: instruction file {} failed trust verification: {}",
                    path.display(),
                    reason
                );
                record_denial(
                    denials,
                    DenialRecord {
                        path: canonicalized.clone(),
                        access,
                        reason: DenialReason::PolicyBlocked,
                    },
                );
                let _ = deny_notif(notify_fd, notif.id);
                return Ok(());
            }
        }
    } else {
        None
    };

    // 8. Delegate to approval backend (for both instruction and non-instruction files)
    let request = nono::supervisor::ApprovalRequest::Capability {
        request_id: format!("seccomp-{}", unique_request_id()),
        path: path.clone(),
        access,
        reason: Some("Sandbox intercepted file operation (seccomp-notify)".to_string()),
        child_pid: child.as_raw() as u32,
        session_id: config.session_id.to_string(),
    };
    let pending = PendingFsApproval {
        notify_fd,
        notif_id: notif.id,
        path,
        canonicalized,
        access,
        procfs_context,
        verified_digest,
        request,
        decision_started: Instant::now(),
    };

    // A backend that can decide concurrently answers on a worker thread, so
    // the supervisor keeps servicing every other notification meanwhile.
    if let Some(approvals) = approvals {
        if let Err(pending) = approvals.submit(Box::new(pending)) {
            debug!(
                "Seccomp: {} approvals already in flight; denying {}",
                MAX_CONCURRENT_APPROVALS,
                pending.canonicalized.display()
            );
            record_denial(
                denials,
                DenialRecord {
                    path: pending.canonicalized,
                    access: pending.access,
                    reason: DenialReason::RateLimited,
                },
            );
            let _ = deny_notif(notify_fd, pending.notif_id);
        }
        return Ok(());
    }

    let decision = super::request_approval_with_relay(config, &pending.request, child, pty);
    finish_fs_approval(config, denials, pending, decision)
}

/// Record, audit and act on the backend's answer to a file-open approval.
///
/// Runs on the supervisor thread for both synchronous and concurrent
/// decisions, so a decision is applied the same way however it was reached.
fn finish_fs_approval(
    config: &SupervisorConfig<'_>,
    denials: &mut Vec<DenialRecord>,
    pending: PendingFsApproval,
    decision: Result<ApprovalDecision>,
) -> Result<()> {
    use nono::sandbox::{deny_notif, inject_fd, notif_id_valid, respond_notif_errno};
    let PendingFsApproval {
        notify_fd,
        notif_id,
        path,
        canonicalized,
        access,
        procfs_context,
        verified_digest,
        request,
        decision_started,
    } = pending;

    let decision = match decision {
        Ok(d) => {
            if d.is_denied() {
                record_denial(
                    denials,
                    DenialRecord {
                        path: canonicalized.clone(),
                        access,
                        reason: DenialReason::UserDenied,
                    },
                );
            }
            d
        }
        Err(e) => {
            warn!("Approval backend error for seccomp notification: {}", e);
            record_denial(
                denials,
                DenialRecord {
                    path: canonicalized.clone(),
                    access,
                    reason: DenialReason::BackendError,
                },
            );
            let decision = ApprovalDecision::Denied {
                reason: format!("Approval backend error: {e}"),
            };
            let deny_result = deny_notif(notify_fd, notif_id);
            let audit_result = record_capability_audit(config, request, decision_started, decision);
            deny_result?;
            audit_result?;
            return Ok(());
        }
    };
    if let Err(audit_error) =
        record_capability_audit(config, request, decision_started, decision.clone())
    {
        let _ = deny_notif(notify_fd, notif_id);
        return Err(audit_error);
    }

    // 9. Second TOCTOU check before acting on the decision
    if !notif_id_valid(notify_fd, notif_id)? {
        debug!("Seccomp notification expired (second TOCTOU check)");
        return Ok(());
    }

    // 10. Act on the decision
    // Pass verified_digest to enable TOCTOU re-verification for instruction files
    if decision.is_granted() {
        match open_path_for_access(
            &path,
            &access,
            config.protected_roots,
            config.deny_paths,
            verified_digest.as_deref(),
            Some(procfs_context),
        ) {
            Ok(file) => {
                if let Err(e) = inject_fd(notify_fd, notif_id, file.as_raw_fd()) {
                    debug!(
                        "inject_fd failed for approved path {}: {}",
                        canonicalized.display(),
                        e
                    );
                    let _ = deny_notif(notify_fd, notif_id);
                }
            }
            Err(e) => {
                warn!(
                    "Failed to open approved path {}: {}",
                    canonicalized.display(),
                    e
                );
                if e.is_policy_blocked() {
                    let _ = deny_notif(notify_fd, notif_id);
                } else {
                    let _ = respond_notif_errno(notify_fd, notif_id, e.errno());
                }
            }
        }
    } else {
        let _ = deny_notif(notify_fd, notif_id);
    }

    Ok(())
}

/// Decision produced by [`decide_network_notification`].
///
/// Split out as an explicit type so the (testable) policy logic is decoupled
/// from the (untestable) seccomp-notify response plumbing. Callers translate
/// `Allow` to `continue_notif(…)` and `Deny` to `respond_notif_errno(…, EACCES)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NetworkDecision {
    /// Allow the operation.
    Allow,
    /// Fail the syscall with `EACCES`.
    Deny,
    /// A pathname unix socket outside the granted set that the approval
    /// backend may answer; denied when no backend can be consulted.
    Ask {
        path: std::path::PathBuf,
        op: UnixSocketOp,
    },
}

/// Whether a trapped network syscall on address `family` carries no policy
/// decision under `policy`, so the supervisor must resume it untouched.
///
/// The network BPF filter traps `connect`/`bind`/`sendto`/`sendmsg`/`sendmmsg`
/// by syscall number and cannot see the address family, so every mode
/// receives sockaddrs it does not mediate:
///
/// - **AF_UNIX-only mode** (`linux.af_unix_mediation = "pathname"`, no
///   proxy): TCP/UDP is Landlock's job, so non-`AF_UNIX` passes through.
/// - **Proxy-only mode without AF_UNIX mediation** (`network.allow_domain`
///   etc.): the filter exists to force TCP through the proxy. Unix-domain IPC
///   is out of scope and stays governed by Landlock filesystem rules exactly
///   as it is without a proxy, so `AF_UNIX` passes through. Denying it here
///   broke JVM attach, Mockito, and every other local-IPC user the moment a
///   domain allowlist was configured (issue #1901).
/// - **Combined mode** (proxy + AF_UNIX mediation): everything is in scope.
///
/// Callers use this both for the policy decision (`Allow`) and to skip the
/// rate limiter, so high-volume out-of-scope traffic cannot starve the
/// decisions that matter.
pub(super) fn network_notification_out_of_scope(policy: SeccompPolicy, family: u16) -> bool {
    let is_unix = family == libc::AF_UNIX as u16;
    match (policy.proxy_fallback, policy.af_unix_mediation) {
        (false, true) => !is_unix,
        (true, false) => is_unix,
        _ => false,
    }
}

/// Pure policy function: given a trapped syscall and the sockaddr the child
/// passed in, decide whether the supervisor should allow or deny it.
///
/// Factored out of [`handle_network_notification`] so it can be unit-tested
/// without a live seccomp-notify fd.
///
/// Policy:
///
/// 0. **Out-of-scope families pass through** (see
///    [`network_notification_out_of_scope`]). In proxy-only mode without
///    `linux.af_unix_mediation`, every `AF_UNIX` operation is allowed; in
///    AF_UNIX-only mode, every non-`AF_UNIX` operation is allowed.
///
/// 1. **Pathname `AF_UNIX` is allowlist-mediated** when
///    `linux.af_unix_mediation = "pathname"` is enabled. Filesystem-backed
///    Unix sockets like `/tmp/test.sock` are IPC bound to a real path, so the
///    supervisor canonicalizes that path and checks it against explicit
///    [`UnixSocketCapability`] grants.
///
///    **Abstract and unnamed `AF_UNIX` are denied** in that mode. The
///    abstract namespace (`sun_path[0] == '\0'`) lives outside the
///    filesystem, so pathname capabilities cannot mediate it. Unnamed sockets
///    (addrlen == 2) have no path to check.
///
/// 2. For `AF_INET`/`AF_INET6` in proxy-only mode:
///    - `connect()` is allowed to `127.0.0.1:proxy_port` (the nono proxy), to
///      an explicitly granted `connect_port`, or to an explicitly granted
///      localhost IPC port (the latter only on loopback).
///    - `bind()` is allowed on ports in `proxy_bind_ports` or explicitly
///      granted localhost IPC ports and ranges.
///    - Everything else is denied.
pub(super) fn decide_network_notification(
    child_pid: u32,
    syscall: i32,
    sockaddr: &nono::sandbox::SockaddrInfo,
    config: &SupervisorConfig<'_>,
) -> NetworkDecision {
    use nono::sandbox::{
        SYS_BIND, SYS_CONNECT, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO, UnixSocketKind,
    };

    if network_notification_out_of_scope(config.seccomp_policy, sockaddr.family) {
        debug!(
            "Seccomp network mediation: family={} is out of scope for this mode \
             (proxy_fallback={}, af_unix_mediation={}); allowing syscall nr={}",
            sockaddr.family,
            config.seccomp_policy.proxy_fallback,
            config.seccomp_policy.af_unix_mediation,
            syscall
        );
        return NetworkDecision::Allow;
    }

    // AF_UNIX with mediation enabled: allow only filesystem-backed (pathname)
    // sockets that match an explicit socket capability. Abstract/unnamed
    // sockets bypass pathname mediation, so deny them.
    if sockaddr.family == libc::AF_UNIX as u16 {
        match sockaddr.unix_kind {
            Some(UnixSocketKind::Pathname) => {
                return decide_af_unix_pathname(child_pid, syscall, sockaddr, config);
            }
            Some(UnixSocketKind::Abstract) => {
                debug!(
                    "Proxy seccomp: denying AF_UNIX abstract-namespace syscall (nr={}); \
                     not mediated by pathname socket capabilities",
                    syscall
                );
                return NetworkDecision::Deny;
            }
            Some(UnixSocketKind::Unnamed) | None => {
                debug!(
                    "Proxy seccomp: denying AF_UNIX unnamed/unclassified syscall (nr={})",
                    syscall
                );
                return NetworkDecision::Deny;
            }
        }
    }

    match syscall {
        SYS_CONNECT | SYS_SENDTO | SYS_SENDMSG | SYS_SENDMMSG => {
            // An explicit `connect_port` grants direct connect() to that TCP
            // port. Proxy and bidirectional localhost IPC grants remain loopback-only.
            // sendto/sendmsg/sendmmsg with a destination address is semantically
            // equivalent to connect for network reach-out (issue #1089), but a TCP
            // connect-port grant does not authorize those datagram-style syscalls.
            let allowed_connect_port =
                syscall == SYS_CONNECT && config.caps.tcp_connect_ports().contains(&sockaddr.port);
            let allowed_loopback_port = sockaddr.port == config.proxy_port
                || config.caps.localhost_ports().contains(&sockaddr.port)
                || config
                    .caps
                    .localhost_port_ranges()
                    .iter()
                    .any(|&(start, end)| sockaddr.port >= start && sockaddr.port <= end);
            if allowed_connect_port || (sockaddr.is_loopback && allowed_loopback_port) {
                debug!(
                    "Proxy seccomp: allowing network syscall nr={} to family={} port={} loopback={}",
                    syscall, sockaddr.family, sockaddr.port, sockaddr.is_loopback
                );
                NetworkDecision::Allow
            } else {
                debug!(
                    "Proxy seccomp: denying network syscall nr={} to family={} port={} loopback={}",
                    syscall, sockaddr.family, sockaddr.port, sockaddr.is_loopback
                );
                NetworkDecision::Deny
            }
        }
        SYS_BIND => {
            let port = sockaddr.port;
            let has_bind_grants = !config.proxy_bind_ports.is_empty()
                || !config.caps.localhost_ports().is_empty()
                || !config.caps.localhost_port_ranges().is_empty()
                || !config.proxy_bind_port_ranges.is_empty()
                || !config.caps.tcp_bind_ports().is_empty();

            let allowed = (port == 0 && has_bind_grants)
                || config.proxy_bind_ports.contains(&port)
                || config.caps.localhost_ports().contains(&port)
                || config.caps.tcp_bind_ports().contains(&port)
                || config
                    .caps
                    .localhost_port_ranges()
                    .iter()
                    .any(|&(start, end)| port >= start && port <= end)
                || config
                    .proxy_bind_port_ranges
                    .iter()
                    .any(|&(s, e)| port >= s && port <= e);
            if allowed {
                debug!("Proxy seccomp: allowing bind on port {}", port);
                NetworkDecision::Allow
            } else {
                debug!(
                    "Proxy seccomp: denying bind on port {} (allowed ports: {:?}, ranges: {:?})",
                    port, config.proxy_bind_ports, config.proxy_bind_port_ranges
                );
                NetworkDecision::Deny
            }
        }
        other => {
            warn!(
                "Unexpected syscall {} in proxy seccomp handler, denying",
                other
            );
            NetworkDecision::Deny
        }
    }
}

fn decide_af_unix_pathname(
    child_pid: u32,
    syscall: i32,
    sockaddr: &nono::sandbox::SockaddrInfo,
    config: &SupervisorConfig<'_>,
) -> NetworkDecision {
    let Some(path) = sockaddr.unix_path.as_deref() else {
        debug!(
            "Proxy seccomp: denying AF_UNIX pathname syscall (nr={}) without parsed path",
            syscall
        );
        return NetworkDecision::Deny;
    };

    let Some(op) = unix_socket_op_for_syscall(syscall) else {
        warn!(
            "Unexpected AF_UNIX syscall {} in proxy seccomp handler, denying",
            syscall
        );
        return NetworkDecision::Deny;
    };

    let resolved_path = match resolve_af_unix_sockaddr_path(child_pid, path) {
        Ok(path) => path,
        Err(err) => {
            debug!(
                "Proxy seccomp: denying AF_UNIX {} on {}: child-relative resolution failed: {}",
                op,
                path.display(),
                err
            );
            return NetworkDecision::Deny;
        }
    };

    let canonical = match op {
        UnixSocketOp::Connect | UnixSocketOp::Send => match resolved_path.canonicalize() {
            Ok(path) => path,
            Err(err) => {
                debug!(
                    "Proxy seccomp: denying AF_UNIX {} on {}: canonicalize failed: {}",
                    op,
                    resolved_path.display(),
                    err
                );
                return NetworkDecision::Deny;
            }
        },
        UnixSocketOp::Bind => match canonicalize_unix_socket_bind_path(&resolved_path) {
            Ok(path) => path,
            Err(err) => {
                debug!(
                    "Proxy seccomp: denying AF_UNIX bind to {}: canonicalize failed: {}",
                    resolved_path.display(),
                    err
                );
                return NetworkDecision::Deny;
            }
        },
    };

    if unix_socket_allowlist_allows(config.unix_socket_allowlist, canonical.as_path(), op) {
        debug!(
            "Proxy seccomp: allowing AF_UNIX {} on {}",
            op,
            canonical.display()
        );
        NetworkDecision::Allow
    } else if unix_socket_approvable(canonical.as_path(), op, config) {
        debug!(
            "Proxy seccomp: AF_UNIX {} on {} needs approval",
            op,
            canonical.display()
        );
        NetworkDecision::Ask {
            path: canonical,
            op,
        }
    } else {
        debug!(
            "Proxy seccomp: denying AF_UNIX {} on {}: no matching capability",
            op,
            canonical.display()
        );
        NetworkDecision::Deny
    }
}

/// Whether a socket outside the granted set may be put to the approval
/// backend. Mirrors file elevation: only with `capability_elevation`, never
/// for nono's protected state or a path the policy denies, and never for
/// datagram sends, which would ask once per message.
fn unix_socket_approvable(
    canonical: &std::path::Path,
    op: UnixSocketOp,
    config: &SupervisorConfig<'_>,
) -> bool {
    config.seccomp_policy.capability_elevation
        && matches!(op, UnixSocketOp::Connect | UnixSocketOp::Bind)
        && (op != UnixSocketOp::Bind
            || canonical.parent().is_some_and(|parent| {
                config
                    .caps
                    .path_covered_with_access(parent, AccessMode::Write)
            }))
        && crate::protected_paths::overlapping_protected_root(
            canonical,
            false,
            config.protected_roots,
        )
        .is_none()
        && !is_under_deny_path(canonical, config.deny_paths)
}

/// Put a unix socket request to the approval backend, honouring and
/// recording session-scoped answers. Every failure path denies.
fn request_unix_socket_approval(
    config: &SupervisorConfig<'_>,
    approval: Option<&mut UnixSocketApproval<'_>>,
    path: &std::path::Path,
    op: UnixSocketOp,
) -> Result<ApprovalDecision> {
    let Some(approval) = approval else {
        return Ok(ApprovalDecision::Denied {
            reason: "approval unavailable after the sandboxed process exited".to_string(),
        });
    };
    let key = (path.to_path_buf(), op);
    if let Some(decision) = approval.decisions.get(&key) {
        return Ok(decision.clone());
    }
    if !approval.rate_limiter.try_acquire() {
        debug!("Rate limited unix socket approval for {}", path.display());
        return Ok(ApprovalDecision::Denied {
            reason: "approval rate limit exceeded".to_string(),
        });
    }

    let request = nono::supervisor::ApprovalRequest::UnixSocket {
        request_id: format!("unix-socket-{}", unique_request_id()),
        path: path.to_path_buf(),
        op,
        reason: Some("Sandbox intercepted unix socket operation (seccomp-notify)".to_string()),
        child_pid: approval.child.as_raw() as u32,
        session_id: config.session_id.to_string(),
    };
    let decision_started = Instant::now();
    let decision = match super::request_approval_with_relay(
        config,
        &request,
        approval.child,
        approval.pty.as_deref_mut(),
    ) {
        Ok(decision) => decision,
        Err(e) => {
            warn!("Approval backend error for unix socket request: {}", e);
            ApprovalDecision::Denied {
                reason: format!("Approval backend error: {e}"),
            }
        }
    };
    let session_scoped = matches!(
        decision,
        ApprovalDecision::GrantedForSession | ApprovalDecision::DeniedForSession
    );
    record_capability_audit(config, request, decision_started, decision.clone())?;
    if session_scoped {
        approval.decisions.insert(key, decision.clone());
    }
    Ok(decision)
}

fn resolve_af_unix_sockaddr_path(
    child_pid: u32,
    path: &std::path::Path,
) -> nono::Result<std::path::PathBuf> {
    use nono::sandbox::resolve_notif_path;

    let at_fdcwd = libc::AT_FDCWD as i64 as u64;
    resolve_notif_path(child_pid, at_fdcwd, path)
}

fn unix_socket_op_for_syscall(syscall: i32) -> Option<UnixSocketOp> {
    use nono::sandbox::{SYS_BIND, SYS_CONNECT, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO};

    match syscall {
        SYS_CONNECT => Some(UnixSocketOp::Connect),
        SYS_BIND => Some(UnixSocketOp::Bind),
        SYS_SENDTO | SYS_SENDMSG | SYS_SENDMMSG => Some(UnixSocketOp::Send),
        _ => None,
    }
}

fn unix_socket_allowlist_allows(
    allowlist: &[UnixSocketCapability],
    path: &std::path::Path,
    op: UnixSocketOp,
) -> bool {
    allowlist.iter().any(|cap| {
        cap.covers(path)
            && match op {
                UnixSocketOp::Connect | UnixSocketOp::Send => true,
                UnixSocketOp::Bind => cap.mode.permits_bind(),
            }
    })
}

fn canonicalize_unix_socket_bind_path(
    path: &std::path::Path,
) -> std::io::Result<std::path::PathBuf> {
    match path.canonicalize() {
        Ok(path) => Ok(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "socket path has no parent directory",
                )
            })?;
            let file_name = path.file_name().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "socket path has no final component",
                )
            })?;
            let resolved_parent = parent.canonicalize()?;
            if !resolved_parent.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "socket parent is not a directory",
                ));
            }
            Ok(resolved_parent.join(file_name))
        }
        Err(err) => Err(err),
    }
}

/// Handle a seccomp notification for connect() or bind() syscalls.
///
/// This is the proxy-only fallback for kernels without Landlock AccessNet.
/// The BPF filter routes connect/bind to USER_NOTIF; this function reads
/// the sockaddr from the child's memory and delegates the allow/deny
/// decision to [`decide_network_notification`].
///
/// Denials return `EACCES` directly. Approvals currently use
/// `SECCOMP_USER_NOTIF_FLAG_CONTINUE`, which preserves platform compatibility
/// but carries the documented userspace-pointer TOCTOU limitation described
/// by `read_notif_sockaddr`.
pub(super) fn handle_combined_notification(
    notify_fd: std::os::fd::RawFd,
    child: Pid,
    config: &SupervisorConfig<'_>,
    initial_caps: &[InitialCapability],
    state: SeccompNotificationState<'_>,
    network_throttle: &mut NetworkDenialThrottle,
    ipc_denials: &mut Vec<nono::diagnostic::IpcDenialRecord>,
) -> Result<()> {
    let notif = nono::sandbox::recv_notif(notify_fd)?;
    if matches!(
        notif.data.nr,
        nono::sandbox::SYS_OPENAT | nono::sandbox::SYS_OPENAT2
    ) {
        if !config.seccomp_policy.needs_openat_notify() {
            return nono::sandbox::deny_notif(notify_fd, notif.id);
        }
        handle_received_filesystem_notification(
            notify_fd,
            child,
            config,
            initial_caps,
            state,
            notif,
        )
    } else {
        handle_received_network_notification(
            notify_fd,
            config,
            network_throttle,
            state.denials,
            ipc_denials,
            Some(UnixSocketApproval {
                child,
                rate_limiter: state.rate_limiter,
                pty: state.pty,
                decisions: state.unix_socket_decisions,
            }),
            notif,
        )
    }
}

pub(super) fn handle_network_notification(
    notify_fd: std::os::fd::RawFd,
    config: &SupervisorConfig<'_>,
    network_throttle: &mut NetworkDenialThrottle,
    denials: &mut Vec<DenialRecord>,
    ipc_denials: &mut Vec<nono::diagnostic::IpcDenialRecord>,
) -> nono::error::Result<()> {
    let notif = nono::sandbox::recv_notif(notify_fd)?;
    handle_received_network_notification(
        notify_fd,
        config,
        network_throttle,
        denials,
        ipc_denials,
        None,
        notif,
    )
}

fn handle_received_network_notification(
    notify_fd: std::os::fd::RawFd,
    config: &SupervisorConfig<'_>,
    network_throttle: &mut NetworkDenialThrottle,
    denials: &mut Vec<DenialRecord>,
    ipc_denials: &mut Vec<nono::diagnostic::IpcDenialRecord>,
    mut approval: Option<UnixSocketApproval<'_>>,
    notif: nono::sandbox::SeccompNotif,
) -> nono::error::Result<()> {
    use nono::sandbox::{
        SYS_BIND, SYS_CONNECT, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO, continue_notif, deny_notif,
        notif_id_valid, read_mmsghdr_dests, read_msghdr_dest, read_notif_sockaddr,
        respond_notif_errno,
    };

    // Read sockaddr from child's memory. The location depends on the syscall:
    //   connect(fd, sockaddr*, addrlen):   args[1] = sockaddr*, args[2] = addrlen
    //   bind(fd, sockaddr*, addrlen):       args[1] = sockaddr*, args[2] = addrlen
    //   sendto(fd, buf, len, flags, sockaddr*, addrlen):
    //       args[4] = sockaddr*, args[5] = addrlen
    //   sendmsg(fd, msghdr*, flags):        args[1] = msghdr*;
    //       sockaddr lives inside msghdr.msg_name / msg_namelen
    //   sendmmsg(fd, mmsghdr*, vlen, flags): args[1] = mmsghdr*;
    //       each mmsghdr starts with an msghdr that may carry a destination
    let sockaddrs = match notif.data.nr {
        SYS_CONNECT | SYS_BIND => {
            match read_notif_sockaddr(notif.pid, notif.data.args[1], notif.data.args[2]) {
                Ok(info) => vec![info],
                Err(e) => {
                    debug!(
                        "Failed to read sockaddr from seccomp notification (nr={}): {}",
                        notif.data.nr, e
                    );
                    let _ = deny_notif(notify_fd, notif.id);
                    return Ok(());
                }
            }
        }
        SYS_SENDTO => {
            // args[4] = dest_addr pointer, args[5] = addrlen
            if notif.data.args[4] == 0 {
                // Full-width NULL check happens here rather than in BPF.
                // No per-call destination is present.
                if let Err(e) = continue_notif(notify_fd, notif.id) {
                    debug!("continue_notif failed for sendto NULL dest_addr: {}", e);
                    return deny_notif(notify_fd, notif.id);
                }
                return Ok(());
            }
            match read_notif_sockaddr(notif.pid, notif.data.args[4], notif.data.args[5]) {
                Ok(info) => vec![info],
                Err(e) => {
                    debug!(
                        "Failed to read sendto sockaddr from seccomp notification: {}",
                        e
                    );
                    let _ = deny_notif(notify_fd, notif.id);
                    return Ok(());
                }
            }
        }
        SYS_SENDMSG => {
            // args[1] = msghdr*. Read the msghdr to find msg_name / msg_namelen,
            // then read the sockaddr from msg_name.
            match read_msghdr_dest(notif.pid, notif.data.args[1]) {
                Ok(Some((addr_ptr, addrlen))) => {
                    match read_notif_sockaddr(notif.pid, addr_ptr, addrlen) {
                        Ok(info) => vec![info],
                        Err(e) => {
                            debug!(
                                "Failed to read sendmsg sockaddr from seccomp notification: {}",
                                e
                            );
                            let _ = deny_notif(notify_fd, notif.id);
                            return Ok(());
                        }
                    }
                }
                Ok(None) => {
                    // msg_name is NULL: no per-message destination to
                    // mediate. Allow immediately.
                    if let Err(e) = continue_notif(notify_fd, notif.id) {
                        debug!("continue_notif failed for sendmsg NULL msg_name: {}", e);
                        return deny_notif(notify_fd, notif.id);
                    }
                    return Ok(());
                }
                Err(e) => {
                    debug!(
                        "Failed to read msghdr from sendmsg seccomp notification: {}",
                        e
                    );
                    let _ = deny_notif(notify_fd, notif.id);
                    return Ok(());
                }
            }
        }
        SYS_SENDMMSG => {
            let dests = match read_mmsghdr_dests(notif.pid, notif.data.args[1], notif.data.args[2])
            {
                Ok(dests) => dests,
                Err(e) => {
                    debug!(
                        "Failed to read sendmmsg message vector from seccomp notification: {}",
                        e
                    );
                    let _ = deny_notif(notify_fd, notif.id);
                    return Ok(());
                }
            };

            let mut sockaddrs = Vec::new();
            for (idx, dest) in dests.into_iter().enumerate() {
                let Some((addr_ptr, addrlen)) = dest else {
                    continue;
                };
                match read_notif_sockaddr(notif.pid, addr_ptr, addrlen) {
                    Ok(info) => sockaddrs.push(info),
                    Err(e) => {
                        debug!("Failed to read sendmmsg sockaddr at message {}: {}", idx, e);
                        let _ = deny_notif(notify_fd, notif.id);
                        return Ok(());
                    }
                }
            }

            if sockaddrs.is_empty() {
                if let Err(e) = continue_notif(notify_fd, notif.id) {
                    debug!(
                        "continue_notif failed for sendmmsg without destinations: {}",
                        e
                    );
                    return deny_notif(notify_fd, notif.id);
                }
                return Ok(());
            }

            sockaddrs
        }
        other => {
            warn!(
                "Unexpected syscall {} in network seccomp handler, denying",
                other
            );
            let _ = deny_notif(notify_fd, notif.id);
            return Ok(());
        }
    };

    // The BPF filter traps by syscall number and cannot distinguish address
    // families, so every mode receives sockaddrs it does not mediate: TCP/UDP
    // in AF_UNIX-only mode, and AF_UNIX in proxy-only mode without
    // `linux.af_unix_mediation`. Those carry no policy decision — pass them
    // through without consuming a rate-limiter token, which would otherwise
    // starve legitimate traffic once the burst is exhausted.
    if sockaddrs
        .iter()
        .all(|s| network_notification_out_of_scope(config.seccomp_policy, s.family))
    {
        if let Err(e) = continue_notif(notify_fd, notif.id) {
            debug!("continue_notif failed for out-of-scope pass-through: {}", e);
            return deny_notif(notify_fd, notif.id);
        }
        return Ok(());
    }

    // TOCTOU check
    if !notif_id_valid(notify_fd, notif.id)? {
        debug!("Network seccomp notification expired (TOCTOU check)");
        return Ok(());
    }

    for sockaddr in &sockaddrs {
        let approval_denial =
            match decide_network_notification(notif.pid, notif.data.nr, sockaddr, config) {
                NetworkDecision::Allow => continue,
                NetworkDecision::Deny => None,
                NetworkDecision::Ask { path, op } => {
                    match request_unix_socket_approval(config, approval.as_mut(), &path, op) {
                        Ok(decision) => {
                            if !notif_id_valid(notify_fd, notif.id)? {
                                return Ok(());
                            }
                            match decision {
                                ApprovalDecision::Granted | ApprovalDecision::GrantedForSession => {
                                    continue;
                                }
                                ApprovalDecision::Denied { reason } => {
                                    Some(format!("approval denied: {reason}"))
                                }
                                ApprovalDecision::DeniedForSession => {
                                    Some("approval denied for this session".to_string())
                                }
                                ApprovalDecision::Timeout => Some("approval timed out".to_string()),
                            }
                        }
                        Err(e) => {
                            let _ = respond_notif_errno(notify_fd, notif.id, libc::EACCES);
                            return Err(e);
                        }
                    }
                }
            };
        // Enforcement is unconditional: the throttle only bounds how
        // much bookkeeping this denial may create.
        let record = network_throttle.admit();
        if record {
            flush_suppressed_network_denials(config, network_throttle);
            record_af_unix_ipc_denial(
                sockaddr,
                notif.pid,
                notif.data.nr,
                denials,
                ipc_denials,
                approval_denial.as_deref(),
            );
        }
        respond_notif_errno(notify_fd, notif.id, libc::EACCES)?;
        if record
            && let Err(err) = record_network_audit_denial(
                config,
                sockaddr,
                notif.data.nr,
                approval_denial.as_deref(),
            )
        {
            warn!("Failed to record network denial audit event: {}", err);
        }
        return Ok(());
    }

    if let Err(e) = continue_notif(notify_fd, notif.id) {
        debug!("continue_notif failed for network notification: {}", e);
        // Must respond to avoid leaving the child blocked. Propagate if
        // deny also fails -- the notification is orphaned.
        return deny_notif(notify_fd, notif.id);
    }

    Ok(())
}

fn record_af_unix_ipc_denial(
    sockaddr: &nono::sandbox::SockaddrInfo,
    child_pid: u32,
    syscall: i32,
    denials: &mut Vec<DenialRecord>,
    ipc_denials: &mut Vec<nono::diagnostic::IpcDenialRecord>,
    approval_denial: Option<&str>,
) {
    if sockaddr.family != libc::AF_UNIX as u16 {
        return;
    }

    let op = unix_socket_op_for_syscall(syscall);
    let operation = op
        .map(|op| op.to_string())
        .unwrap_or_else(|| format!("syscall {syscall}"));
    let (target, reason, remediation, path_record) = ipc_denial_details(sockaddr, child_pid, op);

    ipc_denials.push(nono::diagnostic::IpcDenialRecord::new(
        target,
        operation,
        approval_denial.map_or(reason, str::to_string),
        remediation,
    ));

    let Some((display_path, op)) = path_record else {
        return;
    };
    let access = match op {
        UnixSocketOp::Connect | UnixSocketOp::Send => AccessMode::Read,
        UnixSocketOp::Bind => AccessMode::ReadWrite,
    };

    record_denial(
        denials,
        DenialRecord {
            path: display_path,
            access,
            reason: DenialReason::UnixSocketDenied,
        },
    );
}

type PathIpcDenial = Option<(std::path::PathBuf, UnixSocketOp)>;

fn ipc_denial_details(
    sockaddr: &nono::sandbox::SockaddrInfo,
    child_pid: u32,
    op: Option<UnixSocketOp>,
) -> (String, String, Option<NonoRemediation>, PathIpcDenial) {
    match sockaddr.unix_kind {
        Some(nono::sandbox::UnixSocketKind::Pathname) => {
            let Some(path) = sockaddr.unix_path.as_deref() else {
                return (
                    "unix:<unparsed-pathname>".to_string(),
                    "pathname not parsed".to_string(),
                    None,
                    None,
                );
            };
            let Some(op) = op else {
                return (
                    path.display().to_string(),
                    "unexpected syscall".to_string(),
                    None,
                    None,
                );
            };
            let resolved = resolve_af_unix_sockaddr_path(child_pid, path)
                .unwrap_or_else(|_| path.to_path_buf());
            let canonical = match op {
                UnixSocketOp::Connect | UnixSocketOp::Send => resolved.canonicalize(),
                UnixSocketOp::Bind => canonicalize_unix_socket_bind_path(&resolved),
            };
            let Ok(display_path) = canonical else {
                return (
                    resolved.display().to_string(),
                    "no matching unix_socket capability; target could not be canonicalized"
                        .to_string(),
                    None,
                    None,
                );
            };
            let bind = matches!(op, UnixSocketOp::Bind);
            (
                display_path.display().to_string(),
                "no matching unix_socket capability".to_string(),
                Some(NonoRemediation::GrantUnixSocket {
                    path: display_path.clone(),
                    bind,
                }),
                Some((display_path, op)),
            )
        }
        Some(nono::sandbox::UnixSocketKind::Abstract) => (
            "unix:<abstract>".to_string(),
            "abstract namespace is not covered by pathname capabilities".to_string(),
            None,
            None,
        ),
        Some(nono::sandbox::UnixSocketKind::Unnamed) | None => (
            "unix:<unnamed>".to_string(),
            "no pathname to authorize".to_string(),
            None,
            None,
        ),
    }
}

fn record_network_audit_denial(
    config: &SupervisorConfig<'_>,
    sockaddr: &nono::sandbox::SockaddrInfo,
    syscall: i32,
    approval_denial: Option<&str>,
) -> nono::Result<()> {
    let target = network_audit_target(sockaddr);
    let reason = approval_denial.map_or_else(
        || network_audit_denial_reason(sockaddr, syscall),
        str::to_string,
    );
    let port = if sockaddr.port == 0 {
        None
    } else {
        Some(sockaddr.port)
    };
    push_network_audit_event(config, network_denial_event(target, port, reason))
}

/// Emit one summary event for denials that were enforced but not recorded
/// individually, then reset the counter. Failures are logged, never fatal.
pub(super) fn flush_suppressed_network_denials(
    config: &SupervisorConfig<'_>,
    throttle: &mut NetworkDenialThrottle,
) {
    let count = throttle.take_suppressed();
    if count == 0 {
        return;
    }
    let event = network_denial_event(
        "network syscalls (suppressed)".to_string(),
        None,
        format!(
            "{count} network syscall denials were enforced but not individually recorded \
             (audit rate limit exceeded)"
        ),
    );
    if let Err(err) = push_network_audit_event(config, event) {
        warn!(
            "Failed to record suppressed network denial summary: {}",
            err
        );
    }
}

fn network_denial_event(
    target: String,
    port: Option<u16>,
    reason: String,
) -> nono::undo::NetworkAuditEvent {
    nono::undo::NetworkAuditEvent {
        timestamp_unix_ms: current_unix_millis(),
        mode: nono::undo::NetworkAuditMode::Connect,
        decision: nono::undo::NetworkAuditDecision::Deny,
        route_id: None,
        auth_mechanism: None,
        auth_outcome: None,
        managed_credential_active: None,
        injection_mode: None,
        denial_category: Some(nono::undo::NetworkAuditDenialCategory::HostDenied),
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
        target,
        upstream: None,
        port,
        method: None,
        path: None,
        status: None,
        reason: Some(reason),
    }
}

fn push_network_audit_event(
    config: &SupervisorConfig<'_>,
    event: nono::undo::NetworkAuditEvent,
) -> nono::Result<()> {
    // Record live first, then buffer with the outcome so finalization can
    // retry a failed write. The buffer also feeds the session metadata.
    let live_result = config.audit_recorder.as_ref().map(|recorder_mutex| {
        recorder_mutex
            .lock()
            .map_err(|_| NonoError::Snapshot("Audit recorder lock poisoned".to_string()))
            .and_then(|mut recorder| recorder.record_network_event(event.clone()))
    });
    let live_recorded = matches!(live_result, Some(Ok(())));

    if let Some(events_mutex) = config.network_audit_events {
        let mut events = events_mutex
            .lock()
            .map_err(|_| NonoError::Snapshot("Network audit event lock poisoned".to_string()))?;
        events.push(nono_proxy::audit::BufferedAuditEvent {
            event,
            live_recorded,
        });
    }

    live_result.unwrap_or(Ok(()))
}

fn network_audit_target(sockaddr: &nono::sandbox::SockaddrInfo) -> String {
    if sockaddr.family == libc::AF_UNIX as u16 {
        return match sockaddr.unix_kind {
            Some(nono::sandbox::UnixSocketKind::Pathname) => sockaddr
                .unix_path
                .as_ref()
                .map(|path| format!("unix:{}", path.display()))
                .unwrap_or_else(|| "unix:<unparsed>".to_string()),
            Some(nono::sandbox::UnixSocketKind::Abstract) => "unix:<abstract>".to_string(),
            Some(nono::sandbox::UnixSocketKind::Unnamed) | None => "unix:<unnamed>".to_string(),
        };
    }

    format!(
        "family={} loopback={}",
        sockaddr.family, sockaddr.is_loopback
    )
}

fn network_audit_denial_reason(sockaddr: &nono::sandbox::SockaddrInfo, syscall: i32) -> String {
    if sockaddr.family == libc::AF_UNIX as u16 {
        let op = unix_socket_op_for_syscall(syscall)
            .map(|op| op.to_string())
            .unwrap_or_else(|| format!("syscall {syscall}"));
        return match sockaddr.unix_kind {
            Some(nono::sandbox::UnixSocketKind::Pathname) => {
                format!("pathname AF_UNIX {op} denied: no matching unix_socket capability")
            }
            Some(nono::sandbox::UnixSocketKind::Abstract) => {
                format!("abstract AF_UNIX {op} denied: not covered by pathname capabilities")
            }
            Some(nono::sandbox::UnixSocketKind::Unnamed) | None => {
                format!("unnamed AF_UNIX {op} denied: no pathname to authorize")
            }
        };
    }

    format!(
        "network syscall {syscall} denied for family={} port={}",
        sockaddr.family, sockaddr.port
    )
}

fn current_unix_millis() -> u64 {
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let wall_clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let mut previous = LAST.load(std::sync::atomic::Ordering::Relaxed);
    loop {
        let next = wall_clock.max(previous.saturating_add(1));
        match LAST.compare_exchange_weak(
            previous,
            next,
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        ) {
            Ok(_) => return next,
            Err(observed) => previous = observed,
        }
    }
}

/// Whether the initial set grants exactly this file with the requested access.
/// Directory grants never qualify.
fn grants_exact_file(
    path: &std::path::Path,
    requested: AccessMode,
    initial_caps: &[InitialCapability],
) -> bool {
    initial_caps
        .iter()
        .any(|cap| cap.is_file && cap.path == path && cap.access.contains(requested))
}

/// Check if a path matches any capability in the initial set.
///
/// Prefers the most specific capability. If the path is covered but the
/// requested access mode is not granted, returns
/// `InitialCapabilityMatch::Insufficient`.
fn match_initial_capability<'a>(
    path: &std::path::Path,
    requested: AccessMode,
    initial_caps: &'a [InitialCapability],
) -> InitialCapabilityMatch<'a> {
    let mut best_covering: Option<&'a InitialCapability> = None;
    let mut best_sufficient: Option<&'a InitialCapability> = None;
    let mut best_covering_score = 0usize;
    let mut best_sufficient_score = 0usize;

    for cap in initial_caps {
        let covers = if cap.is_file {
            path == cap.path
        } else {
            path.starts_with(&cap.path)
        };

        if !covers {
            continue;
        }

        let score = cap.path.as_os_str().len();
        if score >= best_covering_score {
            best_covering = Some(cap);
            best_covering_score = score;
        }

        if cap.access.contains(requested) && score >= best_sufficient_score {
            best_sufficient = Some(cap);
            best_sufficient_score = score;
        }
    }

    if let Some(cap) = best_sufficient {
        InitialCapabilityMatch::Sufficient(cap)
    } else if let Some(cap) = best_covering {
        InitialCapabilityMatch::Insufficient(cap)
    } else {
        InitialCapabilityMatch::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn only_an_exact_sufficient_file_grant_counts_as_exact() {
        let bundle = PathBuf::from("/state/nono/sessions/s1/intercept-ca.pem");
        let caps = vec![
            InitialCapability {
                path: bundle.clone(),
                access: AccessMode::Read,
                is_file: true,
            },
            InitialCapability {
                path: PathBuf::from("/state/nono/sessions/s2"),
                access: AccessMode::ReadWrite,
                is_file: false,
            },
        ];

        assert!(grants_exact_file(&bundle, AccessMode::Read, &caps));
        assert!(!grants_exact_file(&bundle, AccessMode::Write, &caps));
        assert!(!grants_exact_file(
            &PathBuf::from("/state/nono/sessions/s1/other.pem"),
            AccessMode::Read,
            &caps
        ));
        assert!(!grants_exact_file(
            &PathBuf::from("/state/nono/sessions/s2/audit.log"),
            AccessMode::Read,
            &caps
        ));
    }

    #[test]
    fn test_rate_limiter_allows_burst() {
        let mut limiter = RateLimiter::new(10, 5);
        for _ in 0..5 {
            assert!(limiter.try_acquire());
        }
        assert!(!limiter.try_acquire());
    }

    #[test]
    fn test_rate_limiter_refills_over_time() {
        let mut limiter = RateLimiter::new(10, 3);
        for _ in 0..3 {
            assert!(limiter.try_acquire());
        }
        assert!(!limiter.try_acquire());
        limiter.last_refill -= std::time::Duration::from_millis(500);
        assert!(limiter.try_acquire());
    }

    #[test]
    fn test_network_denial_throttle_records_burst_then_counts_suppressed() {
        let mut throttle =
            NetworkDenialThrottle::new(crate::profile::NetworkDenialAuditLimits::default());
        for _ in 0..crate::profile::NETWORK_DENIAL_AUDIT_DEFAULT_BURST {
            assert!(throttle.admit());
        }
        assert!(!throttle.admit());
        assert!(!throttle.admit());
        assert!(!throttle.admit());
        assert_eq!(throttle.take_suppressed(), 3);
        assert_eq!(throttle.take_suppressed(), 0, "counter resets after take");
    }

    #[test]
    fn test_network_denial_throttle_admits_again_after_refill() {
        let mut throttle =
            NetworkDenialThrottle::new(crate::profile::NetworkDenialAuditLimits::default());
        for _ in 0..crate::profile::NETWORK_DENIAL_AUDIT_DEFAULT_BURST {
            assert!(throttle.admit());
        }
        assert!(!throttle.admit());
        throttle.limiter.last_refill -= std::time::Duration::from_millis(200);
        assert!(throttle.admit());
    }

    #[test]
    fn test_file_capability_exact_match_only() {
        let caps = vec![InitialCapability {
            path: PathBuf::from("/home/user/config.json"),
            access: AccessMode::Read,
            is_file: true,
        }];

        assert!(matches!(
            match_initial_capability(
                &PathBuf::from("/home/user/config.json"),
                AccessMode::Read,
                &caps
            ),
            InitialCapabilityMatch::Sufficient(_)
        ));

        assert!(matches!(
            match_initial_capability(
                &PathBuf::from("/home/user/config.json/subpath"),
                AccessMode::Read,
                &caps
            ),
            InitialCapabilityMatch::None
        ));

        assert!(matches!(
            match_initial_capability(
                &PathBuf::from("/home/user/other.json"),
                AccessMode::Read,
                &caps
            ),
            InitialCapabilityMatch::None
        ));
    }

    #[test]
    fn test_directory_capability_allows_subpaths() {
        let caps = vec![InitialCapability {
            path: PathBuf::from("/home/user/project"),
            access: AccessMode::Read,
            is_file: false,
        }];

        assert!(matches!(
            match_initial_capability(
                &PathBuf::from("/home/user/project"),
                AccessMode::Read,
                &caps
            ),
            InitialCapabilityMatch::Sufficient(_)
        ));

        assert!(matches!(
            match_initial_capability(
                &PathBuf::from("/home/user/project/src/main.rs"),
                AccessMode::Read,
                &caps
            ),
            InitialCapabilityMatch::Sufficient(_)
        ));

        assert!(matches!(
            match_initial_capability(&PathBuf::from("/home/user/other"), AccessMode::Read, &caps),
            InitialCapabilityMatch::None
        ));
    }

    #[test]
    fn test_file_capability_does_not_authorize_fake_subpath() {
        let caps = vec![InitialCapability {
            path: PathBuf::from("/foo/bar"),
            access: AccessMode::Read,
            is_file: true,
        }];

        assert!(matches!(
            match_initial_capability(&PathBuf::from("/foo/bar"), AccessMode::Read, &caps),
            InitialCapabilityMatch::Sufficient(_)
        ));
        assert!(matches!(
            match_initial_capability(&PathBuf::from("/foo/bar/subpath"), AccessMode::Read, &caps),
            InitialCapabilityMatch::None
        ));
        assert!(matches!(
            match_initial_capability(
                &PathBuf::from("/foo/bar/deep/nested/path"),
                AccessMode::Read,
                &caps
            ),
            InitialCapabilityMatch::None
        ));
    }

    #[test]
    fn test_mixed_file_and_directory_capabilities() {
        let caps = vec![
            InitialCapability {
                path: PathBuf::from("/etc/passwd"),
                access: AccessMode::Read,
                is_file: true,
            },
            InitialCapability {
                path: PathBuf::from("/home/user/project"),
                access: AccessMode::Read,
                is_file: false,
            },
        ];

        assert!(matches!(
            match_initial_capability(&PathBuf::from("/etc/passwd"), AccessMode::Read, &caps),
            InitialCapabilityMatch::Sufficient(_)
        ));
        assert!(matches!(
            match_initial_capability(&PathBuf::from("/etc/passwd/fake"), AccessMode::Read, &caps),
            InitialCapabilityMatch::None
        ));

        assert!(matches!(
            match_initial_capability(
                &PathBuf::from("/home/user/project"),
                AccessMode::Read,
                &caps
            ),
            InitialCapabilityMatch::Sufficient(_)
        ));
        assert!(matches!(
            match_initial_capability(
                &PathBuf::from("/home/user/project/src/lib.rs"),
                AccessMode::Read,
                &caps
            ),
            InitialCapabilityMatch::Sufficient(_)
        ));
    }

    #[test]
    fn test_directory_capability_reports_insufficient_access() {
        let caps = vec![InitialCapability {
            path: PathBuf::from("/home/user/project"),
            access: AccessMode::Read,
            is_file: false,
        }];

        assert!(matches!(
            match_initial_capability(
                &PathBuf::from("/home/user/project/output.txt"),
                AccessMode::Write,
                &caps
            ),
            InitialCapabilityMatch::Insufficient(_)
        ));
    }

    // --- decide_network_notification tests (issue #685, #1901) --------------
    //
    // These exercise the seccomp network supervisor. Key invariants:
    // - With `linux.af_unix_mediation = "pathname"`, pathname `AF_UNIX` is
    //   checked against the explicit Unix-socket allowlist instead of being
    //   decided by TCP proxy ports (#685).
    // - In proxy-only mode (`network.allow_domain`) without AF_UNIX mediation,
    //   `AF_UNIX` is out of scope and passes through; only TCP is forced to
    //   the proxy (#1901).

    mod network_decision {
        use super::super::{
            NetworkDecision, SupervisorConfig, decide_network_notification,
            network_notification_out_of_scope,
        };
        use nix::libc;
        use nono::sandbox::{
            SYS_BIND, SYS_CONNECT, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO, SockaddrInfo,
            UnixSocketKind,
        };
        use nono::supervisor::{ApprovalDecision, ApprovalRequest};
        use nono::{ApprovalBackend, UnixSocketCapability, UnixSocketMode};
        use std::os::unix::net::UnixListener;
        use std::path::{Path, PathBuf};

        struct DenyAllBackend;
        impl ApprovalBackend for DenyAllBackend {
            fn request_approval(&self, _req: &ApprovalRequest) -> nono::Result<ApprovalDecision> {
                Ok(ApprovalDecision::Denied {
                    reason: "test".to_string(),
                })
            }
            fn backend_name(&self) -> &str {
                "deny-all-test"
            }
        }

        fn make_config<'a>(
            backend: &'a dyn ApprovalBackend,
            proxy_port: u16,
            proxy_bind_ports: Vec<u16>,
            unix_socket_allowlist: &'a [UnixSocketCapability],
        ) -> SupervisorConfig<'a> {
            make_config_with_ranges(
                backend,
                proxy_port,
                proxy_bind_ports,
                vec![],
                unix_socket_allowlist,
            )
        }

        fn make_config_with_ranges<'a>(
            backend: &'a dyn ApprovalBackend,
            proxy_port: u16,
            proxy_bind_ports: Vec<u16>,
            proxy_bind_port_ranges: Vec<(u16, u16)>,
            unix_socket_allowlist: &'a [UnixSocketCapability],
        ) -> SupervisorConfig<'a> {
            static REDACTION_POLICY: std::sync::LazyLock<nono::ScrubPolicy> =
                std::sync::LazyLock::new(nono::ScrubPolicy::secure_default);
            static EMPTY_CAPS: std::sync::LazyLock<nono::CapabilitySet> =
                std::sync::LazyLock::new(nono::CapabilitySet::default);
            SupervisorConfig {
                session_socket_auth: false,
                protected_roots: &[],
                deny_paths: &[],
                approval_backend: backend,
                concurrent_approval_backend: None,
                session_id: "test-net-decision",
                remote_control: None,
                attach_initial_client: false,
                detach_sequence: None,
                caps: &EMPTY_CAPS,
                open_url_origins: &[],
                open_url_allow_localhost: false,
                audit_recorder: None,
                network_audit_events: None,
                proxy_handle: None,
                redaction_policy: &REDACTION_POLICY,
                allow_launch_services_active: false,
                proxy_port,
                proxy_bind_ports,
                proxy_bind_port_ranges,
                network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
                unix_socket_allowlist,
                // Combined mode: proxy-only TCP enforcement plus pathname
                // AF_UNIX mediation. AF_UNIX allowlist checks only apply
                // when `af_unix_mediation` is on; see
                // `make_proxy_only_config` for the mediation-off variant.
                seccomp_policy: super::super::SeccompPolicy {
                    capability_elevation: false,
                    proxy_fallback: true,
                    af_unix_mediation: true,
                    proc_comm_notify: false,
                },
                tool_sandbox_runtime: None,
            }
        }

        /// Proxy-only mode as selected by `network.allow_domain` on a profile
        /// that leaves `linux.af_unix_mediation` at its default (off).
        fn make_proxy_only_config<'a>(
            backend: &'a DenyAllBackend,
            proxy_port: u16,
            proxy_bind_ports: Vec<u16>,
        ) -> SupervisorConfig<'a> {
            let mut config = make_config(backend, proxy_port, proxy_bind_ports, &[]);
            config.seccomp_policy = super::super::SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            };
            config
        }

        #[test]
        fn flush_suppressed_network_denials_emits_one_summary_event_and_resets() {
            let backend = DenyAllBackend;
            let events = std::sync::Mutex::new(Vec::new());
            let mut config = make_proxy_only_config(&backend, 8080, vec![]);
            config.network_audit_events = Some(&events);

            let mut throttle = super::super::NetworkDenialThrottle::new(
                crate::profile::NetworkDenialAuditLimits::default(),
            );

            // Nothing suppressed: no event.
            super::super::flush_suppressed_network_denials(&config, &mut throttle);
            assert!(events.lock().expect("lock").is_empty());

            // Exhaust the budget, then suppress 4 more denials.
            while throttle.admit() {}
            for _ in 0..3 {
                assert!(!throttle.admit());
            }

            super::super::flush_suppressed_network_denials(&config, &mut throttle);
            {
                let recorded = events.lock().expect("lock");
                assert_eq!(recorded.len(), 1, "exactly one summary event");
                assert!(matches!(
                    recorded[0].event.decision,
                    nono::undo::NetworkAuditDecision::Deny
                ));
                assert!(!recorded[0].live_recorded, "no recorder configured");
                let reason = recorded[0].event.reason.as_deref().unwrap_or_default();
                assert!(reason.starts_with("4 network syscall denials"), "{reason}");
            }

            // Counter was reset: a second flush adds nothing.
            super::super::flush_suppressed_network_denials(&config, &mut throttle);
            assert_eq!(events.lock().expect("lock").len(), 1);
        }

        #[test]
        fn network_audit_event_buffers_live_write_outcome() {
            let backend = DenyAllBackend;
            let events = std::sync::Mutex::new(Vec::new());
            let dir = tempfile::tempdir().expect("tempdir");
            let recorder = std::sync::Arc::new(std::sync::Mutex::new(
                crate::audit_integrity::AuditRecorder::new(dir.path().to_path_buf())
                    .expect("recorder"),
            ));
            let mut config = make_proxy_only_config(&backend, 8080, vec![]);
            config.network_audit_events = Some(&events);
            config.audit_recorder = Some(std::sync::Arc::clone(&recorder));

            let event =
                || super::super::network_denial_event("a".to_string(), None, "r".to_string());
            super::super::push_network_audit_event(&config, event()).expect("live write");

            // A closed recorder rejects the live write; the event must stay
            // buffered as unrecorded so finalization can retry it.
            recorder
                .lock()
                .expect("lock")
                .record_session_ended("2026-01-01T00:00:00Z".to_string(), 0)
                .expect("end");
            assert!(super::super::push_network_audit_event(&config, event()).is_err());

            let buffered = events.lock().expect("lock");
            assert_eq!(buffered.len(), 2);
            assert!(buffered[0].live_recorded);
            assert!(!buffered[1].live_recorded);
        }

        fn unix_pathname(path: &Path) -> SockaddrInfo {
            // Matches what read_notif_sockaddr() produces for a
            // filesystem-backed AF_UNIX socket (e.g. /tmp/test.sock).
            SockaddrInfo {
                family: libc::AF_UNIX as u16,
                port: 0,
                is_loopback: true,
                unix_kind: Some(UnixSocketKind::Pathname),
                unix_path: Some(path.to_path_buf()),
            }
        }

        fn unix_abstract() -> SockaddrInfo {
            SockaddrInfo {
                family: libc::AF_UNIX as u16,
                port: 0,
                is_loopback: true,
                unix_kind: Some(UnixSocketKind::Abstract),
                unix_path: None,
            }
        }

        fn unix_unnamed() -> SockaddrInfo {
            SockaddrInfo {
                family: libc::AF_UNIX as u16,
                port: 0,
                is_loopback: true,
                unix_kind: Some(UnixSocketKind::Unnamed),
                unix_path: None,
            }
        }

        fn inet_loopback(port: u16) -> SockaddrInfo {
            SockaddrInfo {
                family: libc::AF_INET as u16,
                port,
                is_loopback: true,
                unix_kind: None,
                unix_path: None,
            }
        }

        fn inet_external(port: u16) -> SockaddrInfo {
            SockaddrInfo {
                family: libc::AF_INET as u16,
                port,
                is_loopback: false,
                unix_kind: None,
                unix_path: None,
            }
        }

        fn socket_path(dir: &tempfile::TempDir, name: &str) -> PathBuf {
            dir.path().join(name)
        }

        fn test_pid() -> u32 {
            std::process::id()
        }

        fn make_af_unix_only_config<'a>(
            backend: &'a DenyAllBackend,
            unix_socket_allowlist: &'a [UnixSocketCapability],
        ) -> SupervisorConfig<'a> {
            let mut config = make_config(backend, 0, Vec::new(), unix_socket_allowlist);
            config.seccomp_policy = super::super::SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: false,
                af_unix_mediation: true,
                proc_comm_notify: false,
            };
            config
        }

        /// Pathname `bind(AF_UNIX, "/tmp/…")` is mediated by explicit
        /// Unix-socket grants, not TCP bind ports.
        #[test]
        fn af_unix_pathname_bind_is_allowed_by_connect_bind_grant() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "test.sock");
            let allowlist = vec![
                UnixSocketCapability::new_file(&path, UnixSocketMode::ConnectBind)
                    .expect("socket grant"),
            ];
            let config = make_config(&backend, 0, Vec::new(), &allowlist);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &unix_pathname(&path), &config),
                NetworkDecision::Allow,
                "pathname AF_UNIX bind must be allowed when a connect+bind grant covers it"
            );
        }

        /// Pathname `connect(AF_UNIX, "/tmp/…")` is allowed only when the
        /// canonical socket path matches the explicit allowlist.
        #[test]
        fn af_unix_pathname_connect_is_allowed_by_grant() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "test.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let allowlist = vec![
                UnixSocketCapability::new_file(&path, UnixSocketMode::Connect)
                    .expect("socket grant"),
            ];
            let config = make_config(&backend, 8080, Vec::new(), &allowlist);
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_CONNECT,
                    &unix_pathname(&path),
                    &config,
                ),
                NetworkDecision::Allow,
                "pathname AF_UNIX connect must be allowed when a connect grant covers it"
            );
        }

        #[test]
        fn af_unix_pathname_connect_without_grant_is_denied() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "test.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let config = make_config(&backend, 8080, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_CONNECT,
                    &unix_pathname(&path),
                    &config,
                ),
                NetworkDecision::Deny
            );
        }

        fn make_elevated_config(backend: &dyn ApprovalBackend) -> SupervisorConfig<'_> {
            let mut config = make_config(backend, 8080, Vec::new(), &[]);
            config.seccomp_policy.capability_elevation = true;
            config
        }

        struct TestApprovalBackend<F>(F);

        impl<F> ApprovalBackend for TestApprovalBackend<F>
        where
            F: Fn(&ApprovalRequest) -> nono::Result<ApprovalDecision> + Send + Sync,
        {
            fn request_approval(
                &self,
                request: &ApprovalRequest,
            ) -> nono::Result<ApprovalDecision> {
                self.0(request)
            }

            fn backend_name(&self) -> &str {
                "test-approval"
            }
        }

        #[test]
        fn unix_socket_session_cache_requires_successful_audit() {
            use super::super::{RateLimiter, UnixSocketApproval, request_unix_socket_approval};
            use std::sync::atomic::{AtomicUsize, Ordering};

            let calls = AtomicUsize::new(0);
            let backend = TestApprovalBackend(|_: &ApprovalRequest| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(ApprovalDecision::GrantedForSession)
            });
            let dir = tempfile::tempdir().expect("tempdir");
            let mut recorder = crate::audit_integrity::AuditRecorder::new(dir.path().to_path_buf())
                .expect("recorder");
            recorder
                .record_session_ended("ended".into(), 0)
                .expect("close recorder");
            let mut config = make_elevated_config(&backend);
            config.audit_recorder = Some(std::sync::Arc::new(std::sync::Mutex::new(recorder)));
            let mut limiter = RateLimiter::new(10, 10);
            let mut decisions = Default::default();
            let mut approval = UnixSocketApproval {
                child: nix::unistd::Pid::this(),
                rate_limiter: &mut limiter,
                pty: None,
                decisions: &mut decisions,
            };
            let path = dir.path().join("test.sock");
            for _ in 0..2 {
                assert!(
                    request_unix_socket_approval(
                        &config,
                        Some(&mut approval),
                        &path,
                        nono::UnixSocketOp::Connect
                    )
                    .is_err()
                );
                assert!(approval.decisions.is_empty());
            }
            assert_eq!(calls.load(Ordering::SeqCst), 2);

            let recovered = tempfile::tempdir().expect("recovered audit dir");
            config.audit_recorder = Some(std::sync::Arc::new(std::sync::Mutex::new(
                crate::audit_integrity::AuditRecorder::new(recovered.path().to_path_buf())
                    .expect("recorder"),
            )));
            for _ in 0..2 {
                assert!(
                    request_unix_socket_approval(
                        &config,
                        Some(&mut approval),
                        &path,
                        nono::UnixSocketOp::Connect
                    )
                    .expect("approval")
                    .is_granted()
                );
            }
            assert_eq!(calls.load(Ordering::SeqCst), 3);
            assert_eq!(
                config
                    .audit_recorder
                    .as_ref()
                    .expect("recorder")
                    .lock()
                    .expect("lock")
                    .event_count(),
                1
            );
        }

        #[test]
        fn unix_socket_session_cache_is_scoped_by_path_and_operation() {
            use super::super::{RateLimiter, UnixSocketApproval, request_unix_socket_approval};
            use nono::UnixSocketOp::{Bind, Connect};
            use std::sync::atomic::{AtomicUsize, Ordering};

            for decision in [
                ApprovalDecision::Granted,
                ApprovalDecision::GrantedForSession,
                ApprovalDecision::Denied {
                    reason: "reviewer refused the operation".into(),
                },
                ApprovalDecision::DeniedForSession,
                ApprovalDecision::Timeout,
            ] {
                let calls = AtomicUsize::new(0);
                let backend = TestApprovalBackend(|_: &ApprovalRequest| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(decision.clone())
                });
                let config = make_elevated_config(&backend);
                let mut limiter = RateLimiter::new(10, 10);
                let mut decisions = Default::default();
                let mut approval = UnixSocketApproval {
                    child: nix::unistd::Pid::this(),
                    rate_limiter: &mut limiter,
                    pty: None,
                    decisions: &mut decisions,
                };
                for (path, op) in [
                    ("/a.sock", Connect),
                    ("/a.sock", Connect),
                    ("/a.sock", Bind),
                    ("/b.sock", Connect),
                ] {
                    assert_eq!(
                        request_unix_socket_approval(
                            &config,
                            Some(&mut approval),
                            Path::new(path),
                            op
                        )
                        .map(|answer| serde_json::to_value(answer).expect("serialize decision"))
                        .expect("approval"),
                        serde_json::to_value(&decision).expect("serialize expected decision")
                    );
                }
                let session_scoped = matches!(
                    decision,
                    ApprovalDecision::GrantedForSession | ApprovalDecision::DeniedForSession
                );
                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    if session_scoped { 3 } else { 4 }
                );
                assert_eq!(approval.decisions.len(), if session_scoped { 3 } else { 0 });
            }
        }

        #[test]
        fn unix_socket_approval_failures_keep_their_cause() {
            use super::super::{RateLimiter, UnixSocketApproval, request_unix_socket_approval};
            let backend = TestApprovalBackend(|_: &ApprovalRequest| {
                Err(nono::NonoError::SandboxInit("backend unavailable".into()))
            });
            let config = make_elevated_config(&backend);
            let mut limiter = RateLimiter::new(0, 1);
            let mut decisions = Default::default();
            let mut approval = UnixSocketApproval {
                child: nix::unistd::Pid::this(),
                rate_limiter: &mut limiter,
                pty: None,
                decisions: &mut decisions,
            };
            let path = Path::new("/test.sock");
            for (available, expected) in [
                (true, "Approval backend error:"),
                (true, "approval rate limit exceeded"),
                (false, "approval unavailable"),
            ] {
                let context = if available { Some(&mut approval) } else { None };
                let decision = request_unix_socket_approval(
                    &config,
                    context,
                    path,
                    nono::UnixSocketOp::Connect,
                )
                .expect("decision");
                let ApprovalDecision::Denied { reason } = decision else {
                    panic!("expected denial")
                };
                assert!(reason.contains(expected), "{reason}");
            }
            assert!(decisions.is_empty());
        }

        #[test]
        fn unix_socket_denial_cause_reaches_diagnostics_and_audit() {
            let backend = DenyAllBackend;
            let events = std::sync::Mutex::new(Vec::new());
            let mut config = make_elevated_config(&backend);
            config.network_audit_events = Some(&events);
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "test.sock");
            let _listener = UnixListener::bind(&path).expect("bind socket");
            let sockaddr = unix_pathname(&path);
            for reason in [
                None,
                Some("approval timed out"),
                Some("approval denied for this session"),
                Some("approval denied: backend unavailable"),
            ] {
                let mut denials = Vec::new();
                let mut ipc_denials = Vec::new();
                super::super::record_af_unix_ipc_denial(
                    &sockaddr,
                    test_pid(),
                    SYS_CONNECT,
                    &mut denials,
                    &mut ipc_denials,
                    reason,
                );
                assert_eq!(ipc_denials.len(), 1);
                assert_eq!(
                    ipc_denials[0].reason,
                    reason.unwrap_or("no matching unix_socket capability")
                );
                super::super::record_network_audit_denial(&config, &sockaddr, SYS_CONNECT, reason)
                    .expect("audit");
                let recorded = events.lock().expect("lock");
                let event = &recorded.last().expect("audit event").event;
                assert_eq!(
                    event.reason.as_deref(),
                    Some(reason.unwrap_or(
                        "pathname AF_UNIX connect denied: no matching unix_socket capability"
                    ))
                );
            }
        }

        #[test]
        fn af_unix_bind_approval_requires_a_writable_parent_directory() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "new.sock");
            for access in [
                None,
                Some(nono::AccessMode::Read),
                Some(nono::AccessMode::Write),
                Some(nono::AccessMode::ReadWrite),
            ] {
                let mut caps = nono::CapabilitySet::new();
                if let Some(access) = access {
                    caps.add_fs(nono::FsCapability::new_dir(dir.path(), access).expect("fs grant"));
                }
                let mut config = make_elevated_config(&backend);
                config.caps = &caps;
                let decision = decide_network_notification(
                    test_pid(),
                    SYS_BIND,
                    &unix_pathname(&path),
                    &config,
                );
                if matches!(
                    access,
                    Some(nono::AccessMode::Write | nono::AccessMode::ReadWrite)
                ) {
                    assert_eq!(
                        decision,
                        NetworkDecision::Ask {
                            path: dir
                                .path()
                                .canonicalize()
                                .expect("canonical")
                                .join("new.sock"),
                            op: nono::UnixSocketOp::Bind
                        }
                    );
                } else {
                    assert_eq!(decision, NetworkDecision::Deny);
                }
            }
        }

        #[test]
        fn af_unix_connect_without_grant_asks_when_elevation_is_on() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "test.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let config = make_elevated_config(&backend);
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_CONNECT,
                    &unix_pathname(&path),
                    &config,
                ),
                NetworkDecision::Ask {
                    path: path.canonicalize().expect("canonical"),
                    op: nono::UnixSocketOp::Connect,
                }
            );
        }

        #[test]
        fn af_unix_datagram_send_is_never_asked() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "test.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let config = make_elevated_config(&backend);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_SENDTO, &unix_pathname(&path), &config),
                NetworkDecision::Deny
            );
        }

        #[test]
        fn af_unix_denied_or_protected_paths_are_never_asked() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "test.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let root = dir.path().canonicalize().expect("canonical");
            let roots = vec![root];

            let mut config = make_elevated_config(&backend);
            config.deny_paths = &roots;
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_CONNECT,
                    &unix_pathname(&path),
                    &config,
                ),
                NetworkDecision::Deny,
                "a path the policy denies must not reach a reviewer"
            );

            let mut config = make_elevated_config(&backend);
            config.protected_roots = &roots;
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_CONNECT,
                    &unix_pathname(&path),
                    &config,
                ),
                NetworkDecision::Deny,
                "nono's protected state must not reach a reviewer"
            );
        }

        #[test]
        fn af_unix_pathname_bind_requires_connect_bind_grant() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "test.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let allowlist = vec![
                UnixSocketCapability::new_file(&path, UnixSocketMode::Connect)
                    .expect("socket grant"),
            ];
            let config = make_config(&backend, 0, Vec::new(), &allowlist);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &unix_pathname(&path), &config),
                NetworkDecision::Deny
            );
        }

        #[test]
        fn af_unix_dir_children_does_not_allow_nested_path() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let nested = dir.path().join("nested");
            std::fs::create_dir(&nested).expect("create nested dir");
            let direct_path = socket_path(&dir, "direct.sock");
            let nested_path = nested.join("nested.sock");
            let allowlist = vec![
                UnixSocketCapability::new_dir(dir.path(), UnixSocketMode::ConnectBind)
                    .expect("socket dir grant"),
            ];
            let config = make_config(&backend, 0, Vec::new(), &allowlist);
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_BIND,
                    &unix_pathname(&direct_path),
                    &config,
                ),
                NetworkDecision::Allow
            );
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_BIND,
                    &unix_pathname(&nested_path),
                    &config,
                ),
                NetworkDecision::Deny
            );
        }

        #[test]
        fn af_unix_dir_subtree_allows_nested_path() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let nested = dir.path().join("nested");
            std::fs::create_dir(&nested).expect("create nested dir");
            let nested_path = nested.join("nested.sock");
            let allowlist = vec![
                UnixSocketCapability::new_dir_subtree(dir.path(), UnixSocketMode::ConnectBind)
                    .expect("socket subtree grant"),
            ];
            let config = make_config(&backend, 0, Vec::new(), &allowlist);
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_BIND,
                    &unix_pathname(&nested_path),
                    &config,
                ),
                NetworkDecision::Allow
            );
        }

        /// Scope-limit test: with AF_UNIX mediation enabled, abstract-namespace
        /// AF_UNIX (`sun_path[0] == 0`) is not covered by pathname socket
        /// capabilities, so it stays denied.
        #[test]
        fn af_unix_abstract_is_denied() {
            let backend = DenyAllBackend;
            let config = make_config(&backend, 0, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &unix_abstract(), &config),
                NetworkDecision::Deny,
                "abstract AF_UNIX must be denied because pathname grants do not cover it"
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_CONNECT, &unix_abstract(), &config),
                NetworkDecision::Deny,
            );
        }

        /// With AF_UNIX mediation enabled, unnamed AF_UNIX (`addrlen == 2`)
        /// has no path to check, so fail closed — consistent with abstract
        /// handling.
        #[test]
        fn af_unix_unnamed_is_denied() {
            let backend = DenyAllBackend;
            let config = make_config(&backend, 0, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &unix_unnamed(), &config),
                NetworkDecision::Deny
            );
        }

        // --- issue #1901: proxy-only mode must not mediate AF_UNIX ----------

        /// Regression for #1901: `network.allow_domain` alone (proxy-only,
        /// `af_unix_mediation` off) must not deny pathname `bind(AF_UNIX)`,
        /// even with no socket grant. This is what broke JVM attach / Mockito.
        #[test]
        fn proxy_only_without_af_unix_mediation_allows_pathname_bind_without_grant() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "p.sock");
            let config = make_proxy_only_config(&backend, 8080, Vec::new());
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &unix_pathname(&path), &config),
                NetworkDecision::Allow,
                "AF_UNIX is out of scope for proxy-only enforcement (#1901)"
            );
        }

        /// Same for connect/sendto/sendmsg/sendmmsg on an unlisted pathname socket.
        #[test]
        fn proxy_only_without_af_unix_mediation_allows_pathname_connect_and_send() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "p.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let config = make_proxy_only_config(&backend, 8080, Vec::new());
            for syscall in [SYS_CONNECT, SYS_SENDTO, SYS_SENDMSG, SYS_SENDMMSG] {
                assert_eq!(
                    decide_network_notification(
                        test_pid(),
                        syscall,
                        &unix_pathname(&path),
                        &config
                    ),
                    NetworkDecision::Allow,
                    "syscall {syscall} on an unlisted AF_UNIX path must pass through"
                );
            }
        }

        /// Abstract and unnamed AF_UNIX are only denied when mediation is on.
        /// The #1901 reporter saw abstract binds fail too, which is what
        /// proved the denial was not a filesystem grant issue.
        #[test]
        fn proxy_only_without_af_unix_mediation_allows_abstract_and_unnamed() {
            let backend = DenyAllBackend;
            let config = make_proxy_only_config(&backend, 8080, Vec::new());
            for syscall in [SYS_BIND, SYS_CONNECT, SYS_SENDTO] {
                assert_eq!(
                    decide_network_notification(test_pid(), syscall, &unix_abstract(), &config),
                    NetworkDecision::Allow,
                    "abstract AF_UNIX syscall {syscall} must pass through"
                );
            }
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &unix_unnamed(), &config),
                NetworkDecision::Allow
            );
        }

        /// Security-critical: the #1901 pass-through is family-scoped. In the
        /// same proxy-only config, TCP must still be forced to the proxy.
        #[test]
        fn proxy_only_without_af_unix_mediation_still_enforces_tcp() {
            let backend = DenyAllBackend;
            let config = make_proxy_only_config(&backend, 8080, vec![3000]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_CONNECT, &inet_external(8080), &config),
                NetworkDecision::Deny,
                "external TCP connect must still be denied"
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_CONNECT, &inet_loopback(9999), &config),
                NetworkDecision::Deny,
                "loopback TCP connect to a non-proxy port must still be denied"
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_CONNECT, &inet_loopback(8080), &config),
                NetworkDecision::Allow,
                "loopback TCP connect to the proxy port is allowed"
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(3001), &config),
                NetworkDecision::Deny,
                "TCP bind outside proxy_bind_ports must still be denied"
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(3000), &config),
                NetworkDecision::Allow
            );
        }

        /// A supervised proxy session must also honor explicit outbound TCP port grants.
        #[test]
        fn proxy_only_allows_explicit_tcp_connect_ports() {
            let backend = DenyAllBackend;
            let mut caps = nono::CapabilitySet::default();
            caps.add_tcp_connect_port(5432);
            let mut config = make_proxy_only_config(&backend, 8080, Vec::new());
            config.caps = &caps;

            assert_eq!(
                decide_network_notification(test_pid(), SYS_CONNECT, &inet_loopback(5432), &config),
                NetworkDecision::Allow,
                "an explicitly granted TCP connect port must be allowed in supervised proxy mode"
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_CONNECT, &inet_external(5432), &config),
                NetworkDecision::Allow,
                "an explicit connect-port grant authorizes direct outbound connections"
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_CONNECT, &inet_loopback(5433), &config),
                NetworkDecision::Deny,
                "an ungranted TCP connect port must remain denied"
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_CONNECT, &inet_external(5433), &config),
                NetworkDecision::Deny,
                "an ungranted external TCP port must remain denied"
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_SENDTO, &inet_external(5432), &config),
                NetworkDecision::Deny,
                "a TCP connect-port grant must not authorize datagram-style sendto"
            );
        }

        /// Regression test for issue #2020: seccomp proxy fallback must preserve
        /// bidirectional localhost grants that Landlock already honors.
        #[test]
        fn proxy_only_allows_explicit_localhost_ports_and_ranges() {
            let backend = DenyAllBackend;
            let mut caps = nono::CapabilitySet::default();
            caps.add_localhost_port(3001);
            caps.add_localhost_port_range(4000, 4002)
                .expect("valid localhost port range");
            let mut config = make_proxy_only_config(&backend, 8080, Vec::new());
            config.caps = &caps;

            for port in [3001, 4000, 4002] {
                assert_eq!(
                    decide_network_notification(
                        test_pid(),
                        SYS_CONNECT,
                        &inet_loopback(port),
                        &config
                    ),
                    NetworkDecision::Allow,
                    "loopback connect to explicitly open port {port} must be allowed"
                );
                assert_eq!(
                    decide_network_notification(
                        test_pid(),
                        SYS_BIND,
                        &inet_loopback(port),
                        &config
                    ),
                    NetworkDecision::Allow,
                    "bind to explicitly open port {port} must be allowed"
                );
                assert_eq!(
                    decide_network_notification(
                        test_pid(),
                        SYS_CONNECT,
                        &inet_external(port),
                        &config
                    ),
                    NetworkDecision::Deny,
                    "open-port must not authorize an external destination on port {port}"
                );
            }

            assert_eq!(
                decide_network_notification(test_pid(), SYS_CONNECT, &inet_loopback(4003), &config),
                NetworkDecision::Deny,
                "a port outside the explicit range must remain denied"
            );
        }

        /// Full truth table for the scope predicate shared by the policy
        /// decision and the rate-limiter bypass.
        #[test]
        fn network_notification_out_of_scope_truth_table() {
            use super::super::SeccompPolicy;
            let policy = |proxy_fallback, af_unix_mediation| SeccompPolicy {
                capability_elevation: false,
                proxy_fallback,
                af_unix_mediation,
                proc_comm_notify: false,
            };
            let unix = libc::AF_UNIX as u16;
            let inet = libc::AF_INET as u16;
            let inet6 = libc::AF_INET6 as u16;

            // Proxy-only, mediation off: AF_UNIX out of scope, TCP in scope.
            assert!(network_notification_out_of_scope(policy(true, false), unix));
            assert!(!network_notification_out_of_scope(
                policy(true, false),
                inet
            ));
            assert!(!network_notification_out_of_scope(
                policy(true, false),
                inet6
            ));

            // AF_UNIX-only: TCP out of scope, AF_UNIX in scope.
            assert!(!network_notification_out_of_scope(
                policy(false, true),
                unix
            ));
            assert!(network_notification_out_of_scope(policy(false, true), inet));
            assert!(network_notification_out_of_scope(
                policy(false, true),
                inet6
            ));

            // Combined: everything in scope.
            assert!(!network_notification_out_of_scope(policy(true, true), unix));
            assert!(!network_notification_out_of_scope(policy(true, true), inet));

            // Neither: no network notify fd is installed, but fail closed
            // (nothing is declared out of scope) if one somehow arrives.
            assert!(!network_notification_out_of_scope(
                policy(false, false),
                unix
            ));
            assert!(!network_notification_out_of_scope(
                policy(false, false),
                inet
            ));
        }

        /// Security-critical: the `AF_UNIX → Allow` short-circuit must not
        /// leak into AF_INET. A child connecting to an external host on
        /// `proxy_port` must still be denied — otherwise the proxy could be
        /// bypassed.
        #[test]
        fn af_inet_connect_to_external_host_denied() {
            let backend = DenyAllBackend;
            let config = make_config(&backend, 8080, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_CONNECT, &inet_external(8080), &config),
                NetworkDecision::Deny
            );
        }

        /// Proves the refactor didn't collapse AF_INET bind to unconditional
        /// Allow. A port not in `proxy_bind_ports` must still fail.
        #[test]
        fn af_inet_bind_on_disallowed_port_denied() {
            let backend = DenyAllBackend;
            let config = make_config(&backend, 0, vec![3000], &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(4000), &config),
                NetworkDecision::Deny
            );
        }

        #[test]
        fn af_unix_only_mode_allows_non_af_unix_to_continue() {
            let backend = DenyAllBackend;
            let config = make_af_unix_only_config(&backend, &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_CONNECT, &inet_external(8080), &config),
                NetworkDecision::Allow
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(4000), &config),
                NetworkDecision::Allow
            );
        }

        // --- sendto/sendmsg/sendmmsg tests (issue #1089) -------------------
        //
        // Datagram AF_UNIX sockets use sendto/sendmsg/sendmmsg instead of
        // connect. These must be mediated against the same pathname allowlist.

        /// Pathname `sendto(AF_UNIX, "/tmp/...")` is allowed when a connect
        /// grant covers the path. Connect grants cover both connect and send.
        #[test]
        fn af_unix_pathname_sendto_is_allowed_by_connect_grant() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "dgram.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let allowlist = vec![
                UnixSocketCapability::new_file(&path, UnixSocketMode::Connect)
                    .expect("socket grant"),
            ];
            let config = make_config(&backend, 8080, Vec::new(), &allowlist);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_SENDTO, &unix_pathname(&path), &config,),
                NetworkDecision::Allow,
                "pathname AF_UNIX sendto must be allowed when a connect grant covers it"
            );
        }

        /// Pathname `sendmsg(AF_UNIX, "/tmp/...")` is allowed when a connect
        /// grant covers the path. Same as sendto.
        #[test]
        fn af_unix_pathname_sendmsg_is_allowed_by_connect_grant() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "dgram.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let allowlist = vec![
                UnixSocketCapability::new_file(&path, UnixSocketMode::Connect)
                    .expect("socket grant"),
            ];
            let config = make_config(&backend, 8080, Vec::new(), &allowlist);
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_SENDMSG,
                    &unix_pathname(&path),
                    &config,
                ),
                NetworkDecision::Allow,
                "pathname AF_UNIX sendmsg must be allowed when a connect grant covers it"
            );
        }

        /// Pathname `sendmmsg(AF_UNIX, "/tmp/...")` is allowed when a connect
        /// grant covers the path. Same as sendmsg, but batched.
        #[test]
        fn af_unix_pathname_sendmmsg_is_allowed_by_connect_grant() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "dgram.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let allowlist = vec![
                UnixSocketCapability::new_file(&path, UnixSocketMode::Connect)
                    .expect("socket grant"),
            ];
            let config = make_config(&backend, 8080, Vec::new(), &allowlist);
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_SENDMMSG,
                    &unix_pathname(&path),
                    &config,
                ),
                NetworkDecision::Allow,
                "pathname AF_UNIX sendmmsg must be allowed when a connect grant covers it"
            );
        }

        /// `sendto(AF_UNIX)` without a matching grant is denied.
        #[test]
        fn af_unix_pathname_sendto_without_grant_is_denied() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "dgram.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let config = make_config(&backend, 8080, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_SENDTO, &unix_pathname(&path), &config,),
                NetworkDecision::Deny,
                "pathname AF_UNIX sendto without grant must be denied"
            );
        }

        /// `sendmsg(AF_UNIX)` without a matching grant is denied.
        #[test]
        fn af_unix_pathname_sendmsg_without_grant_is_denied() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "dgram.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let config = make_config(&backend, 8080, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_SENDMSG,
                    &unix_pathname(&path),
                    &config,
                ),
                NetworkDecision::Deny,
                "pathname AF_UNIX sendmsg without grant must be denied"
            );
        }

        /// `sendmmsg(AF_UNIX)` without a matching grant is denied.
        #[test]
        fn af_unix_pathname_sendmmsg_without_grant_is_denied() {
            let backend = DenyAllBackend;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = socket_path(&dir, "dgram.sock");
            let _listener = UnixListener::bind(&path).expect("bind unix listener");
            let config = make_config(&backend, 8080, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_SENDMMSG,
                    &unix_pathname(&path),
                    &config,
                ),
                NetworkDecision::Deny,
                "pathname AF_UNIX sendmmsg without grant must be denied"
            );
        }

        /// Abstract AF_UNIX `sendto` is denied (same as connect).
        #[test]
        fn af_unix_abstract_sendto_is_denied() {
            let backend = DenyAllBackend;
            let config = make_config(&backend, 0, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_SENDTO, &unix_abstract(), &config),
                NetworkDecision::Deny,
                "abstract AF_UNIX sendto must be denied"
            );
        }

        /// AF_INET `sendto` to an external host is denied (same as connect).
        #[test]
        fn af_inet_sendto_to_external_host_denied() {
            let backend = DenyAllBackend;
            let config = make_config(&backend, 8080, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_SENDTO, &inet_external(8080), &config),
                NetworkDecision::Deny,
                "AF_INET sendto to external host must be denied"
            );
        }

        /// AF_INET `sendto` to loopback proxy port is allowed (same as connect).
        #[test]
        fn af_inet_sendto_to_proxy_port_allowed() {
            let backend = DenyAllBackend;
            let config = make_config(&backend, 8080, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_SENDTO, &inet_loopback(8080), &config),
                NetworkDecision::Allow,
                "AF_INET sendto to loopback proxy port must be allowed"
            );
        }

        /// AF_INET `sendmsg` to an external host is denied (same as connect).
        #[test]
        fn af_inet_sendmsg_to_external_host_denied() {
            let backend = DenyAllBackend;
            let config = make_config(&backend, 8080, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_SENDMSG, &inet_external(8080), &config),
                NetworkDecision::Deny,
                "AF_INET sendmsg to external host must be denied"
            );
        }

        /// AF_INET `sendmmsg` to an external host is denied (same as connect).
        #[test]
        fn af_inet_sendmmsg_to_external_host_denied() {
            let backend = DenyAllBackend;
            let config = make_config(&backend, 8080, Vec::new(), &[]);
            assert_eq!(
                decide_network_notification(
                    test_pid(),
                    SYS_SENDMMSG,
                    &inet_external(8080),
                    &config,
                ),
                NetworkDecision::Deny,
                "AF_INET sendmmsg to external host must be denied"
            );
        }

        /// In AF_UNIX-only mode, non-AF_UNIX sendto is allowed (Landlock
        /// handles TCP).
        #[test]
        fn af_unix_only_mode_allows_non_af_unix_sendto() {
            let backend = DenyAllBackend;
            let config = make_af_unix_only_config(&backend, &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_SENDTO, &inet_external(8080), &config),
                NetworkDecision::Allow,
                "AF_UNIX-only mode must allow non-AF_UNIX sendto"
            );
        }

        #[test]
        fn bind_within_port_range_is_allowed() {
            let backend = DenyAllBackend;
            let config = make_config_with_ranges(&backend, 0, vec![], vec![(49152, 49200)], &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(49152), &config),
                NetworkDecision::Allow
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(49180), &config),
                NetworkDecision::Allow
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(49200), &config),
                NetworkDecision::Allow
            );
        }

        #[test]
        fn bind_outside_port_range_is_denied() {
            let backend = DenyAllBackend;
            let config = make_config_with_ranges(&backend, 0, vec![], vec![(49152, 49200)], &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(49151), &config),
                NetworkDecision::Deny
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(49201), &config),
                NetworkDecision::Deny
            );
        }

        #[test]
        fn bind_allowed_by_individual_port_or_range() {
            let backend = DenyAllBackend;
            let config =
                make_config_with_ranges(&backend, 0, vec![3000], vec![(49152, 49200)], &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(3000), &config),
                NetworkDecision::Allow
            );
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(49160), &config),
                NetworkDecision::Allow
            );
        }

        #[test]
        fn bind_to_port_zero_is_allowed_when_bind_ports_configured() {
            let backend = DenyAllBackend;
            let config = make_config(&backend, 0, vec![3000], &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(0), &config),
                NetworkDecision::Allow,
                "bind to port 0 (ephemeral port allocation) must be allowed when bind ports are configured"
            );
        }

        #[test]
        fn bind_to_port_zero_is_allowed_when_port_ranges_configured() {
            let backend = DenyAllBackend;
            let config = make_config_with_ranges(&backend, 0, vec![], vec![(49152, 49200)], &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(0), &config),
                NetworkDecision::Allow,
                "bind to port 0 (ephemeral port allocation) must be allowed when port ranges are configured"
            );
        }

        #[test]
        fn bind_to_port_zero_is_denied_when_no_bind_ports_or_ranges_configured() {
            let backend = DenyAllBackend;
            let config = make_config(&backend, 0, vec![], &[]);
            assert_eq!(
                decide_network_notification(test_pid(), SYS_BIND, &inet_loopback(0), &config),
                NetworkDecision::Deny,
                "bind to port 0 must be denied when no bind ports or ranges are permitted"
            );
        }
    }
}

#[cfg(test)]
mod proc_task_comm_tests {
    use super::{is_proc_task_comm_for_tgid, proc_comm_notify_allows_access};
    use nono::AccessMode;
    use std::path::Path;

    #[test]
    fn matches_canonical_proc_task_comm() {
        assert!(is_proc_task_comm_for_tgid(
            Path::new("/proc/12345/task/12345/comm"),
            12345
        ));
        assert!(is_proc_task_comm_for_tgid(
            Path::new("/proc/12345/task/67890/comm"),
            12345
        ));
    }

    #[test]
    fn rejects_wrong_tgid() {
        assert!(!is_proc_task_comm_for_tgid(
            Path::new("/proc/99999/task/12345/comm"),
            12345
        ));
        assert!(!is_proc_task_comm_for_tgid(
            Path::new("/proc/12345/task/12345/comm"),
            99999
        ));
    }

    #[test]
    fn rejects_non_comm_paths() {
        assert!(!is_proc_task_comm_for_tgid(
            Path::new("/proc/self/task/12345/comm"),
            12345
        ));
        assert!(!is_proc_task_comm_for_tgid(
            Path::new("/proc/12345/task/12345/mem"),
            12345
        ));
        assert!(!is_proc_task_comm_for_tgid(
            Path::new("/proc/12345/comm"),
            12345
        ));
        assert!(!is_proc_task_comm_for_tgid(
            Path::new("/proc/12345/task/abc/comm"),
            12345
        ));
        assert!(!is_proc_task_comm_for_tgid(
            Path::new("/proc/abc/task/12345/comm"),
            12345
        ));
        assert!(!is_proc_task_comm_for_tgid(
            Path::new("/proc/12345/task/12345/comm/extra"),
            12345
        ));
    }

    #[test]
    fn proc_comm_notify_accepts_write_capable_opens() {
        assert!(proc_comm_notify_allows_access(AccessMode::Write));
        assert!(proc_comm_notify_allows_access(AccessMode::ReadWrite));
        assert!(!proc_comm_notify_allows_access(AccessMode::Read));
    }
}

#[cfg(test)]
mod concurrent_approval_tests {
    use super::*;
    use std::sync::{Condvar, Mutex as StdMutex};
    use std::time::Duration;

    /// Answers once released, so tests control how many decisions are pending.
    #[derive(Default)]
    struct GatedBackend {
        released: StdMutex<bool>,
        gate: Condvar,
    }

    impl GatedBackend {
        fn release(&self) {
            *self.released.lock().expect("gate lock") = true;
            self.gate.notify_all();
        }
    }

    impl ApprovalBackend for GatedBackend {
        fn request_approval(
            &self,
            _: &nono::supervisor::ApprovalRequest,
        ) -> Result<ApprovalDecision> {
            let mut released = self.released.lock().expect("gate lock");
            while !*released {
                released = self.gate.wait(released).expect("gate wait");
            }
            Ok(ApprovalDecision::Denied {
                reason: "test".to_string(),
            })
        }
        fn backend_name(&self) -> &str {
            "test-gated"
        }
    }

    struct PanickingBackend;

    impl ApprovalBackend for PanickingBackend {
        fn request_approval(
            &self,
            _: &nono::supervisor::ApprovalRequest,
        ) -> Result<ApprovalDecision> {
            panic!("backend failure under test");
        }
        fn backend_name(&self) -> &str {
            "test-panic"
        }
    }

    fn config(backend: &dyn ApprovalBackend) -> SupervisorConfig<'_> {
        static REDACTION_POLICY: std::sync::LazyLock<nono::ScrubPolicy> =
            std::sync::LazyLock::new(nono::ScrubPolicy::secure_default);
        static EMPTY_CAPS: std::sync::LazyLock<nono::CapabilitySet> =
            std::sync::LazyLock::new(nono::CapabilitySet::default);
        SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: backend,
            concurrent_approval_backend: None,
            session_id: "test-concurrent-approvals",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &EMPTY_CAPS,
            open_url_origins: &[],
            open_url_allow_localhost: false,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &REDACTION_POLICY,
            allow_launch_services_active: false,
            seccomp_policy: SeccompPolicy {
                capability_elevation: true,
                proxy_fallback: false,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            proxy_port: 0,
            proxy_bind_ports: vec![],
            proxy_bind_port_ranges: vec![],
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            unix_socket_allowlist: &[],
            tool_sandbox_runtime: None,
        }
    }

    /// A pending approval for a notification that does not exist: acting on it
    /// fails, which these tests ignore.
    fn pending(n: u64) -> Box<PendingFsApproval> {
        let path = std::path::PathBuf::from(format!("/nonexistent/approval-{n}"));
        Box::new(PendingFsApproval {
            notify_fd: -1,
            notif_id: n,
            path: path.clone(),
            canonicalized: path.clone(),
            access: AccessMode::Read,
            procfs_context: ProcfsAccessContext::new(1, None),
            verified_digest: None,
            request: nono::supervisor::ApprovalRequest::Capability {
                request_id: format!("test-{n}"),
                path,
                access: AccessMode::Read,
                reason: None,
                child_pid: 1,
                session_id: "test-concurrent-approvals".to_string(),
            },
            decision_started: Instant::now(),
        })
    }

    /// Apply results until none are pending, failing after a few seconds.
    fn complete_all(
        approvals: &mut ConcurrentApprovals,
        config: &SupervisorConfig<'_>,
        denials: &mut Vec<DenialRecord>,
    ) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !approvals.pending.is_empty() {
            assert!(Instant::now() < deadline, "decisions never arrived");
            let mut pfd = libc::pollfd {
                fd: approvals.wake_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one initialized pollfd, valid for this call.
            unsafe { libc::poll(&mut pfd, 1, 100) };
            approvals.complete_ready(config, denials);
        }
    }

    #[test]
    fn requests_past_the_in_flight_cap_are_refused() {
        let backend = Arc::new(GatedBackend::default());
        let config = config(backend.as_ref());
        let mut approvals =
            ConcurrentApprovals::new(backend.clone()).expect("concurrent approvals");
        for n in 0..MAX_CONCURRENT_APPROVALS as u64 {
            assert!(approvals.submit(pending(n)).is_ok(), "request {n} refused");
        }
        let refused = approvals
            .submit(pending(u64::MAX))
            .expect_err("request past the cap must be refused");
        assert_eq!(refused.notif_id, u64::MAX);

        backend.release();
        let mut denials = Vec::new();
        complete_all(&mut approvals, &config, &mut denials);
        assert_eq!(denials.len(), MAX_CONCURRENT_APPROVALS);
        assert!(
            denials
                .iter()
                .all(|d| matches!(d.reason, DenialReason::UserDenied))
        );
        assert!(approvals.submit(pending(0)).is_ok(), "cap frees up");
        complete_all(&mut approvals, &config, &mut denials);
    }

    #[test]
    fn a_panicking_backend_is_a_backend_error() {
        let backend = Arc::new(PanickingBackend);
        let config = config(backend.as_ref());
        let mut approvals =
            ConcurrentApprovals::new(backend.clone()).expect("concurrent approvals");
        assert!(approvals.submit(pending(1)).is_ok());
        let mut denials = Vec::new();
        complete_all(&mut approvals, &config, &mut denials);
        assert_eq!(denials.len(), 1);
        assert!(matches!(denials[0].reason, DenialReason::BackendError));
    }

    /// Reports, once released, whether its caller had cancelled it.
    #[derive(Default)]
    struct CancellationProbe {
        gate: GatedBackend,
        saw_cancelled: StdMutex<Option<std::sync::mpsc::Sender<bool>>>,
    }

    impl ApprovalBackend for CancellationProbe {
        fn request_approval(
            &self,
            request: &nono::supervisor::ApprovalRequest,
        ) -> Result<ApprovalDecision> {
            let decision = self.gate.request_approval(request);
            if let Some(tx) = self.saw_cancelled.lock().expect("probe lock").as_ref() {
                let _ = tx.send(crate::approval_runtime::approval_cancelled());
            }
            decision
        }
        fn backend_name(&self) -> &str {
            "test-cancellation"
        }
    }

    #[test]
    fn abandoning_cancels_workers_still_deciding() {
        let (tx, rx) = std::sync::mpsc::channel();
        let backend = Arc::new(CancellationProbe {
            saw_cancelled: StdMutex::new(Some(tx)),
            ..CancellationProbe::default()
        });
        let config = config(backend.as_ref());
        let mut approvals =
            ConcurrentApprovals::new(backend.clone()).expect("concurrent approvals");
        assert!(approvals.submit(pending(1)).is_ok());
        approvals.abandon_pending(&config);
        backend.gate.release();
        let saw_cancelled = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker finished");
        assert!(saw_cancelled, "the worker was not told to stop");
    }

    #[test]
    fn abandoning_clears_every_pending_decision() {
        let backend = Arc::new(GatedBackend::default());
        let config = config(backend.as_ref());
        let mut approvals =
            ConcurrentApprovals::new(backend.clone()).expect("concurrent approvals");
        for n in 0..3 {
            assert!(approvals.submit(pending(n)).is_ok());
        }
        approvals.abandon_pending(&config);
        assert!(approvals.pending.is_empty());

        // Late answers for abandoned requests are dropped, not applied.
        backend.release();
        std::thread::sleep(Duration::from_millis(50));
        let mut denials = Vec::new();
        approvals.complete_ready(&config, &mut denials);
        assert!(denials.is_empty());
    }
}
