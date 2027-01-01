//! Execution strategy for sandboxed commands.
//!
//! This module defines how nono executes commands within the sandbox.
//! The strategy determines the process model and what features are available.
//!
//! # Async-Signal-Safety
//!
//! The Supervised strategy uses `fork()` to create a child process. After fork in a
//! multi-threaded program, the child can only safely call async-signal-safe functions
//! until `exec()`. This module carefully prepares all data in the parent (where
//! allocation is safe) and uses only raw libc calls in the child.

#[cfg(target_os = "linux")]
mod clone_files;
pub(crate) mod env_sanitization;
#[cfg(target_os = "linux")]
mod supervisor_linux;

use crate::diagnostic::{DiagnosticFormatter, DiagnosticMode};
use crate::startup_prompt::{notify_startup_termination_for_child, print_terminal_safe_stderr};
use crate::{DETACHED_CWD_PROMPT_RESPONSE_ENV, DETACHED_LAUNCH_ENV, DETACHED_SESSION_ID_ENV};
use nix::libc;
use nix::sys::signal::{self, Signal};
#[cfg(target_os = "linux")]
use nix::sys::wait::{Id, waitid};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, fork};
use nono::supervisor::{ApprovalDecision, AuditEntry, SupervisorMessage, SupervisorResponse};
use nono::{
    ApprovalBackend, CapabilitySet, DenialReason, DenialRecord, NonoError, Result, Sandbox,
    SessionDiagnosticReport, SupervisorListener, SupervisorSocket, UnixSocketCapability,
    UnixSocketMode, UrlDenialReason, UrlDenialRecord,
};
use std::collections::HashSet;
use std::ffi::{CString, OsStr};
use std::os::fd::FromRawFd;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

pub(crate) use env_sanitization::is_dangerous_env_var;
#[cfg(target_os = "linux")]
pub(crate) use env_sanitization::is_env_var_allowed;
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
pub(crate) use env_sanitization::matches_env_var_patterns;
pub(crate) use env_sanitization::validate_env_var_patterns;
pub(crate) use env_sanitization::validate_set_vars;

/// Resolve a program name to its absolute path.
///
/// This should be called BEFORE the sandbox is applied to ensure the program
/// can be found even if its directory is not in the sandbox's allowed paths.
///
/// # Errors
/// Returns an error if the program cannot be found in PATH or as a valid path.
pub fn resolve_program(program: &OsStr) -> Result<PathBuf> {
    which::which(program).map_err(|e| {
        // Escaped only when the name is not valid UTF-8: this message names the
        // program that could not be found, so those bytes must stay legible,
        // but escaping the ordinary case would just add quotes to every miss.
        let shown = program
            .to_str()
            .map_or_else(|| format!("{program:?}"), str::to_owned);
        NonoError::CommandExecution(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{shown}: {e}"),
        ))
    })
}

/// Build the `argv` vector handed to `execve`: the resolved program followed by
/// each argument.
///
/// Rejects an embedded NUL, which cannot be represented in argv at all.
fn build_execve_argv(program_c: &CString, cmd_args: &[std::ffi::OsString]) -> Result<Vec<CString>> {
    let mut argv_c: Vec<CString> = Vec::with_capacity(1 + cmd_args.len());
    argv_c.push(program_c.clone());
    for arg in cmd_args {
        argv_c.push(CString::new(arg.as_bytes()).map_err(|_| {
            NonoError::SandboxInit(format!("Argument contains null byte: {arg:?}"))
        })?);
    }
    Ok(argv_c)
}

/// Maximum threads allowed when keyring backend is active.
/// Main thread (1) + up to 3 keyring threads for D-Bus/Security.framework.
const MAX_KEYRING_THREADS: usize = 4;
/// Maximum threads allowed when crypto library thread pool is active.
/// Main thread (1) + tokio proxy workers (2) + aws-lc-rs ECDSA pool (4), plus
/// headroom for the OS-managed libdispatch workqueue threads that
/// Security.framework spawns for `SecTrustSettings*` XPC during proxy CA setup
/// on macOS (2-5 observed, scales with load). Those workqueue threads are
/// unnamed, parked, and fork-safe, but a tighter budget intermittently tripped
/// on them (issue: fork thread-count flake).
const MAX_CRYPTO_THREADS: usize = 12;
/// Hard cap on retained denial records to prevent memory exhaustion.
const MAX_DENIAL_RECORDS: usize = 1000;
/// Hard cap on request IDs tracked for replay detection.
const MAX_TRACKED_REQUEST_IDS: usize = 4096;
use crate::timeouts;

pub(crate) struct ProfileSaveOffer<'a> {
    pub(crate) policy_explanations: &'a [crate::diagnostic::PolicyExplanation],
    pub(crate) error_observation: &'a crate::diagnostic::ErrorObservation,
    pub(crate) caps: &'a CapabilitySet,
    pub(crate) command: &'a [std::ffi::OsString],
    pub(crate) compared_profile: Option<&'a str>,
    pub(crate) sandbox_violations: &'a [nono::SandboxViolation],
    pub(crate) ignored_denial_paths: &'a [std::path::PathBuf],
    pub(crate) url_denials: &'a [UrlDenialRecord],
}

fn offer_profile_save_for_child(
    pty: Option<&mut crate::pty_proxy::PtyProxy>,
    offer: &ProfileSaveOffer<'_>,
) -> Result<()> {
    if let Some(proxy) = pty {
        let _released_terminal = proxy.release_terminal_for_prompt();
        return crate::profile_save_runtime::offer_save_run_profile(offer);
    }

    crate::profile_save_runtime::offer_save_run_profile(offer)
}

fn preserve_child_exit_after_profile_save(result: Result<()>, child_exit_code: i32) -> i32 {
    if let Err(error) = result {
        crate::output::print_profile_save_failure(&error, child_exit_code);
    }
    child_exit_code
}

/// Linux procfs context for resolving child-relative procfs paths in the supervisor.
///
/// `/proc/self/...` must refer to the sandboxed child process, not the unsandboxed
/// supervisor. For seccomp interceptions we may also know the calling TID, which
/// lets us resolve `/proc/thread-self/...` accurately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcfsAccessContext {
    process_pid: u32,
    thread_pid: Option<u32>,
}

impl ProcfsAccessContext {
    fn new(process_pid: u32, thread_pid: Option<u32>) -> Self {
        Self {
            process_pid,
            thread_pid,
        }
    }
}

/// Threading context for fork safety validation.
///
/// After loading secrets from the system keystore, the keyring crate may leave
/// background threads running (for D-Bus/Security.framework communication).
/// Similarly, cryptographic verification (aws-lc-rs ECDSA) spawns idle thread
/// pool workers. These threads are benign for our fork+exec pattern because:
/// - They don't hold locks that the main thread or child process needs
/// - The child immediately calls exec(), clearing all thread state
/// - The parent's threads continue independently
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThreadingContext {
    /// Enforce single-threaded execution (default).
    /// Fork will fail if thread count > 1.
    #[default]
    Strict,

    /// Allow elevated thread count for known-safe keyring backends.
    /// Fork proceeds if thread count <= MAX_KEYRING_THREADS.
    /// Keyring threads are idle XPC dispatch workers (macOS) or D-Bus workers
    /// (Linux) after the synchronous keyring call completes — parked, not
    /// holding allocator locks. Safe for Supervised mode's post-fork
    /// Sandbox::apply_auto() allocation.
    KeyringExpected,

    /// Allow elevated thread count for crypto library thread pools.
    /// Spawned by trust scan's ECDSA verification (aws-lc-rs) and keystore
    /// public key lookup. These are idle pool workers parked on condvars,
    /// NOT holding allocator locks — safe for supervised mode's post-fork
    /// Sandbox::apply_auto() allocation.
    CryptoExpected,
}

/// Execution strategy for running sandboxed commands.
///
/// Each strategy provides different trade-offs between security,
/// functionality, and complexity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExecStrategy {
    /// Direct exec: apply sandbox, then exec into command.
    /// nono ceases to exist after exec.
    ///
    /// - Minimal attack surface (no persistent parent)
    /// - No diagnostic footer on error
    /// - No rollback support
    /// - Used by `nono wrap` for scripts and embedding
    Direct,

    /// Supervised mode: fork first, sandbox only child.
    /// Parent is unsandboxed.
    ///
    /// - Larger attack surface (requires hardening)
    /// - Diagnostic footer on non-zero exit
    /// - Undo support (parent can write snapshots)
    /// - IPC for capability expansion
    /// - Default for `nono shell`
    /// - Used by `nono run` when a parent process is required
    #[default]
    Supervised,
}

/// Describes which seccomp-notify mechanisms are active for a sandboxed session.
///
/// Constructed once in `execution_runtime` from the raw profile and CLI inputs,
/// then threaded through `ExecConfig` → `SupervisorConfig` as a single field.
/// All consumers call the predicate methods rather than combining raw flags.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompPolicy {
    /// Route unrecognised openat paths to the user-facing approval backend.
    /// Corresponds to the profile's `security.capability_elevation` flag.
    pub capability_elevation: bool,
    /// Intercept connect/bind via seccomp-notify when Landlock lacks AccessNet.
    /// Set dynamically based on kernel ABI detection; not a profile field.
    pub proxy_fallback: bool,
    /// Intercept pathname AF_UNIX socket operations via seccomp-notify.
    /// Corresponds to the profile's `linux.af_unix_mediation = "pathname"`.
    pub af_unix_mediation: bool,
    /// Intercept openat/openat2 so the supervisor can inject a writable fd for
    /// NVIDIA driver thread-name writes to `/proc/<tgid>/task/<tid>/comm`.
    pub proc_comm_notify: bool,
}

#[cfg(target_os = "linux")]
impl SeccompPolicy {
    /// Whether to install and receive an openat seccomp-notify fd.
    pub fn needs_openat_notify(self) -> bool {
        self.capability_elevation || self.proc_comm_notify
    }

    /// Whether to install and receive a connect/bind seccomp-notify fd.
    pub fn needs_network_notify(self) -> bool {
        self.proxy_fallback || self.af_unix_mediation
    }

    /// Whether the child must remain dumpable for the supervisor to read
    /// syscall arguments through procfs during notification mediation.
    pub fn child_requires_dumpable(self) -> bool {
        self.needs_openat_notify() || self.needs_network_notify()
    }
}

/// Whether the child must be launched through the raw-clone bootstrap:
/// network notifications need its listener handoff, and namespace isolation
/// needs its synchronized parent/child id-map step.
#[cfg(target_os = "linux")]
fn uses_clone_bootstrap(config: &ExecConfig<'_>) -> bool {
    config.seccomp_policy.needs_network_notify() || config.namespaces.is_some()
}

/// Configuration for command execution.
pub struct ExecConfig<'a> {
    /// The command to execute (program + args).
    pub command: &'a [std::ffi::OsString],
    /// Pre-resolved absolute path to the program.
    /// This is resolved BEFORE the sandbox is applied to ensure the program
    /// can be found even if its directory is not in the sandbox's allowed paths.
    pub resolved_program: &'a std::path::Path,
    /// Capabilities for the sandbox.
    pub caps: &'a CapabilitySet,
    /// Environment variables to set.
    pub env_vars: Vec<(&'a str, &'a str)>,
    /// Path to the capability state file.
    pub cap_file: &'a std::path::Path,
    /// Directory the child process should start in.
    pub current_dir: &'a std::path::Path,
    /// A child's `$PWD` that differs from the parent's.
    pub child_pwd: Option<&'a std::path::Path>,
    /// The inherited `$PWD`.
    pub host_pwd: Option<&'a std::ffi::OsStr>,
    /// Whether to suppress diagnostic output.
    pub no_diagnostics: bool,
    /// Emit session diagnostics as JSON on stderr after the run.
    pub diagnostics_json: bool,
    /// Proxy startup diagnostics when a credential proxy is active.
    pub proxy_diagnostics: Option<&'a [nono_proxy::ProxyDiagnostic]>,
    /// Verbosity level from the CLI.
    pub diagnostic_verbosity: u8,
    /// Threading context for fork safety validation.
    pub threading: ThreadingContext,
    /// Paths that are write-protected (signed instruction files).
    pub protected_paths: &'a [std::path::PathBuf],
    /// Base profile name to derive a saved user patch from after run-time denials.
    pub profile_save_base: Option<&'a str>,
    /// Denied paths that should not be offered in the save-profile prompt.
    pub ignored_denial_paths: &'a [std::path::PathBuf],
    /// Non-filesystem sandbox operations suppressed from diagnostic footers.
    pub suppressed_system_service_operations: &'a [String],
    /// Optional startup timeout for known interactive CLIs that were launched
    /// without their recommended built-in profile.
    pub startup_timeout: Option<StartupTimeoutConfig<'a>>,
    pub show_approval_view: bool,
    /// Seccomp-notify policy for this session. Controls which notify fds are
    /// installed in the child and how the supervisor handles their events.
    #[cfg(target_os = "linux")]
    pub seccomp_policy: SeccompPolicy,
    /// Linux network enforcement backend for this session.
    #[cfg(target_os = "linux")]
    pub sandbox_policy: crate::profile::LinuxSandboxPolicy,
    /// Deny `AF_VSOCK` and `io_uring_setup()` to the sandboxed child in every
    /// network mode, so it cannot reach the host supervisor itself
    /// (`nono run --host`).
    #[cfg(target_os = "linux")]
    pub deny_vsock: bool,
    /// Opt-in namespace isolation (NEP-0004). When set, the child is launched
    /// through the raw-clone bootstrap, which enters these namespaces before
    /// Landlock and seccomp apply. Partial application is fatal.
    #[cfg(target_os = "linux")]
    pub namespaces: Option<nono::NamespaceSpec>,
    /// Mount masks applied in the child's new mount namespace, after the id
    /// maps are written and before Landlock. Present exactly when
    /// `namespaces` requests a mount namespace.
    #[cfg(target_os = "linux")]
    pub mount_mask: Option<&'a nono::PreparedMountMask>,
    /// Command-scoped proxies, bridged into the session network namespace for mediated commands.
    #[cfg(target_os = "linux")]
    pub scoped_proxy_handles: &'a [nono_proxy::server::ProxyHandle],
    /// Allow-list of environment variable names. When set, only variables
    /// matching a glob pattern (e.g. `"AWS_*"`, `"*_TOKEN"`, `"*SECRET*"`) are
    /// passed to the child. Nono-injected credentials always bypass this.
    pub allowed_env_vars: Option<Vec<String>>,
    /// Deny-list of environment variable names. Variables matching a glob
    /// pattern (e.g. `"GITHUB_*"`, `"*_TOKEN"`) are stripped even if they
    /// also match `allowed_env_vars`. Nono-injected credentials bypass this.
    pub denied_env_vars: Option<Vec<String>>,
    /// When true, `allowed_env_vars`/`denied_env_vars` patterns are matched
    /// case-insensitively.
    pub case_insensitive_env_vars: bool,
    /// Static environment variables (`environment.set_vars`) injected after host
    /// env filtering and before `env_vars` (credentials/proxy/hooks). Values are
    /// already variable-expanded. Bypasses allow/deny filtering by design.
    pub set_vars: Vec<(String, String)>,
    /// Prepared command-mediation runtime. When present, the session sandbox gets shims on PATH
    /// and an additional Linux execute-only Landlock gate.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub tool_sandbox_runtime: Option<&'a crate::tool_sandbox::PreparedToolSandboxRuntime>,
}

#[derive(Clone, Copy)]
pub struct StartupTimeoutConfig<'a> {
    pub timeout: Duration,
    pub program: &'a str,
    /// Populated only when the binary matches a known built-in profile; used
    /// solely to enrich the "try --profile X" hint message.
    pub recommended_profile: Option<&'a str>,
}

/// Configuration for supervisor IPC in supervised execution mode.
///
/// When provided to [`execute_supervised()`], the supervisor creates a Unix
/// socket pair before fork for direct-child IPC, and a named Unix socket
/// listener for URL open requests from helpers (communicated via
/// `NONO_SUPERVISOR_PATH`). The parent runs an IPC event loop that handles
/// capability expansion requests and URL open delegations.
pub struct SupervisorConfig<'a> {
    pub session_socket_auth: bool,
    /// Protected nono state roots that must never be granted dynamically.
    pub protected_roots: &'a [std::path::PathBuf],
    /// The session's resolved deny paths (deny groups and profile
    /// `filesystem.deny`, after `bypass_protection`), each also in canonical
    /// form. No approval may grant access at or beneath one of them.
    pub deny_paths: &'a [std::path::PathBuf],
    /// Backend for approval decisions (terminal prompt, webhook, policy engine)
    pub approval_backend: &'a dyn ApprovalBackend,
    /// The same backend as `approval_backend`, present only when it may decide
    /// several requests at once. The Linux supervisor then decides file-open
    /// approvals on worker threads, so one slow decision does not stall every
    /// other trapped open in the sandbox.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub concurrent_approval_backend: Option<Arc<dyn ApprovalBackend>>,
    /// Session identifier used for audit correlation.
    pub session_id: &'a str,
    pub(crate) remote_control: Option<&'a crate::platform_session_control::SessionControl>,
    /// Whether the launching terminal should be attached immediately.
    pub attach_initial_client: bool,
    /// Configured in-band PTY detach sequence.
    pub detach_sequence: Option<&'a [u8]>,
    /// The session's write policy, used to strip sandbox-writable PATH
    /// entries before the unsandboxed browser-open helper resolves
    /// `open`/`xdg-open` by bare name.
    pub caps: &'a CapabilitySet,
    /// Allowed URL origins for supervisor-delegated browser opens (from profile).
    /// Empty means no URLs are allowed.
    pub open_url_origins: &'a [String],
    /// Whether to allow http://localhost and http://127.0.0.1 URLs.
    pub open_url_allow_localhost: bool,
    /// Optional append-only audit recorder for supervisor events.
    pub audit_recorder: Option<Arc<Mutex<crate::audit_integrity::AuditRecorder>>>,
    /// Optional in-memory network/IPC audit events persisted into session metadata.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub network_audit_events: Option<&'a Mutex<Vec<nono_proxy::audit::BufferedAuditEvent>>>,
    /// Running proxy handle, used to snapshot network denial events for the
    /// diagnostic footer. Read-only here: session finalization performs the
    /// destructive drain that feeds the persistent audit record.
    pub proxy_handle: Option<&'a nono_proxy::server::ProxyHandle>,
    /// Redaction policy for command context in diagnostics.
    pub redaction_policy: &'a nono::ScrubPolicy,
    /// Whether direct LaunchServices opening is enabled for this session.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub allow_launch_services_active: bool,
    /// Seccomp-notify policy for this session.
    #[cfg(target_os = "linux")]
    pub seccomp_policy: SeccompPolicy,
    /// Proxy port allowed for seccomp proxy-only fallback (0 = not active).
    #[cfg(target_os = "linux")]
    pub proxy_port: u16,
    /// Bind ports allowed for seccomp proxy-only fallback.
    #[cfg(target_os = "linux")]
    pub proxy_bind_ports: Vec<u16>,
    /// Inclusive bind port ranges allowed for seccomp proxy-only fallback.
    #[cfg(target_os = "linux")]
    pub proxy_bind_port_ranges: Vec<(u16, u16)>,
    /// Budget for recording denied network syscalls individually.
    #[cfg(target_os = "linux")]
    pub network_denial_audit: crate::profile::NetworkDenialAuditLimits,
    /// Pathname AF_UNIX socket grants enforced by the seccomp supervisor when
    /// `linux.af_unix_mediation = "pathname"` is enabled. Unused in proxy-only
    /// mode without that opt-in, where AF_UNIX passes through (issue #1901).
    #[cfg(target_os = "linux")]
    pub unix_socket_allowlist: &'a [nono::UnixSocketCapability],
    /// Prepared command-mediation runtime listener for command-policy shim requests.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub tool_sandbox_runtime: Option<&'a crate::tool_sandbox::PreparedToolSandboxRuntime>,
}

#[cfg(target_os = "macos")]
fn should_install_macos_open_shim(supervisor: Option<&SupervisorConfig<'_>>) -> bool {
    supervisor.is_some_and(|cfg| !cfg.allow_launch_services_active)
}

/// Execute a command using the Direct strategy (exec, nono disappears).
///
/// This is the original behavior: apply sandbox, then exec into the command.
/// nono ceases to exist after exec() succeeds.
pub fn execute_direct(config: &ExecConfig<'_>) -> Result<()> {
    let cmd_args = &config.command[1..];

    info!(
        "Executing (direct): {} {:?}",
        config.resolved_program.display(),
        cmd_args
    );

    let mut cmd = Command::new(config.resolved_program);
    cmd.env_clear();
    cmd.current_dir(config.current_dir);

    const BLOCKED_EXTRA: &[&str] = &[
        "NONO_CAP_FILE",
        crate::cli::NO_APPROVAL_VIEW_ENV,
        DETACHED_LAUNCH_ENV,
        DETACHED_SESSION_ID_ENV,
        DETACHED_CWD_PROMPT_RESPONSE_ENV,
    ];

    // `host_pwd` was resolved pre-sandbox; only the syscall-free policy gate is left
    // to apply here, over this strategy's own filters.
    let child_pwd = config.child_pwd.filter(|_| {
        env_sanitization::pwd_rewrite_permitted(
            &config.env_vars,
            &config.set_vars,
            BLOCKED_EXTRA,
            config.denied_env_vars.as_deref(),
            config.allowed_env_vars.as_deref(),
            config.case_insensitive_env_vars,
        )
    });

    for (key, value) in std::env::vars() {
        if !env_sanitization::env_var_survives_filters(
            &key,
            &config.env_vars,
            BLOCKED_EXTRA,
            config.denied_env_vars.as_deref(),
            config.allowed_env_vars.as_deref(),
            config.case_insensitive_env_vars,
        ) {
            continue;
        }
        let value = env_sanitization::rewrite_workdir_env_var(&key, config.host_pwd, child_pwd)
            .unwrap_or_else(|| value.as_ref());
        cmd.env(&key, value);
    }

    cmd.args(cmd_args).env("NONO_CAP_FILE", config.cap_file);

    // Static profile vars (set_vars): after host filtering, before credentials
    // so injected credentials win on conflict.
    for (key, value) in &config.set_vars {
        cmd.env(key, value);
    }

    for (key, value) in &config.env_vars {
        cmd.env(key, value);
    }

    let err = cmd.exec();

    // exec() only returns if there's an error
    Err(NonoError::CommandExecution(err))
}

/// Execute a command using the Supervised strategy (fork first, sandbox only child).
///
/// Forks first and applies the sandbox only in the child. The parent remains
/// unsandboxed, enabling rollback snapshots and IPC capability expansion.
///
/// # Security Properties
///
/// - Child is sandboxed with full restrictions
/// - Parent is NOT sandboxed - requires additional hardening:
///   - Linux: parent is made non-dumpable immediately after fork. The child is
///     made non-dumpable unless seccomp-driven runtime inspection needs
///     `/proc/PID/mem` access. Failure is fatal.
///   - macOS: PT_DENY_ATTACH applied in parent immediately after fork (not inherited
///     across fork on macOS). Failure is fatal - child is killed and error returned.
///
/// # Sandbox Application in Child
///
/// Linux network-notification sessions use a short `CLONE_FILES` bootstrap.
/// The parent prepares the kernel ruleset against the known child's procfs
/// entries; the child installs a single, optionally combined notification
/// filter, detaches its descriptor table, and applies the ruleset before exec.
/// That child path uses no allocator or locks, including on failure.
/// Other sessions retain the fork path, whose allocating sandbox setup relies
/// on the threading-context validation below.
///
/// # Process Flow
///
/// 1. Prepare all data for exec in parent (CString conversion)
/// 2. Verify threading context allows fork
/// 3. Fork, or raw clone for Linux network notifications
/// 4. Harden parent and complete any listener handoff before running untrusted code
/// 5. Child: apply restrictions, close inherited FDs in its private table, exec
/// 6. Parent: run the existing supervisor loop
///
/// When a PTY pair is provided, the child runs behind the PTY proxy so the
/// parent can capture terminal output for diagnostics while the child still sees
/// a TTY. Otherwise the child inherits the parent's terminal directly.
/// The parent prints diagnostics and rollback UI after the child exits.
///
/// Append `set_vars` to a raw `execve` environment vector, deduplicating by key.
///
/// `env_c` is a raw `KEY=VALUE` vector passed straight to `execve` — unlike
/// [`std::process::Command::env`] it does not collapse duplicate keys, so we
/// must dedupe by hand. Passing duplicate keys to `execve` is
/// platform-dependent and a potential dynamic-linker-bypass vector.
///
/// Precedence matches `execute_direct`: credentials (`env_vars`) win over
/// `set_vars`, which win over inherited host vars. A `set_vars` key already
/// destined to be set by `env_vars` is skipped; any earlier entry (e.g. an
/// inherited host var) with the same key is removed before the new value is
/// pushed.
fn push_set_vars(
    env_c: &mut Vec<CString>,
    set_vars: &[(String, String)],
    env_vars: &[(&str, &str)],
) {
    for (key, value) in set_vars {
        if env_vars.iter().any(|(ek, _)| ek == key) {
            continue;
        }
        let mut prefix = Vec::with_capacity(key.len() + 1);
        prefix.extend_from_slice(key.as_bytes());
        prefix.push(b'=');
        env_c.retain(|cstr| !cstr.as_bytes().starts_with(&prefix));

        let mut kv = Vec::with_capacity(key.len() + 1 + value.len() + 1);
        kv.extend_from_slice(key.as_bytes());
        kv.push(b'=');
        kv.extend_from_slice(value.as_bytes());
        if let Ok(cstr) = CString::new(kv) {
            env_c.push(cstr);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn execute_supervised<F: FnMut(i32) -> bool>(
    config: &ExecConfig<'_>,
    supervisor: Option<&SupervisorConfig<'_>>,
    trust_interceptor: Option<crate::trust_intercept::TrustInterceptor>,
    on_fork: Option<&mut dyn FnMut(u32)>,
    pty_pair: Option<crate::pty_proxy::PtyPair>,
    pty_session_id: Option<&str>,
    // Session terminal capture (NEP-0010), started before fork so a required
    // recording that cannot start never runs the agent.
    terminal_capture: Option<crate::terminal_capture::TerminalCapture>,
    // Write fd of the resource cgroup's `cgroup.procs`. The forked child attaches
    // itself through it before sandboxing or exec'ing. None off Linux.
    resource_procs_fd: Option<std::os::fd::RawFd>,
    // Called once with the child's exit code after reaping. Returns true if it
    // printed its own diagnostic (e.g. the cgroup memory-cap explanation), which
    // suppresses the generic exit footer so there aren't two competing stories.
    mut on_exit_diagnostic: Option<F>,
) -> Result<i32> {
    // Used only by the Linux self-attach path below; silence the unused-var
    // warning under the strict `-D warnings` build off Linux.
    #[cfg(not(target_os = "linux"))]
    let _ = resource_procs_fd;

    let program = &config.command[0];
    let cmd_args = &config.command[1..];

    info!("Executing (supervised): {:?} {:?}", program, cmd_args);

    // Use pre-resolved program path (resolved before fork)
    let program_path = config.resolved_program;

    let program_c = CString::new(program_path.as_os_str().as_bytes())
        .map_err(|_| NonoError::SandboxInit("Program path contains null byte".to_string()))?;
    let current_dir_c = CString::new(config.current_dir.as_os_str().as_bytes())
        .map_err(|_| NonoError::SandboxInit("Working directory contains null byte".to_string()))?;

    let argv_c = build_execve_argv(&program_c, cmd_args)?;

    // Create supervisor socket pair only when the exec'd child actually needs
    // to talk back to the unsandboxed parent. The supervised parent/session
    // model still works without this socket: attach/detach uses the PTY proxy
    // and diagnostics come from the parent wait path. On Linux, avoiding a raw
    // inherited supervisor socket for the common "plain supervised run" path
    // improves compatibility with CLIs that abort on unexpected inherited fds.
    #[cfg(target_os = "linux")]
    let needs_child_ipc = supervisor.is_some()
        && (config.seccomp_policy.child_requires_dumpable()
            || trust_interceptor.is_some()
            || config.tool_sandbox_runtime.is_some()
            || supervisor.is_some_and(|cfg| {
                !cfg.open_url_origins.is_empty() || cfg.open_url_allow_localhost
            }));

    #[cfg(not(target_os = "linux"))]
    let needs_child_ipc = supervisor.is_some();

    let socket_pair = if needs_child_ipc {
        let pair = SupervisorSocket::pair()?;
        #[cfg(target_os = "linux")]
        let pair = if uses_clone_bootstrap(config) {
            (
                clone_files::promote_supervisor_socket(pair.0)?,
                clone_files::promote_supervisor_socket(pair.1)?,
            )
        } else {
            pair
        };
        Some(pair)
    } else {
        None
    };
    let child_sock_fd: Option<i32> = socket_pair.as_ref().map(|(_, c)| c.as_raw_fd());

    // Build environment: inherit current env + add our vars
    let mut env_c: Vec<CString> = Vec::new();

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut browser_shim: Option<BrowserShim> = None;

    const BLOCKED_EXTRA: &[&str] = &[
        "NONO_CAP_FILE",
        "NONO_SUPERVISOR_PATH",
        crate::cli::NO_APPROVAL_VIEW_ENV,
        DETACHED_LAUNCH_ENV,
        DETACHED_SESSION_ID_ENV,
        DETACHED_CWD_PROMPT_RESPONSE_ENV,
    ];

    let child_pwd = config.child_pwd.filter(|_| {
        env_sanitization::pwd_rewrite_permitted(
            &config.env_vars,
            &config.set_vars,
            BLOCKED_EXTRA,
            config.denied_env_vars.as_deref(),
            config.allowed_env_vars.as_deref(),
            config.case_insensitive_env_vars,
        )
    });

    // Copy current environment, filtering dangerous and overridden vars
    for (key, value) in std::env::vars_os() {
        if let (Some(k), Some(v)) = (key.to_str(), value.to_str()) {
            if !env_sanitization::env_var_survives_filters(
                k,
                &config.env_vars,
                BLOCKED_EXTRA,
                config.denied_env_vars.as_deref(),
                config.allowed_env_vars.as_deref(),
                config.case_insensitive_env_vars,
            ) {
                continue;
            }
            // A rewritten working directory can be non-UTF-8 even when the
            // inherited value was not, so assemble `KEY=VALUE` from raw bytes.
            let replacement =
                env_sanitization::rewrite_workdir_env_var(k, config.host_pwd, child_pwd);
            let value_bytes = replacement.map_or_else(|| v.as_bytes(), OsStr::as_bytes);
            let mut kv = Vec::with_capacity(k.len() + 1 + value_bytes.len());
            kv.extend_from_slice(k.as_bytes());
            kv.push(b'=');
            kv.extend_from_slice(value_bytes);
            if let Ok(cstr) = CString::new(kv) {
                env_c.push(cstr);
            }
        }
    }

    // Add NONO_CAP_FILE
    if let Some(cap_file_str) = config.cap_file.to_str()
        && let Ok(cstr) = CString::new(format!("NONO_CAP_FILE={}", cap_file_str))
    {
        env_c.push(cstr);
    }

    // Static profile vars (set_vars): after host filtering, before credentials
    // so injected credentials win on conflict.
    push_set_vars(&mut env_c, &config.set_vars, &config.env_vars);

    // Add user-specified environment variables (secrets, etc.)
    for (key, value) in &config.env_vars {
        let mut kv = Vec::with_capacity(key.len() + 1 + value.len() + 1);
        kv.extend_from_slice(key.as_bytes());
        kv.push(b'=');
        kv.extend_from_slice(value.as_bytes());
        if let Ok(cstr) = CString::new(kv) {
            env_c.push(cstr);
        }
    }

    // Delegate URL opens to the unsandboxed supervisor via a named Unix socket.
    //
    // The supervisor binds a listener socket in a temporary directory. The helper
    // connects fresh each time via NONO_SUPERVISOR_PATH, avoiding fd-inheritance
    // issues when intermediate processes (Node.js, Python) close fds > 2.
    //
    // On Linux, child processes inherit Landlock restrictions so the browser
    // can't access its own config directories. xdg-open and the Node.js `open`
    // package respect the BROWSER env var, so we set it to our helper.
    //
    // On macOS, the Node.js `open` package ignores BROWSER and always spawns
    // `/usr/bin/open`. Seatbelt blocks that from launching URLs. Instead, we
    // create a shim script named `open` in a temp directory and prepend it to
    // PATH so the npm `open` package hits our shim first.
    let mut url_listener: Option<(SupervisorListener, tempfile::TempDir, Option<std::fs::File>)> =
        None;
    let mut url_listener_socket_path: Option<std::path::PathBuf> = None;

    if supervisor.is_some()
        && let Ok(nono_exe) = std::env::current_exe()
    {
        sweep_stale_url_helper_dirs(&std::env::temp_dir());

        // Create a named socket for the URL open helper to connect to.
        let listener_dir = tempfile::Builder::new().prefix("nono-url-sock-").tempdir();
        if let Ok(dir) = listener_dir {
            let listener_lock = acquire_session_dir_lock(dir.path());
            let socket_path = dir.path().join("supervisor.sock");
            if let Ok(listener) = SupervisorListener::bind(&socket_path) {
                #[cfg(target_os = "linux")]
                {
                    if let Some(shim) = create_linux_browser_shim(&nono_exe, &socket_path) {
                        let browser_cmd = format!("BROWSER={}", shim.launcher.display());
                        if let Ok(cstr) = CString::new(browser_cmd) {
                            env_c.push(cstr);
                        }
                        // Respect any PATH already built for the child, including
                        // Command-sandbox and profile environment filtering.
                        let current_path = env_c
                            .iter()
                            .find_map(|entry| {
                                entry
                                    .to_str()
                                    .ok()
                                    .and_then(|value| value.strip_prefix("PATH="))
                                    .map(ToString::to_string)
                            })
                            .unwrap_or_else(|| std::env::var("PATH").unwrap_or_default());
                        let new_path = format!("PATH={}:{current_path}", shim.dir.path().display());
                        if let Ok(cstr) = CString::new(new_path) {
                            env_c.retain(|c| !c.as_bytes().starts_with(b"PATH="));
                            env_c.push(cstr);
                        }
                        browser_shim = Some(shim);
                    }
                }

                #[cfg(target_os = "macos")]
                {
                    if should_install_macos_open_shim(supervisor)
                        && let Some(shim) = create_open_shim(&nono_exe, &socket_path)
                    {
                        // Respect any PATH already built for the child, including
                        // Command-sandbox and profile environment filtering.
                        let current_path = env_c
                            .iter()
                            .find_map(|entry| {
                                entry
                                    .to_str()
                                    .ok()
                                    .and_then(|value| value.strip_prefix("PATH="))
                                    .map(ToString::to_string)
                            })
                            .unwrap_or_else(|| std::env::var("PATH").unwrap_or_default());
                        let new_path = format!("PATH={}:{current_path}", shim.dir.path().display());
                        if let Ok(cstr) = CString::new(new_path) {
                            env_c.retain(|c| !c.as_bytes().starts_with(b"PATH="));
                            env_c.push(cstr);
                        }
                        let browser_cmd = format!("BROWSER={}", shim.launcher.display());
                        if let Ok(cstr) = CString::new(browser_cmd) {
                            env_c.push(cstr);
                        }
                        browser_shim = Some(shim);
                    }
                }

                url_listener_socket_path = Some(socket_path);
                url_listener = Some((listener, dir, listener_lock));
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let _keep_browser_shim_alive = browser_shim;

    // Resolve the keepalive tree to stable descriptors before the child can
    // execute. This does not spawn a thread; the timer starts in the parent
    // arm after fork().
    let prepared_temp_keepalive = {
        let mut keepalive_paths: Vec<PathBuf> = Vec::new();
        if config.cap_file != Path::new("/dev/null") {
            keepalive_paths.push(config.cap_file.to_path_buf());
        }
        if let Some((_, dir, _)) = url_listener.as_ref() {
            keepalive_paths.push(dir.path().to_path_buf());
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(shim) = _keep_browser_shim_alive.as_ref() {
            keepalive_paths.push(shim.dir.path().to_path_buf());
        }
        if let Some(runtime) = config.tool_sandbox_runtime
            && let Some(dir) = runtime.runtime_dir()
        {
            keepalive_paths.push(dir.to_path_buf());
        }
        crate::temp_keepalive::TempKeepalive::prepare(keepalive_paths)
    };

    // Diagnostic-only: stamp the parent's CLOCK_MONOTONIC nanos into the child's
    // env when TOOL_SANDBOX_PROFILE_HOTPATH is active. The shim reads it at run_shim() entry
    // to measure shim Rust-runtime startup (execve + linker + Rust init).
    #[cfg(target_os = "linux")]
    if config.tool_sandbox_runtime.is_some()
        && std::env::var_os("TOOL_SANDBOX_PROFILE_HOTPATH").is_some()
    {
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc == 0 {
            let nanos = (ts.tv_sec as i128)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as i128);
            if let Ok(cstr) = CString::new(format!(
                "{}={nanos}",
                crate::tool_sandbox::TOOL_SANDBOX_PARENT_MONOTONIC_ENV
            )) {
                env_c.push(cstr);
            }
        }
    }

    // Create null-terminated pointer arrays for execve
    let argv_ptrs: Vec<*const libc::c_char> = argv_c
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    let envp_ptrs: Vec<*const libc::c_char> = env_c
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    // Validate threading before fork.
    // Supervised mode applies sandbox in child (allocates), so threads holding
    // allocator locks would cause deadlock. Both KeyringExpected and CryptoExpected
    // threads are safe: keyring threads are idle XPC dispatch workers (macOS) or
    // D-Bus workers (Linux) parked after the synchronous call completes; crypto
    // threads are idle aws-lc-rs pool workers parked on condvars. Neither holds
    // allocator locks.
    let thread_count = get_thread_count()?;
    match (config.threading, thread_count) {
        (_, 1) => {}
        (ThreadingContext::KeyringExpected, n) if n <= MAX_KEYRING_THREADS => {
            debug!(
                "Supervised fork with {} threads (keyring workers, idle after sync call)",
                n
            );
        }
        (ThreadingContext::CryptoExpected, n) if n <= MAX_CRYPTO_THREADS => {
            debug!(
                "Supervised fork with {} threads (crypto pool workers, idle on condvar)",
                n
            );
        }
        (ThreadingContext::Strict, n) => {
            return Err(NonoError::SandboxInit(format!(
                "Cannot fork in supervised mode: process has {} threads (expected 1). \
                 This is a bug - fork() requires single-threaded execution.",
                n
            )));
        }
        (ThreadingContext::KeyringExpected, n) => {
            return Err(NonoError::SandboxInit(format!(
                "Cannot fork: process has {} threads (max {} with keyring). \
                 Unexpected threading detected.",
                n, MAX_KEYRING_THREADS
            )));
        }
        (ThreadingContext::CryptoExpected, n) => {
            return Err(NonoError::SandboxInit(format!(
                "Cannot fork: process has {} threads (max {} with crypto pool). \
                 Unexpected threading detected.",
                n, MAX_CRYPTO_THREADS
            )));
        }
    }

    // NOTE: We do not set PR_SET_DUMPABLE(0) before fork because the parent may
    // need to inspect the child's memory for seccomp-notify requests. Instead,
    // the parent hardens itself immediately after fork and the child hardens
    // itself after sandbox/filter setup whenever procfs inspection is not
    // required.

    // Become a child-subreaper whenever the supervisor may need to read a
    // descendant's /proc/<pid>/mem: command mediation
    // (`tool_sandbox_runtime`) or seccomp-notify mediation of network/AF_UNIX/
    // openat (`child_requires_dumpable`). That read is ancestry-gated by
    // ptrace_may_access under Yama ptrace_scope=1, so a descendant that
    // daemonizes and reparents to pid 1 leaves our ancestry and gets its
    // connect()/bind()/openat() denied with EPERM. Subreaping keeps it ours.
    #[cfg(target_os = "linux")]
    if config.tool_sandbox_runtime.is_some() || config.seccomp_policy.child_requires_dumpable() {
        let ret = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
        if ret != 0 {
            return Err(NonoError::SandboxInit(format!(
                "Failed to set PR_SET_CHILD_SUBREAPER for supervisor: {}",
                std::io::Error::last_os_error()
            )));
        }
    }

    // PTY pair is prepared by the caller so sessions can be detached and
    // reattached independently of capability elevation.
    let pty_slave_fd = pty_pair.as_ref().map(|p| p.slave.as_raw_fd());
    let isolate_headless_process_group = pty_slave_fd.is_none()
        && supervisor.is_some_and(|config| config.remote_control.is_some())
        && !std::io::IsTerminal::is_terminal(&std::io::stdin())
        && !std::io::IsTerminal::is_terminal(&std::io::stdout())
        && !std::io::IsTerminal::is_terminal(&std::io::stderr());

    // Compute child's FD keep list: PTY slave (if elevation) + supervisor socket fd
    let mut child_keep_fds: Vec<i32> = Vec::new();
    if let Some(fd) = pty_slave_fd {
        child_keep_fds.push(fd);
    }
    if let Some(fd) = child_sock_fd {
        child_keep_fds.push(fd);
    }

    // Compute max FD in parent (get_max_fd may allocate on Linux)
    let max_fd = get_max_fd();

    // Clear any stale forwarding target before forking.
    clear_signal_forwarding_target();

    // Serialize notification listener ownership, including destruction, across
    // shared-table bootstraps. Ordinary proxy I/O threads remain concurrent.
    #[cfg(target_os = "linux")]
    let _listener_ownership_guard =
        if config.seccomp_policy.child_requires_dumpable() || config.namespaces.is_some() {
            Some(clone_files::lock_listener_ownership()?)
        } else {
            None
        };
    #[cfg(target_os = "linux")]
    let mut clone_bootstrap = if uses_clone_bootstrap(config) {
        if config.seccomp_policy.needs_network_notify()
            && !supervisor.is_some_and(|sup| sup.seccomp_policy == config.seccomp_policy)
        {
            return Err(NonoError::SandboxInit(
                "Network notifications require a supervisor with matching notification policy"
                    .into(),
            ));
        }
        let mut caps = config.caps.clone();
        caps.widen_procfs_self_to_proc();
        if let Some(ref path) = url_listener_socket_path {
            caps.add_unix_socket(UnixSocketCapability::new_file(
                path,
                UnixSocketMode::Connect,
            )?);
        }
        Some(clone_files::spawn(
            config,
            clone_files::Command {
                program: &program_c,
                argv: &argv_ptrs,
                envp: &envp_ptrs,
                cwd: &current_dir_c,
                supervisor_fd: child_sock_fd,
                pty_slave: pty_slave_fd,
                isolate_process_group: isolate_headless_process_group,
                resource_procs: resource_procs_fd,
                #[cfg(test)]
                fault: clone_files::Fault::None,
            },
            &caps,
            Sandbox::detect_abi()?,
        )?)
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let fork_result = if let Some(ref bootstrap) = clone_bootstrap {
        Ok(ForkResult::Parent {
            child: bootstrap.child,
        })
    } else {
        // SAFETY: legacy path's threading context was checked above.
        unsafe { fork() }
    };
    #[cfg(not(target_os = "linux"))]
    // SAFETY: legacy path's threading context was checked above.
    let fork_result = unsafe { fork() };

    match fork_result {
        Ok(ForkResult::Child) => {
            #[cfg(target_os = "linux")]
            let mut child_caps = config.caps.clone();
            #[cfg(target_os = "linux")]
            child_caps.remap_procfs_self_references(std::process::id(), None);
            #[cfg(target_os = "linux")]
            child_caps.widen_procfs_self_to_proc();

            #[cfg(target_os = "macos")]
            let mut child_caps = config.caps.clone();
            #[cfg(target_os = "macos")]
            if supervisor.is_some() {
                child_caps.set_seatbelt_debug_deny(true);
            }

            // Grant the child's sandbox permission to connect to the supervisor
            // listener socket. On macOS this emits (allow network-outbound (path ...));
            // on Linux (Landlock) this is not strictly needed for AF_UNIX connect
            // but keeps the capability model consistent.
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if let Some(ref sock_path) = url_listener_socket_path
                && let Ok(cap) = UnixSocketCapability::new_file(sock_path, UnixSocketMode::Connect)
            {
                child_caps.add_unix_socket(cap);
            }

            #[cfg(target_os = "linux")]
            let effective_caps: &CapabilitySet = &child_caps;
            #[cfg(target_os = "macos")]
            let effective_caps: &CapabilitySet = &child_caps;

            #[cfg(all(not(target_os = "linux"), not(target_os = "macos")))]
            let effective_caps: &CapabilitySet = config.caps;

            // CHILD: Set up PTY, apply sandbox, then exec.
            //
            // The child applies the sandbox itself before exec.
            // Sandbox::apply_auto() allocates (Seatbelt profile generation, Landlock
            // PathFd opens) but this is safe because we validated single-threaded
            // execution before fork, giving us a clean heap.

            // The supervisor socket must survive exec into the sandboxed command,
            // and later into any helper (`open-url-helper`) that needs to speak
            // IPC back to the unsandboxed parent. `UnixStream::pair()` creates
            // fds with close-on-exec set, so clear it on the child end here.
            if let Some(fd) = child_sock_fd
                && let Err(e) = clear_close_on_exec(fd)
            {
                let detail = format!(
                    "nono: failed to clear close-on-exec on supervisor socket: {}\n",
                    e
                );
                let msg = detail.as_bytes();
                unsafe {
                    libc::write(
                        libc::STDERR_FILENO,
                        msg.as_ptr().cast::<libc::c_void>(),
                        msg.len(),
                    );
                    libc::_exit(126);
                }
            }

            // Set up PTY slave as the child's controlling terminal (elevation only).
            // This gives the child its own terminal so TUI apps can freely
            // change terminal modes without affecting the supervisor.
            // SAFETY: We are in the child after fork, slave_fd is valid.
            if let Some(slave_fd) = pty_slave_fd {
                unsafe { crate::pty_proxy::setup_child_pty(slave_fd) };
            } else if isolate_headless_process_group && unsafe { libc::setpgid(0, 0) } < 0 {
                // In the child before sandboxing, with no resources to unwind.
                unsafe { libc::_exit(126) };
            }

            // Resource cgroup self-attach: before sandboxing or exec'ing, the child
            // writes its own pid into the leaf via the inherited fd. Doing it here —
            // before it can fork or exec — caps the whole tree by construction and
            // closes the post-fork escape window a parent-side attach would leave
            // open.
            #[cfg(target_os = "linux")]
            if let Some(procs_fd) = resource_procs_fd
                && !crate::resource_cgroup::child_self_attach(procs_fd)
            {
                const MSG: &[u8] = b"nono: failed to self-attach to resource cgroup\n";
                // SAFETY: `write` and `_exit` are async-signal-safe and we are in
                // the post-fork child path. Fail-closed: never run unconfined.
                unsafe {
                    libc::write(
                        libc::STDERR_FILENO,
                        MSG.as_ptr().cast::<libc::c_void>(),
                        MSG.len(),
                    );
                    libc::_exit(126);
                }
            }

            #[cfg(target_os = "linux")]
            let chdir_before_sandbox = config.tool_sandbox_runtime.is_some();
            #[cfg(not(target_os = "linux"))]
            let chdir_before_sandbox = false;

            if chdir_before_sandbox {
                // Command mediation must preserve the shim's original cwd without turning it
                // into an outer-session filesystem grant. Landlock still
                // mediates later file access after the sandbox is applied.
                // SAFETY: `current_dir_c` was prepared before fork and remains
                // valid for the lifetime of the child. `chdir` is
                // async-signal-safe.
                let chdir_result = unsafe { libc::chdir(current_dir_c.as_ptr()) };
                if chdir_result != 0 {
                    const MSG: &[u8] = b"nono: failed to enter child working directory\n";
                    // SAFETY: `write` and `_exit` are async-signal-safe and we're in
                    // the post-fork child path where higher-level Rust APIs are unsafe.
                    unsafe {
                        libc::write(
                            libc::STDERR_FILENO,
                            MSG.as_ptr().cast::<libc::c_void>(),
                            MSG.len(),
                        );
                        libc::_exit(126);
                    }
                }
            }

            // Apply Landlock FIRST. Landlock's restrict_self() opens path fds
            // for rule creation, so it must run before seccomp-notify is installed.
            // (seccomp-notify traps ALL openat/openat2 syscalls, which would
            // intercept Landlock's own path opens and deadlock.)
            #[cfg(target_os = "linux")]
            {
                if let Some(tool_sandbox_runtime) = config.tool_sandbox_runtime
                    && let Err(e) = tool_sandbox_runtime.apply_outer_exec_gate()
                {
                    let detail = format!(
                        "nono: failed to apply the command-mediation execute gate to the session sandbox: {}\n",
                        e
                    );
                    let msg = detail.as_bytes();
                    unsafe {
                        libc::write(
                            libc::STDERR_FILENO,
                            msg.as_ptr().cast::<libc::c_void>(),
                            msg.len(),
                        );
                        libc::_exit(126);
                    }
                }

                let sandbox_result = match config.sandbox_policy {
                    crate::profile::LinuxSandboxPolicy::Auto => Sandbox::apply_seccomp(
                        effective_caps,
                        nono::SeccompOpts::network_baseline(),
                    ),
                    crate::profile::LinuxSandboxPolicy::Landlock => {
                        Sandbox::apply_landlock(effective_caps)
                            .map(|_| nono::sandbox::SeccompNetFallback::None)
                    }
                    crate::profile::LinuxSandboxPolicy::External => {
                        match Sandbox::apply_seccomp(
                            effective_caps,
                            nono::SeccompOpts::external_tcp(),
                        ) {
                            Ok(fallback) => Sandbox::apply_external().map(|_| fallback),
                            Err(e) => Err(e),
                        }
                    }
                };

                let sandbox_result = sandbox_result.and_then(|fallback| {
                    if config.deny_vsock {
                        nono::sandbox::install_seccomp_deny_vsock().map(|()| fallback)
                    } else {
                        Ok(fallback)
                    }
                });
                match sandbox_result {
                    Ok(_fallback) => {}
                    Err(e) => {
                        let detail =
                            format!("nono: failed to apply sandbox in supervised child: {}\n", e);
                        let msg = detail.as_bytes();
                        unsafe {
                            libc::write(
                                libc::STDERR_FILENO,
                                msg.as_ptr().cast::<libc::c_void>(),
                                msg.len(),
                            );
                            libc::_exit(126);
                        }
                    }
                }
            }

            #[cfg(not(target_os = "linux"))]
            {
                if let Err(e) = Sandbox::apply_auto(effective_caps) {
                    let detail =
                        format!("nono: failed to apply sandbox in supervised child: {}\n", e);
                    let msg = detail.as_bytes();
                    unsafe {
                        libc::write(
                            libc::STDERR_FILENO,
                            msg.as_ptr().cast::<libc::c_void>(),
                            msg.len(),
                        );
                        libc::_exit(126);
                    }
                }
            }

            // On Linux with capability elevation: install seccomp-notify filter
            // AFTER Landlock. The kernel evaluates seccomp before LSM hooks
            // regardless of installation order, so the security properties are
            // identical. All openat/openat2 from exec'd child are routed to
            // the supervisor, which can inject fds for approved paths.
            // Without elevation, seccomp is not installed — the child runs
            // with static Landlock capabilities only.
            //
            // On WSL2, seccomp user notification returns EBUSY because WSL2's
            // init already claims the notify listener. The main.rs guards should
            // have disabled these flags, but we check again as defense in depth.
            #[cfg(target_os = "linux")]
            {
                if config.seccomp_policy.needs_openat_notify() && nono::sandbox::is_wsl2() {
                    let msg = b"nono: WSL2 detected, seccomp-notify required but unavailable\n";
                    unsafe {
                        libc::write(
                            libc::STDERR_FILENO,
                            msg.as_ptr().cast::<libc::c_void>(),
                            msg.len(),
                        );
                        libc::_exit(126);
                    }
                } else if config.seccomp_policy.needs_openat_notify()
                    && let Some(fd) = child_sock_fd
                {
                    match nono::sandbox::install_seccomp_notify() {
                        Ok(notify_fd) => {
                            if let Err(e) = nono::supervisor::socket::send_fd_via_socket(
                                fd,
                                notify_fd.as_raw_fd(),
                            ) {
                                let detail = format!(
                                    "nono: failed to send seccomp notify fd to supervisor: {}\n",
                                    e
                                );
                                let msg = detail.as_bytes();
                                unsafe {
                                    libc::write(
                                        libc::STDERR_FILENO,
                                        msg.as_ptr().cast::<libc::c_void>(),
                                        msg.len(),
                                    );
                                    libc::_exit(126);
                                }
                            }
                        }
                        Err(e) => {
                            let detail =
                                format!("nono: seccomp-notify required but unavailable: {}\n", e);
                            let msg = detail.as_bytes();
                            unsafe {
                                libc::write(
                                    libc::STDERR_FILENO,
                                    msg.as_ptr().cast::<libc::c_void>(),
                                    msg.len(),
                                );
                                libc::_exit(126);
                            }
                        }
                    }
                } else if config.seccomp_policy.needs_openat_notify() {
                    let msg =
                        b"nono: seccomp-notify required but supervisor socket is unavailable\n";
                    unsafe {
                        libc::write(
                            libc::STDERR_FILENO,
                            msg.as_ptr().cast::<libc::c_void>(),
                            msg.len(),
                        );
                        libc::_exit(126);
                    }
                }

                // Network notification sessions take the allocation-free
                // CLONE_FILES path and never enter this legacy fork child.
                if !config.seccomp_policy.child_requires_dumpable() {
                    use nix::sys::prctl;

                    if let Err(e) = prctl::set_dumpable(false) {
                        let detail = format!(
                            "nono: failed to set PR_SET_DUMPABLE(0) in supervised child: {}\n",
                            e
                        );
                        let msg = detail.as_bytes();
                        unsafe {
                            libc::write(
                                libc::STDERR_FILENO,
                                msg.as_ptr().cast::<libc::c_void>(),
                                msg.len(),
                            );
                            libc::_exit(126);
                        }
                    }
                }
            }

            #[cfg(target_os = "macos")]
            {
                const PT_DENY_ATTACH: libc::c_int = 31;
                unsafe {
                    libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut::<libc::c_char>(), 0);
                }
            }

            // Close inherited FDs (but keep stdin/stdout/stderr and supervisor socket)
            close_inherited_fds(max_fd, &child_keep_fds);

            if !chdir_before_sandbox {
                // SAFETY: `current_dir_c` was prepared before fork and remains valid
                // for the lifetime of the child. `chdir` is async-signal-safe.
                let chdir_result = unsafe { libc::chdir(current_dir_c.as_ptr()) };
                if chdir_result != 0 {
                    const MSG: &[u8] = b"nono: failed to enter child working directory\n";
                    // SAFETY: `write` and `_exit` are async-signal-safe and we're in
                    // the post-fork child path where higher-level Rust APIs are unsafe.
                    unsafe {
                        libc::write(
                            libc::STDERR_FILENO,
                            MSG.as_ptr().cast::<libc::c_void>(),
                            MSG.len(),
                        );
                        libc::_exit(126);
                    }
                }
            }

            // Execute using pre-prepared CStrings (no allocation)
            unsafe {
                libc::execve(program_c.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
            }

            // execve only returns on error - exit without cleanup
            unsafe { libc::_exit(127) }
        }
        Ok(ForkResult::Parent { child }) => {
            if let Some(callback) = on_fork {
                callback(child.as_raw() as u32);
            }

            let mut pty_proxy = if let Some(pty) = pty_pair {
                drop(pty.slave);
                let session_id = pty_session_id
                    .or_else(|| supervisor.map(|s| s.session_id))
                    .unwrap_or("unknown");
                let attach_initial_client =
                    supervisor.map(|s| s.attach_initial_client).unwrap_or(true);
                let detach_sequence = supervisor.and_then(|s| s.detach_sequence);
                match crate::pty_proxy::PtyProxy::new(
                    pty.master,
                    session_id,
                    attach_initial_client,
                    detach_sequence,
                    config.show_approval_view,
                ) {
                    Ok(mut proxy) => {
                        if let Some(mut capture) = terminal_capture {
                            // The recorder's threads start only now, in the
                            // parent: the fork above needs a single-threaded
                            // process (ThreadingContext::Strict).
                            match capture.activate() {
                                Ok(()) => proxy.set_capture(capture),
                                Err(e) if capture.is_required() => {
                                    let _ = signal::kill(child, Signal::SIGKILL);
                                    let _ = waitpid(child, None);
                                    return Err(NonoError::SandboxInit(format!(
                                        "required session recording cannot start: {e}"
                                    )));
                                }
                                Err(e) => eprintln!(
                                    "[nono] Warning: session recording is off for this session: {e}"
                                ),
                            }
                        }
                        Some(proxy)
                    }
                    Err(e) => {
                        let _ = signal::kill(child, Signal::SIGKILL);
                        let _ = waitpid(child, None);
                        return Err(NonoError::SandboxInit(format!(
                            "Failed to create PTY proxy: {}",
                            e
                        )));
                    }
                }
            } else {
                None
            };

            // Destructure socket pair: close child's end, keep supervisor's end
            let supervisor_sock = if let Some((sup, child_end)) = socket_pair {
                drop(child_end);
                Some(sup)
            } else {
                None
            };

            // PARENT: Apply ptrace hardening immediately. This is CRITICAL
            // because the parent is unsandboxed in Supervised mode.
            // Failure to harden is fatal - we kill the child and abort.

            // On Linux, set PR_SET_DUMPABLE(0) on the parent to prevent
            // ptrace attachment. The child stays dumpable only when
            // seccomp-driven procfs inspection is active.
            #[cfg(target_os = "linux")]
            {
                use nix::sys::prctl;
                if let Err(e) = prctl::set_dumpable(false) {
                    let _ = signal::kill(child, Signal::SIGKILL);
                    let _ = waitpid(child, None);
                    return Err(NonoError::SandboxInit(format!(
                        "Failed to verify PR_SET_DUMPABLE(0) on supervised parent: {}. \
                         Aborting: unsandboxed parent must not be ptrace-attachable.",
                        e
                    )));
                }
            }

            #[cfg(target_os = "macos")]
            {
                const PT_DENY_ATTACH: libc::c_int = 31;
                let result = unsafe {
                    libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut::<libc::c_char>(), 0)
                };
                if result != 0 {
                    let err = std::io::Error::last_os_error();
                    let _ = signal::kill(child, Signal::SIGKILL);
                    let _ = waitpid(child, None);
                    return Err(NonoError::SandboxInit(format!(
                        "Failed to set PT_DENY_ATTACH on supervised parent: {} (errno: {}). \
                         Aborting: unsandboxed parent must not be debugger-attachable.",
                        result, err
                    )));
                }
            }

            // On Linux with openat mediation: receive the required seccomp
            // notify fd from the child. If the child cannot provide it, this is
            // a sandbox initialisation failure rather than a degraded mode.
            #[cfg(target_os = "linux")]
            let seccomp_notify_fd: Option<OwnedFd> = if clone_bootstrap.is_some() {
                None
            } else if config.seccomp_policy.needs_openat_notify() {
                if let Some(ref sup_sock) = supervisor_sock {
                    match sup_sock.recv_fd() {
                        Ok(fd) => {
                            debug!("Received seccomp notify fd from child");
                            Some(fd)
                        }
                        Err(e) => {
                            let _ = signal::kill(child, Signal::SIGKILL);
                            let _ = waitpid(child, None);
                            return Err(NonoError::SandboxInit(format!(
                                "Failed to receive required seccomp notify fd from child: {}",
                                e
                            )));
                        }
                    }
                } else {
                    let _ = signal::kill(child, Signal::SIGKILL);
                    let _ = waitpid(child, None);
                    return Err(NonoError::SandboxInit(
                        "Seccomp notify is required but no supervisor socket was created"
                            .to_string(),
                    ));
                }
            } else {
                None
            };

            #[cfg(target_os = "linux")]
            let proxy_notify_fd: Option<OwnedFd> = clone_bootstrap
                .as_mut()
                .and_then(|bootstrap| bootstrap.network.take());

            // Namespace isolation proxy bridge: serve the listener the child
            // created inside its network namespace with the session proxy.
            // Failing to attach it is fatal; the child would have no egress
            // path and the profile asked for proxied egress.
            #[cfg(target_os = "linux")]
            if let Some(bridge) = clone_bootstrap
                .as_mut()
                .and_then(|bootstrap| bootstrap.bridge.take())
            {
                let attached = supervisor
                    .and_then(|sup| sup.proxy_handle)
                    .ok_or_else(|| {
                        NonoError::SandboxInit(
                            "namespace isolation bridge requires a running proxy".to_string(),
                        )
                    })
                    .and_then(|handle| {
                        handle
                            .add_listener(std::net::TcpListener::from(bridge))
                            .map_err(|e| {
                                NonoError::SandboxInit(format!(
                                    "cannot attach namespace isolation bridge to proxy: {e}"
                                ))
                            })
                    });
                if let Err(error) = attached {
                    let _ = signal::kill(child, Signal::SIGKILL);
                    let _ = waitpid(child, None);
                    return Err(error);
                }
            }

            // Mediated commands join the session network namespace and reach their scoped proxies there.
            #[cfg(target_os = "linux")]
            if let Some(bootstrap) = clone_bootstrap.as_mut() {
                let attached = std::mem::take(&mut bootstrap.scoped_bridges)
                    .into_iter()
                    .zip(config.scoped_proxy_handles)
                    .try_for_each(|(bridge, handle)| {
                        handle
                            .add_listener(std::net::TcpListener::from(bridge))
                            .map_err(|e| {
                                NonoError::SandboxInit(format!(
                                    "cannot attach command proxy bridge to proxy: {e}"
                                ))
                            })
                    })
                    .and_then(|()| {
                        match (bootstrap.session_netns.take(), config.tool_sandbox_runtime) {
                            (Some((user, net)), Some(runtime)) => {
                                runtime.set_session_netns(user, net)
                            }
                            _ => Ok(()),
                        }
                    });
                if let Err(error) = attached {
                    let _ = signal::kill(child, Signal::SIGKILL);
                    let _ = waitpid(child, None);
                    return Err(error);
                }
            }

            // Mount masks are mounts on host dentries; the host removing or
            // replacing one detaches the mask. Watch for that for the whole
            // session and terminate the sandbox rather than let it reach the
            // new host endpoint.
            #[cfg(target_os = "linux")]
            let _mount_watch = match clone_bootstrap
                .as_mut()
                .and_then(|bootstrap| bootstrap.mount_watch.take())
                .map(spawn_mount_watch)
                .transpose()
            {
                Ok(guard) => guard,
                Err(error) => {
                    let _ = signal::kill(child, Signal::SIGKILL);
                    let _ = waitpid(child, None);
                    return Err(error);
                }
            };

            // Set up signal forwarding.
            setup_signal_forwarding(child, pty_proxy.as_ref().map(|p| p.poll_fds().0));
            let _signal_forwarding_guard = SignalForwardingGuard;
            let session_check_in = supervisor
                .and_then(|config| config.remote_control)
                .and_then(crate::platform_session_control::SessionControl::start);

            // NOTE: peer_pid() is NOT called here. For socketpair() created
            // before fork, LOCAL_PEERPID/SO_PEERCRED return the parent's own PID
            // (credentials are captured at creation time, not updated after fork).
            // Socketpairs are inherently secure: anonymous (no filesystem path),
            // only our forked child has the other end. peer_pid() is useful for
            // named sockets (bind/connect), not socketpair+fork.

            #[cfg(target_os = "macos")]
            let sandbox_log_collector = if supervisor.is_some() {
                let command_name = config
                    .command
                    .first()
                    .and_then(|c| std::path::Path::new(c).file_name())
                    .and_then(|n| n.to_str())
                    .map(str::to_string);
                crate::sandbox_log::SandboxLogCollector::start(
                    child.as_raw(),
                    command_name,
                    config
                        .tool_sandbox_runtime
                        .map(crate::tool_sandbox::PreparedToolSandboxRuntime::mediated_pids),
                )
            } else {
                None
            };

            // Build initial-set path lookup for seccomp fast-path (Linux)
            // Stores (resolved_path, is_file) to distinguish file vs directory semantics:
            // - File capabilities: exact match only (no subpath access)
            // - Directory capabilities: subpath access allowed via starts_with
            #[cfg(target_os = "linux")]
            let initial_caps: Vec<supervisor_linux::InitialCapability> = {
                let mut supervisor_caps = config.caps.clone();
                supervisor_caps.remap_procfs_self_references(child.as_raw() as u32, None);
                supervisor_caps
                    .fs_capabilities()
                    .iter()
                    .map(|cap| supervisor_linux::InitialCapability {
                        path: cap.resolved.clone(),
                        access: cap.access,
                        is_file: cap.is_file,
                    })
                    .collect()
            };

            let mut killed_by_timeout = false;

            // Off-thread prompts wait for the supervisor loop below to pause
            // the relay while it runs; see `service_off_thread_prompts`.
            let relay_registration = pty_proxy
                .is_some()
                .then(crate::relay_prompt_gate::register_relay);

            // Start the timer only in the parent after fork(), then stop and
            // join it before the session's temp artifacts are torn down.
            let _temp_keepalive = prepared_temp_keepalive.start();

            let (status, denials, ipc_denials, url_denials) =
                if let (Some(sup_cfg), Some(mut sup_sock)) = (supervisor, supervisor_sock) {
                    #[cfg(target_os = "linux")]
                    {
                        let (status, denials, ipc_denials, url_denials) = run_supervisor_loop(
                            child,
                            &mut sup_sock,
                            sup_cfg,
                            config.startup_timeout,
                            seccomp_notify_fd.as_ref(),
                            proxy_notify_fd.as_ref(),
                            &initial_caps,
                            trust_interceptor,
                            pty_proxy.as_mut(),
                            url_listener.as_ref().map(|(l, _, _)| l),
                            &mut killed_by_timeout,
                        )?;
                        (status, denials, ipc_denials, url_denials)
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let (status, denials, url_denials) = run_supervisor_loop(
                            child,
                            &mut sup_sock,
                            sup_cfg,
                            config.startup_timeout,
                            trust_interceptor,
                            pty_proxy.as_mut(),
                            url_listener.as_ref().map(|(l, _, _)| l),
                            &mut killed_by_timeout,
                        )?;
                        (status, denials, Vec::new(), url_denials)
                    }
                } else {
                    let status = wait_for_child_with_pty(
                        child,
                        pty_proxy.as_mut(),
                        config.startup_timeout,
                        &mut killed_by_timeout,
                    )?;
                    (status, Vec::new(), Vec::new(), Vec::new())
                };

            drop(session_check_in);
            drop(relay_registration);

            // Close the attach listener immediately so no new attach
            // connections can sneak in during teardown.  Without this,
            // the kernel keeps accepting connections into the listen
            // backlog even though nobody is calling accept(), and the
            // attaching client gets EPIPE ("Broken pipe") when it
            // tries to send the handshake.
            if let Some(ref mut p) = pty_proxy {
                p.drain_master_output(timeouts::pty_drain_timeout());
                p.shutdown_attach_listener();
                p.release_terminal_for_prompt();
            }
            if let Some(notice) = supervisor
                .and_then(|config| config.remote_control)
                .and_then(crate::platform_session_control::SessionControl::applied_stop_notice)
            {
                print_terminal_safe_stderr(&notice);
            }

            // Close the recording before the audit log records the session
            // end, so every chunk record precedes `session_ended`.
            let capture_summary = pty_proxy
                .as_mut()
                .and_then(|p| p.finish_capture(capture_exit_status(&status)));
            if let Some(summary) = capture_summary.as_ref() {
                info!(
                    "Terminal recording closed: {} events, {} chunks, {} bytes raw, {} stored, \
                     {} credential redactions, {} suppressed inputs, {} lost, truncated: {}, \
                     unmatched credentials: {:?}",
                    summary.events,
                    summary.writer.chunks,
                    summary.writer.raw_bytes,
                    summary.writer.stored_bytes,
                    summary.writer.redactions,
                    summary.writer.suppressed_inputs,
                    summary.writer.lost_events,
                    summary.writer.truncated,
                    summary.unmatched_credentials,
                );
            }
            let capture_failed = capture_summary.as_ref().and_then(|s| s.fatal.clone());

            let exit_code = match status {
                WaitStatus::Exited(_, code) => {
                    debug!("Supervised child exited with code {}", code);
                    let by_signal = (129..=143).contains(&code);
                    if by_signal && !config.no_diagnostics && !killed_by_timeout {
                        print_terminal_safe_stderr("[nono] Session stopped.");
                    }
                    code
                }
                WaitStatus::Signaled(_, sig, _) => {
                    debug!("Supervised child killed by signal {}", sig);
                    if !config.no_diagnostics && !killed_by_timeout {
                        print_terminal_safe_stderr("[nono] Session stopped.");
                    }
                    128 + sig as i32
                }
                other => {
                    warn!("Unexpected wait status: {:?}", other);
                    1
                }
            };

            // A required recording that failed fails the exit, whatever the
            // agent's own status was (NEP-0010: fail closed).
            let exit_code = match capture_failed {
                Some(reason) => {
                    print_terminal_safe_stderr(&format!(
                        "[nono] Required session recording is incomplete: {reason}"
                    ));
                    crate::terminal_capture::RECORDING_FAILED_EXIT_CODE
                }
                None => exit_code,
            };

            // Let the caller explain this specific exit (e.g. the resource cgroup
            // turning a bare SIGKILL into a memory-cap diagnostic). If it does,
            // the generic footer below is suppressed so the user gets one story.
            //
            // Gated on `!killed_by_timeout`: a watchdog timeout also kills with
            // SIGKILL (exit 137), the same code an OOM kill produces. Without this
            // gate the hook could borrow the "memory cap exceeded" story for a
            // timeout kill that merely coincided with an earlier OOM-reap in the
            // leaf — attributing the death to the wrong cause.
            let specialized_diagnostic = !killed_by_timeout
                && on_exit_diagnostic
                    .take()
                    .is_some_and(|mut hook| hook(exit_code));

            // Analyze PTY screen content for sandbox-related errors.
            let pty_screen = pty_proxy
                .as_ref()
                .map(crate::pty_proxy::PtyProxy::screen_plaintext)
                .unwrap_or_default();
            let error_observation = if pty_screen.is_empty() {
                crate::diagnostic::ErrorObservation::default()
            } else {
                crate::diagnostic::analyze_error_output(
                    &pty_screen,
                    config.protected_paths,
                    Some(config.current_dir),
                )
            };
            let tool_sandbox_policy_denial =
                output_contains_tool_sandbox_policy_denial(&pty_screen)
                    || config.tool_sandbox_runtime.is_some_and(
                        crate::tool_sandbox::PreparedToolSandboxRuntime::emitted_error_response,
                    );

            let mode = if supervisor.is_some() {
                DiagnosticMode::Supervised
            } else {
                DiagnosticMode::Standard
            };

            #[cfg(target_os = "macos")]
            let collected_violations = if supervisor.is_some() {
                let include_historical_sandbox_log =
                    exit_code != 0 || !denials.is_empty() || error_observation.has_findings();
                match sandbox_log_collector {
                    Some(collector) if include_historical_sandbox_log => collector.finish(),
                    Some(collector) => collector.finish_realtime_only(),
                    None => crate::sandbox_log::CollectedViolations::default(),
                }
            } else {
                crate::sandbox_log::CollectedViolations::default()
            };
            #[cfg(target_os = "macos")]
            let (sandbox_violations, mediated_violations) =
                (collected_violations.agent, collected_violations.mediated);
            #[cfg(not(target_os = "macos"))]
            let (sandbox_violations, mediated_violations): (
                Vec<nono::SandboxViolation>,
                Vec<crate::diagnostic::MediatedViolation>,
            ) = (Vec::new(), Vec::new());
            let visible_sandbox_violations = filter_suppressed_system_service_violations(
                &sandbox_violations,
                config.suppressed_system_service_operations,
            );

            // Resolve policy explanations for denied paths so the diagnostic
            // can show group names and fix guidance inline. On macOS this is
            // also the source for the run-time profile save prompt.
            let policy_explanations =
                build_policy_explanations(&denials, &visible_sandbox_violations, config.caps);
            let prompt_policy_explanations = policy_explanations.clone();
            let prompt_error_observation = error_observation.clone();

            let should_print_diagnostics = !killed_by_timeout
                && !specialized_diagnostic
                && should_print_diagnostic_footer(
                    config.no_diagnostics,
                    exit_code,
                    &denials,
                    &ipc_denials,
                    &visible_sandbox_violations,
                    &error_observation,
                )
                && !should_suppress_diagnostics_for_tool_sandbox_denial(
                    config.diagnostic_verbosity,
                    tool_sandbox_policy_denial,
                );

            // Print diagnostic footer on non-zero exit or when the PTY
            // output or OS sandbox logs show a likely sandbox-related issue.
            if should_print_diagnostics || config.diagnostics_json {
                let diag_session_id = if supervisor.is_some() {
                    pty_session_id
                        .or_else(|| supervisor.map(|s| s.session_id))
                        .map(str::to_string)
                } else {
                    None
                };

                let default_redaction_policy;
                let redaction_policy = if let Some(supervisor_config) = supervisor {
                    supervisor_config.redaction_policy
                } else {
                    default_redaction_policy = nono::ScrubPolicy::secure_default();
                    &default_redaction_policy
                };

                let canonical_denial_paths: Vec<std::path::PathBuf> = denials
                    .iter()
                    .map(|d| nono::try_canonicalize(&d.path))
                    .collect();
                // Read-only snapshot: the proxy's in-memory event queue is
                // left intact for the destructive drain in session
                // finalization, which owns delivery to the audit record.
                let network_denials: Vec<nono::undo::NetworkAuditEvent> = supervisor
                    .and_then(|s| s.proxy_handle)
                    .map(nono_proxy::server::ProxyHandle::snapshot_audit_events)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|event| {
                        matches!(
                            event.decision,
                            nono::undo::NetworkAuditDecision::Deny
                                | nono::undo::NetworkAuditDecision::ApproveDenied
                                | nono::undo::NetworkAuditDecision::ApproveTimeout
                                | nono::undo::NetworkAuditDecision::ApproveError
                        )
                    })
                    .collect();
                let mut base_formatter = DiagnosticFormatter::new(config.caps)
                    .with_mode(mode)
                    .with_denials(&denials)
                    .with_ipc_denials(&ipc_denials)
                    .with_sandbox_violations(&sandbox_violations)
                    .with_mediated_violations(&mediated_violations)
                    .with_protected_paths(config.protected_paths)
                    .with_error_observation(error_observation)
                    .with_current_dir(config.current_dir)
                    .with_session_id(diag_session_id)
                    .with_policy_explanations(policy_explanations)
                    .with_suppressed_paths(config.ignored_denial_paths)
                    .with_suppressed_system_service_operations(
                        config.suppressed_system_service_operations,
                    )
                    .with_canonical_denial_paths(canonical_denial_paths)
                    .with_network_denials(network_denials);
                #[cfg(target_os = "linux")]
                {
                    base_formatter = base_formatter.with_network_isolated(
                        config
                            .namespaces
                            .as_ref()
                            .is_some_and(nono::NamespaceSpec::has_network),
                    );
                }
                if let Some(program) = config.command.first() {
                    let argv_display: Vec<String> = config
                        .command
                        .iter()
                        .map(|arg| arg.to_string_lossy().into_owned())
                        .collect();
                    base_formatter =
                        base_formatter.with_command(crate::diagnostic::CommandContext {
                            program: program.to_string_lossy().into_owned(),
                            resolved_path: config.resolved_program.to_path_buf(),
                            args: nono::scrub_argv_with_policy(&argv_display, redaction_policy),
                        });
                }

                let diagnostic_report = base_formatter.build_session_report(exit_code);

                if config.diagnostics_json
                    && let Err(e) =
                        emit_merged_diagnostics_json(&diagnostic_report, config.proxy_diagnostics)
                {
                    warn!("Failed to emit diagnostics JSON: {e}");
                }

                if should_print_diagnostics {
                    let formatter = base_formatter.with_session_report(&diagnostic_report);
                    let footer = formatter.format_footer(exit_code);
                    crate::output::print_diagnostic_footer(&footer);
                }
            }

            let reported_exit_code = if !specialized_diagnostic
                && should_offer_profile_save(
                    config.no_diagnostics,
                    exit_code,
                    &prompt_policy_explanations,
                    &prompt_error_observation,
                    &visible_sandbox_violations,
                    &url_denials,
                ) {
                // Clear the forwarding target before prompting. The child is
                // already dead; keeping CHILD_PID set would cause forward_signal
                // to send Ctrl-C to the dead PID, swallowing it silently.
                clear_signal_forwarding_target();
                let offer = ProfileSaveOffer {
                    policy_explanations: &prompt_policy_explanations,
                    error_observation: &prompt_error_observation,
                    caps: config.caps,
                    command: config.command,
                    compared_profile: config.profile_save_base,
                    sandbox_violations: &visible_sandbox_violations,
                    ignored_denial_paths: config.ignored_denial_paths,
                    url_denials: &url_denials,
                };
                // An optional profile-save failure never changes the child status.
                preserve_child_exit_after_profile_save(
                    offer_profile_save_for_child(pty_proxy.as_mut(), &offer),
                    exit_code,
                )
            } else {
                exit_code
            };

            Ok(reported_exit_code)
        }
        Err(e) => Err(NonoError::SandboxInit(format!("fork() failed: {}", e))),
    }
}

fn output_contains_tool_sandbox_policy_denial(output: &str) -> bool {
    output.lines().any(|line| {
        line.trim_start()
            .starts_with("nono: command policy denied ")
    })
}

fn should_suppress_diagnostics_for_tool_sandbox_denial(
    _diagnostic_verbosity: u8,
    tool_sandbox_policy_denial: bool,
) -> bool {
    tool_sandbox_policy_denial
}

/// Resolve policy explanations for denied paths by querying `query_path`.
///
/// This runs the same logic as `nono why` but inline, so the diagnostic
/// footer can show group names and fix guidance without asking the user
/// to run a separate command.
fn build_policy_explanations(
    denials: &[nono::diagnostic::DenialRecord],
    sandbox_violations: &[nono::SandboxViolation],
    caps: &nono::CapabilitySet,
) -> Vec<crate::diagnostic::PolicyExplanation> {
    use crate::diagnostic::PolicyExplanation;
    use nono::AccessMode;
    use std::collections::BTreeMap;

    // Merge access modes per path so a path denied for both Read and Write
    // produces a single ReadWrite query. Querying each (path, mode) pair
    // independently would let the first insert win and drop the other mode,
    // yielding an incomplete "Fix:" suggestion.
    let mut paths: BTreeMap<std::path::PathBuf, AccessMode> = BTreeMap::new();

    let merge = |existing: AccessMode, incoming: AccessMode| -> AccessMode {
        if existing == incoming {
            existing
        } else {
            AccessMode::ReadWrite
        }
    };

    for denial in denials {
        paths
            .entry(denial.path.clone())
            .and_modify(|a| *a = merge(*a, denial.access))
            .or_insert(denial.access);
    }

    for violation in sandbox_violations {
        let Some(access) = nono::diagnostic::seatbelt_operation_to_access(&violation.operation)
        else {
            continue;
        };
        let Some(target) = violation.target.as_ref() else {
            continue;
        };
        paths
            .entry(std::path::PathBuf::from(target))
            .and_modify(|a| *a = merge(*a, access))
            .or_insert(access);
    }

    if has_keychain_service_violation(sandbox_violations)
        && let Some(path) = login_keychain_db_path()
    {
        paths
            .entry(path)
            .and_modify(|a| *a = merge(*a, AccessMode::Read))
            .or_insert(AccessMode::Read);
    }

    let mut explanations = Vec::new();
    for (path, access) in paths {
        match crate::query_ext::query_path(&path, access, caps, &[]) {
            Ok(crate::query_ext::QueryResult::Denied { reason, .. }) => {
                explanations.push(PolicyExplanation {
                    path,
                    access,
                    reason,
                });
            }
            Ok(crate::query_ext::QueryResult::Allowed { .. }) => {
                // Path is actually allowed by policy — the denial came from
                // a different layer (e.g. Landlock timing). Skip.
            }
            Ok(crate::query_ext::QueryResult::NotSandboxed { .. })
            | Ok(crate::query_ext::QueryResult::ApprovalRequired { .. })
            | Ok(crate::query_ext::QueryResult::Unmediated { .. })
            | Ok(crate::query_ext::QueryResult::Unknown { .. })
            | Ok(crate::query_ext::QueryResult::Scope { .. })
            | Err(_) => {}
        }
    }

    explanations
}

fn has_keychain_service_violation(violations: &[nono::SandboxViolation]) -> bool {
    violations.iter().any(|violation| {
        violation.operation == "mach-lookup"
            && violation
                .target
                .as_deref()
                .is_some_and(is_keychain_service_name)
    })
}

fn is_keychain_service_name(service: &str) -> bool {
    matches!(
        service,
        "com.apple.SecurityServer"
            | "com.apple.securityd"
            | "com.apple.security.keychaind"
            | "com.apple.secd"
            | "com.apple.security.agent"
    )
}

fn login_keychain_db_path() -> Option<PathBuf> {
    crate::config::validated_home()
        .ok()
        .map(|home| PathBuf::from(home).join("Library/Keychains/login.keychain-db"))
}

/// Write merged session and proxy diagnostics JSON to stderr.
fn emit_merged_diagnostics_json(
    report: &SessionDiagnosticReport,
    proxy_diagnostics: Option<&[nono_proxy::ProxyDiagnostic]>,
) -> Result<()> {
    let proxy_json = proxy_diagnostics
        .filter(|d| !d.is_empty())
        .map(|diagnostics| {
            serde_json::to_string(diagnostics)
                .map_err(|e| NonoError::ConfigParse(format!("proxy diagnostics JSON error: {e}")))
        });
    let proxy_json = match proxy_json {
        Some(Ok(json)) => Some(json),
        Some(Err(e)) => return Err(e),
        None => None,
    };
    let pretty =
        SessionDiagnosticReport::merge_with_proxy_json(&report.to_json()?, proxy_json.as_deref())?;
    print_terminal_safe_stderr(&pretty);
    Ok(())
}

fn should_print_diagnostic_footer(
    no_diagnostics: bool,
    exit_code: i32,
    denials: &[nono::diagnostic::DenialRecord],
    ipc_denials: &[nono::diagnostic::IpcDenialRecord],
    sandbox_violations: &[nono::SandboxViolation],
    error_observation: &crate::diagnostic::ErrorObservation,
) -> bool {
    !no_diagnostics
        && (exit_code != 0
            || !denials.is_empty()
            || !ipc_denials.is_empty()
            || !sandbox_violations.is_empty()
            || error_observation.has_findings())
}

fn filter_suppressed_system_service_violations(
    sandbox_violations: &[nono::SandboxViolation],
    suppressed_operations: &[String],
) -> Vec<nono::SandboxViolation> {
    if suppressed_operations.is_empty() {
        return sandbox_violations.to_vec();
    }

    sandbox_violations
        .iter()
        .filter(|violation| {
            nono::diagnostic::seatbelt_operation_to_access(&violation.operation).is_some()
                || !suppressed_operations.contains(&violation.operation)
        })
        .cloned()
        .collect()
}

fn should_offer_profile_save(
    no_diagnostics: bool,
    exit_code: i32,
    policy_explanations: &[crate::diagnostic::PolicyExplanation],
    error_observation: &crate::diagnostic::ErrorObservation,
    sandbox_violations: &[nono::SandboxViolation],
    url_denials: &[UrlDenialRecord],
) -> bool {
    !no_diagnostics
        && (exit_code != 0
            || !policy_explanations.is_empty()
            || !error_observation.path_hints.is_empty()
            || crate::profile_save_runtime::has_saveable_system_service_rules(sandbox_violations)
            || has_fixable_url_denials(url_denials))
}

/// Returns true if any URL denial is fixable (OriginNotAllowed or LocalhostNotAllowed).
fn has_fixable_url_denials(url_denials: &[UrlDenialRecord]) -> bool {
    url_denials.iter().any(|r| {
        matches!(
            r.reason,
            UrlDenialReason::OriginNotAllowed | UrlDenialReason::LocalhostNotAllowed
        )
    })
}

/// Close inherited file descriptors, keeping stdin/stdout/stderr and specified FDs.
///
/// `max_fd` must be computed in the parent before fork (get_max_fd may allocate).
fn close_inherited_fds(max_fd: i32, keep_fds: &[i32]) {
    for fd in 3..=max_fd {
        if !keep_fds.contains(&fd) {
            unsafe { libc::close(fd) };
        }
    }
}

/// Get the maximum file descriptor number to iterate over.
fn get_max_fd() -> i32 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
            let max = entries
                .filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()))
                .max()
                .unwrap_or(1024);
            return max;
        }
    }

    let max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    if max > 0 {
        std::cmp::min(max as i32, 65536)
    } else {
        1024
    }
}

/// Wait for child process while proxying PTY I/O.
fn wait_for_child_with_pty(
    child: Pid,
    pty: Option<&mut crate::pty_proxy::PtyProxy>,
    startup_timeout: Option<StartupTimeoutConfig<'_>>,
    killed_by_timeout: &mut bool,
) -> Result<WaitStatus> {
    let pty = match pty {
        Some(pty) => pty,
        None => {
            return wait_for_child(child);
        }
    };
    let startup_deadline = startup_timeout.map(|cfg| (Instant::now() + cfg.timeout, cfg));
    // False once the relay's I/O has failed. The child may still run after
    // closing its terminal, so the loop goes on without the relay: a required
    // recording must stay monitored until the child exits.
    let mut relay_live = true;

    loop {
        if relay_live {
            let (master_fd, client_fd, attach_fd, resize_fd) = pty.poll_fds();
            let mut pfds = [master_fd, client_fd, attach_fd, resize_fd].map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });

            // SAFETY: pfds holds four initialized pollfd values for the
            // duration of the call.
            let ret = unsafe { libc::poll(pfds.as_mut_ptr(), 4, 200) };

            if ret > 0 {
                if !handle_pty_poll_events(
                    pty,
                    pfds[0].revents,
                    pfds[1].revents,
                    pfds[2].revents,
                    pfds[3].revents,
                    "PTY wait loop",
                ) {
                    stop_pty_relay(pty);
                    relay_live = false;
                }
            } else if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    // waitpid below still ends the loop when the child exits.
                    warn!("poll() error in PTY wait loop: {}", err);
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(200));
        }

        if relay_live {
            let pause_requested = drain_pause_pipe();
            if pause_requested {
                pty.sync_current_terminal_winsize();
            }
            let in_band_detach_requested = pty.take_detach_request();
            handle_pty_detach_request(Some(pty), pause_requested, in_band_detach_requested);
            handle_pty_signal_relay(Some(pty));
            handle_pty_suspension(Some(pty), child);
        }
        handle_pty_capture(Some(pty), child);
        if relay_live {
            service_off_thread_prompts(Some(pty));
        }

        match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {
                // Like the supervisor loops, the startup timeout applies only
                // while the relay runs; a child that closed its terminal is
                // left to exit on its own.
                if relay_live
                    && let Some((deadline, timeout_cfg)) = startup_deadline
                    && Instant::now() >= deadline
                    && startup_timeout_should_terminate(Some(pty.is_interactive()))
                {
                    notify_startup_termination_for_child(
                        timeout_cfg,
                        pty.has_visible_output(),
                        Some(pty),
                    );
                    *killed_by_timeout = true;
                    let _ = signal::kill(child, Signal::SIGKILL);
                    let status = wait_for_child(child)?;
                    return Ok(status);
                }
                continue;
            }
            Ok(WaitStatus::Stopped(_, sig)) => {
                debug!("Child stopped by signal {}, keeping supervisor alive", sig);
                continue;
            }
            Ok(WaitStatus::Continued(_)) => {
                debug!("Child continued, waiting for terminal exit");
                continue;
            }
            Ok(status) => return Ok(status),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => {
                return Err(NonoError::SandboxInit(format!("waitpid() failed: {}", e)));
            }
        }
    }
}

fn startup_timeout_should_terminate(pty_interactive: Option<bool>) -> bool {
    matches!(pty_interactive, Some(false))
}

/// Wait for child process, handling EINTR from signals.
fn wait_for_child(child: Pid) -> Result<WaitStatus> {
    loop {
        match waitpid(child, Some(WaitPidFlag::empty())) {
            Ok(status) => return Ok(status),
            Err(nix::errno::Errno::EINTR) => {
                // Interrupted by signal, retry
                continue;
            }
            Err(e) => {
                return Err(NonoError::SandboxInit(format!("waitpid() failed: {}", e)));
            }
        }
    }
}

/// Set up signal forwarding from parent to child.
///
/// Signals received by the parent are forwarded to the child process.
/// This ensures Ctrl+C, SIGTERM, etc. properly reach the sandboxed command.
///
/// # Process-Global State
///
/// This function uses process-global static storage for the child PID because
/// Unix signal handlers cannot access thread-local or instance-specific state.
/// This means:
///
/// - Only one `execute_supervised` invocation can be active at a time
/// - Concurrent calls from different threads would corrupt the child PID
/// - This is enforced by the thread count check in `execute_supervised`
///
/// This is acceptable because:
/// 1. `execute_supervised` is CLI code, not library code (per DESIGN-supervisor.md)
/// 2. The fork+wait model inherently requires single-threaded execution
/// 3. Library consumers would use `Sandbox::apply_auto()` directly, not the fork machinery
fn setup_signal_forwarding(child: Pid, pty_master_fd: Option<i32>) {
    // ==================== SAFETY INVARIANT ====================
    // This static variable is ONLY safe because execute_supervised()
    // verifies single-threaded execution BEFORE calling this function.
    //
    // DO NOT call this function without first verifying:
    //   get_thread_count() == 1
    //
    // If threading is ever introduced before this point, this code
    // becomes a race condition where signals could be forwarded to
    // the wrong process (or a non-existent one).
    // ===========================================================
    //
    // Why this design:
    // - Unix signal handlers cannot access thread-local storage
    // - Unix signal handlers cannot access instance data
    // - The only safe option is process-global static storage
    // - AtomicI32 ensures atomic reads/writes
    CHILD_PID.store(child.as_raw(), std::sync::atomic::Ordering::SeqCst);
    PTY_MASTER_FD.store(
        pty_master_fd.unwrap_or(-1),
        std::sync::atomic::Ordering::SeqCst,
    );
    create_pause_pipe();

    // Install signal handlers for common signals
    // SAFETY: signal handlers are async-signal-safe (only call kill())
    unsafe {
        for sig in &[
            Signal::SIGINT,
            Signal::SIGTERM,
            Signal::SIGHUP,
            Signal::SIGQUIT,
            Signal::SIGUSR1,
        ] {
            if let Err(e) = signal::signal(*sig, signal::SigHandler::Handler(forward_signal)) {
                debug!("Failed to install handler for {:?}: {}", sig, e);
            }
        }

        if pty_master_fd.is_some()
            && let Err(e) = signal::signal(
                Signal::SIGWINCH,
                signal::SigHandler::Handler(forward_signal),
            )
        {
            debug!("Failed to install SIGWINCH handler: {:?}", e);
        }
    }
}

static CHILD_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
static PTY_MASTER_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
static PAUSE_PIPE_WRITE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
static PAUSE_PIPE_READ: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Serializes reads of `PTY_MASTER_FD` against the teardown.
static PTY_MASTER_FD_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The current foreground process group of the pty nono created for its own
/// direct child.
#[cfg(target_os = "macos")]
pub(crate) fn pty_foreground_pgid() -> Option<Pid> {
    let _guard = PTY_MASTER_FD_GUARD.lock().ok()?;
    let fd = PTY_MASTER_FD.load(std::sync::atomic::Ordering::SeqCst);
    if fd < 0 {
        return None;
    }
    // SAFETY: borrowed only for this call, and the fd is still open for its
    // duration. `SignalForwardingGuard` is declared after the `PtyProxy` local,
    // so it drops first.
    let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
    nix::unistd::tcgetpgrp(fd).ok()
}

fn create_pause_pipe() -> i32 {
    let mut fds = [0i32; 2];
    let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if ret != 0 {
        return -1;
    }
    unsafe {
        libc::fcntl(fds[0], libc::F_SETFL, libc::O_NONBLOCK);
        libc::fcntl(fds[1], libc::F_SETFL, libc::O_NONBLOCK);
        libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
    }
    PAUSE_PIPE_READ.store(fds[0], std::sync::atomic::Ordering::SeqCst);
    PAUSE_PIPE_WRITE.store(fds[1], std::sync::atomic::Ordering::SeqCst);
    fds[0]
}

fn drain_pause_pipe() -> bool {
    let read_fd = PAUSE_PIPE_READ.load(std::sync::atomic::Ordering::SeqCst);
    if read_fd < 0 {
        return false;
    }
    let mut buf = [0u8; 16];
    let n = unsafe { libc::read(read_fd, buf.as_mut_ptr().cast(), buf.len()) };
    n > 0
}

fn close_pause_pipe() {
    let r = PAUSE_PIPE_READ.swap(-1, std::sync::atomic::Ordering::SeqCst);
    let w = PAUSE_PIPE_WRITE.swap(-1, std::sync::atomic::Ordering::SeqCst);
    if r >= 0 {
        unsafe { libc::close(r) };
    }
    if w >= 0 {
        unsafe { libc::close(w) };
    }
}

extern "C" fn forward_signal(sig: libc::c_int) {
    let child_raw = CHILD_PID.load(std::sync::atomic::Ordering::SeqCst);
    if child_raw > 0 {
        if sig == libc::SIGWINCH {
            let master_fd = PTY_MASTER_FD.load(std::sync::atomic::Ordering::SeqCst);
            if master_fd >= 0 {
                let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
                unsafe {
                    if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0 {
                        libc::ioctl(master_fd, libc::TIOCSWINSZ, &ws);
                    }
                }
            }
        } else if sig == libc::SIGUSR1 {
            let wfd = PAUSE_PIPE_WRITE.load(std::sync::atomic::Ordering::SeqCst);
            if wfd >= 0 {
                unsafe {
                    libc::write(wfd, b"P".as_ptr().cast(), 1);
                }
            }
        } else {
            let relay_fd = crate::tool_sandbox::signal_relay_write_fd();
            if relay_fd >= 0 {
                let byte = [sig as u8];
                unsafe {
                    libc::write(relay_fd, byte.as_ptr().cast(), 1);
                }
            }
            unsafe {
                libc::kill(child_raw, sig);
            }
        }
    } else if matches!(
        sig,
        libc::SIGINT | libc::SIGTERM | libc::SIGHUP | libc::SIGQUIT
    ) {
        // No child to forward to (e.g. during the post-exit profile-save prompt).
        // For termination signals, restore the default handler and re-raise so
        // the signal takes its default action (terminating nono) rather than
        // being swallowed. Non-termination signals (SIGWINCH, SIGUSR1) are
        // ignored here — their forwarding targets (PTY master, pause pipe) are
        // already torn down.
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }
}

fn clear_signal_forwarding_target() {
    CHILD_PID.store(0, std::sync::atomic::Ordering::SeqCst);
    // Before the pty fd is dropped below: a relayed signal still in the pipe is
    // delivered from the relay thread, which resolves its target through
    // `pty_foreground_pgid`.
    crate::tool_sandbox::stop_signal_relay();
    {
        // Held so a relay-thread `pty_foreground_pgid` cannot be mid-`tcgetpgrp`
        // on the fd the owning `PtyProxy` is about to close.
        let _guard = PTY_MASTER_FD_GUARD.lock();
        PTY_MASTER_FD.store(-1, std::sync::atomic::Ordering::SeqCst);
    }
    close_pause_pipe();
}

fn detach_client_for_session(pty: &mut crate::pty_proxy::PtyProxy) -> bool {
    pty.detach()
}

fn restore_terminal_after_detach(in_alt_screen: bool) {
    crate::pty_proxy::write_detach_terminal_reset(libc::STDOUT_FILENO, in_alt_screen);
    crate::pty_proxy::write_detach_notice(libc::STDERR_FILENO);
}

fn handle_pty_poll_events(
    pty: &mut crate::pty_proxy::PtyProxy,
    master_revents: libc::c_short,
    client_revents: libc::c_short,
    attach_revents: libc::c_short,
    resize_revents: libc::c_short,
    loop_name: &str,
) -> bool {
    if master_revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
        && !pty.proxy_master_to_client()
    {
        debug!("Stopping {loop_name} after PTY master relay failure");
        return false;
    }
    if client_revents & libc::POLLIN != 0 && !pty.proxy_client_to_master() {
        debug!("Stopping {loop_name} after PTY client relay failure");
        return false;
    }
    if attach_revents & libc::POLLIN != 0 {
        pty.try_accept();
    }
    if resize_revents & libc::POLLIN != 0 {
        pty.apply_resize_update();
    }
    true
}

fn handle_pty_detach_request(
    pty: Option<&mut crate::pty_proxy::PtyProxy>,
    pause_requested: bool,
    in_band_detach_requested: bool,
) {
    if pause_requested {
        info!("PTY detach requested via SIGUSR1 control signal");
    }
    if in_band_detach_requested {
        info!("PTY detach requested via in-band key sequence");
    }
    if let Some(p) = pty
        && (pause_requested || in_band_detach_requested)
    {
        let in_alt_screen = p.in_alt_screen();
        if detach_client_for_session(p) {
            restore_terminal_after_detach(in_alt_screen);
        }
    }
}

/// Send `sig` to the PTY's foreground process group, falling back to `child`.
///
/// A shell (bash) running a foreground job (vim) puts that job in its own
/// process group and makes it the PTY's foreground PG. Job-control signals must
/// reach that whole group, not just the immediate child, so we query it via
/// tcgetpgrp on the master fd and signal the negated PGID. On any error we fall
/// back to the bare child.
fn signal_pty_foreground_group(pty: &crate::pty_proxy::PtyProxy, child: Pid, sig: Signal) {
    match nix::unistd::tcgetpgrp(pty.master_fd()) {
        Ok(pgid) => {
            let _ = signal::kill(Pid::from_raw(-pgid.as_raw()), sig);
        }
        Err(_) => {
            let _ = signal::kill(child, sig);
        }
    }
}

/// Relay a Ctrl-C or Ctrl-\ intercepted by the PtyProxy to mediated
/// command sandboxes.
fn handle_pty_signal_relay(pty: Option<&mut crate::pty_proxy::PtyProxy>) {
    let Some(pty) = pty else {
        return;
    };
    if let Some(pgid) = pty.take_interrupt_request() {
        crate::tool_sandbox::signal_active_children_in_pgroup(pgid, Signal::SIGINT);
    }
    if let Some(pgid) = pty.take_quit_request() {
        crate::tool_sandbox::signal_active_children_in_pgroup(pgid, Signal::SIGQUIT);
    }
}

/// Handle a Ctrl-Z suspension request intercepted by the PtyProxy.
///
/// The handling depends on whether the PTY foreground group is nono's direct
/// child. A nested job (e.g. vim under `bash -i`) is NOT orphaned — its parent
/// shell is in the same session — so the kernel delivers normal job-control
/// signals: we forward a plain SIGTSTP and let the inner shell suspend/resume
/// it. The direct child is orphaned (setsid() put it in a new session whose
/// parent, nono, is elsewhere), so the kernel drops SIGTSTP and we must drive
/// suspension manually: SIGSTOP, restore the terminal, raise(SIGTSTP) on nono
/// itself, then SIGCONT on resume.
/// How a session ended, as recorded in the `exited` lifecycle event.
fn capture_exit_status(status: &WaitStatus) -> String {
    match status {
        WaitStatus::Exited(_, code) => format!("exited:{code}"),
        WaitStatus::Signaled(_, sig, _) => format!("signaled:{}", sig.as_str()),
        _ => "unknown".to_string(),
    }
}

/// Service session terminal capture, and stop the session when a required
/// recording destination fails (NEP-0010 §5: fail closed).
fn handle_pty_capture(pty: Option<&mut crate::pty_proxy::PtyProxy>, child: Pid) {
    let Some(pty) = pty else {
        return;
    };
    let Some(reason) = pty.service_capture() else {
        return;
    };
    print_terminal_safe_stderr(&format!(
        "[nono] Required session recording failed ({reason}); stopping the session."
    ));
    warn!("stopping session: required terminal recording failed: {reason}");
    // The child leads its own process group under the PTY; stop the group,
    // then the child itself in case it has left it.
    let _ = signal::kill(Pid::from_raw(-child.as_raw()), Signal::SIGKILL);
    let _ = signal::kill(child, Signal::SIGKILL);
}

fn apply_platform_stop(
    config: &SupervisorConfig<'_>,
    child: Pid,
    pty: Option<&crate::pty_proxy::PtyProxy>,
) {
    if config
        .remote_control
        .is_some_and(|control| control.take_stop())
    {
        // Only use process identities owned by this supervisor. The stop
        // reply does not contain a PID or signal.
        if let Some(group) = pty.and_then(|proxy| nix::unistd::tcgetpgrp(proxy.master_fd()).ok()) {
            let _ = signal::killpg(group, Signal::SIGKILL);
        }
        let _ = signal::killpg(child, Signal::SIGKILL);
        let _ = signal::kill(child, Signal::SIGKILL);
    }
}

fn handle_pty_suspension(pty: Option<&mut crate::pty_proxy::PtyProxy>, child: Pid) {
    let pty = match pty {
        Some(p) => p,
        None => return,
    };

    if !pty.take_suspension_request() {
        return;
    }

    let fg_pgid = nix::unistd::tcgetpgrp(pty.master_fd()).ok();
    let child_is_foreground = match fg_pgid {
        Some(pgid) => pgid.as_raw() == child.as_raw(),
        None => true,
    };
    // Nested job: forward SIGTSTP and let the inner shell handle it. Do not
    // waitpid() — the stopped job is not our child, and the inner shell is
    // already blocked waiting on it, so waiting here would hang..
    if !child_is_foreground {
        if let Some(pgid) = fg_pgid {
            let _ = signal::kill(Pid::from_raw(-pgid.as_raw()), Signal::SIGTSTP);
        }
        return;
    }

    // Direct child (orphaned PG): SIGSTOP is uncatchable, unlike SIGTSTP which
    // an interactive bash ignores, so it forces the stopped state immediately.
    signal_pty_foreground_group(pty, child, Signal::SIGSTOP);
    let stopped_mediated = crate::tool_sandbox::stop_active_children_in_pgroup(child);

    loop {
        match waitpid(child, Some(WaitPidFlag::WUNTRACED)) {
            Ok(WaitStatus::Stopped(_, sig)) => {
                debug!("Child stopped by signal {:?} for suspension", sig);
                break;
            }
            Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) => {
                crate::tool_sandbox::resume_mediated_children(&stopped_mediated);
                return;
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => {
                crate::tool_sandbox::resume_mediated_children(&stopped_mediated);
                return;
            }
            _ => {}
        }
    }

    pty.capture_lifecycle(crate::terminal_capture::events::Lifecycle::Suspended);

    // Save raw settings for restore-on-resume, and preserve the
    // cooked settings for later detach (restore_terminal consumes them).
    let raw_termios = nix::sys::termios::tcgetattr(std::io::stdin()).ok();
    let cooked_termios = pty.saved_termios.clone();

    // Exit the alternate screen so the shell's "[1]+ Stopped" prompt shows on
    // the normal screen, then restore cooked mode.
    pty.leave_screen_for_suspension();
    pty.restore_terminal();

    // Stop nono itself. The shell shows "[1]+  Stopped   nono run ..."
    // When user types 'fg', the shell sends SIGCONT and we resume here.
    unsafe {
        let _ = signal::signal(Signal::SIGTSTP, signal::SigHandler::SigDfl);
    }
    let _ = signal::raise(Signal::SIGTSTP);

    // --- Resumed by SIGCONT from fg ---

    // Restore raw mode for PTY I/O.
    if let Some(termios) = raw_termios {
        let _ = nix::sys::termios::tcsetattr(
            std::io::stdin(),
            nix::sys::termios::SetArg::TCSANOW,
            &termios,
        );
    }
    // Restore cooked settings so detach works correctly later.
    pty.saved_termios = cooked_termios;

    pty.capture_lifecycle(crate::terminal_capture::events::Lifecycle::Resumed);

    // Re-enter the alternate screen the child was using before resuming it.
    pty.reenter_screen_for_resume();

    signal_pty_foreground_group(pty, child, Signal::SIGCONT);
    crate::tool_sandbox::resume_mediated_children(&stopped_mediated);

    // SIGSTOP doesn't give the child a chance to clean up its terminal state.
    // When resumed, TUI apps (opencode, vim, htop) don't know they need to
    // redraw because they missed the TSTP/CONT cycle they normally rely on.
    // Sending SIGWINCH to the foreground group triggers a full redraw in both
    // the shell and any nested TUI.
    signal_pty_foreground_group(pty, child, Signal::SIGWINCH);
}

struct SignalForwardingGuard;

impl Drop for SignalForwardingGuard {
    fn drop(&mut self) {
        clear_signal_forwarding_target();
    }
}
/// Get the current thread count for the process.
///
/// Used to verify single-threaded execution before fork().
/// Returns an error if the count cannot be determined, since fork()
/// safety depends on knowing the exact thread count.
fn get_thread_count() -> Result<usize> {
    #[cfg(target_os = "linux")]
    {
        // On Linux, read /proc/self/status for accurate thread count
        let status = std::fs::read_to_string("/proc/self/status").map_err(|e| {
            NonoError::SandboxInit(format!(
                "Cannot read /proc/self/status for thread count: {e}"
            ))
        })?;
        for line in status.lines() {
            if let Some(count_str) = line.strip_prefix("Threads:") {
                return count_str.trim().parse::<usize>().map_err(|e| {
                    NonoError::SandboxInit(format!("Cannot parse thread count: {e}"))
                });
            }
        }
        Err(NonoError::SandboxInit(
            "Thread count not found in /proc/self/status".to_string(),
        ))
    }

    #[cfg(target_os = "macos")]
    {
        // On macOS, use mach APIs to get thread count
        // SAFETY: These are read-only queries about our own process
        #[allow(deprecated)] // libc recommends mach2 crate, but this is a simple defensive check
        unsafe {
            let task = libc::mach_task_self();
            let mut thread_list: libc::thread_act_array_t = std::ptr::null_mut();
            let mut thread_count: libc::mach_msg_type_number_t = 0;

            // task_threads returns all threads in the task
            let result = libc::task_threads(task, &mut thread_list, &mut thread_count);

            if result == libc::KERN_SUCCESS && !thread_list.is_null() {
                // Deallocate the thread list (required by mach API contract)
                let list_size = thread_count as usize * std::mem::size_of::<libc::thread_act_t>();
                libc::vm_deallocate(task, thread_list as libc::vm_address_t, list_size);
                return Ok(thread_count as usize);
            }
        }
        Err(NonoError::SandboxInit(
            "Cannot determine thread count via mach task_threads API".to_string(),
        ))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(NonoError::SandboxInit(
            "Cannot determine thread count on this platform".to_string(),
        ))
    }
}

/// Supervisor IPC event loop (non-Linux).
///
/// Polls the supervisor socket, URL listener, and PTY relay fds for activity.
/// Uses `poll(2)` with a 200ms timeout to periodically check child status.
/// Returns the child's wait status and any denial records collected.
#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn run_supervisor_loop(
    child: Pid,
    sock: &mut SupervisorSocket,
    config: &SupervisorConfig<'_>,
    startup_timeout: Option<StartupTimeoutConfig<'_>>,
    mut trust_interceptor: Option<crate::trust_intercept::TrustInterceptor>,
    mut pty: Option<&mut crate::pty_proxy::PtyProxy>,
    url_listener: Option<&SupervisorListener>,
    killed_by_timeout: &mut bool,
) -> Result<(WaitStatus, Vec<DenialRecord>, Vec<UrlDenialRecord>)> {
    // Start the macOS command-mediation listener thread (no-op when mediation is inactive).
    #[cfg(target_os = "macos")]
    if let Some(tool_sandbox_runtime) = config.tool_sandbox_runtime
        && let Err(e) = tool_sandbox_runtime.handle_listener(
            child.as_raw() as u32,
            config.session_id,
            config.audit_recorder.clone(),
        )
    {
        debug!("command-mediation handle_listener error: {e}");
    }
    let mut sock_fd = sock.as_raw_fd();
    let listener_fd = url_listener.map_or(-1, |l| l.as_raw_fd());
    let mut denials = SupervisorDenials {
        fs: Vec::new(),
        url: Vec::new(),
        seen_request_ids: HashSet::new(),
    };
    let startup_deadline = startup_timeout.map(|cfg| (Instant::now() + cfg.timeout, cfg));
    // The PTY after its relay stopped: no longer relayed, but a required
    // recording must stay healthy for as long as the child runs.
    let mut stopped_pty: Option<&mut crate::pty_proxy::PtyProxy> = None;

    loop {
        apply_platform_stop(config, child, pty.as_deref().or(stopped_pty.as_deref()));
        let (pty_master, pty_client, pty_attach, pty_resize) =
            pty.as_ref().map_or((-1, -1, -1, -1), |p| p.poll_fds());
        let mut pfds = [
            libc::pollfd {
                fd: sock_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: pty_master,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: pty_client,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: pty_attach,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: pty_resize,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: listener_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        let nfds: libc::nfds_t = if listener_fd >= 0 { 6 } else { 5 };
        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, 200) };

        if ret > 0 {
            // When the child closes its end of the direct IPC socket (common for
            // programs that close inherited fds > 2), stop polling it but keep the
            // supervisor loop alive — the URL listener and PTY relay must continue
            // servicing requests until the child actually exits.
            if pfds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                debug!("Supervisor socket closed by child, disabling direct IPC polling");
                sock_fd = -1;
            }
            if pfds[0].revents & libc::POLLIN != 0 {
                match sock.recv_message() {
                    Ok(msg) => {
                        if let Err(e) = handle_supervisor_message(
                            sock,
                            msg,
                            child,
                            config,
                            &mut denials,
                            trust_interceptor.as_mut(),
                            pty.as_deref_mut(),
                        ) {
                            warn!("Error handling supervisor message: {}", e);
                        }
                    }
                    Err(e) => {
                        debug!("Error receiving supervisor message: {}", e);
                        sock_fd = -1;
                    }
                }
            }

            // Handle URL open connections via named socket listener
            if listener_fd >= 0
                && pfds[5].revents & libc::POLLIN != 0
                && let Some(listener) = url_listener
            {
                handle_url_listener_connection(listener, config, &mut denials.url);
            }

            if let Some(ref mut p) = pty
                && !handle_pty_poll_events(
                    p,
                    pfds[1].revents,
                    pfds[2].revents,
                    pfds[3].revents,
                    pfds[4].revents,
                    "supervisor loop",
                )
                && let Some(p) = pty.take()
            {
                stop_pty_relay(p);
                stopped_pty = Some(p);
            }
        } else if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                // Keep supervising: waitpid below ends the loop when the
                // child exits.
                warn!("poll() error in supervisor loop: {}", err);
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        let pause_requested = drain_pause_pipe();
        if let Some(ref mut p) = pty
            && pause_requested
        {
            p.sync_current_terminal_winsize();
        }
        let in_band_detach_requested = pty.as_mut().is_some_and(|p| p.take_detach_request());
        handle_pty_detach_request(
            pty.as_deref_mut(),
            pause_requested,
            in_band_detach_requested,
        );
        handle_pty_signal_relay(pty.as_deref_mut());
        handle_pty_suspension(pty.as_deref_mut(), child);
        handle_pty_capture(pty.as_deref_mut().or(stopped_pty.as_deref_mut()), child);
        service_off_thread_prompts(pty.as_deref_mut());

        match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {
                if let Some((deadline, timeout_cfg)) = startup_deadline
                    && Instant::now() >= deadline
                    && startup_timeout_should_terminate(pty.as_ref().map(|p| p.is_interactive()))
                {
                    notify_startup_termination_for_child(
                        timeout_cfg,
                        pty.as_ref().is_some_and(|p| p.has_visible_output()),
                        pty.as_deref_mut(),
                    );
                    *killed_by_timeout = true;
                    let _ = signal::kill(child, Signal::SIGKILL);
                    return Ok((wait_for_child(child)?, denials.fs, denials.url));
                }
                continue;
            }
            Ok(WaitStatus::Stopped(_, sig)) => {
                debug!("Child stopped by signal {}, keeping supervisor alive", sig);
                continue;
            }
            Ok(WaitStatus::Continued(_)) => {
                debug!("Child continued, keeping supervisor alive");
                continue;
            }
            Ok(status) => return Ok((status, denials.fs, denials.url)),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(nix::errno::Errno::ECHILD) => {
                warn!("Child already reaped in supervisor loop");
                return Ok((WaitStatus::Exited(child, 1), denials.fs, denials.url));
            }
            Err(e) => {
                return Err(NonoError::SandboxInit(format!(
                    "waitpid() failed in supervisor loop: {}",
                    e
                )));
            }
        }
    }
}

/// Result of the Linux supervisor loop: child wait status plus the filesystem,
/// IPC, and URL denial records collected during the run.
#[cfg(target_os = "linux")]
type SupervisorLoopResult = (
    WaitStatus,
    Vec<DenialRecord>,
    Vec<nono::diagnostic::IpcDenialRecord>,
    Vec<UrlDenialRecord>,
);

/// Reap descendants that reparented onto this supervisor (a child-subreaper),
/// so short-lived detached processes don't linger as zombies for the session.
///
/// Each terminated child is first observed with `WNOWAIT` and only then reaped
/// by pid. Children registered in [`crate::owned_children`] belong to another
/// supervisor thread that waits on them itself, so they are left alone;
/// consuming their status here would make that thread's wait fail with
/// `ECHILD`. If the primary `child` is reaped here, its status is returned
/// rather than dropped.
#[cfg(target_os = "linux")]
fn reap_reparented_orphans(child: Pid) -> Option<WaitStatus> {
    // Held for the whole drain so a concurrent spawn cannot produce a child
    // that is terminated but not yet registered.
    let owned = crate::owned_children::lock();
    loop {
        let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT;
        let pid = match waitid(Id::All, flags) {
            Ok(WaitStatus::Exited(pid, _) | WaitStatus::Signaled(pid, _, _)) => pid,
            // Nothing reapable now; no WSTOPPED/WCONTINUED, so ignore stop/continue.
            Ok(_) => return None,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(nix::errno::Errno::ECHILD) => return None,
            Err(e) => {
                debug!("waitid(P_ALL) during orphan reap failed: {}", e);
                return None;
            }
        };
        // `waitid(P_ALL)` keeps reporting the same terminated child until it
        // is reaped, so stop draining and let its owner collect it. Remaining
        // orphans are reaped on a later supervisor loop iteration.
        if pid != child && u32::try_from(pid.as_raw()).is_ok_and(|raw| owned.contains(&raw)) {
            return None;
        }
        match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(status @ (WaitStatus::Exited(..) | WaitStatus::Signaled(..))) => {
                if pid == child {
                    return Some(status);
                }
                debug!("Reaped reparented orphan {}", pid);
            }
            Ok(_) => return None,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => {
                debug!("waitpid({}) during orphan reap failed: {}", pid, e);
                return None;
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn reap_credential_orphans_for_test() {
    let _ = reap_reparented_orphans(Pid::from_raw(i32::MAX));
}

/// Supervisor IPC event loop for capability expansion (Linux).
///
/// Multiplexes between:
/// - seccomp notify fd (openat/openat2 interceptions from the child)
/// - supervisor socket (explicit capability requests from SDK clients)
/// - URL listener socket (named socket for URL open requests from helpers)
/// - PTY relay (real terminal <-> PTY master), when present
/// - child process exit via non-blocking `waitpid()`
///
/// When a seccomp notification requires interactive approval, the relay is
/// paused (terminal restored to canonical mode) so the user can type a response.
/// After the prompt, raw mode is re-entered and relay resumes.
///
/// The relay is optional: when `capability_elevation` is off, no PTY is
/// allocated but the supervisor loop still runs for trust interception over
/// the IPC socket.
///
/// Returns the child's wait status and any denial records collected.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn run_supervisor_loop(
    child: Pid,
    sock: &mut SupervisorSocket,
    config: &SupervisorConfig<'_>,
    startup_timeout: Option<StartupTimeoutConfig<'_>>,
    seccomp_fd: Option<&OwnedFd>,
    proxy_seccomp_fd: Option<&OwnedFd>,
    initial_caps: &[supervisor_linux::InitialCapability],
    trust_interceptor: Option<crate::trust_intercept::TrustInterceptor>,
    pty: Option<&mut crate::pty_proxy::PtyProxy>,
    url_listener: Option<&SupervisorListener>,
    killed_by_timeout: &mut bool,
) -> Result<SupervisorLoopResult> {
    let mut network_throttle =
        supervisor_linux::NetworkDenialThrottle::new(config.network_denial_audit);
    // Without a wake socket, file-open approvals are decided on this thread
    // as before: slower for the sandbox, but no decision is lost.
    let mut approvals = config
        .concurrent_approval_backend
        .as_ref()
        .filter(|_| seccomp_fd.is_some() || proxy_seccomp_fd.is_some())
        .and_then(|backend| {
            match supervisor_linux::ConcurrentApprovals::new(Arc::clone(backend)) {
                Ok(approvals) => Some(approvals),
                Err(e) => {
                    warn!("Deciding file-open approvals serially: {}", e);
                    None
                }
            }
        });
    let mut result = run_supervisor_loop_inner(
        child,
        sock,
        config,
        startup_timeout,
        seccomp_fd,
        proxy_seccomp_fd,
        initial_caps,
        trust_interceptor,
        pty,
        url_listener,
        killed_by_timeout,
        &mut network_throttle,
        approvals.as_mut(),
    );
    // Decisions that arrived after the last loop iteration are still recorded
    // and audited; any still pending are denied and audited as abandoned.
    if let Some(approvals) = approvals.as_mut() {
        let mut late_denials = Vec::new();
        approvals.complete_ready(config, &mut late_denials);
        approvals.abandon_pending(config);
        if let Ok((_, denials, _, _)) = result.as_mut() {
            denials.extend(late_denials);
        }
    }
    // The loop has several exits (orphan reaping, startup timeout, errors), so
    // report denials that were enforced but not individually recorded here,
    // where every exit passes, rather than at any one of them.
    supervisor_linux::flush_suppressed_network_denials(config, &mut network_throttle);
    result
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn run_supervisor_loop_inner(
    child: Pid,
    sock: &mut SupervisorSocket,
    config: &SupervisorConfig<'_>,
    startup_timeout: Option<StartupTimeoutConfig<'_>>,
    seccomp_fd: Option<&OwnedFd>,
    proxy_seccomp_fd: Option<&OwnedFd>,
    initial_caps: &[supervisor_linux::InitialCapability],
    mut trust_interceptor: Option<crate::trust_intercept::TrustInterceptor>,
    mut pty: Option<&mut crate::pty_proxy::PtyProxy>,
    url_listener: Option<&SupervisorListener>,
    killed_by_timeout: &mut bool,
    network_throttle: &mut supervisor_linux::NetworkDenialThrottle,
    mut approvals: Option<&mut supervisor_linux::ConcurrentApprovals>,
) -> Result<SupervisorLoopResult> {
    struct LoopTimer {
        start: Instant,
        iterations: u64,
        sock_inactive_at: Option<Instant>,
    }
    impl Drop for LoopTimer {
        fn drop(&mut self) {
            if std::env::var_os("TOOL_SANDBOX_PROFILE_HOTPATH").is_some() {
                let after_sock_close = self
                    .sock_inactive_at
                    .map(|t| t.elapsed())
                    .map(|d| format!("{d:?}"))
                    .unwrap_or_else(|| "n/a".to_string());
                eprintln!(
                    "[command-mediation-prof] supervisor_loop:total: {:?} ({} iterations, after_sock_close: {})",
                    self.start.elapsed(),
                    self.iterations,
                    after_sock_close
                );
            }
        }
    }
    let mut loop_timer = LoopTimer {
        start: Instant::now(),
        iterations: 0,
        sock_inactive_at: None,
    };
    let sock_fd = sock.as_raw_fd();
    let notify_raw_fd = seccomp_fd.map(|fd| fd.as_raw_fd());
    let proxy_notify_raw_fd = proxy_seccomp_fd.map(|fd| fd.as_raw_fd());
    let listener_raw_fd = url_listener.map(|l| l.as_raw_fd());
    let tool_sandbox_runtime = config.tool_sandbox_runtime;
    let tool_sandbox_listener_fd = tool_sandbox_runtime.map(|runtime| runtime.listener_fd());
    let tool_sandbox_url_listener_fd =
        tool_sandbox_runtime.and_then(|runtime| runtime.url_listener_fd());
    let mut rate_limiter = supervisor_linux::RateLimiter::new(10, 5);
    let mut unix_socket_decisions = supervisor_linux::UnixSocketSessionDecisions::new();
    let mut denials = SupervisorDenials {
        fs: Vec::new(),
        url: Vec::new(),
        seen_request_ids: HashSet::new(),
    };
    let mut ipc_denials = Vec::new();
    let mut sock_fd_active = true;
    let startup_deadline = startup_timeout.map(|cfg| (Instant::now() + cfg.timeout, cfg));
    // The PTY after its relay stopped: no longer relayed, but a required
    // recording must stay healthy for as long as the child runs.
    let mut stopped_pty: Option<&mut crate::pty_proxy::PtyProxy> = None;

    loop {
        apply_platform_stop(config, child, pty.as_deref().or(stopped_pty.as_deref()));
        loop_timer.iterations += 1;
        let mut pfds: Vec<libc::pollfd> = vec![libc::pollfd {
            fd: if sock_fd_active { sock_fd } else { -1 },
            events: libc::POLLIN,
            revents: 0,
        }];
        let notify_idx = notify_raw_fd.map(|nfd| {
            let idx = pfds.len();
            pfds.push(libc::pollfd {
                fd: nfd,
                events: libc::POLLIN,
                revents: 0,
            });
            idx
        });
        let proxy_notify_idx = proxy_notify_raw_fd.map(|pfd| {
            let idx = pfds.len();
            pfds.push(libc::pollfd {
                fd: pfd,
                events: libc::POLLIN,
                revents: 0,
            });
            idx
        });
        let tool_sandbox_idx = tool_sandbox_listener_fd.map(|fd| {
            let idx = pfds.len();
            pfds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            idx
        });
        let tool_sandbox_url_idx = tool_sandbox_url_listener_fd.map(|fd| {
            let idx = pfds.len();
            pfds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            idx
        });
        let listener_idx = listener_raw_fd.map(|lfd| {
            let idx = pfds.len();
            pfds.push(libc::pollfd {
                fd: lfd,
                events: libc::POLLIN,
                revents: 0,
            });
            idx
        });
        // Only wakes poll(); finished decisions are applied below, every pass.
        if let Some(approvals) = approvals.as_deref() {
            pfds.push(libc::pollfd {
                fd: approvals.wake_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let pty_base_idx = pfds.len();
        let (pty_master, pty_client, pty_attach, pty_resize) =
            pty.as_ref().map_or((-1, -1, -1, -1), |p| p.poll_fds());
        pfds.push(libc::pollfd {
            fd: pty_master,
            events: libc::POLLIN,
            revents: 0,
        });
        pfds.push(libc::pollfd {
            fd: pty_client,
            events: libc::POLLIN,
            revents: 0,
        });
        pfds.push(libc::pollfd {
            fd: pty_attach,
            events: libc::POLLIN,
            revents: 0,
        });
        pfds.push(libc::pollfd {
            fd: pty_resize,
            events: libc::POLLIN,
            revents: 0,
        });

        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 200) };

        match ret.cmp(&0) {
            std::cmp::Ordering::Greater => {
                if sock_fd_active && pfds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                    if notify_raw_fd.is_some()
                        || proxy_notify_raw_fd.is_some()
                        || listener_raw_fd.is_some()
                        || tool_sandbox_listener_fd.is_some()
                        || pty.is_some()
                        || stopped_pty.is_some()
                    {
                        debug!(
                            "Supervisor socket closed, continuing for seccomp/proxy/PTY/URL/command-mediation listener"
                        );
                        sock_fd_active = false;
                        loop_timer.sock_inactive_at.get_or_insert(Instant::now());
                    } else {
                        debug!("Supervisor socket closed by child");
                        break;
                    }
                }
                if sock_fd_active && pfds[0].revents & libc::POLLIN != 0 {
                    match sock.recv_message() {
                        Ok(msg) => {
                            if let Err(e) = handle_supervisor_message(
                                sock,
                                msg,
                                child,
                                config,
                                &mut denials,
                                trust_interceptor.as_mut(),
                                pty.as_deref_mut(),
                            ) {
                                warn!("Error handling supervisor message: {}", e);
                            }
                        }
                        Err(e) => {
                            debug!("Error receiving supervisor message: {}", e);
                            if notify_raw_fd.is_none()
                                && proxy_notify_raw_fd.is_none()
                                && tool_sandbox_listener_fd.is_none()
                                && listener_raw_fd.is_none()
                                && pty.is_none()
                                && stopped_pty.is_none()
                            {
                                break;
                            }
                            sock_fd_active = false;
                            loop_timer.sock_inactive_at.get_or_insert(Instant::now());
                        }
                    }
                }

                if let Some(notify_idx) = notify_idx
                    && pfds[notify_idx].revents & libc::POLLIN != 0
                    && let Some(nfd) = notify_raw_fd
                    && let Err(e) = supervisor_linux::handle_seccomp_notification(
                        nfd,
                        child,
                        config,
                        initial_caps,
                        supervisor_linux::SeccompNotificationState {
                            rate_limiter: &mut rate_limiter,
                            denials: &mut denials.fs,
                            trust_interceptor: trust_interceptor.as_mut(),
                            pty: pty.as_deref_mut(),
                            unix_socket_decisions: &mut unix_socket_decisions,
                            approvals: approvals.as_deref_mut(),
                        },
                    )
                {
                    debug!("Error handling seccomp notification: {}", e);
                }

                if let Some(proxy_notify_idx) = proxy_notify_idx
                    && pfds[proxy_notify_idx].revents & libc::POLLIN != 0
                    && let Some(pfd) = proxy_notify_raw_fd
                    && let Err(e) = supervisor_linux::handle_combined_notification(
                        pfd,
                        child,
                        config,
                        initial_caps,
                        supervisor_linux::SeccompNotificationState {
                            rate_limiter: &mut rate_limiter,
                            denials: &mut denials.fs,
                            trust_interceptor: trust_interceptor.as_mut(),
                            pty: pty.as_deref_mut(),
                            unix_socket_decisions: &mut unix_socket_decisions,
                            approvals: approvals.as_deref_mut(),
                        },
                        &mut *network_throttle,
                        &mut ipc_denials,
                    )
                {
                    debug!("Error handling proxy seccomp notification: {}", e);
                }

                // Handle URL open connections via named socket listener
                if let Some(listener_idx) = listener_idx
                    && pfds[listener_idx].revents & libc::POLLIN != 0
                    && let Some(listener) = url_listener
                {
                    handle_url_listener_connection(listener, config, &mut denials.url);
                }

                if let (Some(tool_sandbox_idx), Some(runtime)) =
                    (tool_sandbox_idx, tool_sandbox_runtime)
                    && pfds[tool_sandbox_idx].revents & libc::POLLIN != 0
                    && let Err(e) = runtime.handle_listener(
                        child.as_raw() as u32,
                        config.session_id,
                        config.audit_recorder.clone(),
                    )
                {
                    debug!("Error handling command-mediation shim request: {}", e);
                }

                if let (Some(tool_sandbox_url_idx), Some(runtime)) =
                    (tool_sandbox_url_idx, tool_sandbox_runtime)
                    && pfds[tool_sandbox_url_idx].revents & libc::POLLIN != 0
                    && let Err(e) = runtime.handle_url_listener(
                        child.as_raw() as u32,
                        config.session_id,
                        config.audit_recorder.clone(),
                    )
                {
                    debug!("Error handling command-mediation URL request: {}", e);
                }

                if let Some(ref mut p) = pty
                    && !handle_pty_poll_events(
                        p,
                        pfds[pty_base_idx].revents,
                        pfds[pty_base_idx + 1].revents,
                        pfds[pty_base_idx + 2].revents,
                        pfds[pty_base_idx + 3].revents,
                        "supervisor loop",
                    )
                    && let Some(p) = pty.take()
                {
                    stop_pty_relay(p);
                    stopped_pty = Some(p);
                }
            }
            std::cmp::Ordering::Less => {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    // Keep supervising: the child's opens, mediated commands
                    // and IPC requests wait on this loop. waitpid below still
                    // ends it when the child exits.
                    warn!("poll() error in supervisor loop: {}", err);
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            std::cmp::Ordering::Equal => {}
        }

        if let Some(approvals) = approvals.as_deref_mut() {
            approvals.complete_ready(config, &mut denials.fs);
        }

        let pause_requested = drain_pause_pipe();
        if let Some(ref mut p) = pty
            && pause_requested
        {
            p.sync_current_terminal_winsize();
        }
        let in_band_detach_requested = pty.as_mut().is_some_and(|p| p.take_detach_request());
        handle_pty_detach_request(
            pty.as_deref_mut(),
            pause_requested,
            in_band_detach_requested,
        );
        handle_pty_signal_relay(pty.as_deref_mut());
        handle_pty_suspension(pty.as_deref_mut(), child);
        handle_pty_capture(pty.as_deref_mut().or(stopped_pty.as_deref_mut()), child);
        service_off_thread_prompts(pty.as_deref_mut());

        // Drain reparented orphans; if the primary child was among them,
        // surface its status directly.
        if let Some(status) = reap_reparented_orphans(child) {
            return Ok((status, denials.fs, ipc_denials, denials.url));
        }

        match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {
                if let Some((deadline, timeout_cfg)) = startup_deadline
                    && Instant::now() >= deadline
                    && startup_timeout_should_terminate(pty.as_ref().map(|p| p.is_interactive()))
                {
                    notify_startup_termination_for_child(
                        timeout_cfg,
                        pty.as_ref().is_some_and(|p| p.has_visible_output()),
                        pty.as_deref_mut(),
                    );
                    *killed_by_timeout = true;
                    let _ = signal::kill(child, Signal::SIGKILL);
                    return Ok((wait_for_child(child)?, denials.fs, ipc_denials, denials.url));
                }
                continue;
            }
            Ok(WaitStatus::Stopped(_, sig)) => {
                debug!("Child stopped by signal {}, keeping supervisor alive", sig);
                continue;
            }
            Ok(WaitStatus::Continued(_)) => {
                debug!("Child continued, keeping supervisor alive");
                continue;
            }
            Ok(status) => {
                drain_pending_network_notifications(
                    proxy_notify_raw_fd,
                    config,
                    &mut *network_throttle,
                    &mut denials.fs,
                    &mut ipc_denials,
                );
                return Ok((status, denials.fs, ipc_denials, denials.url));
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Err(nix::errno::Errno::ECHILD) => {
                warn!("Child already reaped in supervisor loop");
                drain_pending_network_notifications(
                    proxy_notify_raw_fd,
                    config,
                    &mut *network_throttle,
                    &mut denials.fs,
                    &mut ipc_denials,
                );
                return Ok((
                    WaitStatus::Exited(child, 1),
                    denials.fs,
                    ipc_denials,
                    denials.url,
                ));
            }
            Err(e) => {
                return Err(NonoError::SandboxInit(format!(
                    "waitpid() failed in supervisor loop: {}",
                    e
                )));
            }
        }
    }

    // Reached only when the supervisor socket closed and nothing else needs
    // this loop. Answer any decision still pending first, or a process
    // waiting on one would never return from its open.
    if let Some(approvals) = approvals {
        approvals.complete_ready(config, &mut denials.fs);
        approvals.abandon_pending(config);
    }
    let status = wait_for_child(child)?;
    Ok((status, denials.fs, ipc_denials, denials.url))
}

/// Stop relaying a PTY whose I/O has failed while the session continues.
///
/// The child may still run after closing its terminal, and its opens,
/// mediated commands and IPC requests still need the supervisor loop, so the
/// loop keeps going without the relay. Hand the terminal back as final
/// teardown would, and end the relay's claim on it so prompts raised off the
/// supervisor thread stop waiting for a pause that will never come.
fn stop_pty_relay(pty: &mut crate::pty_proxy::PtyProxy) {
    debug!("PTY relay stopped; supervising without it until the child exits");
    pty.drain_master_output(timeouts::pty_drain_timeout());
    pty.shutdown_attach_listener();
    pty.release_terminal_for_prompt();
    // A socket client (`nono attach`) survives the release above. Nothing
    // reads its connection any more, so close it: the attach command then
    // restores the user's terminal instead of waiting for the session to end.
    if pty.has_client() {
        pty.detach();
    }
    crate::relay_prompt_gate::release_relay();
}

/// Stops the mount mask watch when the session ends.
#[cfg(target_os = "linux")]
struct MountWatchGuard {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(target_os = "linux")]
impl Drop for MountWatchGuard {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Run `watch` on its own thread until the guard drops. On a lost mask, or
/// if the watch itself fails, every process in the sandbox is killed: the
/// masks are a security boundary and are never silently given up.
#[cfg(target_os = "linux")]
fn spawn_mount_watch(mut watch: nono::MountMaskWatch) -> Result<MountWatchGuard> {
    use std::sync::atomic::Ordering;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let thread_stop = std::sync::Arc::clone(&stop);
    let spawned = std::thread::Builder::new()
        .name("nono-mount-watch".to_string())
        .spawn(move || {
            loop {
                // Re-check on every wake-up, not only on a change event, so
                // a missed event costs at most one interval.
                let waited = watch.wait(500);
                if thread_stop.load(Ordering::SeqCst) {
                    return;
                }
                let reason = match waited.and_then(|_| watch.removed_mask()) {
                    Ok(None) => continue,
                    Ok(Some(path)) => format!(
                        "the host removed the mount mask over {} (the path was deleted, \
                         replaced or unmounted)",
                        path.display()
                    ),
                    Err(error) => format!("the mount mask watch failed: {error}"),
                };
                if thread_stop.load(Ordering::SeqCst) {
                    return;
                }
                let killed = watch.terminate_sandbox();
                warn!("{reason}; sandbox terminated ({killed:?})");
                eprintln!(
                    "\n  [nono] {reason}. The sandbox was terminated so that host endpoint stays \
                     unreachable."
                );
                return;
            }
        });
    // Without the watch a host-side change could expose a masked socket, so
    // the caller ends the session instead of running unwatched.
    spawned.map_err(|error| {
        NonoError::SandboxInit(format!("cannot start the mount mask watch: {error}"))
    })?;
    Ok(MountWatchGuard { stop })
}

#[cfg(target_os = "linux")]
fn drain_pending_network_notifications(
    proxy_notify_raw_fd: Option<std::os::fd::RawFd>,
    config: &SupervisorConfig<'_>,
    network_throttle: &mut supervisor_linux::NetworkDenialThrottle,
    denials: &mut Vec<DenialRecord>,
    ipc_denials: &mut Vec<nono::diagnostic::IpcDenialRecord>,
) {
    let Some(fd) = proxy_notify_raw_fd else {
        return;
    };

    loop {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
        if ret <= 0 || pfd.revents & libc::POLLIN == 0 {
            return;
        }
        if let Err(err) = supervisor_linux::handle_network_notification(
            fd,
            config,
            network_throttle,
            denials,
            ipc_denials,
        ) {
            debug!("Error draining pending proxy seccomp notification: {}", err);
            return;
        }
    }
}

/// Mutable denial accumulators threaded through the supervisor loop.
///
/// Groups the three vecs/maps the supervisor populates while handling IPC
/// messages, so `handle_supervisor_message` takes a single `&mut` instead
/// of three (keeping it under clippy's `too_many_arguments` threshold).
struct SupervisorDenials {
    fs: Vec<DenialRecord>,
    url: Vec<UrlDenialRecord>,
    seen_request_ids: HashSet<String>,
}

/// Keep the terminal relay alive while a blocking backend decides. Interactive
/// backends still acquire the prompt gate; remote backends publish status.
fn request_approval_with_relay(
    config: &SupervisorConfig<'_>,
    request: &nono::supervisor::ApprovalRequest,
    child: Pid,
    pty: Option<&mut crate::pty_proxy::PtyProxy>,
) -> Result<ApprovalDecision> {
    let Some(pty) = pty else {
        return config.approval_backend.request_approval(request);
    };
    let backend = config.approval_backend;
    std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .name("approval".into())
            .spawn_scoped(scope, || backend.request_approval(request))
            .map_err(|err| {
                NonoError::SandboxInit(format!("cannot start approval worker: {err}"))
            })?;
        let mut relay_open = true;
        while !worker.is_finished() {
            let (master, client, attach, resize) = pty.poll_fds();
            let mut fds =
                [if relay_open { master } else { -1 }, client, attach, resize].map(|fd| {
                    libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    }
                });
            // SAFETY: fds contains four initialized pollfd values, valid for
            // this synchronous call; descriptors are borrowed from the relay.
            if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 50) } > 0 {
                relay_open = handle_pty_poll_events(
                    pty,
                    fds[0].revents,
                    fds[1].revents,
                    fds[2].revents,
                    fds[3].revents,
                    "approval wait",
                );
            }
            let pause_requested = drain_pause_pipe();
            if pause_requested {
                pty.sync_current_terminal_winsize();
            }
            let detach_requested = pty.take_detach_request();
            handle_pty_detach_request(Some(pty), pause_requested, detach_requested);
            handle_pty_signal_relay(Some(pty));
            handle_pty_suspension(Some(pty), child);
            handle_pty_capture(Some(pty), child);
            service_off_thread_prompts(Some(pty));
        }
        pty.service_approval_view();
        worker
            .join()
            .map_err(|_| NonoError::SandboxInit("approval worker failed; access denied".into()))?
    })
}

/// Pause the PTY relay for terminal prompts raised off the supervisor thread.
///
/// Network and proxy endpoint approvals run on proxy worker threads that
/// cannot reach the relay. They wait in [`crate::relay_prompt_gate`] until
/// this supervisor-loop hook pauses the relay, and the relay resumes once the
/// last of them finishes.
fn service_off_thread_prompts(pty: Option<&mut crate::pty_proxy::PtyProxy>) {
    if let Some(proxy) = pty {
        crate::relay_prompt_gate::service_pending_prompts(|prompts| {
            proxy.run_with_terminal_paused(prompts)
        });
        proxy.service_approval_view();
    }
}

/// Handle a single supervisor IPC message.
///
/// Flow:
/// 1. Check protected nono state roots - those paths are rejected immediately
/// 2. Delegate to `ApprovalBackend` for the decision
/// 3. If granted, open the path and send the fd via `SCM_RIGHTS`
/// 4. Send the decision response
/// 5. Record denials for diagnostic footer
#[allow(clippy::too_many_arguments)]
fn handle_supervisor_message(
    sock: &mut SupervisorSocket,
    msg: SupervisorMessage,
    child: Pid,
    config: &SupervisorConfig<'_>,
    denials: &mut SupervisorDenials,
    mut trust_interceptor: Option<&mut crate::trust_intercept::TrustInterceptor>,
    mut pty: Option<&mut crate::pty_proxy::PtyProxy>,
) -> Result<()> {
    match msg {
        SupervisorMessage::Request(request) => {
            let decision_started = Instant::now();
            // Replay detection and bounded request-id cache.
            let replay_denial_reason = if denials.seen_request_ids.contains(&request.request_id) {
                Some("Duplicate request_id rejected (replay detected)")
            } else if denials.seen_request_ids.len() >= MAX_TRACKED_REQUEST_IDS {
                Some("Request replay cache is full; refusing request")
            } else {
                None
            };

            if let Some(reason) = replay_denial_reason {
                record_denial(
                    &mut denials.fs,
                    DenialRecord {
                        path: request.path.clone(),
                        access: request.access,
                        reason: DenialReason::PolicyBlocked,
                    },
                );
                let response = SupervisorResponse::Decision {
                    request_id: request.request_id.clone(),
                    decision: ApprovalDecision::Denied {
                        reason: reason.to_string(),
                    },
                };
                sock.send_response(&response)?;
                record_capability_audit(
                    config,
                    nono::supervisor::ApprovalRequest::from(request),
                    decision_started,
                    response_decision(&response),
                )?;
                return Ok(());
            }
            denials.seen_request_ids.insert(request.request_id.clone());

            // Digest from trust verification, used for TOCTOU re-check at open time.
            // Set by the trust interceptor branch when an instruction file is verified.
            let mut verified_digest: Option<String> = None;

            // Track whether the approval backend decision was recorded, to avoid double-recording
            let mut backend_decision_recorded = false;

            let decision = if let Some(protected_root) =
                crate::protected_paths::overlapping_protected_root(
                    &request.path,
                    false,
                    config.protected_roots,
                ) {
                debug!(
                    "Supervisor: path {} blocked by protected root {}",
                    request.path.display(),
                    protected_root.display()
                );
                record_denial(
                    &mut denials.fs,
                    DenialRecord {
                        path: request.path.clone(),
                        access: request.access,
                        reason: DenialReason::PolicyBlocked,
                    },
                );
                ApprovalDecision::Denied {
                    reason: format!(
                        "Path overlaps protected nono state root '{}': {}",
                        protected_root.display(),
                        request.path.display()
                    ),
                }
            } else if is_under_deny_path(&request.path, config.deny_paths)
                || is_under_deny_path(&nono::try_canonicalize(&request.path), config.deny_paths)
            {
                debug!(
                    "Supervisor: path {} is denied by policy; not sent for approval",
                    request.path.display()
                );
                record_denial(
                    &mut denials.fs,
                    DenialRecord {
                        path: request.path.clone(),
                        access: request.access,
                        reason: DenialReason::PolicyBlocked,
                    },
                );
                ApprovalDecision::Denied {
                    reason: format!("Path is denied by policy: {}", request.path.display()),
                }
            } else if let Some(trust_result) = trust_interceptor
                .as_mut()
                .and_then(|ti| ti.check_path(&request.path))
            {
                // 2. Trust verification for instruction files
                match trust_result {
                    Ok(verified) => {
                        debug!(
                            "Supervisor: instruction file {} verified (publisher: {})",
                            request.path.display(),
                            verified.publisher,
                        );
                        // Stash the verified digest for TOCTOU re-check at open time
                        verified_digest = Some(verified.digest);
                        // Instruction file verified — proceed to approval backend
                        let backend_decision = match request_approval_with_relay(
                            config,
                            &nono::supervisor::ApprovalRequest::from(request.clone()),
                            child,
                            pty.as_deref_mut(),
                        ) {
                            Ok(d) => {
                                if d.is_denied() {
                                    record_denial(
                                        &mut denials.fs,
                                        DenialRecord {
                                            path: request.path.clone(),
                                            access: request.access,
                                            reason: DenialReason::UserDenied,
                                        },
                                    );
                                }
                                d
                            }
                            Err(e) => {
                                warn!("Approval backend error: {}", e);
                                record_denial(
                                    &mut denials.fs,
                                    DenialRecord {
                                        path: request.path.clone(),
                                        access: request.access,
                                        reason: DenialReason::BackendError,
                                    },
                                );
                                ApprovalDecision::Denied {
                                    reason: format!("Approval backend error: {e}"),
                                }
                            }
                        };
                        // Record the approval backend decision immediately, so it's captured in audit
                        // even if file operations fail afterward.
                        record_capability_audit(
                            config,
                            nono::supervisor::ApprovalRequest::from(request.clone()),
                            decision_started,
                            backend_decision.clone(),
                        )?;
                        backend_decision_recorded = true;
                        backend_decision
                    }
                    Err(reason) => {
                        // Instruction file failed trust verification — auto-deny
                        debug!(
                            "Supervisor: instruction file {} failed trust verification: {}",
                            request.path.display(),
                            reason
                        );
                        record_denial(
                            &mut denials.fs,
                            DenialRecord {
                                path: request.path.clone(),
                                access: request.access,
                                reason: DenialReason::PolicyBlocked,
                            },
                        );
                        ApprovalDecision::Denied {
                            reason: format!("Instruction file failed trust verification: {reason}"),
                        }
                    }
                }
            } else {
                // 3. Delegate to approval backend (non-instruction files)
                let backend_decision = match request_approval_with_relay(
                    config,
                    &nono::supervisor::ApprovalRequest::from(request.clone()),
                    child,
                    pty,
                ) {
                    Ok(d) => {
                        if d.is_denied() {
                            record_denial(
                                &mut denials.fs,
                                DenialRecord {
                                    path: request.path.clone(),
                                    access: request.access,
                                    reason: DenialReason::UserDenied,
                                },
                            );
                        }
                        d
                    }
                    Err(e) => {
                        warn!("Approval backend error: {}", e);
                        record_denial(
                            &mut denials.fs,
                            DenialRecord {
                                path: request.path.clone(),
                                access: request.access,
                                reason: DenialReason::BackendError,
                            },
                        );
                        ApprovalDecision::Denied {
                            reason: format!("Approval backend error: {e}"),
                        }
                    }
                };
                // Record the approval backend decision immediately, so it's captured in audit
                // even if file operations fail afterward.
                record_capability_audit(
                    config,
                    nono::supervisor::ApprovalRequest::from(request.clone()),
                    decision_started,
                    backend_decision.clone(),
                )?;
                backend_decision_recorded = true;
                backend_decision
            };

            // 3. If granted, open the path and send fd before the response
            if decision.is_granted() {
                match open_path_for_access(
                    &request.path,
                    &request.access,
                    config.protected_roots,
                    config.deny_paths,
                    verified_digest.as_deref(),
                    Some(ProcfsAccessContext::new(child.as_raw() as u32, None)),
                ) {
                    Ok(file) => {
                        if let Err(e) = sock.send_fd(file.as_raw_fd()) {
                            warn!("Failed to send fd: {}", e);
                            let response = SupervisorResponse::Decision {
                                request_id: request.request_id.clone(),
                                decision: ApprovalDecision::Denied {
                                    reason: format!("Failed to send file descriptor: {e}"),
                                },
                            };
                            sock.send_response(&response)?;
                            // File operation failure is recorded, but the backend approval was already recorded above
                            return Ok(());
                        }
                    }
                    Err(e) => {
                        warn!("Failed to open path: {}", e);
                        let response = SupervisorResponse::Decision {
                            request_id: request.request_id.clone(),
                            decision: ApprovalDecision::Denied {
                                reason: format!("Supervisor failed to open path: {e}"),
                            },
                        };
                        sock.send_response(&response)?;
                        // File operation failure is recorded, but the backend approval was already recorded above
                        return Ok(());
                    }
                }
            }

            // 4. Send decision response
            let response = SupervisorResponse::Decision {
                request_id: request.request_id.clone(),
                decision,
            };
            sock.send_response(&response)?;
            // Only record audit if we haven't already recorded the approved decision above
            if !backend_decision_recorded {
                record_capability_audit(
                    config,
                    nono::supervisor::ApprovalRequest::from(request),
                    decision_started,
                    response_decision(&response),
                )?;
            }
        }
        SupervisorMessage::OpenUrl(url_request) => {
            let request_id = url_request.request_id.clone();

            let (success, error, push_denial) =
                match validate_and_open_url(&url_request.url, config) {
                    Ok(()) => {
                        info!("Supervisor: opened URL {} for child", url_request.url);
                        (true, None, None)
                    }
                    Err(denial) => {
                        let msg = denial.to_warn_message();
                        warn!(
                            "Supervisor: URL open denied for {}: {}",
                            url_request.url, msg
                        );
                        let record = denial.to_record();
                        (false, Some(msg), record)
                    }
                };
            if let Some(record) = push_denial {
                record_url_denial(&mut denials.url, record);
            }
            let response = SupervisorResponse::UrlOpened {
                request_id,
                success,
                error: error.clone(),
            };
            sock.send_response(&response)?;
            if let Some(recorder_mutex) = config.audit_recorder.as_ref() {
                let mut recorder = recorder_mutex
                    .lock()
                    .map_err(|_| NonoError::Snapshot("Audit recorder lock poisoned".to_string()))?;
                recorder.record_open_url(url_request, success, error)?;
            }
        }
    }

    Ok(())
}

/// Handle a single URL open request from the named socket listener.
///
/// Accepts a connection, reads one `SupervisorMessage::OpenUrl`, validates and
/// opens the URL, sends the response, and drops the connection.
fn handle_url_listener_connection(
    listener: &SupervisorListener,
    config: &SupervisorConfig<'_>,
    url_denials: &mut Vec<UrlDenialRecord>,
) {
    let mut sock = match listener.accept() {
        Ok(Some(s)) => s,
        Ok(None) => return,
        Err(e) => {
            warn!("Failed to accept URL listener connection: {}", e);
            return;
        }
    };

    let peer_pid = match crate::session_auth::authenticate(
        sock.as_raw_fd(),
        config.session_socket_auth,
        |pid| {
            config
                .tool_sandbox_runtime
                .is_some_and(|runtime| runtime.owns_orphan(pid))
        },
    ) {
        Ok(pid) => pid,
        Err(err) => {
            warn!("Rejected URL listener connection: {err}");
            return;
        }
    };

    let msg = match sock.recv_message() {
        Ok(m) => m,
        Err(e) => {
            warn!("Failed to read from URL listener connection: {}", e);
            return;
        }
    };

    match msg {
        SupervisorMessage::OpenUrl(mut url_request) => {
            url_request.child_pid = peer_pid;
            url_request.session_id = config.session_id.to_string();
            let request_id = url_request.request_id.clone();
            let (success, error, push_denial) =
                match validate_and_open_url(&url_request.url, config) {
                    Ok(()) => {
                        info!(
                            "Supervisor (listener): opened URL {} for child",
                            url_request.url
                        );
                        (true, None, None)
                    }
                    Err(denial) => {
                        let msg = denial.to_warn_message();
                        warn!(
                            "Supervisor (listener): URL open denied for {}: {}",
                            url_request.url, msg
                        );
                        let record = denial.to_record();
                        (false, Some(msg), record)
                    }
                };
            if let Some(record) = push_denial {
                record_url_denial(url_denials, record);
            }
            let response = SupervisorResponse::UrlOpened {
                request_id,
                success,
                error: error.clone(),
            };
            if let Err(e) = sock.send_response(&response) {
                warn!("Failed to send URL listener response: {}", e);
            }
            if let Some(recorder_mutex) = config.audit_recorder.as_ref()
                && let Ok(mut recorder) = recorder_mutex.lock()
            {
                let _ = recorder.record_open_url(url_request, success, error);
            }
        }
        other => {
            warn!(
                "Unexpected message on URL listener (expected OpenUrl): {:?}",
                other
            );
        }
    }
}

fn response_decision(response: &SupervisorResponse) -> ApprovalDecision {
    match response {
        SupervisorResponse::Decision { decision, .. } => decision.clone(),
        SupervisorResponse::UrlOpened { .. } => ApprovalDecision::Denied {
            reason: "invalid supervisor response type for capability decision".to_string(),
        },
    }
}

fn record_capability_audit(
    config: &SupervisorConfig<'_>,
    request: nono::supervisor::ApprovalRequest,
    decision_started: Instant,
    decision: ApprovalDecision,
) -> Result<()> {
    if let Some(recorder_mutex) = config.audit_recorder.as_ref() {
        let entry = AuditEntry {
            timestamp: std::time::SystemTime::now(),
            request,
            decision,
            backend: config.approval_backend.backend_name().to_string(),
            duration_ms: decision_started.elapsed().as_millis() as u64,
        };
        let mut recorder = recorder_mutex
            .lock()
            .map_err(|_| NonoError::Snapshot("Audit recorder lock poisoned".to_string()))?;
        recorder.record_capability_decision(entry)?;
    }
    Ok(())
}

/// Maximum URL length to prevent abuse via oversized URLs.
const MAX_URL_LENGTH: usize = crate::url_open::MAX_URL_LENGTH;

/// Typed result of URL validation.
///
/// Separates fixable denials (OriginNotAllowed, LocalhostNotAllowed) from
/// non-fixable ones (bad schemes, oversize, parse errors, browser-launch
/// failures) so the save prompt can decide what to offer.
#[derive(Debug)]
enum UrlDenial {
    OriginNotAllowed {
        origin: String,
    },
    LocalhostNotAllowed,
    NonHttpsScheme {
        scheme: String,
    },
    LocalhostBadScheme {
        scheme: String,
    },
    Oversized {
        len: usize,
    },
    ParseError {
        message: String,
    },
    /// The URL validated but the browser opener failed to launch.
    /// Not fixable by a profile grant, so never offered in the save prompt.
    BrowserLaunchFailed {
        message: String,
    },
}

impl UrlDenial {
    fn to_warn_message(&self) -> String {
        match self {
            Self::OriginNotAllowed { origin } => {
                format!("Origin {origin} is not in the profile's open_urls.allow_origins list")
            }
            Self::LocalhostNotAllowed => {
                "Localhost URLs are not allowed by this profile".to_string()
            }
            Self::NonHttpsScheme { scheme } => {
                format!(
                    "Only https:// URLs are allowed (got {scheme}://). \
                     file://, javascript:, data:, and other schemes are blocked."
                )
            }
            Self::LocalhostBadScheme { scheme } => {
                format!("Localhost URL must use http or https scheme, got: {scheme}")
            }
            Self::Oversized { len } => {
                format!("URL exceeds maximum length ({len} > {MAX_URL_LENGTH})")
            }
            Self::ParseError { message } => {
                format!("Invalid URL: {message}")
            }
            Self::BrowserLaunchFailed { message } => {
                format!("Failed to open URL in browser: {message}")
            }
        }
    }

    /// Map to a persisted record. Returns `None` for non-fixable denials,
    /// which are recorded only for the audit log and never offered in the
    /// save prompt.
    fn to_record(&self) -> Option<UrlDenialRecord> {
        match self {
            Self::OriginNotAllowed { origin } => Some(UrlDenialRecord {
                origin: origin.clone(),
                reason: UrlDenialReason::OriginNotAllowed,
            }),
            Self::LocalhostNotAllowed => Some(UrlDenialRecord {
                origin: String::new(),
                reason: UrlDenialReason::LocalhostNotAllowed,
            }),
            _ => None,
        }
    }
}

/// Validate a URL against the profile's allowed origins, then open it in the user's browser.
///
/// The supervisor (unsandboxed parent) performs this operation so the browser
/// launches outside the sandbox with full access to its own config files.
fn validate_and_open_url(
    url: &str,
    config: &SupervisorConfig<'_>,
) -> std::result::Result<(), UrlDenial> {
    validate_url(url, config)?;
    crate::url_open::open_url_in_browser(url, config.caps)
        .map_err(|msg| UrlDenial::BrowserLaunchFailed { message: msg })
}

/// Validate a URL against the profile's allowed origins and scheme rules.
///
/// Returns `Ok(())` if the URL passes all checks. Does not open the browser.
///
/// This implementation must stay in sync with [`crate::url_open::validate_url`],
/// which is the shared implementation used by the command-mediation runtime.
/// TODO: Refactor `crate::url_open::validate_url` to return `UrlDenial` directly
/// so this function can delegate without duplicating the logic.
fn validate_url(url: &str, config: &SupervisorConfig<'_>) -> std::result::Result<(), UrlDenial> {
    // Length check
    if url.len() > MAX_URL_LENGTH {
        return Err(UrlDenial::Oversized { len: url.len() });
    }

    // Parse URL to extract origin
    let parsed = url::Url::parse(url).map_err(|e| UrlDenial::ParseError {
        message: e.to_string(),
    })?;

    let scheme = parsed.scheme();
    let host = parsed.host_str().unwrap_or("");

    // Check localhost first
    let is_localhost = host == "localhost" || host == "127.0.0.1" || host == "[::1]";
    if is_localhost {
        if scheme != "http" && scheme != "https" {
            return Err(UrlDenial::LocalhostBadScheme {
                scheme: scheme.to_string(),
            });
        }
        if !config.open_url_allow_localhost {
            return Err(UrlDenial::LocalhostNotAllowed);
        }
    } else {
        // Non-localhost: must be https
        if scheme != "https" {
            return Err(UrlDenial::NonHttpsScheme {
                scheme: scheme.to_string(),
            });
        }

        // Check against allowed origins
        let url_origin = parsed.origin().unicode_serialization();
        let origin_allowed = config.open_url_origins.contains(&url_origin);

        if !origin_allowed {
            return Err(UrlDenial::OriginNotAllowed { origin: url_origin });
        }
    }

    Ok(())
}

/// Clear `FD_CLOEXEC` on a file descriptor so it survives `execve()`.
fn clear_close_on_exec(fd: i32) -> Result<()> {
    // SAFETY: `fcntl` is called with a valid fd owned by this process.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(NonoError::SandboxInit(format!(
            "fcntl(F_GETFD) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let new_flags = flags & !libc::FD_CLOEXEC;
    if new_flags != flags {
        // SAFETY: `fcntl` is called with a valid fd and descriptor flags.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, new_flags) };
        if rc < 0 {
            return Err(NonoError::SandboxInit(format!(
                "fcntl(F_SETFD) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }

    Ok(())
}

pub(super) fn record_denial(denials: &mut Vec<DenialRecord>, record: DenialRecord) {
    if denials.len() < MAX_DENIAL_RECORDS {
        denials.push(record);
    }
}

/// Push a URL denial record to the vec, capping at MAX_DENIAL_RECORDS.
///
/// Deduplicates inline so a child polling the same blocked URL in a retry loop
/// cannot exhaust the buffer and crowd out other unique denials.
fn record_url_denial(url_denials: &mut Vec<UrlDenialRecord>, record: UrlDenialRecord) {
    if url_denials.len() < MAX_DENIAL_RECORDS && !url_denials.contains(&record) {
        url_denials.push(record);
    }
}

const SESSION_DIR_LOCK_FILE: &str = ".session.lock";
const SESSION_DIR_LOCK_STAGING_FILE: &str = ".session.lock.init";
const STALE_URL_HELPER_DIR_PREFIXES: &[&str] = &["nono-browser-", "nono-shim-", "nono-url-sock-"];

/// Create and exclusively lock a `.session.lock` marker inside a per-session
/// temp directory. The OS kernel automatically releases the lock if the
/// supervisor exits abnormally (including `SIGKILL`), allowing a subsequent
/// `nono` run to safely reclaim the directory without relying on mtimes.
fn acquire_session_dir_lock(dir: &Path) -> Option<std::fs::File> {
    acquire_session_dir_lock_with(dir, |file| file.try_lock().is_ok())
}

fn acquire_session_dir_lock_with(
    dir: &Path,
    try_lock_fn: impl FnOnce(&std::fs::File) -> bool,
) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    // Acquire the advisory flock on a staging filename first and atomically
    // rename to `.session.lock` so `.session.lock` never exists unlocked on
    // disk (neither during startup nor if locking fails).
    let staging_path = dir.join(SESSION_DIR_LOCK_STAGING_FILE);
    let lock_path = dir.join(SESSION_DIR_LOCK_FILE);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&staging_path)
        .ok()?;
    if !try_lock_fn(&file) {
        drop(file);
        let _ = std::fs::remove_file(&staging_path);
        return None;
    }
    if std::fs::rename(&staging_path, &lock_path).is_err() {
        drop(file);
        let _ = std::fs::remove_file(&staging_path);
        return None;
    }
    Some(file)
}

/// Best-effort sweep of orphaned URL-open helper/socket temp directories left
/// behind by `SIGKILL`ed supervisors. Only removes real (non-symlink)
/// directories owned by the current user whose `.session.lock` can be
/// exclusively locked without blocking.
fn sweep_stale_url_helper_dirs(temp_dir: &Path) {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let current_uid = nix::unistd::Uid::current().as_raw();
    let Ok(entries) = std::fs::read_dir(temp_dir) else {
        return;
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !STALE_URL_HELPER_DIR_PREFIXES
            .iter()
            .any(|prefix| name_str.starts_with(prefix))
        {
            continue;
        }

        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() || meta.uid() != current_uid {
            continue;
        }

        let lock_path = path.join(SESSION_DIR_LOCK_FILE);
        let Ok(lock_file) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
        else {
            continue;
        };
        let Ok(lock_meta) = lock_file.metadata() else {
            continue;
        };
        if !lock_meta.file_type().is_file() || lock_meta.uid() != current_uid {
            continue;
        }

        // If another live supervisor holds the lock, try_lock returns WouldBlock.
        // Hold `lock_file` across remove_dir_all so concurrent startups do not race.
        if lock_file.try_lock().is_ok() {
            if let Err(err) = std::fs::remove_dir_all(&path) {
                debug!(
                    "failed to sweep stale URL helper dir {}: {err}",
                    path.display()
                );
            } else {
                debug!("swept stale URL helper dir {}", path.display());
            }
        }
    }
}

/// Create a temporary directory containing an `open` shim script on macOS.
///
/// The shim intercepts calls to `open` (which the Node.js `open` package
/// uses on macOS) and routes URL arguments through `nono open-url-helper`.
/// Non-URL arguments are passed through to `/usr/bin/open` so that
/// non-browser `open` invocations (e.g. opening files) still work.
///
/// Returns the path to the shim directory, or `None` on failure.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct BrowserShim {
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    dir: tempfile::TempDir,
    launcher: std::path::PathBuf,
    // Declared after `dir` so normal Drop removes `dir` before releasing the lock.
    _lock: Option<std::fs::File>,
}

#[cfg(target_os = "linux")]
fn create_linux_browser_shim(
    nono_exe: &std::path::Path,
    supervisor_socket_path: &std::path::Path,
) -> Option<BrowserShim> {
    use std::os::unix::fs::PermissionsExt;

    let shim_dir = tempfile::Builder::new()
        .prefix("nono-browser-")
        .tempdir()
        .ok()?;
    let shim_dir_path = shim_dir.path();
    let lock = acquire_session_dir_lock(shim_dir_path);

    let helper_path = shim_dir_path.join("nono-open-url-helper");
    if std::fs::copy(nono_exe, &helper_path).is_err() {
        return None;
    }
    if std::fs::set_permissions(&helper_path, std::fs::Permissions::from_mode(0o755)).is_err() {
        return None;
    }

    let launcher_path = shim_dir_path.join("nono-browser");
    let quoted_helper = shell_quote(&helper_path.display().to_string());
    let quoted_socket_path = shell_quote(&supervisor_socket_path.display().to_string());
    let script = format!(
        r#"#!/bin/sh
NONO_SUPERVISOR_PATH={quoted_socket_path} exec {quoted_helper} open-url-helper "$@"
"#
    );

    if std::fs::write(&launcher_path, script).is_err() {
        return None;
    }
    if std::fs::set_permissions(&launcher_path, std::fs::Permissions::from_mode(0o755)).is_err() {
        return None;
    }

    Some(BrowserShim {
        dir: shim_dir,
        launcher: launcher_path,
        _lock: lock,
    })
}

#[cfg(target_os = "macos")]
fn create_open_shim(
    nono_exe: &std::path::Path,
    supervisor_socket_path: &std::path::Path,
) -> Option<BrowserShim> {
    use std::os::unix::fs::PermissionsExt;

    let shim_dir = tempfile::Builder::new()
        .prefix("nono-shim-")
        .tempdir()
        .ok()?;
    let shim_dir_path = shim_dir.path();
    let lock = acquire_session_dir_lock(shim_dir_path);

    // Keep the helper inside the shim directory so it is always readable and
    // executable under the sandbox's temp-dir allowlist, regardless of where
    // the original `nono` binary was launched from.
    let helper_path = shim_dir_path.join("nono-open-url-helper");
    if std::fs::copy(nono_exe, &helper_path).is_err() {
        return None;
    }
    if std::fs::set_permissions(&helper_path, std::fs::Permissions::from_mode(0o755)).is_err() {
        return None;
    }

    let shim_path = shim_dir_path.join("open");
    let quoted_helper = shell_quote(&helper_path.display().to_string());
    let quoted_socket_path = shell_quote(&supervisor_socket_path.display().to_string());

    // The shim script scans all arguments for the first URL-like value. If one
    // is present, delegate to nono open-url-helper. Otherwise fall through to
    // /usr/bin/open for non-URL uses (opening files, apps, etc.).
    let script = format!(
        r#"#!/bin/sh
# nono URL open shim — intercepts `open` calls for browser URL delegation
url_arg=""
for arg in "$@"; do
    case "$arg" in
        http://*|https://*)
            url_arg="$arg"
            break
            ;;
    esac
done

if [ -n "$url_arg" ]; then
    NONO_SUPERVISOR_PATH={quoted_socket_path} exec {quoted_helper} open-url-helper "$url_arg"
else
    exec /usr/bin/open "$@"
fi
"#
    );

    if std::fs::write(&shim_path, script).is_err() {
        return None;
    }
    if std::fs::set_permissions(&shim_path, std::fs::Permissions::from_mode(0o755)).is_err() {
        return None;
    }

    Some(BrowserShim {
        dir: shim_dir,
        launcher: shim_path,
        _lock: lock,
    })
}

/// Shell-quote a string for safe embedding in `sh -c` commands.
/// If the string contains no special characters, returns it unchanged.
/// Otherwise wraps it in single quotes, escaping embedded single quotes.
fn shell_quote(s: &str) -> String {
    // If the string is safe as-is, skip quoting
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))
    {
        return s.to_string();
    }
    // Single-quote the string, replacing ' with '\'' (end quote, escaped quote, start quote)
    let mut quoted = String::with_capacity(s.len() + 2);
    quoted.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

/// Generate a unique request ID from timestamp + monotonic counter.
#[cfg(target_os = "linux")]
fn unique_request_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0) as u64;
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);

    // Combine timestamp with monotonic counter for uniqueness
    format!("{:x}-{:x}", nanos, seq)
}

/// Resolve `/proc/self` and `/proc/thread-self` against the sandboxed child.
///
/// Without this rewrite, canonicalizing `/proc/self/...` in the supervisor would
/// resolve to the supervisor's procfs view instead of the child's.
fn resolve_procfs_path_for_child(
    path: &Path,
    procfs_context: Option<ProcfsAccessContext>,
) -> Result<PathBuf> {
    let Some(procfs_context) = procfs_context else {
        return Ok(path.to_path_buf());
    };

    let mut components = path.components();
    if components.next() != Some(Component::RootDir)
        || components.next() != Some(Component::Normal(OsStr::new("proc")))
    {
        return Ok(path.to_path_buf());
    }

    let Some(proc_component) = components.next() else {
        return Ok(path.to_path_buf());
    };

    let mut rewritten = PathBuf::from("/proc");
    match proc_component {
        Component::Normal(part) if part == OsStr::new("self") => {
            rewritten.push(procfs_context.process_pid.to_string());
        }
        Component::Normal(part) if part == OsStr::new("thread-self") => {
            let thread_pid = procfs_context.thread_pid.ok_or_else(|| {
                NonoError::SandboxInit(
                    "Cannot resolve /proc/thread-self without a requesting thread ID".to_string(),
                )
            })?;
            rewritten.push(procfs_context.process_pid.to_string());
            rewritten.push("task");
            rewritten.push(thread_pid.to_string());
        }
        _ => return Ok(path.to_path_buf()),
    }

    for component in components {
        match component {
            Component::Normal(part) => rewritten.push(part),
            Component::CurDir => rewritten.push("."),
            Component::ParentDir => rewritten.push(".."),
            Component::RootDir | Component::Prefix(_) => {}
        }
    }

    Ok(rewritten)
}

/// Enforce the supervisor's procfs deny rules before canonicalization.
///
/// This must run on the resolved procfs path before `canonicalize()`, because
/// procfs links such as `/proc/<pid>/fd/<n>` and `/proc/<pid>/cwd` would
/// otherwise erase their `/proc` provenance during resolution.
fn validate_procfs_access(
    resolved_path: &Path,
    procfs_context: Option<ProcfsAccessContext>,
) -> std::result::Result<(), OpenPathError> {
    const SELF_BLOCKED_PROC_NAMES: &[&str] =
        &["fd", "ns", "pagemap", "exe", "cwd", "root", "mountinfo"];

    let Some(suffix) = resolved_path
        .to_str()
        .and_then(|s| s.strip_prefix("/proc/"))
    else {
        return Ok(());
    };

    let allowed_pid = procfs_context.map(|ctx| ctx.process_pid.to_string());
    let components: Vec<&str> = suffix.split('/').collect();

    if components.is_empty() || !components[0].chars().all(|c| c.is_ascii_digit()) {
        return Ok(());
    }

    let (pid_component, sensitive_component) = if components.len() >= 4
        && components[1] == "task"
        && components[2].chars().all(|c| c.is_ascii_digit())
    {
        (components[0], components.get(3).copied())
    } else {
        (components[0], components.get(1).copied())
    };

    if allowed_pid.as_deref() != Some(pid_component) {
        return Err(OpenPathError::policy_blocked(format!(
            "Access to {} is blocked by policy",
            resolved_path.display(),
        )));
    }

    if let Some(component) = sensitive_component
        && SELF_BLOCKED_PROC_NAMES.contains(&component)
    {
        return Err(OpenPathError::policy_blocked(format!(
            "Access to {} is blocked by policy",
            resolved_path.display(),
        )));
    }

    Ok(())
}

/// Whether `path` is at or beneath one of the session's deny paths. Deny rules
/// win over approvals: a path they cover is never sent to an approval backend
/// and never opened on a grant.
fn is_under_deny_path(path: &Path, deny_paths: &[PathBuf]) -> bool {
    deny_paths.iter().any(|deny| path.starts_with(deny))
}

/// Deny paths as configured plus their canonical forms, so a request through
/// a symlink alias and a request for the symlink itself are both covered.
pub(crate) fn supervisor_deny_paths(deny_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::with_capacity(deny_paths.len() * 2);
    for deny in deny_paths {
        paths.push(deny.clone());
        if let Ok(canonical) = std::fs::canonicalize(deny)
            && canonical != *deny
        {
            paths.push(canonical);
        }
    }
    paths
}

/// Whether the procfs deny rules refuse `resolved_path` for this requester
/// regardless of any grant: another process's `/proc/<pid>`, or one of the
/// requester's own sensitive entries. An approval cannot change the outcome,
/// so the supervisor denies these without asking the approval backend.
///
/// Both forms are checked, as [`open_path_for_access`] does: the resolved path
/// keeps the provenance of procfs links such as `/proc/<pid>/cwd`, and the
/// canonical path removes `..` and symlink aliases such as
/// `/proc/<own-pid>/../<pid>/cmdline`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn procfs_access_never_grantable(
    resolved_path: &Path,
    canonical_path: &Path,
    procfs_context: ProcfsAccessContext,
) -> bool {
    [resolved_path, canonical_path].into_iter().any(|path| {
        validate_procfs_access(path, Some(procfs_context))
            .is_err_and(|error| error.is_policy_blocked())
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug)]
struct OpenPathError {
    errno: i32,
    message: String,
    policy_blocked: bool,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl OpenPathError {
    fn policy_blocked(message: String) -> Self {
        Self {
            errno: libc::EPERM,
            message,
            policy_blocked: true,
        }
    }

    fn io(message: String, source: &std::io::Error) -> Self {
        Self {
            errno: source.raw_os_error().unwrap_or(libc::EIO),
            message,
            policy_blocked: false,
        }
    }

    fn internal(message: String) -> Self {
        Self {
            errno: libc::EIO,
            message,
            policy_blocked: false,
        }
    }

    fn errno(&self) -> i32 {
        self.errno
    }

    fn is_policy_blocked(&self) -> bool {
        self.policy_blocked
    }
}

impl std::fmt::Display for OpenPathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for OpenPathError {}

/// Open a filesystem path with the requested access mode.
///
/// Used by the supervisor to open files on behalf of the sandboxed child
/// before passing the fd via `SCM_RIGHTS` or seccomp fd injection.
///
/// # Security
///
/// This function canonicalizes the path and re-checks it against protected
/// nono state roots AFTER resolution. This prevents symlink-based bypasses
/// where a child creates `/tmp/innocent -> ~/.nono` and requests access to the
/// innocuous alias.
///
/// File creation is intentionally disabled (`create(false)`) -- the
/// supervisor only grants access to existing files. File creation should
/// go through the initial capability set, not capability expansion.
fn open_path_for_access(
    path: &Path,
    access: &nono::AccessMode,
    protected_roots: &[PathBuf],
    deny_paths: &[PathBuf],
    trust_digest: Option<&str>,
    procfs_context: Option<ProcfsAccessContext>,
) -> std::result::Result<std::fs::File, OpenPathError> {
    let resolved_path = resolve_procfs_path_for_child(path, procfs_context)
        .map_err(|e| OpenPathError::internal(e.to_string()))?;

    validate_procfs_access(&resolved_path, procfs_context)?;

    // Canonicalize to resolve symlinks before opening. This ensures
    // we check and open the real target, not a symlink alias.
    let canonical = std::fs::canonicalize(&resolved_path).map_err(|e| {
        OpenPathError::io(
            format!(
                "Failed to canonicalize {} for access: {}",
                path.display(),
                e
            ),
            &e,
        )
    })?;
    // `..` and symlink aliases can name another process's entry through the
    // requester's own PID; validate what will actually be opened as well.
    validate_procfs_access(&canonical, procfs_context)?;

    if let Some(protected_root) =
        crate::protected_paths::overlapping_protected_root(&canonical, false, protected_roots)
    {
        return Err(OpenPathError::policy_blocked(format!(
            "Path {} resolves to {} which overlaps protected nono state root '{}'",
            path.display(),
            canonical.display(),
            protected_root.display(),
        )));
    }

    // Defense in depth: the approval paths refuse denied paths before asking,
    // but a grant must never open one either.
    if is_under_deny_path(path, deny_paths)
        || is_under_deny_path(&resolved_path, deny_paths)
        || is_under_deny_path(&canonical, deny_paths)
    {
        return Err(OpenPathError::policy_blocked(format!(
            "Path {} resolves to {} which is denied by policy",
            path.display(),
            canonical.display(),
        )));
    }

    let file = open_canonical_path_no_symlinks(&canonical, access).map_err(|e| {
        OpenPathError::io(
            format!(
                "Failed to open {} for {:?} access: {}",
                canonical.display(),
                access,
                e
            ),
            &e,
        )
    })?;

    // TOCTOU re-verification: if this file was trust-verified, re-compute the
    // digest from the opened fd and compare against the verification-time digest.
    // This closes the window between check_path() (which reads the file by path)
    // and open (which opens a potentially different file if an attacker performed
    // an atomic rename between the two operations).
    if let Some(expected_digest) = trust_digest {
        use sha2::Digest as _;
        use std::io::{Read, Seek};
        let mut hasher = sha2::Sha256::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = (&file).read(&mut buf).map_err(|e| {
                OpenPathError::io(
                    format!(
                        "Failed to read {} for digest re-check: {}",
                        canonical.display(),
                        e,
                    ),
                    &e,
                )
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let hash = hasher.finalize();
        let actual_digest: String = hash
            .iter()
            .flat_map(|b| {
                [
                    char::from_digit((u32::from(*b) >> 4) & 0xF, 16).unwrap_or('0'),
                    char::from_digit(u32::from(*b) & 0xF, 16).unwrap_or('0'),
                ]
            })
            .collect();
        if actual_digest != expected_digest {
            return Err(OpenPathError::policy_blocked(format!(
                "Instruction file {} was modified between trust verification and open \
                 (expected digest {}, got {}). Possible TOCTOU attack.",
                path.display(),
                expected_digest,
                actual_digest,
            )));
        }
        // Seek back to start so the child reads from the beginning
        (&file).seek(std::io::SeekFrom::Start(0)).map_err(|e| {
            OpenPathError::io(
                format!(
                    "Failed to seek {} after digest re-check: {}",
                    canonical.display(),
                    e,
                ),
                &e,
            )
        })?;
    }

    Ok(file)
}

/// Open a canonical absolute path by traversing path components using `openat`.
///
/// Every component is opened with `O_NOFOLLOW` to prevent symlink substitution
/// between canonicalization and open time (TOCTOU).
fn open_canonical_path_no_symlinks(
    canonical: &std::path::Path,
    access: &nono::AccessMode,
) -> std::io::Result<std::fs::File> {
    use std::os::unix::ffi::OsStrExt;

    if !canonical.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "canonical path must be absolute",
        ));
    }

    let components: Vec<_> = canonical
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(part) => Some(part),
            _ => None,
        })
        .collect();

    if components.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot open root path",
        ));
    }

    // Start resolution from the real root directory.
    let root = CString::new("/")
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path"))?;
    let root_fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };

    for part in &components[..components.len() - 1] {
        let c_part = CString::new(part.as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path"))?;
        let next_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_part.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
    }

    let flags = match access {
        nono::AccessMode::Read => libc::O_RDONLY,
        nono::AccessMode::Write => libc::O_WRONLY,
        nono::AccessMode::ReadWrite => libc::O_RDWR,
    } | libc::O_NOFOLLOW
        | libc::O_CLOEXEC;

    let leaf = CString::new(components[components.len() - 1].as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path"))?;
    let file_fd = unsafe { libc::openat(dir_fd.as_raw_fd(), leaf.as_ptr(), flags) };
    if file_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let file_fd = unsafe { OwnedFd::from_raw_fd(file_fd) };
    Ok(std::fs::File::from(file_fd))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::termios::{
        ControlFlags, InputFlags, LocalFlags, OutputFlags, SpecialCharacterIndices,
    };

    fn env_strings(env_c: &[CString]) -> Vec<String> {
        env_c
            .iter()
            .map(|c| c.to_string_lossy().into_owned())
            .collect()
    }

    /// Issue #1504: argv elements are byte strings on Unix, so an argument that
    /// is not valid UTF-8 must reach `execve` unchanged rather than being
    /// lossily rewritten to U+FFFD.
    #[test]
    fn build_execve_argv_preserves_non_utf8_bytes() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStrExt;

        let program_c = CString::new("/bin/echo").expect("program cstring");
        let raw = OsStr::from_bytes(b"pre\xffpost").to_os_string();
        let args = vec![OsString::from("plain"), raw];

        let argv = build_execve_argv(&program_c, &args).expect("build argv");

        assert_eq!(argv.len(), 3, "program plus both arguments");
        assert_eq!(argv[0].as_bytes(), b"/bin/echo");
        assert_eq!(argv[1].as_bytes(), b"plain");
        assert_eq!(
            argv[2].as_bytes(),
            b"pre\xffpost",
            "non-UTF-8 argument must survive byte-for-byte"
        );
        assert!(
            !argv[2]
                .as_bytes()
                .windows(3)
                .any(|w| w == [0xef, 0xbf, 0xbd]),
            "argument must not contain the U+FFFD replacement character"
        );
    }

    /// An embedded NUL cannot be represented in argv, so it is the one input
    /// that must be rejected rather than forwarded.
    #[test]
    fn build_execve_argv_rejects_embedded_nul() {
        use std::ffi::OsString;

        let program_c = CString::new("/bin/echo").expect("program cstring");
        let args = vec![OsString::from("bad\0arg")];

        assert!(build_execve_argv(&program_c, &args).is_err());
    }

    #[test]
    fn push_set_vars_appends_new_keys() {
        let mut env_c = vec![CString::new("HOME=/home/x").expect("cstring")];
        let set_vars = vec![("RUST_LOG".to_string(), "debug".to_string())];
        push_set_vars(&mut env_c, &set_vars, &[]);
        assert_eq!(env_strings(&env_c), vec!["HOME=/home/x", "RUST_LOG=debug"]);
    }

    #[test]
    fn push_set_vars_keeps_empty_value() {
        // Set-but-empty differs from unset: Claude Code's Keychain lookup
        // depends on CLAUDE_SECURESTORAGE_CONFIG_DIR="" reaching the child.
        let mut env_c = Vec::new();
        let set_vars = vec![("CLAUDE_SECURESTORAGE_CONFIG_DIR".to_string(), String::new())];
        push_set_vars(&mut env_c, &set_vars, &[]);
        assert_eq!(
            env_strings(&env_c),
            vec!["CLAUDE_SECURESTORAGE_CONFIG_DIR="]
        );
    }

    #[test]
    fn push_set_vars_overrides_inherited_host_var_without_duplicating() {
        // An inherited host var with the same key must be replaced, not duplicated.
        let mut env_c = vec![
            CString::new("PRE=1").expect("cstring"),
            CString::new("RUST_LOG=info").expect("cstring"),
            CString::new("POST=2").expect("cstring"),
        ];
        let set_vars = vec![("RUST_LOG".to_string(), "debug".to_string())];
        push_set_vars(&mut env_c, &set_vars, &[]);
        // Exactly one RUST_LOG entry, carrying the set_vars value.
        let entries = env_strings(&env_c);
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.starts_with("RUST_LOG="))
                .count(),
            1
        );
        assert!(entries.contains(&"RUST_LOG=debug".to_string()));
        assert!(entries.contains(&"PRE=1".to_string()));
        assert!(entries.contains(&"POST=2".to_string()));
    }

    #[test]
    fn push_set_vars_skips_keys_overridden_by_env_vars() {
        // A key also set via env_vars (credentials) is skipped entirely, so
        // env_vars wins and there is no duplicate. The inherited host entry is
        // left for env_vars (appended later) to override.
        let mut env_c = vec![CString::new("TOKEN=host").expect("cstring")];
        let set_vars = vec![("TOKEN".to_string(), "from_set_vars".to_string())];
        let env_vars = vec![("TOKEN", "from_credentials")];
        push_set_vars(&mut env_c, &set_vars, &env_vars);
        // set_vars did not push its value...
        let entries = env_strings(&env_c);
        assert!(!entries.contains(&"TOKEN=from_set_vars".to_string()));
        // ...and did not duplicate the key.
        assert_eq!(
            entries.iter().filter(|e| e.starts_with("TOKEN=")).count(),
            1
        );
    }

    #[test]
    fn push_set_vars_does_not_substring_match_other_keys() {
        // PATH must not be removed when set_vars sets PA (prefix-collision guard).
        let mut env_c = vec![CString::new("PATH=/usr/bin").expect("cstring")];
        let set_vars = vec![("PA".to_string(), "x".to_string())];
        push_set_vars(&mut env_c, &set_vars, &[]);
        let entries = env_strings(&env_c);
        assert!(entries.contains(&"PATH=/usr/bin".to_string()));
        assert!(entries.contains(&"PA=x".to_string()));
    }

    #[test]
    fn test_output_contains_tool_sandbox_policy_denial() {
        assert!(output_contains_tool_sandbox_policy_denial(
            "nono: command policy denied git: Command 'git' is blocked: entrypoint missing\n"
        ));
        assert!(output_contains_tool_sandbox_policy_denial(
            "  nono: command policy denied ssh: Command 'ssh' is blocked: explicit_deny\n"
        ));
        assert!(!output_contains_tool_sandbox_policy_denial(
            "git: fatal: could not read from remote repository\n"
        ));
    }

    #[test]
    fn test_tool_sandbox_policy_denial_suppresses_redundant_footer() {
        assert!(should_suppress_diagnostics_for_tool_sandbox_denial(0, true));
        assert!(should_suppress_diagnostics_for_tool_sandbox_denial(1, true));
        assert!(!should_suppress_diagnostics_for_tool_sandbox_denial(
            0, false
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_linux_child_requires_dumpable_only_for_seccomp_driven_features() {
        assert!(
            !SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: false,
                af_unix_mediation: false,
                proc_comm_notify: false,
            }
            .child_requires_dumpable()
        );
        assert!(
            SeccompPolicy {
                capability_elevation: true,
                proxy_fallback: false,
                af_unix_mediation: false,
                proc_comm_notify: false,
            }
            .child_requires_dumpable()
        );
        assert!(
            SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            }
            .child_requires_dumpable()
        );
        assert!(
            SeccompPolicy {
                capability_elevation: true,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            }
            .child_requires_dumpable()
        );
        assert!(
            SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: false,
                af_unix_mediation: false,
                proc_comm_notify: true,
            }
            .child_requires_dumpable()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_linux_seccomp_policy_combines_file_expansion_and_network_fallback() {
        let policy = SeccompPolicy {
            capability_elevation: true,
            proxy_fallback: true,
            af_unix_mediation: false,
            proc_comm_notify: false,
        };

        assert!(policy.needs_openat_notify());
        assert!(policy.needs_network_notify());
        assert!(policy.child_requires_dumpable());
    }

    #[test]
    fn test_exec_strategy_default_is_supervised() {
        assert_eq!(ExecStrategy::default(), ExecStrategy::Supervised);
    }

    #[test]
    fn test_configure_startup_prompt_termios_restores_cooked_input() {
        let mut termios = unsafe { std::mem::zeroed::<nix::sys::termios::Termios>() };
        termios.input_flags = InputFlags::IGNBRK | InputFlags::INLCR | InputFlags::IGNCR;
        termios.output_flags = OutputFlags::empty();
        termios.local_flags = LocalFlags::empty();
        termios.control_flags = ControlFlags::CSIZE | ControlFlags::PARENB;
        termios.control_chars[SpecialCharacterIndices::VMIN as usize] = 0;
        termios.control_chars[SpecialCharacterIndices::VTIME as usize] = 9;

        crate::profile_save_runtime::configure_prompt_termios(&mut termios);

        assert!(
            termios
                .input_flags
                .contains(InputFlags::ICRNL | InputFlags::IXON)
        );
        assert!(
            !termios
                .input_flags
                .intersects(InputFlags::IGNBRK | InputFlags::INLCR | InputFlags::IGNCR)
        );
        assert!(termios.output_flags.contains(OutputFlags::OPOST));
        assert!(termios.local_flags.contains(
            LocalFlags::ECHO
                | LocalFlags::ECHONL
                | LocalFlags::ICANON
                | LocalFlags::ISIG
                | LocalFlags::IEXTEN
        ));
        assert!(!termios.control_flags.contains(ControlFlags::PARENB));
        assert!(termios.control_flags.contains(ControlFlags::CS8));
        assert_eq!(
            termios.control_chars[SpecialCharacterIndices::VMIN as usize],
            1
        );
        assert_eq!(
            termios.control_chars[SpecialCharacterIndices::VTIME as usize],
            0
        );
    }

    #[test]
    fn test_session_diagnostic_report_matches_denial_sources() {
        let denials = vec![DenialRecord {
            path: PathBuf::from("/tmp/secret.txt"),
            access: nono::AccessMode::Read,
            reason: DenialReason::UserDenied,
        }];
        let ipc_denials = vec![nono::IpcDenialRecord::new(
            "/run/user/1000/bus".to_string(),
            "connect".to_string(),
            "no matching unix_socket capability".to_string(),
            Some(nono::NonoRemediation::GrantUnixSocket {
                path: PathBuf::from("/run/user/1000/bus"),
                bind: false,
            }),
        )];
        let violations = vec![nono::SandboxViolation {
            operation: "file-read-data".to_string(),
            target: Some("/etc/hosts".to_string()),
        }];

        let report = SessionDiagnosticReport::from_session(1, denials, ipc_denials, violations);

        assert_eq!(report.exit_code, 1);
        assert_eq!(
            report.denials.len(),
            2,
            "filesystem violations merge into denials"
        );
        assert_eq!(report.ipc_denials.len(), 1);
        assert_eq!(report.violations.len(), 1);
        assert_eq!(report.diagnostics.len(), 3);
        assert_eq!(
            report
                .diagnostics
                .iter()
                .filter(|d| d.code == nono::NonoDiagnosticCode::SandboxDeniedPath)
                .count(),
            2,
            "expected path diagnostics for logged denial and filesystem violation"
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == nono::NonoDiagnosticCode::SandboxDeniedUnixSocket)
        );
        assert!(
            report
                .denials
                .iter()
                .any(|d| d.path == Path::new("/tmp/secret.txt"))
        );
        assert!(
            report
                .denials
                .iter()
                .any(|d| d.path == Path::new("/etc/hosts"))
        );
    }

    #[test]
    fn test_startup_timeout_requires_noninteractive_pty() {
        assert!(!startup_timeout_should_terminate(None));
        assert!(!startup_timeout_should_terminate(Some(true)));
        assert!(startup_timeout_should_terminate(Some(false)));
    }

    #[test]
    fn test_diagnostic_footer_triggers_on_successful_sandbox_violation() {
        let violations = vec![nono::SandboxViolation {
            operation: "file-read-data".to_string(),
            target: Some("/tmp/secret.txt".to_string()),
        }];
        let denials = Vec::new();
        let observation = crate::diagnostic::ErrorObservation::default();

        assert!(should_print_diagnostic_footer(
            false,
            0,
            &denials,
            &[],
            &violations,
            &observation,
        ));
        assert!(!should_print_diagnostic_footer(
            true,
            0,
            &denials,
            &[],
            &violations,
            &observation,
        ));
    }

    #[test]
    fn test_profile_save_prompt_triggers_on_policy_explanation_with_zero_exit() {
        let explanations = vec![crate::diagnostic::PolicyExplanation {
            path: PathBuf::from("/tmp/secret.txt"),
            access: nono::AccessMode::Read,
            reason: "path_not_granted".to_string(),
        }];
        let observation = crate::diagnostic::ErrorObservation::default();

        assert!(should_offer_profile_save(
            false,
            0,
            &explanations,
            &observation,
            &[],
            &[],
        ));
    }

    #[test]
    fn test_profile_save_prompt_triggers_on_user_preferences_violation_with_zero_exit() {
        let explanations = Vec::new();
        let observation = crate::diagnostic::ErrorObservation::default();
        let violations = vec![nono::SandboxViolation {
            operation: "user-preference-read".to_string(),
            target: Some("kcfpreferencesanyapplication".to_string()),
        }];

        assert!(should_offer_profile_save(
            false,
            0,
            &explanations,
            &observation,
            &violations,
            &[],
        ));
    }

    #[test]
    fn test_suppressed_system_service_violations_do_not_offer_profile_save() {
        let explanations = Vec::new();
        let observation = crate::diagnostic::ErrorObservation::default();
        let violations = vec![nono::SandboxViolation {
            operation: "forbidden-exec-sugid".to_string(),
            target: None,
        }];
        let suppressed = vec!["forbidden-exec-sugid".to_string()];
        let visible = filter_suppressed_system_service_violations(&violations, &suppressed);

        assert!(visible.is_empty());
        assert!(!should_offer_profile_save(
            false,
            0,
            &explanations,
            &observation,
            &visible,
            &[],
        ));
    }

    #[test]
    fn test_keychain_mach_violation_adds_profile_save_explanation() {
        let _env_lock = crate::test_env::ENV_LOCK.lock().expect("env lock");
        let temp_home = tempfile::TempDir::new().expect("temp home");
        let home = temp_home.path().canonicalize().expect("canonical home");
        let _env =
            crate::test_env::EnvVarGuard::set_all(&[("HOME", home.to_str().expect("home path"))]);
        let keychain = home.join("Library/Keychains/login.keychain-db");
        std::fs::create_dir_all(keychain.parent().expect("keychain parent")).expect("mkdir");
        std::fs::write(&keychain, b"db").expect("write keychain fixture");

        let violations = vec![nono::SandboxViolation {
            operation: "mach-lookup".to_string(),
            target: Some("com.apple.SecurityServer".to_string()),
        }];

        let explanations = build_policy_explanations(&[], &violations, &nono::CapabilitySet::new());

        let explanation = explanations
            .iter()
            .find(|explanation| explanation.path == keychain)
            .expect("keychain explanation");
        assert_eq!(explanation.access, nono::AccessMode::Read);
        #[cfg(target_os = "macos")]
        assert_eq!(explanation.reason, "sensitive_path");
    }

    #[test]
    fn test_profile_save_prompt_triggers_on_url_denial_with_zero_exit() {
        use nono::UrlDenialReason;

        let explanations = Vec::new();
        let observation = crate::diagnostic::ErrorObservation::default();
        let url_denials = vec![UrlDenialRecord {
            origin: "https://accounts.google.com".to_string(),
            reason: UrlDenialReason::OriginNotAllowed,
        }];

        // Fixable URL denial must trigger save prompt even with exit code 0
        assert!(should_offer_profile_save(
            false,
            0,
            &explanations,
            &observation,
            &[],
            &url_denials,
        ));

        // No URL denials (and no other signal) must NOT trigger save prompt.
        // Non-fixable denials never become records, so the empty slice models
        // a run where only non-fixable URL opens were rejected.
        assert!(!should_offer_profile_save(
            false,
            0,
            &explanations,
            &observation,
            &[],
            &[],
        ));
    }

    #[test]
    fn test_record_url_denial_dedupes_repeated_records() {
        let mut denials = Vec::new();
        let record = UrlDenialRecord {
            origin: "https://accounts.google.com".to_string(),
            reason: UrlDenialReason::OriginNotAllowed,
        };

        // A child polling the same blocked URL must not fill the buffer with
        // identical records.
        for _ in 0..100 {
            record_url_denial(&mut denials, record.clone());
        }
        assert_eq!(denials.len(), 1);

        // Distinct records are still recorded.
        record_url_denial(
            &mut denials,
            UrlDenialRecord {
                origin: String::new(),
                reason: UrlDenialReason::LocalhostNotAllowed,
            },
        );
        assert_eq!(denials.len(), 2);
    }

    #[test]
    fn test_profile_save_prompt_preserves_nonzero_exit_behavior() {
        let explanations = Vec::new();
        let observation = crate::diagnostic::ErrorObservation::default();

        assert!(should_offer_profile_save(
            false,
            1,
            &explanations,
            &observation,
            &[],
            &[],
        ));
        assert!(!should_offer_profile_save(
            true,
            1,
            &explanations,
            &observation,
            &[],
            &[],
        ));
    }

    #[test]
    fn profile_save_failure_preserves_child_exit_code() {
        let result = Err(NonoError::LearnError("unable to save profile".to_string()));

        assert_eq!(preserve_child_exit_after_profile_save(result, 0), 0);
        assert_eq!(preserve_child_exit_after_profile_save(Ok(()), 42), 42);
    }

    #[test]
    fn test_exec_strategy_variants() {
        assert_ne!(ExecStrategy::Direct, ExecStrategy::Supervised);
    }

    #[test]
    fn test_dangerous_env_vars_linker_injection() {
        assert!(is_dangerous_env_var("LD_PRELOAD"));
        assert!(is_dangerous_env_var("LD_LIBRARY_PATH"));
        assert!(is_dangerous_env_var("LD_AUDIT"));
        assert!(is_dangerous_env_var("DYLD_INSERT_LIBRARIES"));
        assert!(is_dangerous_env_var("DYLD_LIBRARY_PATH"));
        assert!(is_dangerous_env_var("DYLD_FRAMEWORK_PATH"));
    }

    #[test]
    fn test_dangerous_env_vars_shell_injection() {
        assert!(is_dangerous_env_var("BASH_ENV"));
        assert!(is_dangerous_env_var("ENV"));
        assert!(is_dangerous_env_var("CDPATH"));
        assert!(is_dangerous_env_var("GLOBIGNORE"));
        assert!(is_dangerous_env_var("BASH_FUNC_foo%%"));
        assert!(is_dangerous_env_var("PROMPT_COMMAND"));
    }

    #[test]
    fn test_dangerous_env_vars_interpreter_injection() {
        assert!(is_dangerous_env_var("PYTHONSTARTUP"));
        assert!(is_dangerous_env_var("PYTHONPATH"));
        assert!(is_dangerous_env_var("NODE_OPTIONS"));
        assert!(is_dangerous_env_var("NODE_PATH"));
        assert!(is_dangerous_env_var("PERL5OPT"));
        assert!(is_dangerous_env_var("PERL5LIB"));
        assert!(is_dangerous_env_var("RUBYOPT"));
        assert!(is_dangerous_env_var("RUBYLIB"));
        assert!(is_dangerous_env_var("GEM_PATH"));
        assert!(is_dangerous_env_var("GEM_HOME"));
    }

    #[test]
    fn test_dangerous_env_vars_jvm_dotnet_go() {
        assert!(is_dangerous_env_var("JAVA_TOOL_OPTIONS"));
        assert!(is_dangerous_env_var("_JAVA_OPTIONS"));
        assert!(is_dangerous_env_var("DOTNET_STARTUP_HOOKS"));
        assert!(is_dangerous_env_var("GOFLAGS"));
    }

    #[test]
    fn test_dangerous_env_vars_shell_ifs() {
        assert!(is_dangerous_env_var("IFS"));
    }

    #[test]
    fn test_exec_strategy_supervised_selection() {
        let strategy = ExecStrategy::Supervised;
        assert_eq!(strategy, ExecStrategy::Supervised);
        assert_ne!(ExecStrategy::Supervised, ExecStrategy::Direct);
    }

    #[test]
    fn test_safe_env_vars_allowed() {
        assert!(!is_dangerous_env_var("HOME"));
        assert!(!is_dangerous_env_var("PATH"));
        assert!(!is_dangerous_env_var("SHELL"));
        assert!(!is_dangerous_env_var("TERM"));
        assert!(!is_dangerous_env_var("LANG"));
        assert!(!is_dangerous_env_var("USER"));
        assert!(!is_dangerous_env_var("TMPDIR"));
        assert!(!is_dangerous_env_var("EDITOR"));
        assert!(!is_dangerous_env_var("XDG_CONFIG_HOME"));
        assert!(!is_dangerous_env_var("CARGO_HOME"));
        assert!(!is_dangerous_env_var("RUST_LOG"));
        assert!(!is_dangerous_env_var("SSH_AUTH_SOCK"));
    }

    #[test]
    fn test_record_denial_is_capped() {
        let mut denials = Vec::new();
        for _ in 0..(MAX_DENIAL_RECORDS + 10) {
            record_denial(
                &mut denials,
                DenialRecord {
                    path: "/tmp/test".into(),
                    access: nono::AccessMode::Read,
                    reason: DenialReason::PolicyBlocked,
                },
            );
        }
        assert_eq!(denials.len(), MAX_DENIAL_RECORDS);
    }

    #[test]
    fn test_resolve_procfs_self_for_child() {
        let path = resolve_procfs_path_for_child(
            Path::new("/proc/self/maps"),
            Some(ProcfsAccessContext::new(4242, Some(4343))),
        );
        assert_eq!(path.ok(), Some(PathBuf::from("/proc/4242/maps")));
    }

    #[test]
    fn test_resolve_procfs_thread_self_for_child() {
        let path = resolve_procfs_path_for_child(
            Path::new("/proc/thread-self/maps"),
            Some(ProcfsAccessContext::new(4242, Some(4343))),
        );
        assert_eq!(path.ok(), Some(PathBuf::from("/proc/4242/task/4343/maps")));
    }

    #[test]
    fn test_resolve_procfs_thread_self_requires_thread_context() {
        let result = resolve_procfs_path_for_child(
            Path::new("/proc/thread-self/maps"),
            Some(ProcfsAccessContext::new(4242, None)),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_procfs_access_allows_child_sensitive_proc_path() {
        let result = validate_procfs_access(
            Path::new("/proc/4242/maps"),
            Some(ProcfsAccessContext::new(4242, Some(4343))),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_procfs_access_blocks_foreign_sensitive_proc_path() {
        let result = validate_procfs_access(
            Path::new("/proc/1/maps"),
            Some(ProcfsAccessContext::new(4242, Some(4343))),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_procfs_access_allows_child_task_sensitive_proc_path() {
        let result = validate_procfs_access(
            Path::new("/proc/4242/task/9999/maps"),
            Some(ProcfsAccessContext::new(4242, Some(4343))),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_procfs_access_blocks_foreign_proc_fd_path() {
        let result = validate_procfs_access(
            Path::new("/proc/1/fd/3"),
            Some(ProcfsAccessContext::new(4242, Some(4343))),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_deny_paths_cover_the_path_and_its_descendants_only() {
        let deny = vec![
            PathBuf::from("/home/u/.zprofile"),
            PathBuf::from("/home/u/.aws"),
        ];
        assert!(is_under_deny_path(Path::new("/home/u/.zprofile"), &deny));
        assert!(is_under_deny_path(
            Path::new("/home/u/.aws/credentials"),
            &deny
        ));
        // Component-wise: a sibling sharing a prefix is not covered.
        assert!(!is_under_deny_path(
            Path::new("/home/u/.zprofile.bak"),
            &deny
        ));
        assert!(!is_under_deny_path(Path::new("/home/u/.awsx"), &deny));
        assert!(!is_under_deny_path(Path::new("/home/u/project"), &deny));
    }

    #[test]
    fn test_granted_open_refuses_denied_paths_including_symlink_aliases() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secret = dir.path().join(".zprofile");
        std::fs::write(&secret, "secret").expect("write secret");
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&secret, &alias).expect("symlink");
        let allowed = dir.path().join("allowed");
        std::fs::write(&allowed, "ok").expect("write allowed");

        let deny = supervisor_deny_paths(std::slice::from_ref(&secret));
        let open = |path: &Path| {
            open_path_for_access(path, &nono::AccessMode::Read, &[], &deny, None, None)
        };

        let direct = open(&secret).expect_err("denied path must not open");
        assert!(direct.is_policy_blocked());
        let via_alias = open(&alias).expect_err("alias of a denied path must not open");
        assert!(via_alias.is_policy_blocked());
        assert!(
            open(&allowed).is_ok(),
            "paths outside the deny set still open on a grant"
        );
    }

    #[test]
    fn test_procfs_access_never_grantable_for_foreign_or_sensitive_entries() {
        let context = ProcfsAccessContext::new(4242, Some(4343));
        // Another process: process enumeration reads like these can never be granted.
        assert!(procfs_access_never_grantable(
            Path::new("/proc/1015"),
            Path::new("/proc/1015"),
            context
        ));
        assert!(procfs_access_never_grantable(
            Path::new("/proc/1/cmdline"),
            Path::new("/proc/1/cmdline"),
            context
        ));
        assert!(procfs_access_never_grantable(
            Path::new("/proc/1/task/2/stat"),
            Path::new("/proc/1/task/2/stat"),
            context
        ));
        // The requester's own sensitive entries stay blocked too.
        assert!(procfs_access_never_grantable(
            Path::new("/proc/4242/fd/3"),
            Path::new("/proc/4242/fd/3"),
            context
        ));
        // Everything else still follows the normal grant and approval path.
        assert!(!procfs_access_never_grantable(
            Path::new("/proc/4242/status"),
            Path::new("/proc/4242/status"),
            context
        ));
        assert!(!procfs_access_never_grantable(
            Path::new("/proc/cpuinfo"),
            Path::new("/proc/cpuinfo"),
            context
        ));
        assert!(!procfs_access_never_grantable(
            Path::new("/proc"),
            Path::new("/proc"),
            context
        ));
        assert!(!procfs_access_never_grantable(
            Path::new("/home/user/file"),
            Path::new("/home/user/file"),
            context
        ));
    }

    #[test]
    fn test_procfs_access_never_grantable_through_parent_traversal() {
        let context = ProcfsAccessContext::new(4242, Some(4343));
        // The raw form names the requester's own PID; canonicalization reveals
        // another process's entry.
        assert!(procfs_access_never_grantable(
            Path::new("/proc/4242/../1/cmdline"),
            Path::new("/proc/1/cmdline"),
            context
        ));
        // A link that canonicalizes outside /proc keeps its raw-form block.
        assert!(procfs_access_never_grantable(
            Path::new("/proc/1/cwd"),
            Path::new("/home/user"),
            context
        ));
        // Traversal that lands back on the requester's own entry is still allowed.
        assert!(!procfs_access_never_grantable(
            Path::new("/proc/4242/../4242/status"),
            Path::new("/proc/4242/status"),
            context
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_open_path_for_access_blocks_parent_traversal_to_foreign_proc_entry() {
        let own_pid = std::process::id();
        let context = ProcfsAccessContext::new(own_pid, None);
        let traversal = PathBuf::from(format!("/proc/{own_pid}/../1/cmdline"));
        let error = open_path_for_access(
            &traversal,
            &nono::AccessMode::Read,
            &[],
            &[],
            None,
            Some(context),
        )
        .expect_err("a foreign procfs entry must not open through traversal");
        assert!(error.is_policy_blocked());

        // The requester's own entries still open.
        let own = PathBuf::from(format!("/proc/{own_pid}/status"));
        assert!(
            open_path_for_access(&own, &nono::AccessMode::Read, &[], &[], None, Some(context))
                .is_ok()
        );
    }

    #[test]
    fn test_validate_procfs_access_blocks_child_proc_fd_path() {
        let result = validate_procfs_access(
            Path::new("/proc/4242/fd/3"),
            Some(ProcfsAccessContext::new(4242, Some(4343))),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_procfs_access_blocks_foreign_proc_cwd_path_before_canonicalization() {
        let result = validate_procfs_access(
            Path::new("/proc/1/cwd"),
            Some(ProcfsAccessContext::new(4242, Some(4343))),
        );
        assert!(result.is_err());
    }

    // --- Grandchild procfs regression tests (issue #602) ---
    //
    // When bun is a grandchild (nono→sh→bun), notifying_tgid=bun's PID (e.g. 1001),
    // not the direct child sh's PID (e.g. 1000). These tests verify the fix uses
    // the correct PID for /proc/self resolution and access validation.

    #[test]
    fn test_resolve_procfs_self_for_grandchild_tgid() {
        // After the fix, process_pid=notifying_tgid=1001 (bun).
        // /proc/self/maps must resolve to /proc/1001/maps, not /proc/1000/maps.
        let path = resolve_procfs_path_for_child(
            Path::new("/proc/self/maps"),
            Some(ProcfsAccessContext::new(1001, Some(1001))),
        );
        assert_eq!(path.ok(), Some(PathBuf::from("/proc/1001/maps")));
    }

    #[test]
    fn test_validate_procfs_access_allows_grandchild_own_path() {
        // notifying_tgid=1001 (bun): accessing /proc/1001/maps is allowed.
        let result = validate_procfs_access(
            Path::new("/proc/1001/maps"),
            Some(ProcfsAccessContext::new(1001, Some(1001))),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_procfs_access_blocks_grandchild_accessing_sibling() {
        // notifying_tgid=1001 (bun): accessing /proc/1000/maps (sh's maps) is blocked.
        // This verifies the fix does NOT allow cross-process procfs reads.
        let result = validate_procfs_access(
            Path::new("/proc/1000/maps"),
            Some(ProcfsAccessContext::new(1001, Some(1001))),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_procfs_self_wrong_pid_demonstrates_bug() {
        // Demonstrates the pre-fix bug: if process_pid=1000 (sh) but the requesting
        // process is bun (1001), /proc/self/maps incorrectly resolves to /proc/1000/maps.
        // After the fix, process_pid is always notifying_tgid, so this construction
        // would never be used for bun's request.
        let path = resolve_procfs_path_for_child(
            Path::new("/proc/self/maps"),
            Some(ProcfsAccessContext::new(1000, Some(1001))), // broken: sh's PID for bun's request
        );
        // This produces the wrong path (sh's maps instead of bun's maps).
        assert_eq!(path.ok(), Some(PathBuf::from("/proc/1000/maps")));
    }

    /// Verify that the supervisor loop runs and exits cleanly without a PTY relay.
    ///
    /// This tests the `capability_elevation = false` code path where no PTY is
    /// allocated but the supervisor loop must still service the IPC socket for
    /// trust interception. The child fork closes its socket end and exits,
    /// causing the loop to see POLLHUP and return.
    #[test]
    fn test_supervisor_loop_runs_without_pty_relay() {
        use std::os::unix::net::UnixStream;

        struct DenyAll;
        impl ApprovalBackend for DenyAll {
            fn request_approval(
                &self,
                _req: &nono::supervisor::ApprovalRequest,
            ) -> nono::Result<ApprovalDecision> {
                Ok(ApprovalDecision::Denied {
                    reason: "test".to_string(),
                })
            }
            fn backend_name(&self) -> &str {
                "deny-all-test"
            }
        }

        let (parent_stream, child_stream) = UnixStream::pair()
            .map_err(|e| format!("socketpair: {e}"))
            .expect("socketpair failed in test");

        let backend = DenyAll;
        let sup_cfg = SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &backend,
            concurrent_approval_backend: None,
            session_id: "test-session",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &nono::CapabilitySet::default(),
            open_url_origins: &[],
            open_url_allow_localhost: false,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &nono::ScrubPolicy::secure_default(),
            allow_launch_services_active: false,
            #[cfg(target_os = "linux")]
            proxy_port: 0,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        };

        // Fork a child that closes its socket end and exits immediately.
        // SAFETY: We are in a test; the child does minimal work and _exit()s.
        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                drop(child_stream);
                drop(parent_stream);
                unsafe { libc::_exit(42) };
            }
            Ok(ForkResult::Parent { child }) => {
                drop(child_stream);
                let mut sock = SupervisorSocket::from_stream(parent_stream);

                // Run supervisor loop with relay: None (the capability_elevation=false path).
                // It should poll the socket, see POLLHUP when child exits, and return.
                #[cfg(target_os = "linux")]
                let result = run_supervisor_loop(
                    child,
                    &mut sock,
                    &sup_cfg,
                    None, // no startup timeout
                    None, // no seccomp
                    None, // no proxy seccomp
                    &[],  // no initial caps
                    None, // no trust interceptor
                    None, // no PTY relay — this is what we're testing
                    None, // no URL listener
                    &mut false,
                );

                #[cfg(not(target_os = "linux"))]
                let result = run_supervisor_loop(
                    child, &mut sock, &sup_cfg, None, // no startup timeout
                    None, // no trust interceptor
                    None, // no PTY relay
                    None, // no URL listener
                    &mut false,
                );

                #[cfg(target_os = "linux")]
                let (status, denials, ipc_denials, _url_denials) = result
                    .map_err(|e| format!("supervisor loop: {e}"))
                    .expect("supervisor loop failed");

                #[cfg(not(target_os = "linux"))]
                let (status, denials, _url_denials) = result
                    .map_err(|e| format!("supervisor loop: {e}"))
                    .expect("supervisor loop failed");

                assert!(denials.is_empty(), "no denials expected");
                #[cfg(target_os = "linux")]
                assert!(ipc_denials.is_empty(), "no IPC denials expected");

                // Child exited with code 42
                match status {
                    WaitStatus::Exited(_, code) => assert_eq!(code, 42),
                    other => panic!("unexpected wait status: {other:?}"),
                }
            }
            Err(e) => panic!("fork failed: {e}"),
        }
    }

    /// Verify that ProxyOnly mode on V4+ kernels does NOT deadlock.
    ///
    /// On Landlock V4+ kernels, ProxyOnly is handled by Landlock natively.
    /// The seccomp_proxy_fallback flag should be false, so the parent must
    /// NOT attempt to recv a proxy notify fd. This test verifies the
    /// supervisor loop starts and exits cleanly with ProxyOnly caps but
    /// no proxy seccomp filter.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_supervisor_loop_proxy_only_v4_no_deadlock() {
        use std::os::unix::net::UnixStream;

        struct DenyAll;
        impl ApprovalBackend for DenyAll {
            fn request_approval(
                &self,
                _req: &nono::supervisor::ApprovalRequest,
            ) -> nono::Result<ApprovalDecision> {
                Ok(ApprovalDecision::Denied {
                    reason: "test".to_string(),
                })
            }
            fn backend_name(&self) -> &str {
                "deny-all-test"
            }
        }

        let (parent_stream, child_stream) = UnixStream::pair()
            .map_err(|e| format!("socketpair: {e}"))
            .expect("socketpair failed in test");

        let backend = DenyAll;
        // ProxyOnly mode with proxy_port set, but seccomp_proxy_fallback is false
        // (simulating V4+ where Landlock handles networking).
        let sup_cfg = SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &backend,
            concurrent_approval_backend: None,
            session_id: "test-proxy-v4",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &nono::CapabilitySet::default(),
            open_url_origins: &[],
            open_url_allow_localhost: false,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &nono::ScrubPolicy::secure_default(),
            allow_launch_services_active: false,
            #[cfg(target_os = "linux")]
            proxy_port: 8080,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        };

        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                // Child: close socket and exit. Does NOT send a proxy notify fd.
                drop(child_stream);
                drop(parent_stream);
                unsafe { libc::_exit(0) };
            }
            Ok(ForkResult::Parent { child }) => {
                drop(child_stream);
                let mut sock = SupervisorSocket::from_stream(parent_stream);

                // Run supervisor loop with NO proxy seccomp fd.
                // If the bug from before were present (unconditional recv_fd),
                // this would deadlock because the child never sends a second fd.
                let result = run_supervisor_loop(
                    child,
                    &mut sock,
                    &sup_cfg,
                    None, // no startup timeout
                    None, // no openat seccomp
                    None, // no proxy seccomp — V4+ Landlock handles it
                    &[],  // no initial caps
                    None, // no trust interceptor
                    None, // no PTY relay
                    None, // no URL listener
                    &mut false,
                );

                let (status, denials, ipc_denials, _url_denials) = result
                    .map_err(|e| format!("supervisor loop: {e}"))
                    .expect("supervisor loop should not deadlock");
                assert!(denials.is_empty());
                assert!(ipc_denials.is_empty());

                match status {
                    WaitStatus::Exited(_, code) => assert_eq!(code, 0),
                    other => panic!("unexpected wait status: {other:?}"),
                }
            }
            Err(e) => panic!("fork failed: {e}"),
        }
    }

    struct TestDenyBackend;
    impl ApprovalBackend for TestDenyBackend {
        fn request_approval(
            &self,
            _req: &nono::supervisor::ApprovalRequest,
        ) -> nono::Result<ApprovalDecision> {
            Ok(ApprovalDecision::Denied {
                reason: "test".to_string(),
            })
        }
        fn backend_name(&self) -> &str {
            "test-deny"
        }
    }

    fn url_test_config<'a>(
        caps: &'a CapabilitySet,
        redaction_policy: &'a nono::ScrubPolicy,
    ) -> SupervisorConfig<'a> {
        SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &TestDenyBackend,
            concurrent_approval_backend: None,
            session_id: "test",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps,
            open_url_origins: &[],
            open_url_allow_localhost: false,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy,
            allow_launch_services_active: false,
            #[cfg(target_os = "linux")]
            proxy_port: 0,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        }
    }

    #[test]
    fn default_url_listener_uses_server_identity_for_audit() {
        use crate::audit_integrity::{AUDIT_EVENTS_FILENAME, AuditEventPayload, AuditRecorder};

        let dir = tempfile::Builder::new()
            .prefix("url-audit-")
            .tempdir_in("/tmp")
            .expect("tempdir");
        let path = dir.path().join("s");
        let listener = SupervisorListener::bind(&path).expect("bind listener");
        let recorder = Arc::new(Mutex::new(
            AuditRecorder::new(dir.path().to_path_buf()).expect("audit recorder"),
        ));
        let caps = CapabilitySet::default();
        let redactions = nono::ScrubPolicy::secure_default();
        let config = SupervisorConfig {
            audit_recorder: Some(recorder),
            ..url_test_config(&caps, &redactions)
        };
        assert!(!config.session_socket_auth);

        for supplied_session in ["", "forged-session"] {
            let mut client = SupervisorSocket::connect(&path).expect("connect");
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .expect("read timeout");
            client
                .send_message(&SupervisorMessage::OpenUrl(
                    nono::supervisor::UrlOpenRequest {
                        request_id: format!("url-{supplied_session}"),
                        url: "https://denied.example/".to_string(),
                        child_pid: u32::MAX,
                        session_id: supplied_session.to_string(),
                    },
                ))
                .expect("send request");

            // Deny the URL before invoking a browser, while exercising the real
            // default-mode listener and its audit attribution.
            handle_url_listener_connection(&listener, &config, &mut Vec::new());
            assert!(matches!(
                client.recv_response().expect("URL policy response"),
                SupervisorResponse::UrlOpened { success: false, .. }
            ));
        }

        let mut recorded = 0;
        crate::audit_event_reader::for_each_event_record(
            &dir.path().join(AUDIT_EVENTS_FILENAME),
            false,
            |record| {
                let AuditEventPayload::UrlOpen {
                    request, success, ..
                } = record.event
                else {
                    panic!("expected URL audit event");
                };
                assert!(!success);
                assert_eq!(request.child_pid, std::process::id());
                assert_eq!(request.session_id, config.session_id);
                recorded += 1;
            },
        )
        .expect("read audit records");
        assert_eq!(recorded, 2);
    }

    #[test]
    fn test_validate_url_allowed_origin() {
        let origins = vec!["https://claude.ai".to_string()];
        let caps = CapabilitySet::default();
        let redactions = nono::ScrubPolicy::secure_default();
        let config = SupervisorConfig {
            open_url_origins: &origins,
            ..url_test_config(&caps, &redactions)
        };

        // Allowed origin: validation passes
        let result = validate_url("https://claude.ai/oauth/authorize?state=xyz", &config);
        assert!(result.is_ok(), "Expected validation to pass: {result:?}");

        // Disallowed origin: must fail validation
        let result = validate_url("https://evil.example.com/phishing", &config);
        assert!(
            matches!(result, Err(UrlDenial::OriginNotAllowed { .. })),
            "Expected OriginNotAllowed, got: {result:?}"
        );
    }

    #[test]
    fn test_validate_url_blocks_non_https() {
        let backend = TestDenyBackend;
        let config = SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &backend,
            concurrent_approval_backend: None,
            session_id: "test",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &nono::CapabilitySet::default(),
            open_url_origins: &[],
            open_url_allow_localhost: false,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &nono::ScrubPolicy::secure_default(),
            allow_launch_services_active: false,
            #[cfg(target_os = "linux")]
            proxy_port: 0,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        };

        let result = validate_url("file:///etc/passwd", &config);
        assert!(
            matches!(result, Err(UrlDenial::NonHttpsScheme { .. })),
            "Expected NonHttpsScheme, got: {result:?}"
        );

        let result = validate_url("javascript:alert(1)", &config);
        assert!(
            matches!(result, Err(UrlDenial::NonHttpsScheme { .. })),
            "Expected NonHttpsScheme for javascript:, got: {result:?}"
        );
    }

    /// A denied URL must flow through validation into a persistable
    /// `UrlDenialRecord`. Fixable denials (disallowed origin, blocked localhost)
    /// produce a record with the right reason and an origin-only payload (never
    /// the full URL); non-fixable denials produce no record so they are never
    /// offered in the save prompt.
    #[test]
    fn test_url_denial_maps_to_record_for_save_prompt() {
        let backend = TestDenyBackend;
        let origins = vec!["https://claude.ai".to_string()];
        let config = SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &backend,
            concurrent_approval_backend: None,
            session_id: "test",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &nono::CapabilitySet::default(),
            open_url_origins: &origins,
            open_url_allow_localhost: false,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &nono::ScrubPolicy::secure_default(),
            allow_launch_services_active: false,
            #[cfg(target_os = "linux")]
            proxy_port: 0,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: false,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        };

        // Disallowed origin -> OriginNotAllowed record carrying only the origin,
        // not the full URL with its OAuth query string.
        let denial = validate_url(
            "https://accounts.google.com/o/oauth2/auth?token=secret",
            &config,
        )
        .expect_err("disallowed origin must be denied");
        let record = denial.to_record().expect("origin denial must be saveable");
        assert_eq!(record.reason, UrlDenialReason::OriginNotAllowed);
        assert_eq!(record.origin, "https://accounts.google.com");

        // Blocked localhost -> LocalhostNotAllowed record with empty origin.
        let denial = validate_url("http://localhost:8080/callback", &config)
            .expect_err("localhost must be denied when allow_localhost is false");
        let record = denial
            .to_record()
            .expect("localhost denial must be saveable");
        assert_eq!(record.reason, UrlDenialReason::LocalhostNotAllowed);
        assert!(record.origin.is_empty());

        // Non-fixable denials must NOT produce a record.
        let non_fixable = [
            "file:///etc/passwd",
            "not a url",
            &format!("https://example.com/{}", "a".repeat(MAX_URL_LENGTH)),
        ];
        for url in non_fixable {
            let denial = validate_url(url, &config).expect_err("must be denied");
            assert!(
                denial.to_record().is_none(),
                "non-fixable denial must not be saveable: {denial:?}"
            );
        }
    }

    #[test]
    fn test_validate_url_localhost() {
        let backend = TestDenyBackend;
        let config_allow = SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &backend,
            concurrent_approval_backend: None,
            session_id: "test",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &nono::CapabilitySet::default(),
            open_url_origins: &[],
            open_url_allow_localhost: true,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &nono::ScrubPolicy::secure_default(),
            allow_launch_services_active: false,
            #[cfg(target_os = "linux")]
            proxy_port: 0,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        };
        let config_deny = SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &backend,
            concurrent_approval_backend: None,
            session_id: "test",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &nono::CapabilitySet::default(),
            open_url_origins: &[],
            open_url_allow_localhost: false,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &nono::ScrubPolicy::secure_default(),
            allow_launch_services_active: false,
            #[cfg(target_os = "linux")]
            proxy_port: 0,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        };

        // Localhost denied when not allowed
        let result = validate_url("http://localhost:8080/callback", &config_deny);
        assert!(
            matches!(result, Err(UrlDenial::LocalhostNotAllowed)),
            "Expected LocalhostNotAllowed, got: {result:?}"
        );

        // Localhost allowed when configured
        let result = validate_url("http://localhost:8080/callback", &config_allow);
        assert!(
            result.is_ok(),
            "Expected localhost validation to pass: {result:?}"
        );
    }

    #[test]
    fn test_validate_url_max_length() {
        let backend = TestDenyBackend;
        let config = SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &backend,
            concurrent_approval_backend: None,
            session_id: "test",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &nono::CapabilitySet::default(),
            open_url_origins: &[],
            open_url_allow_localhost: false,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &nono::ScrubPolicy::secure_default(),
            allow_launch_services_active: false,
            #[cfg(target_os = "linux")]
            proxy_port: 0,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        };

        let long_url = format!("https://example.com/{}", "a".repeat(MAX_URL_LENGTH));
        let result = validate_url(&long_url, &config);
        assert!(
            matches!(result, Err(UrlDenial::Oversized { .. })),
            "Expected Oversized, got: {result:?}"
        );
    }

    #[test]
    fn test_shell_quote_simple_path() {
        assert_eq!(shell_quote("/usr/bin/nono"), "/usr/bin/nono");
    }

    #[test]
    fn test_shell_quote_path_with_spaces() {
        assert_eq!(shell_quote("/opt/my app/nono"), "'/opt/my app/nono'");
    }

    #[test]
    fn test_shell_quote_path_with_single_quote() {
        assert_eq!(shell_quote("/opt/it's/nono"), "'/opt/it'\\''s/nono'");
    }

    #[test]
    fn test_shell_quote_empty_string() {
        assert_eq!(shell_quote(""), "''");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_create_linux_browser_shim_installs_launcher_and_helper() {
        let exe = std::env::current_exe().expect("current_exe");
        let socket_path = std::path::Path::new("/tmp/nono-test/supervisor.sock");
        let shim = create_linux_browser_shim(&exe, socket_path).expect("create shim");

        assert!(shim.launcher.exists(), "browser launcher should exist");
        assert_eq!(
            shim.launcher.parent(),
            Some(shim.dir.path()),
            "launcher should live inside shim dir"
        );

        let script = std::fs::read_to_string(&shim.launcher).expect("read shim");
        assert!(
            script.contains("nono-open-url-helper"),
            "launcher should reference the copied helper"
        );
        assert!(
            script.contains("NONO_SUPERVISOR_PATH=/tmp/nono-test/supervisor.sock"),
            "launcher should export the supervisor socket path for helper execution"
        );
        assert!(
            script.contains("open-url-helper \"$@\""),
            "launcher should exec the copied helper"
        );
    }

    #[test]
    fn test_clear_close_on_exec_clears_flag() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        let (a, _b) = UnixStream::pair().expect("socketpair");
        let fd = a.as_raw_fd();

        let before = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(before >= 0, "F_GETFD before failed");
        assert_ne!(before & libc::FD_CLOEXEC, 0, "fd should start CLOEXEC");

        clear_close_on_exec(fd).expect("clear cloexec");

        let after = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(after >= 0, "F_GETFD after failed");
        assert_eq!(after & libc::FD_CLOEXEC, 0, "fd should not be CLOEXEC");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_create_open_shim_installs_helper_in_shim_dir() {
        let exe = std::env::current_exe().expect("current_exe");
        let socket_path = std::path::Path::new("/tmp/nono-test/supervisor.sock");
        let shim = create_open_shim(&exe, socket_path).expect("create shim");

        assert!(shim.launcher.exists(), "open shim should exist");

        let script = std::fs::read_to_string(&shim.launcher).expect("read shim");
        assert!(
            script.contains("for arg in \"$@\"; do"),
            "shim should scan all arguments for a URL"
        );
        assert!(
            script.contains("nono-open-url-helper"),
            "shim should reference the copied helper"
        );
        assert!(
            script.contains("NONO_SUPERVISOR_PATH=/tmp/nono-test/supervisor.sock"),
            "shim should export the supervisor socket path for helper execution"
        );
        assert!(
            script.contains("open-url-helper \"$url_arg\""),
            "shim should exec the copied helper"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_should_install_macos_open_shim_respects_launch_services_flag() {
        struct TestBackend;
        impl ApprovalBackend for TestBackend {
            fn request_approval(
                &self,
                _req: &nono::supervisor::ApprovalRequest,
            ) -> nono::Result<ApprovalDecision> {
                Ok(ApprovalDecision::Denied {
                    reason: "test".to_string(),
                })
            }
            fn backend_name(&self) -> &str {
                "test"
            }
        }

        let backend = TestBackend;
        let config = SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &backend,
            concurrent_approval_backend: None,
            session_id: "test",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &nono::CapabilitySet::default(),
            open_url_origins: &[],
            open_url_allow_localhost: false,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &nono::ScrubPolicy::secure_default(),
            allow_launch_services_active: true,
            #[cfg(target_os = "linux")]
            proxy_port: 0,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        };

        assert!(
            !should_install_macos_open_shim(Some(&config)),
            "launch services sessions should skip the macOS open shim"
        );
        assert!(
            !should_install_macos_open_shim(None),
            "without supervisor config, the helper should not install the macOS open shim"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_open_shim_drop_cleans_up_directory() {
        let exe = std::env::current_exe().expect("current_exe");
        let socket_path = std::path::Path::new("/tmp/nono-test/supervisor.sock");
        let shim = create_open_shim(&exe, socket_path).expect("create shim");
        let dir = shim.dir.path().to_path_buf();

        assert!(dir.exists(), "shim dir should exist before drop");
        drop(shim);
        assert!(!dir.exists(), "shim dir should be removed on drop");
    }

    #[test]
    fn test_sweep_stale_url_helper_dirs_reclaims_unlocked_and_preserves_live_or_unowned() {
        let root = tempfile::tempdir().expect("tempdir");

        // Stale directories whose supervisor exited without Drop (lock released).
        let stale_dirs = [
            root.path().join("nono-browser-stale1"),
            root.path().join("nono-shim-stale2"),
            root.path().join("nono-url-sock-stale3"),
        ];
        for dir in &stale_dirs {
            std::fs::create_dir(dir).expect("create stale dir");
            std::fs::write(dir.join("nono-open-url-helper"), b"payload").expect("write payload");
            let lock = acquire_session_dir_lock(dir).expect("acquire lock");
            drop(lock);
        }

        // Live directories with active exclusive locks held.
        let live_dirs = [
            root.path().join("nono-browser-live1"),
            root.path().join("nono-shim-live2"),
            root.path().join("nono-url-sock-live3"),
        ];
        let mut live_locks = Vec::new();
        for dir in &live_dirs {
            std::fs::create_dir(dir).expect("create live dir");
            live_locks.push(acquire_session_dir_lock(dir).expect("acquire live lock"));
        }

        // Unrelated directory, directory without a lock file, and a symlinked directory.
        let unrelated = root.path().join("unrelated-dir");
        std::fs::create_dir(&unrelated).expect("create unrelated");

        let no_lock = root.path().join("nono-browser-nolock");
        std::fs::create_dir(&no_lock).expect("create no_lock");

        let symlink_target = root.path().join("symlink-target");
        std::fs::create_dir(&symlink_target).expect("create symlink target");
        let target_lock = acquire_session_dir_lock(&symlink_target).expect("acquire target lock");
        drop(target_lock);
        let symlink_dir = root.path().join("nono-browser-symlink");
        std::os::unix::fs::symlink(&symlink_target, &symlink_dir).expect("create symlink");

        sweep_stale_url_helper_dirs(root.path());

        for dir in &stale_dirs {
            assert!(
                !dir.exists(),
                "stale dir {} should have been swept",
                dir.display()
            );
        }
        for dir in &live_dirs {
            assert!(
                dir.exists(),
                "live dir {} must not be swept while locked",
                dir.display()
            );
        }
        assert!(unrelated.exists(), "unrelated directory must not be swept");
        assert!(
            no_lock.exists(),
            "directory without .session.lock must not be swept"
        );
        assert!(
            symlink_dir.symlink_metadata().is_ok(),
            "symlink entry must not be swept"
        );
        assert!(
            symlink_target.exists(),
            "symlink target must not be touched"
        );

        drop(live_locks);
        sweep_stale_url_helper_dirs(root.path());
        for dir in &live_dirs {
            assert!(
                !dir.exists(),
                "formerly live dir {} should be swept once lock is released",
                dir.display()
            );
        }
    }

    #[test]
    fn test_acquire_session_dir_lock_cleans_up_staging_file_when_lock_fails() {
        let root = tempfile::tempdir().expect("tempdir");
        let active_dir = root.path().join("nono-browser-active");
        std::fs::create_dir(&active_dir).expect("create active dir");

        let lock = acquire_session_dir_lock_with(&active_dir, |_| false);
        assert!(lock.is_none(), "failed lock should return None");
        assert!(
            !active_dir.join(SESSION_DIR_LOCK_FILE).exists(),
            ".session.lock must not be left unlocked on disk"
        );
        assert!(
            !active_dir.join(SESSION_DIR_LOCK_STAGING_FILE).exists(),
            "staging lock file must be removed on failure"
        );

        sweep_stale_url_helper_dirs(root.path());
        assert!(
            active_dir.exists(),
            "active directory without .session.lock must not be swept"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_open_shim_lock_blocks_sweep_until_released() {
        let exe = std::env::current_exe().expect("current_exe");
        let socket_path = std::path::Path::new("/tmp/nono-test/supervisor.sock");
        let shim = create_open_shim(&exe, socket_path).expect("create shim");
        let lock_path = shim.dir.path().join(SESSION_DIR_LOCK_FILE);

        assert!(lock_path.is_file(), "shim should create .session.lock");
        let probe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open lock probe");
        assert!(
            matches!(probe.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
            "shim lock must be exclusively held while shim is alive"
        );

        // Simulate SIGKILL: leak the TempDir path on disk and drop the lock handle.
        let BrowserShim {
            dir,
            launcher: _,
            _lock,
        } = shim;
        let leaked_path = dir.keep();
        drop(_lock);
        drop(probe);

        let parent = leaked_path.parent().expect("temp parent");
        sweep_stale_url_helper_dirs(parent);
        assert!(
            !leaked_path.exists(),
            "orphaned shim dir should be reclaimed after lock release"
        );
    }

    #[test]
    fn test_validate_url_allows_origin_with_query_params_containing_localhost() {
        let backend = TestDenyBackend;
        let origins = vec!["https://idp.example.com".to_string()];
        let config = SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &backend,
            concurrent_approval_backend: None,
            session_id: "test",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &nono::CapabilitySet::default(),
            open_url_origins: &origins,
            open_url_allow_localhost: false,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &nono::ScrubPolicy::secure_default(),
            allow_launch_services_active: false,
            #[cfg(target_os = "linux")]
            proxy_port: 0,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        };

        // The redirect_uri in query params should not affect origin validation.
        // This tests the scenario where an OAuth URL has a localhost redirect_uri
        // encoded in the query string — validation only checks the main URL's origin.
        let result = validate_url(
            "https://idp.example.com/authorize?response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A63800%2Fcallback&state=abc",
            &config,
        );
        assert!(
            result.is_ok(),
            "URL with localhost in query param redirect_uri should pass: {result:?}"
        );
    }

    #[test]
    fn test_validate_url_ipv6_localhost() {
        let backend = TestDenyBackend;
        let config = SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &backend,
            concurrent_approval_backend: None,
            session_id: "test",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &nono::CapabilitySet::default(),
            open_url_origins: &[],
            open_url_allow_localhost: true,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &nono::ScrubPolicy::secure_default(),
            allow_launch_services_active: false,
            #[cfg(target_os = "linux")]
            proxy_port: 0,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        };

        // url::Url::host_str() returns IPv6 hosts with brackets.
        let result = validate_url("http://[::1]:8080/callback", &config);
        assert!(
            result.is_ok(),
            "IPv6 localhost should be allowed when allow_localhost is true: {result:?}"
        );

        // 127.0.0.1 always works regardless
        let result = validate_url("http://127.0.0.1:8080/callback", &config);
        assert!(
            result.is_ok(),
            "IPv4 localhost should be allowed: {result:?}"
        );
    }

    #[test]
    fn test_validate_url_rejects_data_scheme() {
        let backend = TestDenyBackend;
        let config = SupervisorConfig {
            session_socket_auth: false,
            protected_roots: &[],
            deny_paths: &[],
            approval_backend: &backend,
            concurrent_approval_backend: None,
            session_id: "test",
            remote_control: None,
            attach_initial_client: false,
            detach_sequence: None,
            caps: &nono::CapabilitySet::default(),
            open_url_origins: &[],
            open_url_allow_localhost: false,
            audit_recorder: None,
            network_audit_events: None,
            proxy_handle: None,
            redaction_policy: &nono::ScrubPolicy::secure_default(),
            allow_launch_services_active: false,
            #[cfg(target_os = "linux")]
            proxy_port: 0,
            #[cfg(target_os = "linux")]
            proxy_bind_ports: Vec::new(),
            #[cfg(target_os = "linux")]
            proxy_bind_port_ranges: Vec::new(),
            #[cfg(target_os = "linux")]
            network_denial_audit: crate::profile::NetworkDenialAuditLimits::default(),
            #[cfg(target_os = "linux")]
            unix_socket_allowlist: &[],
            #[cfg(target_os = "linux")]
            seccomp_policy: SeccompPolicy {
                capability_elevation: false,
                proxy_fallback: true,
                af_unix_mediation: false,
                proc_comm_notify: false,
            },
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tool_sandbox_runtime: None,
        };

        let result = validate_url("data:text/html,<script>alert(1)</script>", &config);
        assert!(result.is_err(), "data: URLs must be rejected");
    }
}

/// These tests call the wildcard orphan reaper, which would steal children
/// from tests running concurrently in the same process. Each one re-runs
/// itself alone in a fresh test process.
#[cfg(all(test, target_os = "linux"))]
mod orphan_reap_tests {
    use super::*;

    const ISOLATED_ENV: &str = "NONO_ORPHAN_REAP_TEST";

    fn isolated(name: &str, test: impl FnOnce()) {
        if std::env::var(ISOLATED_ENV).ok().as_deref() == Some(name) {
            test();
            return;
        }
        let executable = std::env::current_exe().expect("test executable");
        let status = Command::new(executable)
            .args([
                "--exact",
                &format!("exec_strategy::orphan_reap_tests::{name}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ISOLATED_ENV, name)
            .status()
            .expect("run isolated test");
        assert!(status.success(), "isolated {name}: {status}");
    }

    /// Block until `pid` has terminated, without reaping it.
    fn wait_until_terminated(pid: u32) {
        let pid = Pid::from_raw(i32::try_from(pid).expect("pid fits i32"));
        waitid(Id::Pid(pid), WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT)
            .expect("observe child exit");
    }

    fn not_a_child() -> Pid {
        Pid::from_raw(i32::MAX)
    }

    #[test]
    fn reaper_leaves_owned_children_to_their_owner() {
        isolated("reaper_leaves_owned_children_to_their_owner", || {
            let mut owned = crate::owned_children::spawn(Command::new("sh").args(["-c", "exit 3"]))
                .expect("spawn owned child");
            wait_until_terminated(owned.id());

            assert!(reap_reparented_orphans(not_a_child()).is_none());

            let status = owned.wait().expect("owner still reaps its child");
            assert_eq!(status.code(), Some(3));
        });
    }

    #[test]
    // The reaper under test collects this child; it must not be waited on here.
    #[allow(clippy::zombie_processes)]
    fn reaper_collects_unowned_orphans() {
        isolated("reaper_collects_unowned_orphans", || {
            let orphan = Command::new("true").spawn().expect("spawn unowned child");
            let pid = Pid::from_raw(i32::try_from(orphan.id()).expect("pid fits i32"));
            wait_until_terminated(orphan.id());

            assert!(reap_reparented_orphans(not_a_child()).is_none());

            assert_eq!(
                waitpid(pid, Some(WaitPidFlag::WNOHANG)),
                Err(nix::errno::Errno::ECHILD),
                "unowned zombie must be reaped"
            );
        });
    }

    #[test]
    // The reaper under test collects this child; it must not be waited on here.
    #[allow(clippy::zombie_processes)]
    fn reaper_returns_primary_child_status() {
        isolated("reaper_returns_primary_child_status", || {
            let primary = Command::new("sh")
                .args(["-c", "exit 7"])
                .spawn()
                .expect("spawn primary child");
            let pid = Pid::from_raw(i32::try_from(primary.id()).expect("pid fits i32"));
            wait_until_terminated(primary.id());

            assert_eq!(
                reap_reparented_orphans(pid),
                Some(WaitStatus::Exited(pid, 7))
            );
        });
    }

    #[test]
    fn reaper_returns_primary_child_status_even_if_it_is_registered() {
        isolated(
            "reaper_returns_primary_child_status_even_if_it_is_registered",
            || {
                let primary =
                    crate::owned_children::spawn(Command::new("sh").args(["-c", "exit 5"]))
                        .expect("spawn primary child");
                let pid = Pid::from_raw(i32::try_from(primary.id()).expect("pid fits i32"));
                wait_until_terminated(primary.id());

                assert_eq!(
                    reap_reparented_orphans(pid),
                    Some(WaitStatus::Exited(pid, 5))
                );
            },
        );
    }
}
