use crate::audit_integrity::{
    AuditRecorder, CommandPolicyAuditEvent, CommandPolicyEnvAuditEntry, CommandPolicyStdioAudit,
    CommandPolicyStdioStreamAudit,
};
use crate::command_policy::{
    CommandFromConfig, CommandPoliciesConfig, CommandSandboxConfig, ResolvedCommandBinaries,
    ResolvedCommandBinary, ResolvedExecutableKind, classify_executable_shape,
    has_explicit_self_invocation_entry,
};
use crate::lineage_cgroup::LineageMarker;
use crate::profile;
use crate::tool_sandbox::command_policy_decision::CommandPolicyDecision;
use crate::tool_sandbox::credentials::{ResolvedCredential, resolve_credentials};
use crate::tool_sandbox::env::{
    apply_environment_set_vars, apply_export_env, default_env_allow_patterns,
    effective_argv_for_binary, env_shebang_target_interpreter, inject_url_open_env,
    split_env_entry,
};
use crate::tool_sandbox::launch::exit_status_code;
use crate::tool_sandbox::protocol::{
    ChildCapsSpec, FsGrantSpec, StdioFds, StdioLimitActionSpec, StdioLimitSpec,
    StdioStreamLimitSpec, TOOL_SANDBOX_LAUNCH_FD_ENV, TOOL_SANDBOX_LAUNCH_SPEC_ENV,
    TOOL_SANDBOX_URL_IO_TIMEOUT, ToolSandboxChildLaunchSpec, ToolSandboxOpenUrlRequest,
    ToolSandboxOpenUrlResponse, ToolSandboxShimRequest, ToolSandboxShimResponse,
    UnixSocketGrantSpec, read_frame, recv_frame_ack, recv_stdio_fds, send_frame_ack,
    send_stdio_fds, validate_ipc_request, write_frame, write_response,
};
use landlock::{
    AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr,
};
use nix::libc;
use nono::{
    AccessMode, CapabilitySet, FsCapability, NetworkMode, NonoError, Result, Sandbox,
    UnixSocketCapability, UnixSocketMode,
};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, warn};
use zeroize::Zeroizing;

/// Diagnostic-only: parent's CLOCK_MONOTONIC nanos at the latest pre-fork point.
/// Set by exec_strategy on the supervised child's exec env when TOOL_SANDBOX_PROFILE_HOTPATH
/// is active, read by run_shim() on entry to measure shim Rust-runtime startup.
pub(crate) const TOOL_SANDBOX_PARENT_MONOTONIC_ENV: &str = "NONO_TOOL_SANDBOX_PARENT_MONOTONIC";

const MAX_ACTIVE_TOOL_SANDBOX_CHILDREN: usize = 64;
// Max raw bytes the Capture action may buffer before broker scanning.
// Each byte serialises to ~4 chars in JSON; 256 KiB raw → ~1 MiB frame.
const MAX_CAPTURE_STDOUT: usize = 256 * 1024;
const MAX_QUEUED_SHIM_REQUESTS: usize = 128;
const ANCESTRY_DEPTH_LIMIT: usize = 64;

macro_rules! tool_sandbox_profile_log {
        ($($arg:tt)*) => {
            if std::env::var_os("TOOL_SANDBOX_PROFILE_HOTPATH").is_some() {
                eprintln!("[command-mediation-prof] {}", format_args!($($arg)*));
            }
        };
    }

pub(crate) static MAIN_START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

pub(crate) fn record_main_start() {
    if std::env::var_os("TOOL_SANDBOX_PROFILE_HOTPATH").is_some() {
        let _ = MAIN_START.get_or_init(std::time::Instant::now);
    }
}

pub(crate) fn log_main_total() {
    if let Some(start) = MAIN_START.get() {
        tool_sandbox_profile_log!("main_total: {:?}", start.elapsed());
    }
}

#[derive(Clone)]
pub(crate) struct PreparedToolSandboxRuntime {
    inner: Arc<ToolSandboxState>,
    listener: Arc<UnixListener>,
    /// URL-open listener, present only when a command declares `open_urls`.
    url_listener: Option<Arc<UnixListener>>,
}

struct ToolSandboxState {
    session_socket_auth: bool,
    runtime_dir: PathBuf,
    socket_path: PathBuf,
    /// Dedicated URL-open listener socket path, present only when a command
    /// declares `open_urls`. Kept separate from `socket_path` so the shim
    /// handshake protocol is untouched.
    url_socket_path: Option<PathBuf>,
    shim_dir: PathBuf,
    /// The browser-open shim (a copy of the nono binary named `open`),
    /// materialized only when a command declares `open_urls`.
    url_open_shim: Option<ShimIdentity>,
    session_path: String,
    profile_display_name: Option<String>,
    redaction_policy: nono::ScrubPolicy,
    policy_root: PathBuf,
    /// The agent's own capability set. Used to bound a mediated command's live
    /// working directory: a command may only run where the agent itself is
    /// granted access, so `.`/`@git:*` resolving against the live cwd can never
    /// hand a command filesystem reach the agent lacks.
    outer_caps: CapabilitySet,
    /// Agent's resolved filesystem deny paths; a command's live cwd under any of
    /// these is rejected (the agent's broad allow may otherwise cover them).
    deny_paths: Vec<PathBuf>,
    /// `unix://` approval sockets no command sandbox may be able to replace.
    approval_sockets: Vec<(String, PathBuf)>,
    plan: ResolvedToolSandboxPlan,
    shims_by_command: BTreeMap<String, ShimIdentity>,
    credential_handles: BTreeMap<String, ResolvedCredential>,
    allowed_outer_exec_files: Vec<PathBuf>,
    landlock_abi: nono::DetectedAbi,
    baseline_cache: BaselineCache,
    proxy_trust_bundle_paths: Vec<PathBuf>,
    scoped_proxy_env_vars: BTreeMap<String, Vec<(String, String)>>,
    reserved_proxy_ports: BTreeSet<u16>,
    /// User and network namespaces of an isolated session, joined by eligible commands.
    session_netns: std::sync::OnceLock<(OwnedFd, OwnedFd)>,
    active_children: Mutex<HashMap<u32, ActiveChild>>,
    /// Attributes severed-ancestry callers to their spawning command. See `lineage_cgroup`.
    lineage: LineageMarker,
    active_count: AtomicUsize,
    queued_requests: AtomicUsize,
    emitted_error_response: AtomicBool,
    /// Token broker for credential isolation. Holds real credential values;
    /// nonces in the agent env are resolved to real values by filter_child_env.
    token_broker: crate::tool_sandbox::token_broker::SharedBroker,
    /// Approval backend registry for invocation-policy and intercept approvals.
    approval_backends: nono_proxy::approval::ApprovalBackendRegistry,
    /// Deny `AF_VSOCK` to every mediated command (`nono run --host`).
    deny_vsock: bool,
}

/// Pre-computed runtime-baseline files (ELF dependency closures + system files)
/// granted to every command sandbox. Built once at supervisor startup so the per-request
/// hot path does no recursive ELF parsing or directory walking.
struct BaselineCache {
    closures: BTreeMap<PathBuf, Vec<PathBuf>>,
    system_files: Vec<(PathBuf, AccessMode)>,
}

struct ResolvedToolSandboxPlan {
    config: CommandPoliciesConfig,
    resolved: ResolvedCommandBinaries,
    /// Pre-resolved `exec` intercept helpers, keyed by their env-expanded path
    /// as written in the profile. Identity expectations are captured here so
    /// the helper launch is TOCTOU-protected like a command binary.
    exec_helpers: BTreeMap<PathBuf, ResolvedCommandBinary>,
    executable_dirs: Vec<PathBuf>,
    deny_only: BTreeMap<String, ResolvedDenyOnlyCommand>,
    allowed_direct_bypasses: Vec<PathBuf>,
    allowed_direct_bypass_ids: HashSet<FileId>,
    /// Writable dirs (cwd, etc.) get a subtree exec grant instead of the
    /// per-file allow-list, since files can appear there after setup.
    outer_exec_writable_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
struct ResolvedDenyOnlyCommand {
    path: PathBuf,
    id: FileId,
}

#[derive(Debug, Clone)]
struct ShimIdentity {
    path: PathBuf,
    id: FileId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FileId {
    dev: u64,
    ino: u64,
}

#[derive(Debug, Clone)]
enum Caller {
    Session { pid: u32 },
    Command { command: String, pid: u32 },
}

struct ActiveChild {
    command: String,
    pidfd: OwnedFd,
    /// The caller this command was launched under (its policy edge). A URL-open
    /// request from this command resolves its policy via this caller, not via a
    /// fresh ancestry walk — which would treat the command as its own caller and
    /// check a nonexistent `<cmd>.can_use[<cmd>]` self-edge.
    launch_caller: Caller,
}

struct ChildLaunchResult {
    exit_code: i32,
    stdio: Option<CommandPolicyStdioAudit>,
    blocked_reason: Option<String>,
}

impl ResolvedToolSandboxPlan {
    fn build(
        config: &CommandPoliciesConfig,
        _allowed_commands: &[String],
        _blocked_commands: &[String],
        outer_caps: &CapabilitySet,
        precomputed: Option<&crate::command_policy::ResolvedCommandBinaries>,
    ) -> Result<Self> {
        let path_env = std::env::var_os("PATH");
        let resolved = match precomputed {
            Some(resolved) => resolved.clone(),
            None => {
                crate::command_policy::resolve_policy_command_binaries(config, path_env.clone())?
            }
        };
        crate::command_policy::print_command_not_found_summary(&resolved.warnings);
        // Validate PATH/configured executable directories before using them
        // for deny-only resolution and the session executable identity gate.
        // The gate allows non-controlled executables while excluding
        // controlled command identities by path/inode.
        let search_dirs = command_search_dirs(config, path_env, outer_caps)?;
        validate_trusted_executable_dirs(&search_dirs, outer_caps)?;
        // BMETE command policies are scoped to command_policies.commands.
        // Legacy startup command denies must not be folded into command policy as
        // deny-only commands; doing so makes inherited dangerous-command
        // entries part of the command sandbox trust boundary.
        let deny_only = resolve_deny_only_commands(config, &[], &[], &search_dirs)?;
        validate_controlled_binary_immutability(config, &resolved, &deny_only, outer_caps)?;
        let exec_helpers = crate::command_policy::resolve_policy_exec_helpers(config)?;
        validate_controlled_exec_helper_immutability(config, &exec_helpers, outer_caps)?;
        let governance_denies = resolve_governance_denies(config)?;
        let allowed_direct_bypasses =
            resolve_allowed_direct_bypasses(config, &resolved, &deny_only, &governance_denies)?;
        let allowed_direct_bypass_ids = resolve_file_ids(&allowed_direct_bypasses)?;
        let outer_exec_writable_dirs = collect_outer_exec_writable_dirs(outer_caps, &search_dirs);
        Ok(Self {
            config: config.clone(),
            resolved,
            exec_helpers,
            executable_dirs: search_dirs,
            deny_only,
            allowed_direct_bypasses,
            allowed_direct_bypass_ids,
            outer_exec_writable_dirs,
        })
    }
}

impl PreparedToolSandboxRuntime {
    /// Path of the command-mediation runtime directory (mediation sockets and shim
    /// binaries). Exposed so the session keepalive can refresh its timestamps
    /// and stop the OS temp cleaner from reaping it mid-session.
    pub(crate) fn runtime_dir(&self) -> Option<&Path> {
        Some(self.inner.runtime_dir.as_path())
    }

    pub(crate) fn prepare(input: super::ToolSandboxPrepare<'_>) -> Result<Self> {
        let super::ToolSandboxPrepare {
            session_socket_auth,
            config,
            initial_program,
            resolved_command_binaries,
            audit_context,
            allowed_commands,
            blocked_commands,
            outer_caps,
            deny_paths,
            approval_sockets,
            policy_root,
            proxy_credentials,
            reserved_proxy_ports,
            scoped_proxy_env_vars,
            proxy_trust_bundle_paths,
            shared_broker,
            deny_vsock,
            host_approval,
        } = input;

        let start_total = std::time::Instant::now();
        if let Some(start) = MAIN_START.get() {
            tool_sandbox_profile_log!("main_to_prepare: {:?}", start.elapsed());
        }

        let start_plan = std::time::Instant::now();
        let landlock_abi = detect_supported_exec_gate_abi()?;
        let plan = ResolvedToolSandboxPlan::build(
            config,
            allowed_commands,
            blocked_commands,
            outer_caps,
            resolved_command_binaries,
        )?;
        tool_sandbox_profile_log!(
            "prepare:plan_build: {:?} ({} commands, {} deny_only)",
            start_plan.elapsed(),
            plan.resolved.commands.len(),
            plan.deny_only.len()
        );

        let start_runtime_dir = std::time::Instant::now();
        let runtime_dir = create_runtime_dir()?;
        let mut runtime_cleanup = RuntimeDirCleanup::new(runtime_dir.clone());
        let socket_path = runtime_dir.join("supervisor.sock");
        let listener = bind_runtime_socket(&socket_path)?;
        // Bind a dedicated URL-open listener only when a command needs it.
        let (url_socket_path, url_listener) = if config.any_command_allows_url_open() {
            let url_socket_path = runtime_dir.join("url.sock");
            let url_listener = bind_runtime_socket(&url_socket_path)?;
            (Some(url_socket_path), Some(Arc::new(url_listener)))
        } else {
            (None, None)
        };
        let shim_dir = create_shim_dir(&runtime_dir)?;
        let session_path = build_session_path(&shim_dir);
        tool_sandbox_profile_log!(
            "prepare:runtime_dir_and_socket: {:?}",
            start_runtime_dir.elapsed()
        );

        let start_credentials = std::time::Instant::now();
        let credential_handles = resolve_credentials(&plan.config.credentials, proxy_credentials)?;
        tool_sandbox_profile_log!(
            "prepare:resolve_credentials: {:?}",
            start_credentials.elapsed()
        );

        let start_shims = std::time::Instant::now();
        let mut shims_by_command = BTreeMap::new();
        let mut shim_names: BTreeSet<String> = plan.resolved.commands.keys().cloned().collect();
        shim_names.extend(plan.deny_only.keys().cloned());
        let shim_source = materialize_shim_source(&shim_dir)?;
        let shim_count = shim_names.len();
        for name in shim_names {
            let identity = materialize_shim(&shim_source, &shim_dir, &name)?;
            shims_by_command.insert(name, identity);
        }
        // Materialize the browser-open shim only when URL opening is enabled.
        let url_open_shim = if url_socket_path.is_some() {
            Some(materialize_shim(
                &shim_source,
                &shim_dir,
                crate::tool_sandbox::url_shim::URL_OPEN_SHIM_NAME,
            )?)
        } else {
            None
        };
        seal_shim_dir(&shim_dir)?;
        tool_sandbox_profile_log!(
            "prepare:materialize_shims: {:?} ({} shims)",
            start_shims.elapsed(),
            shim_count
        );

        // Reset once so the ELF-resolution memo caches span both closure-building
        // batches below (outer-exec gate + baseline cache): each shared object is
        // canonicalized / resolved / read / stat'd once per launch, not per batch.
        reset_elf_resolution_cache();
        let start_outer_exec = std::time::Instant::now();
        let allowed_outer_exec_files = build_outer_exec_files(
            shims_by_command.values().chain(url_open_shim.iter()),
            &plan,
            &shim_source,
            outer_caps,
            Some(initial_program),
        )?;
        tool_sandbox_profile_log!(
            "prepare:build_outer_exec_files: {:?} ({} paths)",
            start_outer_exec.elapsed(),
            allowed_outer_exec_files.len()
        );

        let start_baseline_cache = std::time::Instant::now();
        let baseline_cache = build_baseline_cache(
            &plan,
            shims_by_command.values().chain(url_open_shim.iter()),
            &shim_source,
        )?;
        tool_sandbox_profile_log!(
            "build_baseline_cache: {:?} ({} closures cached)",
            start_baseline_cache.elapsed(),
            baseline_cache.closures.len()
        );

        let approval_backends = match host_approval {
            Some(host) => crate::approval_runtime::host_routed_registry(
                &plan.config.approval_backends,
                plan.config.approval_defaults.backend.clone(),
                |name| {
                    std::sync::Arc::new(crate::host_approval::NamedHostApproval::new(
                        std::sync::Arc::clone(&host),
                        name,
                    ))
                },
            ),
            None => crate::approval_runtime::build_approval_registry(&plan.config)?,
        };
        // Deferred: the cgroup marker builds itself on first use (post-fork), never
        // now — eager cgroup I/O here would perturb the supervised fork. See
        // `LineageMarker`'s security note.
        let lineage = LineageMarker::deferred(std::process::id());
        let runtime = Self {
            inner: Arc::new(ToolSandboxState {
                session_socket_auth,
                runtime_dir,
                socket_path,
                url_socket_path,
                shim_dir,
                url_open_shim,
                session_path,
                profile_display_name: audit_context.profile_display_name,
                redaction_policy: audit_context.redaction_policy,
                policy_root: policy_root.to_path_buf(),
                outer_caps: outer_caps.clone(),
                deny_paths: deny_paths.to_vec(),
                approval_sockets: approval_sockets.to_vec(),
                plan,
                shims_by_command,
                credential_handles,
                allowed_outer_exec_files,
                landlock_abi,
                baseline_cache,
                proxy_trust_bundle_paths: proxy_trust_bundle_paths.to_vec(),
                scoped_proxy_env_vars: scoped_proxy_env_vars.clone(),
                reserved_proxy_ports: reserved_proxy_ports.clone(),
                session_netns: std::sync::OnceLock::new(),
                active_children: Mutex::new(HashMap::new()),
                lineage,
                active_count: AtomicUsize::new(0),
                queued_requests: AtomicUsize::new(0),
                emitted_error_response: AtomicBool::new(false),
                token_broker: shared_broker
                    .unwrap_or_else(crate::tool_sandbox::token_broker::new_shared_broker),
                approval_backends,
                deny_vsock,
            }),
            listener: Arc::new(listener),
            url_listener,
        };
        runtime_cleanup.disarm();
        tool_sandbox_profile_log!("prepare:total: {:?}", start_total.elapsed());
        Ok(runtime)
    }

    /// Best-effort removal of the runtime dir. Safe to call multiple times and from
    /// any exit path: on the success path it must be invoked explicitly before
    /// `process::exit` (which bypasses Drop chains); on Rust unwind paths
    /// `ToolSandboxState::Drop` provides a fallback that finds a stale dir already gone.
    pub(crate) fn cleanup_runtime_dir(&self) {
        // Also here, not just Drop: `process::exit` bypasses Drop chains. Idempotent.
        self.inner.lineage.teardown();
        if let Err(err) = guarded_remove_runtime_dir(&self.inner.runtime_dir) {
            debug!(
                "command-mediation runtime dir cleanup skipped for {}: {}",
                self.inner.runtime_dir.display(),
                err
            );
        }
    }

    pub(crate) fn env_overrides(&self) -> Vec<(String, String)> {
        vec![("PATH".to_string(), self.inner.session_path.clone())]
    }

    pub(crate) fn set_session_netns(&self, user: OwnedFd, net: OwnedFd) -> Result<()> {
        self.inner.session_netns.set((user, net)).map_err(|_| {
            NonoError::SandboxInit(
                "command-mediation session network namespace is already set".to_string(),
            )
        })
    }

    pub(crate) fn broker_secret_env_vars(
        &self,
        secrets: &[nono::LoadedSecret],
    ) -> Result<Vec<(String, String)>> {
        let mut broker = self.inner.token_broker.lock().map_err(|_| {
            NonoError::SandboxInit("command-mediation token broker lock poisoned".to_string())
        })?;
        Ok(secrets
            .iter()
            .map(|secret| {
                (
                    secret.env_var.clone(),
                    broker.issue(Zeroizing::new(secret.value.as_bytes().to_vec())),
                )
            })
            .collect())
    }

    /// Invariant: must never add a filesystem Write grant. `caps` is cloned
    /// into `ToolSandboxState.outer_caps` (and into the proxy's credential
    /// capture backend) *before* this runs, and those clones are what
    /// `nono::sanitize_broker_path_for_binary` checks for the lifetime of the session —
    /// a Write grant added here would silently bypass that check.
    pub(crate) fn grant_outer_caps(&self, caps: &mut CapabilitySet) -> Result<()> {
        caps.add_fs(FsCapability::new_dir(
            &self.inner.shim_dir,
            AccessMode::Read,
        )?);
        for shim in self.inner.shims_by_command.values() {
            caps.add_fs(FsCapability::new_file(&shim.path, AccessMode::Read)?);
        }
        caps.add_unix_socket(UnixSocketCapability::new_file(
            &self.inner.socket_path,
            UnixSocketMode::Connect,
        )?);
        caps.add_fs(FsCapability::new_file(
            &self.inner.socket_path,
            AccessMode::Read,
        )?);
        caps.deduplicate();
        Ok(())
    }

    pub(crate) fn prepare_outer_exec_gate(&self) -> Result<OwnedFd> {
        let ruleset = prepare_outer_exec_gate(
            &self.inner.allowed_outer_exec_files,
            &self.inner.plan.outer_exec_writable_dirs,
            self.inner.landlock_abi,
        )?;
        Option::<OwnedFd>::from(ruleset).ok_or_else(|| {
            NonoError::SandboxInit("command-mediation execution gate was not created".to_string())
        })
    }

    pub(crate) fn apply_outer_exec_gate(&self) -> Result<()> {
        apply_outer_exec_gate(
            &self.inner.allowed_outer_exec_files,
            &self.inner.plan.outer_exec_writable_dirs,
            self.inner.landlock_abi,
        )
    }

    pub(crate) fn landlock_abi_version(&self) -> &'static str {
        self.inner.landlock_abi.version_string()
    }

    pub(crate) fn shim_for_initial_command(&self, program: &str) -> Option<&Path> {
        if program.contains('/') {
            return None;
        }
        self.inner
            .shims_by_command
            .get(program)
            .map(|identity| identity.path.as_path())
    }

    /// Initial command identity gate when command mediation is active.
    ///
    /// Allowed cases:
    /// - bare command name (no `/`) that is a policy command — runs through its shim
    /// - any path or name whose canonical inode is in `allow_direct_exec_bypass`
    /// - non-controlled executable identities, which continue under the
    ///   session sandbox
    ///
    /// Direct execution of a controlled or deny-only binary is rejected by
    /// the binary identity, independent of the wrapper that attempted it.
    pub(crate) fn validate_initial_exec(
        &self,
        original_program: &str,
        resolved_program: &Path,
    ) -> Result<Option<NonoError>> {
        // Bare name in shims_by_command resolves through a shim (policy or
        // deny-only — denied by select_effective_policy if the latter).
        if !original_program.contains('/')
            && self.inner.shims_by_command.contains_key(original_program)
        {
            return Ok(None);
        }

        let canonical =
            resolved_program
                .canonicalize()
                .map_err(|source| NonoError::PathCanonicalization {
                    path: resolved_program.to_path_buf(),
                    source,
                })?;
        let metadata = fs::metadata(&canonical).map_err(|source| NonoError::ConfigRead {
            path: canonical.clone(),
            source,
        })?;
        let id = file_id(&metadata);
        Ok(check_exec_gate(
            &self.inner.plan.allowed_direct_bypass_ids,
            &self.inner.plan.resolved.commands,
            &self.inner.plan.deny_only,
            original_program,
            resolved_program,
            id,
        ))
    }

    pub(crate) fn listener_fd(&self) -> i32 {
        self.listener.as_raw_fd()
    }

    /// Raw fd of the URL-open listener, if one was bound (a command declares
    /// `open_urls`). Polled by the supervisor loop alongside `listener_fd`.
    pub(crate) fn url_listener_fd(&self) -> Option<i32> {
        self.url_listener.as_ref().map(|l| l.as_raw_fd())
    }

    /// Drain pending URL-open connections (level-triggered poll dispatch).
    pub(crate) fn handle_url_listener(
        &self,
        session_root_pid: u32,
        session_id: &str,
        audit_recorder: Option<Arc<Mutex<AuditRecorder>>>,
    ) -> Result<()> {
        let Some(url_listener) = self.url_listener.as_ref() else {
            return Ok(());
        };
        loop {
            match url_listener.accept() {
                Ok((stream, _addr)) => {
                    handle_url_open_stream(
                        &self.inner,
                        stream,
                        session_root_pid,
                        session_id,
                        audit_recorder.clone(),
                    );
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                Err(err) => {
                    return Err(NonoError::SandboxInit(format!(
                        "command-mediation URL listener accept failed: {err}"
                    )));
                }
            }
        }
    }

    pub(crate) fn emitted_error_response(&self) -> bool {
        self.inner.emitted_error_response.load(Ordering::SeqCst)
    }

    pub(crate) fn owns_orphan(&self, pid: u32) -> bool {
        owns_orphan(&self.inner, pid)
    }

    pub(crate) fn handle_listener(
        &self,
        session_root_pid: u32,
        session_id: &str,
        audit_recorder: Option<Arc<Mutex<AuditRecorder>>>,
    ) -> Result<()> {
        loop {
            match self.listener.accept() {
                Ok((stream, _addr)) => self.handle_stream(
                    stream,
                    session_root_pid,
                    session_id,
                    audit_recorder.clone(),
                )?,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                Err(err) => {
                    return Err(NonoError::SandboxInit(format!(
                        "command-mediation supervisor accept failed: {err}"
                    )));
                }
            }
        }
    }

    fn handle_stream(
        &self,
        mut stream: UnixStream,
        session_root_pid: u32,
        session_id: &str,
        audit_recorder: Option<Arc<Mutex<AuditRecorder>>>,
    ) -> Result<()> {
        let previous = self.inner.queued_requests.fetch_add(1, Ordering::SeqCst);
        if previous >= MAX_QUEUED_SHIM_REQUESTS {
            self.inner.queued_requests.fetch_sub(1, Ordering::SeqCst);
            write_response(
                &mut stream,
                126,
                Some("command-mediation shim request queue limit exceeded".to_string()),
                Vec::new(),
            )?;
            return Ok(());
        }
        let state = Arc::clone(&self.inner);
        let session_id = session_id.to_string();
        std::thread::spawn(move || {
            let result =
                handle_shim_stream(state, stream, session_root_pid, &session_id, audit_recorder);
            if let Err(err) = result {
                warn!("command-mediation shim handling failed: {err}");
            }
        });
        Ok(())
    }
}

impl Drop for ToolSandboxState {
    fn drop(&mut self) {
        // Fallback for unwind paths; `cleanup_runtime_dir` handles normal exit. Idempotent.
        self.lineage.teardown();
        if let Err(err) = guarded_remove_runtime_dir(&self.runtime_dir) {
            debug!(
                "command-mediation runtime dir cleanup skipped for {}: {err}",
                self.runtime_dir.display()
            );
        }
    }
}

struct RuntimeDirCleanup {
    path: PathBuf,
    active: bool,
}

impl RuntimeDirCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for RuntimeDirCleanup {
    fn drop(&mut self) {
        if self.active {
            let _ = guarded_remove_runtime_dir(&self.path);
        }
    }
}

pub(crate) fn maybe_run_internal_tool_sandbox_entrypoint() -> bool {
    if std::env::var_os(TOOL_SANDBOX_LAUNCH_SPEC_ENV).is_some()
        || std::env::var_os(TOOL_SANDBOX_LAUNCH_FD_ENV).is_some()
    {
        let reason = if std::env::var_os(TOOL_SANDBOX_LAUNCH_SPEC_ENV).is_some() {
            "file-based launch specifications are not accepted"
        } else {
            "external launch descriptors are not accepted on Linux"
        };
        exit_from_result(Err(NonoError::SandboxInit(format!(
            "command-mediation launch rejected: {reason}; launch permissions must come from the session supervisor"
        ))));
        return true;
    }

    let shim = match crate::tool_sandbox::shim::Shim::current() {
        Ok(Some(shim)) => shim,
        Ok(None) => return false,
        Err(err) => {
            exit_from_result(Err(err));
            return true;
        }
    };
    // A recognized shim always exits through its broker flow, including when
    // the socket is missing or the broker rejects it. Never parse shim argv as
    // top-level nono subcommands (ps, stop, rollback, ...).
    let socket_path = shim.socket_path();
    if shim.is_url_open() {
        exit_from_result(crate::tool_sandbox::url_shim::run_url_open_shim(
            &socket_path,
        ));
    } else {
        exit_from_result(run_shim(&shim.exe, &socket_path));
    }
    true
}

fn exit_from_result(result: Result<()>) {
    match result {
        Ok(()) => std::process::exit(0),
        Err(err) => {
            eprintln!("nono: {err}");
            std::process::exit(126);
        }
    }
}

fn log_cross_process_shim_startup() {
    let Some(parent) = std::env::var_os(TOOL_SANDBOX_PARENT_MONOTONIC_ENV) else {
        return;
    };
    let Some(parent_str) = parent.to_str() else {
        return;
    };
    let Ok(parent_nanos) = parent_str.parse::<i128>() else {
        return;
    };
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return;
    }
    let now_nanos = (ts.tv_sec as i128)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as i128);
    let delta = now_nanos.saturating_sub(parent_nanos);
    let delta_clamped = delta.max(0).min(i128::from(u64::MAX)) as u64;
    let dur = std::time::Duration::from_nanos(delta_clamped);
    tool_sandbox_profile_log!(
        "shim:cross_process_startup: {:?} (parent_pre_fork → shim entry)",
        dur
    );
}

fn run_shim(shim_exe: &Path, socket_path: &Path) -> Result<()> {
    let start_shim = std::time::Instant::now();
    log_cross_process_shim_startup();
    let command = shim_exe
        .file_name()
        .map(OsStr::to_os_string)
        .and_then(|name| name.into_string().ok())
        .ok_or_else(|| {
            NonoError::SandboxInit("command-mediation shim command name invalid".to_string())
        })?;
    let start_env = std::time::Instant::now();
    let argv = std::env::args_os()
        .map(OsStringExt::into_vec)
        .collect::<Vec<_>>();
    let env = std::env::vars_os()
        .map(|(key, value)| {
            let mut entry = key.into_vec();
            entry.push(b'=');
            entry.extend(value.into_vec());
            entry
        })
        .collect::<Vec<_>>();
    let cwd = std::env::current_dir()
        .map_err(|err| {
            NonoError::SandboxInit(format!(
                "command-mediation shim cwd failed: {err}. '{command}' is running in a directory its \
                 sandbox does not grant read on (getcwd needs to resolve the cwd). If '{command}' \
                 was invoked in a directory outside its policy — e.g. a sibling git worktree — add \
                 \".\" to the command's fs_read so its live working directory is readable."
            ))
        })?
        .into_os_string()
        .into_vec();
    tool_sandbox_profile_log!(
        "shim:env_collect: {:?} ({} args, {} env entries)",
        start_env.elapsed(),
        argv.len(),
        env.len()
    );

    let request = ToolSandboxShimRequest {
        command,
        argv,
        env,
        cwd,
        stdio_tty: [
            is_tty(libc::STDIN_FILENO),
            is_tty(libc::STDOUT_FILENO),
            is_tty(libc::STDERR_FILENO),
        ],
    };
    validate_ipc_request(&request)?;

    let start_connect = std::time::Instant::now();
    let mut stream = UnixStream::connect(socket_path).map_err(|err| {
        NonoError::SandboxInit(format!(
            "command-mediation shim failed to connect to {}: {err}",
            socket_path.display()
        ))
    })?;
    tool_sandbox_profile_log!("shim:socket_connect: {:?}", start_connect.elapsed());
    let start_send = std::time::Instant::now();
    send_shim_identity_fd(&stream, shim_exe)?;
    write_frame(&mut stream, &request)?;
    recv_frame_ack(&mut stream)?;
    send_stdio_fds(&stream)?;
    tool_sandbox_profile_log!(
        "shim:send_request: {:?} (entry-to-request: {:?})",
        start_send.elapsed(),
        start_shim.elapsed()
    );
    let response: ToolSandboxShimResponse = read_frame(&mut stream)?;
    if let Some(error) = response.error {
        eprintln!("nono: command policy denied {}: {error}", request.command);
    }
    if !response.captured_stdout.is_empty() {
        use std::io::Write;
        let _ = std::io::stdout().write_all(&response.captured_stdout);
    }
    std::process::exit(response.exit_code);
}

fn prepare_launcher_command(
    state: &ToolSandboxState,
    spec: &ToolSandboxChildLaunchSpec,
) -> Result<Command> {
    let binary = OsStr::from_bytes(&spec.real_binary);
    let binary_fd = open_and_verify_binary(binary, spec)?;
    let caps = caps_from_spec(&spec.caps)?;
    let abi = Sandbox::detect_abi()?;
    let sandbox =
        Sandbox::prepare_seccomp_with_abi(&caps, &abi, nono::SeccompOpts::network_baseline())?;
    let sandbox = if state.deny_vsock {
        sandbox.with_vsock_denied()
    } else {
        sandbox
    };
    let exec_paths: Vec<PathBuf> = spec
        .allowed_exec_paths
        .iter()
        .map(|bytes| PathBuf::from(OsString::from_vec(bytes.clone())))
        .collect();
    let exec_gate = Option::<OwnedFd>::from(prepare_outer_exec_gate(&exec_paths, &[], abi)?)
        .ok_or_else(|| {
            NonoError::SandboxInit("command-mediation execution gate was not created".into())
        })?;
    let argv0 = spec
        .argv
        .first()
        .ok_or_else(|| NonoError::SandboxInit("command-mediation argv is empty".into()))?;
    let mut command = Command::new(format!("/proc/self/fd/{}", binary_fd.as_raw_fd()));
    command
        .arg0(OsStr::from_bytes(argv0))
        .args(spec.argv.iter().skip(1).map(|arg| OsStr::from_bytes(arg)))
        .current_dir(OsStr::from_bytes(&spec.cwd))
        .env_clear();
    install_session_netns_join(state, spec.session_netns, &mut command)?;
    for entry in &spec.env {
        let (name, value) = split_env_entry(entry).ok_or_else(|| {
            NonoError::SandboxInit("invalid command-mediation environment entry".into())
        })?;
        command.env(OsStr::from_bytes(name), OsStr::from_bytes(value));
    }
    let pty = match spec.stdio_mode.as_str() {
        "pty" => true,
        "direct_fds" => false,
        other => {
            return Err(NonoError::ConfigParse(format!(
                "invalid command-mediation stdio mode '{other}'"
            )));
        }
    };
    let script = spec.executable_kind == "ShebangScript";
    // SAFETY: all policy resolution, hashing and ruleset preparation happens in
    // the supervisor. The child only applies prepared rules and descriptor/process
    // operations before Command execs the verified inode through its open fd.
    unsafe {
        command.pre_exec(move || {
            if pty {
                crate::pty_proxy::setup_child_pty(libc::STDIN_FILENO);
            } else if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            sandbox
                .apply_raw()
                .map_err(|error| std::io::Error::from_raw_os_error(error.errno()))?;
            if libc::syscall(
                libc::SYS_landlock_restrict_self,
                exec_gate.as_raw_fd(),
                0_u32,
            ) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if script && libc::fcntl(binary_fd.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(command)
}

/// Open the binary with `O_RDONLY|O_NOFOLLOW`, verify dev/ino/size/mtime
/// against the supervisor's plan-build snapshot, then read content from the
/// same fd to verify the SHA-256 captured at plan-build. The returned fd is
/// what the child executes through `/proc/self/fd`, so replacing the binary's
/// original path cannot change the executed inode.
fn open_and_verify_binary(path: &OsStr, spec: &ToolSandboxChildLaunchSpec) -> Result<OwnedFd> {
    use std::io::Read;

    let path_c = CString::new(path.as_bytes()).map_err(|_| {
        NonoError::SandboxInit("command-mediation binary path contains NUL".to_string())
    })?;
    let raw_fd = unsafe {
        libc::open(
            path_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(NonoError::ConfigRead {
            path: PathBuf::from(path),
            source: std::io::Error::last_os_error(),
        });
    }
    let fd: OwnedFd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation fstat failed for {}: {}",
            PathBuf::from(path).display(),
            std::io::Error::last_os_error()
        )));
    }
    if (st.st_dev as u64) != spec.expected_dev || (st.st_ino as u64) != spec.expected_ino {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation binary inode changed before launch: {}",
            PathBuf::from(path).display()
        )));
    }
    if (st.st_size as u64) != spec.expected_size {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation binary size changed before launch: {}",
            PathBuf::from(path).display()
        )));
    }
    let mtime_nanos = (st.st_mtime as i128)
        .saturating_mul(1_000_000_000)
        .saturating_add(st.st_mtime_nsec as i128);
    if mtime_nanos != spec.expected_mtime_nanos {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation binary mtime changed before launch: {}",
            PathBuf::from(path).display()
        )));
    }

    // Hash through a duplicate so execution keeps its own descriptor alive.
    let dup_fd = fd.try_clone().map_err(|err| {
        NonoError::SandboxInit(format!("command-mediation fd dup for hash: {err}"))
    })?;
    let mut file = std::fs::File::from(dup_fd);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|err| {
            NonoError::SandboxInit(format!("command-mediation binary fd read: {err}"))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual_sha256: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if actual_sha256 != spec.expected_sha256 {
        return Err(NonoError::SandboxInit(format!(
            "command sandbox binary content changed before launch: {}",
            PathBuf::from(path).display()
        )));
    }

    Ok(fd)
}

/// Handle a single URL-open request on the dedicated URL listener socket.
///
/// The requesting command is resolved from the connecting PID via the same
/// trusted ancestry walk used for shim requests; the `command` field on the
/// request is advisory only. The command's `open_urls` policy gates the open;
/// the browser is launched by this unsandboxed runtime process.
fn handle_url_open_stream(
    state: &ToolSandboxState,
    mut stream: UnixStream,
    session_root_pid: u32,
    session_id: &str,
    audit_recorder: Option<Arc<Mutex<AuditRecorder>>>,
) {
    // Bound the time a single client can hold this handler. On Linux this runs
    // on the single-threaded supervisor loop, so an idle/slow client would
    // otherwise stall signal handling, other shims, and PTY traffic.
    if stream
        .set_read_timeout(Some(TOOL_SANDBOX_URL_IO_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(TOOL_SANDBOX_URL_IO_TIMEOUT)))
        .is_err()
    {
        debug!("command-mediation URL open: failed to set socket timeout");
        return;
    }

    let peer_pid = match crate::session_auth::authenticate(
        stream.as_raw_fd(),
        state.session_socket_auth,
        |pid| owns_orphan(state, pid),
    ) {
        Ok(pid) => pid,
        Err(err) => {
            warn!("Rejected command-mediation URL connection: socket authentication failed: {err}");
            return;
        }
    };

    let request: ToolSandboxOpenUrlRequest = match read_frame(&mut stream) {
        Ok(request) => request,
        Err(err) => {
            debug!("command-mediation URL open: malformed request: {err}");
            return;
        }
    };

    let (success, error) = match validate_url_open(state, peer_pid, session_root_pid, &request.url)
    {
        Ok(()) => match crate::url_open::open_url_in_browser(&request.url, &state.outer_caps) {
            Ok(()) => (true, None),
            Err(reason) => (false, Some(reason)),
        },
        Err(reason) => (false, Some(reason)),
    };

    // Surface the outcome on the runtime's (unsandboxed) stderr. The brokered
    // child collapses every shim failure into exit 126 and the calling tool
    // often captures the shim's stderr, so this is the only place an operator
    // can see WHY an open was denied (e.g. an origin missing from allow_origins).
    match &error {
        Some(reason) => warn!(
            "command-mediation URL open denied (pid {peer_pid}): {} — {reason}",
            request.url
        ),
        None => debug!(
            "command-mediation URL open allowed (pid {peer_pid}): {}",
            request.url
        ),
    }

    let response = ToolSandboxOpenUrlResponse {
        success,
        error: error.clone(),
    };
    if let Err(err) = write_frame(&mut stream, &response) {
        debug!("command-mediation URL open: failed to send response: {err}");
    }

    if let Some(recorder) = audit_recorder.as_ref()
        && let Ok(mut recorder) = recorder.lock()
    {
        let _ = recorder.record_open_url(
            nono::supervisor::types::UrlOpenRequest {
                request_id: format!("tool-sandbox-url-{peer_pid}"),
                url: request.url,
                child_pid: peer_pid,
                session_id: session_id.to_string(),
            },
            success,
            error,
        );
    }
}

/// Resolve the requesting command from the connecting PID and validate the URL
/// against that command's `open_urls` policy. Returns `Ok(())` if permitted, or
/// a denial reason otherwise. Does not open the browser.
fn validate_url_open(
    state: &ToolSandboxState,
    peer_pid: u32,
    _session_root_pid: u32,
    url: &str,
) -> std::result::Result<(), String> {
    // The URL-open shim is a child of the requesting command (e.g. gk). Resolve
    // that command and the caller IT was launched under, then select the
    // command's own running policy. Using the command as its own caller would
    // check a nonexistent `<cmd>.can_use[<cmd>]` self-edge.
    let (command_name, launch_caller) = resolve_url_open_command(peer_pid, state)
        .map_err(|err| format!("caller resolution failed: {err}"))?
        .ok_or_else(|| "URL open is only permitted from an active brokered command".to_string())?;

    let policy = select_effective_policy(&state.plan.config, &command_name, &launch_caller)
        .map_err(|err| format!("policy resolution failed: {err}"))?;

    let open_urls = policy
        .open_urls
        .as_ref()
        .ok_or_else(|| format!("command '{command_name}' does not permit opening URLs"))?;

    crate::url_open::validate_url(url, &open_urls.allow_origins, open_urls.allow_localhost)
}

fn handle_shim_stream(
    state: Arc<ToolSandboxState>,
    mut stream: UnixStream,
    session_root_pid: u32,
    session_id: &str,
    audit_recorder: Option<Arc<Mutex<AuditRecorder>>>,
) -> Result<()> {
    let outcome = handle_shim_stream_inner(
        &state,
        &mut stream,
        session_root_pid,
        session_id,
        audit_recorder,
    );
    state.queued_requests.fetch_sub(1, Ordering::SeqCst);
    match outcome {
        Ok((exit_code, captured_stdout)) => {
            write_response(&mut stream, exit_code, None, captured_stdout)
        }
        Err(err) => {
            state.emitted_error_response.store(true, Ordering::SeqCst);
            write_response(
                &mut stream,
                126,
                Some(super::shim_error_message(&err)),
                Vec::new(),
            )
        }
    }
}

fn handle_shim_stream_inner(
    state: &Arc<ToolSandboxState>,
    stream: &mut UnixStream,
    session_root_pid: u32,
    session_id: &str,
    audit_recorder: Option<Arc<Mutex<AuditRecorder>>>,
) -> Result<(i32, Vec<u8>)> {
    let peer_pid =
        crate::session_auth::authenticate(stream.as_raw_fd(), state.session_socket_auth, |pid| {
            owns_orphan(state, pid)
        })
        .inspect_err(|err| {
            warn!("Rejected command-mediation connection: socket authentication failed: {err}");
        })?;
    let shim_fd = recv_fd_via_socket(stream.as_raw_fd())?;
    let request: ToolSandboxShimRequest = read_frame(stream)?;
    send_frame_ack(stream)?;
    validate_ipc_request(&request)?;
    let auth = authenticate_shim(peer_pid, shim_fd, &request.command, state)?;
    let stdio = recv_stdio_fds(stream)?;

    let caller = match resolve_caller(auth.peer_pid, session_root_pid, state, &request.command) {
        Ok(caller) => caller,
        Err(err) => {
            record_command_policy_audit(
                audit_recorder.as_ref(),
                &request,
                &state.redaction_policy,
                session_id,
                auth.peer_pid,
                session_root_pid,
                None,
                CommandPolicyDecision::Denied,
                Some(err.to_string()),
                None,
            )?;
            return Err(err);
        }
    };

    if state.plan.deny_only.contains_key(&request.command) {
        record_command_policy_audit(
            audit_recorder.as_ref(),
            &request,
            &state.redaction_policy,
            session_id,
            auth.peer_pid,
            session_root_pid,
            Some(&caller),
            CommandPolicyDecision::Denied,
            Some("legacy_blocked_command".to_string()),
            None,
        )?;
        return Err(NonoError::BlockedCommand {
            command: request.command,
            reason: "legacy_blocked_command".to_string(),
        });
    }

    let policy = match select_effective_policy(&state.plan.config, &request.command, &caller) {
        Ok(policy) => policy,
        Err(err) => {
            let err = if let Some(reason) = super::format_tool_chain_denial(
                &request.command,
                caller_command(Some(&caller)).as_deref(),
                state.profile_display_name.as_deref(),
                &err,
            ) {
                NonoError::BlockedCommand {
                    command: request.command.clone(),
                    reason,
                }
            } else {
                err
            };
            record_command_policy_audit(
                audit_recorder.as_ref(),
                &request,
                &state.redaction_policy,
                session_id,
                auth.peer_pid,
                session_root_pid,
                Some(&caller),
                CommandPolicyDecision::Denied,
                Some(err.to_string()),
                None,
            )?;
            return Err(err);
        }
    };
    if let Err(err) = super::reject_unenforced_resources(&request.command, policy) {
        record_command_policy_audit(
            audit_recorder.as_ref(),
            &request,
            &state.redaction_policy,
            session_id,
            auth.peer_pid,
            session_root_pid,
            Some(&caller),
            CommandPolicyDecision::Denied,
            Some(err.to_string()),
            None,
        )?;
        return Err(err);
    }

    let base_proxy_scope = scoped_proxy_key(&request.command, &caller, None);
    if let Some(invocation_policy) =
        select_invocation_policy(&state.plan.config, &request.command, &caller)
    {
        let child_env = match filter_child_env(state, &request, policy, &caller, &base_proxy_scope)
        {
            Ok(env) => env,
            Err(err) => {
                record_command_policy_audit(
                    audit_recorder.as_ref(),
                    &request,
                    &state.redaction_policy,
                    session_id,
                    auth.peer_pid,
                    session_root_pid,
                    Some(&caller),
                    CommandPolicyDecision::InvocationDenied,
                    Some(err.to_string()),
                    None,
                )?;
                return Err(err);
            }
        };
        let outcome =
            match super::evaluate_invocation_policy(invocation_policy, &request.argv, &child_env) {
                Ok(outcome) => outcome,
                Err(err) => {
                    record_command_policy_audit(
                        audit_recorder.as_ref(),
                        &request,
                        &state.redaction_policy,
                        session_id,
                        auth.peer_pid,
                        session_root_pid,
                        Some(&caller),
                        CommandPolicyDecision::InvocationDenied,
                        Some(err.to_string()),
                        None,
                    )?;
                    return Err(err);
                }
            };
        match outcome {
            super::InvocationPolicyOutcome::Allow => {
                record_command_policy_audit(
                    audit_recorder.as_ref(),
                    &request,
                    &state.redaction_policy,
                    session_id,
                    auth.peer_pid,
                    session_root_pid,
                    Some(&caller),
                    CommandPolicyDecision::InvocationAllowed,
                    None,
                    None,
                )?;
            }
            super::InvocationPolicyOutcome::Deny { reason } => {
                record_command_policy_audit(
                    audit_recorder.as_ref(),
                    &request,
                    &state.redaction_policy,
                    session_id,
                    auth.peer_pid,
                    session_root_pid,
                    Some(&caller),
                    CommandPolicyDecision::InvocationDenied,
                    Some(reason.clone()),
                    None,
                )?;
                return Err(NonoError::BlockedCommand {
                    command: request.command,
                    reason,
                });
            }
            super::InvocationPolicyOutcome::Approve {
                backend,
                timeout_secs,
                reason,
                rule_label,
            } => {
                let approval_route = match super::resolve_approval_route(
                    &state.plan.config,
                    backend.as_deref(),
                    timeout_secs,
                ) {
                    Ok(timeout_secs) => timeout_secs,
                    Err(err) => {
                        record_command_policy_audit(
                            audit_recorder.as_ref(),
                            &request,
                            &state.redaction_policy,
                            session_id,
                            auth.peer_pid,
                            session_root_pid,
                            Some(&caller),
                            CommandPolicyDecision::InvocationApproveDenied,
                            Some(err.to_string()),
                            None,
                        )?;
                        return Err(NonoError::BlockedCommand {
                            command: request.command,
                            reason: err.to_string(),
                        });
                    }
                };
                let backend = match state
                    .approval_backends
                    .resolve(Some(&approval_route.backend))
                {
                    Ok((_, backend)) => backend,
                    Err(err) => {
                        record_command_policy_audit(
                            audit_recorder.as_ref(),
                            &request,
                            &state.redaction_policy,
                            session_id,
                            auth.peer_pid,
                            session_root_pid,
                            Some(&caller),
                            CommandPolicyDecision::InvocationApproveDenied,
                            Some(err.to_string()),
                            None,
                        )?;
                        return Err(NonoError::BlockedCommand {
                            command: request.command,
                            reason: err.to_string(),
                        });
                    }
                };
                let argv_display: Vec<String> = request
                    .argv
                    .iter()
                    .filter_map(|a| std::str::from_utf8(a).ok().map(str::to_owned))
                    .collect();
                let approval_request = nono::supervisor::ApprovalRequest::Command {
                    request_id: format!(
                        "tool-sandbox-invocation-approve-{}-{}",
                        request.command,
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_nanos())
                            .unwrap_or(0)
                    ),
                    command: request.command.clone(),
                    args: argv_display,
                    caller: caller_label(&caller),
                    intercept_rule: rule_label,
                    reason,
                    child_pid: auth.peer_pid,
                    session_id: session_id.to_string(),
                };
                let timeout = std::time::Duration::from_secs(approval_route.timeout_secs);
                let deadline = std::time::Instant::now()
                    .checked_add(timeout)
                    .unwrap_or_else(std::time::Instant::now);
                let decision = run_with_timeout(timeout, move || {
                    backend.request_approval_with_deadline(&approval_request, deadline)
                })?;
                let (audit_decision, deny_reason) = if decision.is_granted() {
                    (CommandPolicyDecision::InvocationApproveGranted, None)
                } else {
                    (
                        CommandPolicyDecision::InvocationApproveDenied,
                        Some(super::approval_deny_reason(&decision)),
                    )
                };
                record_command_policy_audit(
                    audit_recorder.as_ref(),
                    &request,
                    &state.redaction_policy,
                    session_id,
                    auth.peer_pid,
                    session_root_pid,
                    Some(&caller),
                    audit_decision,
                    deny_reason.clone(),
                    None,
                )?;
                if !decision.is_granted() {
                    return Err(NonoError::BlockedCommand {
                        command: request.command,
                        reason: deny_reason.unwrap_or_else(|| "approval_denied".to_string()),
                    });
                }
            }
        }
    }

    // Resolve intercept action before consuming the active-count slot so
    // that Respond can return without forking a child process.
    let command_config = state.plan.config.commands.get(&request.command);
    let intercept = match command_config {
        Some(cc) => {
            match super::resolve_intercept_action(cc, &request.argv, || {
                filter_child_env(state, &request, policy, &caller, &base_proxy_scope)
            }) {
                Ok(intercept) => intercept,
                Err(err) => {
                    record_command_policy_audit(
                        audit_recorder.as_ref(),
                        &request,
                        &state.redaction_policy,
                        session_id,
                        auth.peer_pid,
                        session_root_pid,
                        Some(&caller),
                        CommandPolicyDecision::Denied,
                        Some(err.to_string()),
                        None,
                    )?;
                    return Err(err);
                }
            }
        }
        None => super::ResolvedInterceptAction::passthrough(),
    };
    let intercept_action = intercept.action;

    // A matched intercept rule may carry a sandbox that replaces the command's
    // command sandbox for the process this rule launches (every action except
    // `respond`, which launches nothing). Absent -> the selected command sandbox.
    let effective_sandbox = intercept.sandbox.unwrap_or(policy);
    let effective_proxy_scope = scoped_proxy_key(
        &request.command,
        &caller,
        intercept.sandbox.and(intercept.rule_index),
    );
    let launch_context = ChildLaunchContext {
        caller: &caller,
        proxy_scope: &effective_proxy_scope,
    };

    if let crate::command_policy::InterceptActionConfig::Respond { stdout } = intercept_action {
        // Write the static payload to the shim's stdout fd, then respond.
        let stdout_bytes = stdout.as_bytes();
        use std::io::Write;
        let mut stdout_file = std::fs::File::from(stdio.stdout);
        if let Err(e) = stdout_file.write_all(stdout_bytes) {
            // Non-fatal: log and continue to send the response.
            debug!("command-mediation Respond: failed to write static stdout: {e}");
        }
        record_command_policy_audit(
            audit_recorder.as_ref(),
            &request,
            &state.redaction_policy,
            session_id,
            auth.peer_pid,
            session_root_pid,
            Some(&caller),
            CommandPolicyDecision::Respond,
            None,
            Some(0),
        )?;
        return Ok((0, Vec::new()));
    }

    if let crate::command_policy::InterceptActionConfig::Approve { timeout_secs } = intercept_action
    {
        let argv_display: Vec<String> = request
            .argv
            .iter()
            .filter_map(|a| std::str::from_utf8(a).ok().map(str::to_owned))
            .collect();
        let approval_request = nono::supervisor::ApprovalRequest::Command {
            request_id: format!(
                "tool-sandbox-approve-{}-{}",
                request.command,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ),
            command: request.command.clone(),
            args: argv_display,
            caller: caller_label(&caller),
            intercept_rule: intercept.rule_label(),
            reason: None,
            child_pid: auth.peer_pid,
            session_id: session_id.to_string(),
        };

        let approval_route =
            super::resolve_approval_route(&state.plan.config, None, *timeout_secs)?;
        let (_, backend) = state
            .approval_backends
            .resolve(Some(&approval_route.backend))
            .map_err(|err| NonoError::BlockedCommand {
                command: request.command.clone(),
                reason: err.to_string(),
            })?;
        let timeout = std::time::Duration::from_secs(approval_route.timeout_secs);
        let deadline = std::time::Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(std::time::Instant::now);
        let decision = run_with_timeout(timeout, move || {
            backend.request_approval_with_deadline(&approval_request, deadline)
        })?;

        let (audit_decision, deny_reason) = if decision.is_granted() {
            (CommandPolicyDecision::ApproveGranted, None)
        } else {
            (
                CommandPolicyDecision::ApproveDenied,
                Some(super::approval_deny_reason(&decision)),
            )
        };
        record_command_policy_audit(
            audit_recorder.as_ref(),
            &request,
            &state.redaction_policy,
            session_id,
            auth.peer_pid,
            session_root_pid,
            Some(&caller),
            audit_decision,
            deny_reason.clone(),
            None,
        )?;
        if !decision.is_granted() {
            return Err(NonoError::BlockedCommand {
                command: request.command,
                reason: deny_reason.unwrap_or_else(|| "approval_denied".to_string()),
            });
        }
    }

    if let crate::command_policy::InterceptActionConfig::CaptureCredential {
        credential,
        grant_to,
        shape,
    } = intercept_action
    {
        let grants = if grant_to.is_empty() {
            crate::tool_sandbox::token_broker::GrantSet::All
        } else {
            crate::tool_sandbox::token_broker::GrantSet::Specific(grant_to.clone())
        };
        if let Some(nonce) =
            issue_existing_ambient_credential_nonce(state, credential, grants.clone())?
        {
            record_command_policy_audit(
                audit_recorder.as_ref(),
                &request,
                &state.redaction_policy,
                session_id,
                auth.peer_pid,
                session_root_pid,
                Some(&caller),
                CommandPolicyDecision::CaptureCredentialCached,
                None,
                Some(0),
            )?;
            return Ok((0, nonce_stdout(shape.apply(nonce)?)));
        }

        let active = state.active_count.fetch_add(1, Ordering::SeqCst);
        if active >= MAX_ACTIVE_TOOL_SANDBOX_CHILDREN {
            state.active_count.fetch_sub(1, Ordering::SeqCst);
            record_command_policy_audit(
                audit_recorder.as_ref(),
                &request,
                &state.redaction_policy,
                session_id,
                auth.peer_pid,
                session_root_pid,
                Some(&caller),
                CommandPolicyDecision::Denied,
                Some("resource_limit".to_string()),
                None,
            )?;
            return Err(NonoError::SandboxInit(
                "command mediation active-command limit exceeded".to_string(),
            ));
        }
        let result = (|| {
            let launch =
                build_child_launch_spec(state, &request, effective_sandbox, &launch_context)?;
            launch_child_with_capture(state, &request.command, &caller, launch, stdio)
        })();
        state.active_count.fetch_sub(1, Ordering::SeqCst);
        return match result {
            Ok((exit_code, raw_output)) => {
                if exit_code != 0 {
                    record_command_policy_audit(
                        audit_recorder.as_ref(),
                        &request,
                        &state.redaction_policy,
                        session_id,
                        auth.peer_pid,
                        session_root_pid,
                        Some(&caller),
                        CommandPolicyDecision::Denied,
                        Some("credential_capture_failed".to_string()),
                        Some(exit_code),
                    )?;
                    return Err(NonoError::SandboxInit(format!(
                        "command sandbox credential capture failed with exit code {exit_code}"
                    )));
                }
                let captured = normalize_captured_credential(raw_output);
                let template = state
                    .credential_handles
                    .get(credential)
                    .and_then(ResolvedCredential::phantom_template);
                let nonce = {
                    let mut broker = state.token_broker.lock().map_err(|_| {
                        NonoError::SandboxInit(
                            "command-mediation token broker lock poisoned".to_string(),
                        )
                    })?;
                    broker.store_named(
                        credential.clone(),
                        captured,
                        grants.clone(),
                        template,
                        crate::tool_sandbox::token_broker::NamedValuePolicy::SingleActiveValue,
                    )
                };
                record_command_policy_audit(
                    audit_recorder.as_ref(),
                    &request,
                    &state.redaction_policy,
                    session_id,
                    auth.peer_pid,
                    session_root_pid,
                    Some(&caller),
                    CommandPolicyDecision::CaptureCredential,
                    None,
                    Some(0),
                )?;
                Ok((0, nonce_stdout(shape.apply(nonce)?)))
            }
            Err(err) => {
                record_command_policy_audit(
                    audit_recorder.as_ref(),
                    &request,
                    &state.redaction_policy,
                    session_id,
                    auth.peer_pid,
                    session_root_pid,
                    Some(&caller),
                    CommandPolicyDecision::Denied,
                    Some(err.to_string()),
                    None,
                )?;
                Err(err)
            }
        };
    }

    if matches!(
        intercept_action,
        crate::command_policy::InterceptActionConfig::Capture
    ) {
        let active = state.active_count.fetch_add(1, Ordering::SeqCst);
        if active >= MAX_ACTIVE_TOOL_SANDBOX_CHILDREN {
            state.active_count.fetch_sub(1, Ordering::SeqCst);
            record_command_policy_audit(
                audit_recorder.as_ref(),
                &request,
                &state.redaction_policy,
                session_id,
                auth.peer_pid,
                session_root_pid,
                Some(&caller),
                CommandPolicyDecision::Denied,
                Some("resource_limit".to_string()),
                None,
            )?;
            return Err(NonoError::SandboxInit(
                "command mediation active-command limit exceeded".to_string(),
            ));
        }
        let result = (|| {
            let launch =
                build_child_launch_spec(state, &request, effective_sandbox, &launch_context)?;
            launch_child_with_capture(state, &request.command, &caller, launch, stdio)
        })();
        state.active_count.fetch_sub(1, Ordering::SeqCst);
        match &result {
            Ok((exit_code, raw_output)) => {
                let captured = {
                    let mut broker = state.token_broker.lock().map_err(|_| {
                        NonoError::SandboxInit(
                            "command-mediation token broker lock poisoned".to_string(),
                        )
                    })?;
                    broker.scan_and_reissue(raw_output)
                };
                if captured.len() > MAX_CAPTURE_STDOUT {
                    return Err(NonoError::SandboxInit(
                        "command-mediation Capture: output exceeds limit".to_string(),
                    ));
                }
                record_command_policy_audit(
                    audit_recorder.as_ref(),
                    &request,
                    &state.redaction_policy,
                    session_id,
                    auth.peer_pid,
                    session_root_pid,
                    Some(&caller),
                    CommandPolicyDecision::Capture,
                    None,
                    Some(*exit_code),
                )?;
                return Ok((*exit_code, captured));
            }
            Err(err) => {
                record_command_policy_audit(
                    audit_recorder.as_ref(),
                    &request,
                    &state.redaction_policy,
                    session_id,
                    auth.peer_pid,
                    session_root_pid,
                    Some(&caller),
                    CommandPolicyDecision::Denied,
                    Some(err.to_string()),
                    None,
                )?;
            }
        }
        return result.map(|(c, _)| (c, Vec::new()));
    }

    if let crate::command_policy::InterceptActionConfig::Exec { command } = intercept_action {
        let active = state.active_count.fetch_add(1, Ordering::SeqCst);
        if active >= MAX_ACTIVE_TOOL_SANDBOX_CHILDREN {
            state.active_count.fetch_sub(1, Ordering::SeqCst);
            record_command_policy_audit(
                audit_recorder.as_ref(),
                &request,
                &state.redaction_policy,
                session_id,
                auth.peer_pid,
                session_root_pid,
                Some(&caller),
                CommandPolicyDecision::Denied,
                Some("resource_limit".to_string()),
                None,
            )?;
            return Err(NonoError::SandboxInit(
                "command mediation active-command limit exceeded".to_string(),
            ));
        }
        let result = (|| {
            let (helper, extra_args) =
                super::policy::resolve_exec_helper(&state.plan.exec_helpers, command)?;
            let launch = build_child_launch_spec_for_binary(
                state,
                &request,
                effective_sandbox,
                helper,
                &extra_args,
                false,
                &launch_context,
            )?;
            launch_child(state, &request.command, &caller, launch, stdio)
        })();
        state.active_count.fetch_sub(1, Ordering::SeqCst);
        return match result {
            Ok(launch_result) => {
                if let Some(reason) = launch_result.blocked_reason.clone() {
                    record_command_policy_audit_with_stdio(
                        audit_recorder.as_ref(),
                        &request,
                        &state.redaction_policy,
                        session_id,
                        auth.peer_pid,
                        session_root_pid,
                        Some(&caller),
                        CommandPolicyDecision::Denied,
                        Some(reason.clone()),
                        None,
                        launch_result.stdio,
                    )?;
                    return Err(NonoError::BlockedCommand {
                        command: request.command,
                        reason,
                    });
                }
                record_command_policy_audit_with_stdio(
                    audit_recorder.as_ref(),
                    &request,
                    &state.redaction_policy,
                    session_id,
                    auth.peer_pid,
                    session_root_pid,
                    Some(&caller),
                    CommandPolicyDecision::Exec,
                    None,
                    Some(launch_result.exit_code),
                    launch_result.stdio,
                )?;
                Ok((launch_result.exit_code, Vec::new()))
            }
            Err(err) => {
                record_command_policy_audit(
                    audit_recorder.as_ref(),
                    &request,
                    &state.redaction_policy,
                    session_id,
                    auth.peer_pid,
                    session_root_pid,
                    Some(&caller),
                    CommandPolicyDecision::Denied,
                    Some(err.to_string()),
                    None,
                )?;
                Err(err)
            }
        };
    }

    let active = state.active_count.fetch_add(1, Ordering::SeqCst);
    if active >= MAX_ACTIVE_TOOL_SANDBOX_CHILDREN {
        state.active_count.fetch_sub(1, Ordering::SeqCst);
        record_command_policy_audit(
            audit_recorder.as_ref(),
            &request,
            &state.redaction_policy,
            session_id,
            auth.peer_pid,
            session_root_pid,
            Some(&caller),
            CommandPolicyDecision::Denied,
            Some("resource_limit".to_string()),
            None,
        )?;
        return Err(NonoError::SandboxInit(
            "command mediation active-command limit exceeded".to_string(),
        ));
    }

    let result = (|| {
        let launch = build_child_launch_spec(state, &request, effective_sandbox, &launch_context)?;
        launch_child(state, &request.command, &caller, launch, stdio)
    })();
    state.active_count.fetch_sub(1, Ordering::SeqCst);
    match result {
        Ok(launch_result) => {
            if let Some(reason) = launch_result.blocked_reason.clone() {
                record_command_policy_audit_with_stdio(
                    audit_recorder.as_ref(),
                    &request,
                    &state.redaction_policy,
                    session_id,
                    auth.peer_pid,
                    session_root_pid,
                    Some(&caller),
                    CommandPolicyDecision::Denied,
                    Some(reason.clone()),
                    None,
                    launch_result.stdio,
                )?;
                return Err(NonoError::BlockedCommand {
                    command: request.command,
                    reason,
                });
            }
            record_command_policy_audit_with_stdio(
                audit_recorder.as_ref(),
                &request,
                &state.redaction_policy,
                session_id,
                auth.peer_pid,
                session_root_pid,
                Some(&caller),
                CommandPolicyDecision::Allowed,
                None,
                Some(launch_result.exit_code),
                launch_result.stdio,
            )?;
            Ok((launch_result.exit_code, Vec::new()))
        }
        Err(err) => {
            record_command_policy_audit(
                audit_recorder.as_ref(),
                &request,
                &state.redaction_policy,
                session_id,
                auth.peer_pid,
                session_root_pid,
                Some(&caller),
                CommandPolicyDecision::Denied,
                Some(err.to_string()),
                None,
            )?;
            Err(err)
        }
    }
}

struct ShimAuth {
    peer_pid: u32,
}

fn authenticate_shim(
    peer_pid: u32,
    shim_fd: OwnedFd,
    command: &str,
    state: &ToolSandboxState,
) -> Result<ShimAuth> {
    let shim_file = File::from(shim_fd);
    let metadata = shim_file.metadata().map_err(|err| {
            NonoError::SandboxInit(format!(
                "command-mediation shim authentication failed for pid {peer_pid}: fstat received shim fd failed: {err}"
            ))
        })?;
    if !metadata.is_file() {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation shim authentication failed for pid {peer_pid}: received shim fd is not a regular file"
        )));
    }
    let id = file_id(&metadata);
    let identity = state.shims_by_command.get(command).ok_or_else(|| {
        NonoError::SandboxInit(format!(
            "command-mediation shim authentication failed for pid {peer_pid}: missing shim identity for {command}"
        ))
    })?;
    if identity.id != id {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation shim authentication failed for pid {peer_pid}: inode mismatch for {command}"
        )));
    }
    Ok(ShimAuth { peer_pid })
}

fn send_shim_identity_fd(stream: &UnixStream, shim_exe: &Path) -> Result<()> {
    let shim_file = File::open(shim_exe).map_err(|source| NonoError::ConfigRead {
        path: shim_exe.to_path_buf(),
        source,
    })?;
    send_fd_via_socket(stream.as_raw_fd(), shim_file.as_raw_fd())
}

fn owns_orphan(state: &ToolSandboxState, pid: u32) -> bool {
    state.lineage.resolve_severed_command(pid).is_some()
}

fn resolve_caller(
    peer_pid: u32,
    session_root_pid: u32,
    state: &ToolSandboxState,
    command_name: &str,
) -> Result<Caller> {
    resolve_caller_with(peer_pid, session_root_pid, state, command_name, |pid| {
        state
            .lineage
            .resolve_severed_command(pid)
            .map(|command| Caller::Command { command, pid })
    })
}

/// `resolve_severed` is a parameter so tests can drive the fallback without a
/// real reparented process.
fn resolve_caller_with(
    peer_pid: u32,
    session_root_pid: u32,
    state: &ToolSandboxState,
    command_name: &str,
    resolve_severed: impl Fn(u32) -> Option<Caller>,
) -> Result<Caller> {
    let mut pid = peer_pid;
    for _ in 0..ANCESTRY_DEPTH_LIMIT {
        if let Some((command, launch_caller)) = live_active_child(pid, state)? {
            if command == command_name
                && !has_explicit_self_invocation_entry(&state.plan.config, command_name)
            {
                return Ok(launch_caller);
            }
            return Ok(Caller::Command { command, pid });
        }
        if pid == session_root_pid {
            return Ok(Caller::Session {
                pid: session_root_pid,
            });
        }
        if pid <= 1 {
            break;
        }
        pid = parent_pid(pid)?;
    }
    // Walk stopped short of the root: an ancestor daemonized (reparented to pid 1).
    // Attribute to the spawning command via the lineage marker, never the session.
    if let Some(caller) = resolve_severed(peer_pid) {
        return Ok(caller);
    }
    Err(NonoError::SandboxInit(
        "command-policy caller ancestry could not be trusted".to_string(),
    ))
}

/// Returns the active command for `pid` and the caller it was launched under.
/// Self-invocation with no explicit self-invocation entry uses the launch caller so
/// recursive tool calls keep the current effective command sandbox instead of requiring
/// a `<cmd>.can_use[<cmd>]` edge.
fn live_active_child(pid: u32, state: &ToolSandboxState) -> Result<Option<(String, Caller)>> {
    let map = state.active_children.lock().map_err(|_| {
        NonoError::SandboxInit("command-mediation pid map lock poisoned".to_string())
    })?;
    let Some(active) = map.get(&pid) else {
        return Ok(None);
    };
    if active_child_is_live(pid, active)? {
        Ok(Some((active.command.clone(), active.launch_caller.clone())))
    } else {
        Ok(None)
    }
}

/// Resolve the active command that owns the URL-open shim at `peer_pid`, along
/// with the caller that command was launched under. Walks the process ancestry
/// the same way [`resolve_caller`] does, but returns the command's launch caller
/// so its own running policy can be selected — resolving the command as its own
/// caller would check a nonexistent `<cmd>.can_use[<cmd>]` self-edge.
fn resolve_url_open_command(
    peer_pid: u32,
    state: &ToolSandboxState,
) -> Result<Option<(String, Caller)>> {
    let mut pid = peer_pid;
    for _ in 0..ANCESTRY_DEPTH_LIMIT {
        if let Some(found) = live_active_child(pid, state)? {
            return Ok(Some(found));
        }
        if pid <= 1 {
            break;
        }
        pid = parent_pid(pid)?;
    }
    Ok(None)
}

fn active_child_is_live(pid: u32, active: &ActiveChild) -> Result<bool> {
    let mut pfd = libc::pollfd {
        fd: active.pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let status = unsafe { libc::poll(&mut pfd, 1, 0) };
    if status < 0 {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation pidfd poll failed for pid {pid}: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(status == 0)
}

/// Run `f` in a background thread and block until it returns or the timeout
/// elapses. On timeout the thread is abandoned (detached) and
/// `ApprovalDecision::Timeout` is returned, which the caller treats as a
/// denial.
fn run_with_timeout<F>(timeout: std::time::Duration, f: F) -> Result<nono::ApprovalDecision>
where
    F: FnOnce() -> Result<nono::ApprovalDecision> + Send + 'static,
{
    use std::sync::mpsc;

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = f();
        // Ignore send error: receiver may have dropped on timeout.
        let _ = tx.send(result);
    });

    match rx.recv_timeout(timeout) {
        Ok(result) => result,
        Err(_) => Ok(nono::ApprovalDecision::Timeout),
    }
}

fn parent_pid(pid: u32) -> Result<u32> {
    let status_path = PathBuf::from(format!("/proc/{pid}/status"));
    let status = fs::read_to_string(&status_path).map_err(|err| NonoError::ConfigRead {
        path: status_path.clone(),
        source: err,
    })?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            return rest.trim().parse::<u32>().map_err(|err| {
                NonoError::SandboxInit(format!(
                    "failed to parse PPid from {}: {err}",
                    status_path.display()
                ))
            });
        }
    }
    Err(NonoError::SandboxInit(format!(
        "missing PPid in {}",
        status_path.display()
    )))
}

fn select_effective_policy<'a>(
    config: &'a CommandPoliciesConfig,
    command_name: &str,
    caller: &Caller,
) -> Result<&'a CommandSandboxConfig> {
    let command = config.commands.get(command_name).ok_or_else(|| {
        NonoError::SandboxInit(format!(
            "unknown policy-controlled command '{command_name}'"
        ))
    })?;

    match caller {
        Caller::Session { .. } => {
            if let Some(from) = command.from.get("session") {
                return from.sandbox().ok_or_else(|| NonoError::BlockedCommand {
                    command: command_name.to_string(),
                    reason: "from.session explicit deny".to_string(),
                });
            }
            command
                .sandbox
                .as_ref()
                .ok_or_else(|| NonoError::BlockedCommand {
                    command: command_name.to_string(),
                    reason: "missing session sandbox".to_string(),
                })
        }
        Caller::Command {
            command: caller_name,
            ..
        } => {
            let caller_command = config.commands.get(caller_name).ok_or_else(|| {
                NonoError::SandboxInit(format!("unknown command-policy caller '{caller_name}'"))
            })?;
            if !caller_command
                .can_use
                .iter()
                .any(|name| name == command_name)
            {
                return Err(NonoError::BlockedCommand {
                    command: command_name.to_string(),
                    reason: format!("{caller_name}.can_use missing"),
                });
            }
            match command.from.get(caller_name) {
                Some(from) => from.sandbox().ok_or_else(|| NonoError::BlockedCommand {
                    command: command_name.to_string(),
                    reason: format!("from.{caller_name} explicit deny"),
                }),
                None => Err(NonoError::BlockedCommand {
                    command: command_name.to_string(),
                    reason: format!("missing from.{caller_name}"),
                }),
            }
        }
    }
}

/// The export list the resolved caller declares: its own `export_env`, or the
/// top-level `session_export_env`. An unknown caller command exports nothing.
fn caller_export_env<'a>(config: &'a CommandPoliciesConfig, caller: &Caller) -> &'a [String] {
    match caller {
        Caller::Session { .. } => &config.session_export_env,
        Caller::Command {
            command: caller_name,
            ..
        } => config
            .commands
            .get(caller_name)
            .map(|command| command.export_env.as_slice())
            .unwrap_or(&[]),
    }
}

fn select_invocation_policy<'a>(
    config: &'a CommandPoliciesConfig,
    command_name: &str,
    caller: &Caller,
) -> Option<&'a crate::command_policy::InvocationPolicyConfig> {
    let command = config.commands.get(command_name)?;
    match caller {
        Caller::Session { .. } => match command.from.get("session") {
            Some(CommandFromConfig::Edge(edge)) => edge.invocation_policy.as_ref(),
            _ => None,
        },
        Caller::Command {
            command: caller_name,
            ..
        } => match command.from.get(caller_name) {
            Some(CommandFromConfig::Edge(edge)) => edge.invocation_policy.as_ref(),
            _ => None,
        },
    }
}

fn caller_label(caller: &Caller) -> String {
    match caller {
        Caller::Session { .. } => "session".to_string(),
        Caller::Command { command, .. } => command.clone(),
    }
}

fn caller_kind(caller: Option<&Caller>) -> String {
    match caller {
        Some(Caller::Session { .. }) => "session".to_string(),
        Some(Caller::Command { .. }) => "command".to_string(),
        None => "untrusted".to_string(),
    }
}

fn caller_command(caller: Option<&Caller>) -> Option<String> {
    match caller {
        Some(Caller::Command { command, .. }) => Some(command.clone()),
        _ => None,
    }
}

fn caller_pid(caller: Option<&Caller>) -> Option<u32> {
    match caller {
        Some(Caller::Session { pid }) | Some(Caller::Command { pid, .. }) => Some(*pid),
        None => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn record_command_policy_audit(
    recorder: Option<&Arc<Mutex<AuditRecorder>>>,
    request: &ToolSandboxShimRequest,
    redaction_policy: &nono::ScrubPolicy,
    session_id: &str,
    shim_pid: u32,
    session_root_pid: u32,
    caller: Option<&Caller>,
    decision: CommandPolicyDecision,
    reason: Option<String>,
    exit_code: Option<i32>,
) -> Result<()> {
    record_command_policy_audit_with_stdio(
        recorder,
        request,
        redaction_policy,
        session_id,
        shim_pid,
        session_root_pid,
        caller,
        decision,
        reason,
        exit_code,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn record_command_policy_audit_with_stdio(
    recorder: Option<&Arc<Mutex<AuditRecorder>>>,
    request: &ToolSandboxShimRequest,
    redaction_policy: &nono::ScrubPolicy,
    session_id: &str,
    shim_pid: u32,
    session_root_pid: u32,
    caller: Option<&Caller>,
    decision: CommandPolicyDecision,
    reason: Option<String>,
    exit_code: Option<i32>,
    stdio: Option<CommandPolicyStdioAudit>,
) -> Result<()> {
    let Some(recorder) = recorder else {
        return Ok(());
    };
    let event = CommandPolicyAuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        session_id: Some(session_id.to_string()),
        command: request.command.clone(),
        caller: caller
            .map(caller_label)
            .unwrap_or_else(|| "untrusted".to_string()),
        caller_kind: Some(caller_kind(caller)),
        caller_command: caller_command(caller),
        caller_pid: caller_pid(caller),
        shim_pid: Some(shim_pid),
        session_root_pid: Some(session_root_pid),
        decision: decision.as_str().to_string(),
        reason,
        stdio_mode: selected_stdio_mode(request).to_string(),
        argv_hash: hash_byte_fields(&request.argv),
        env_name_hash: hash_env_names(&request.env),
        cwd_hash: hash_bytes(&request.cwd),
        argv_display: argv_display(&request.argv, redaction_policy),
        env_names_display: env_names_display(&request.env, redaction_policy),
        env_display: env_display(&request.env, redaction_policy),
        cwd_display: cwd_display(&request.cwd, redaction_policy),
        exit_code,
        stdio,
    };
    let mut recorder = recorder
        .lock()
        .map_err(|_| NonoError::Snapshot("Audit recorder lock poisoned".to_string()))?;
    recorder.record_command_policy_event(event, decision.outcome())
}

fn hash_byte_fields(fields: &[Vec<u8>]) -> String {
    let mut hasher = Sha256::new();
    for field in fields {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
    hex_hash(hasher.finalize())
}

fn hash_env_names(env: &[Vec<u8>]) -> String {
    let mut names = Vec::new();
    for entry in env {
        if let Some((name, _value)) = split_env_entry(entry) {
            names.push(name.to_vec());
        }
    }
    hash_byte_fields(&names)
}

fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_hash(hasher.finalize())
}

fn hex_hash(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn argv_display(argv: &[Vec<u8>], redaction_policy: &nono::ScrubPolicy) -> Vec<String> {
    let args = argv
        .iter()
        .take(16)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect::<Vec<_>>();
    nono::scrub_argv_with_policy(&args, redaction_policy)
        .into_iter()
        .map(|arg| bounded_display_str(&arg, 128))
        .collect()
}

fn env_names_display(env: &[Vec<u8>], redaction_policy: &nono::ScrubPolicy) -> Vec<String> {
    env.iter()
        .filter_map(|entry| {
            split_env_entry(entry).map(|(name, _value)| {
                let name_display = bounded_display_bytes(name, 128);
                let scrubbed = nono::scrub_env_name_with_policy(&name_display, redaction_policy);
                bounded_display_str(scrubbed.as_ref(), 128)
            })
        })
        .take(64)
        .collect()
}

fn env_display(
    env: &[Vec<u8>],
    redaction_policy: &nono::ScrubPolicy,
) -> Vec<CommandPolicyEnvAuditEntry> {
    env.iter()
        .filter_map(|entry| {
            split_env_entry(entry).map(|(name, value)| {
                let name_display = bounded_display_bytes(name, 128);
                let value_lossy = String::from_utf8_lossy(value);
                let value_display = nono::scrub_env_value_with_policy(
                    &name_display,
                    &value_lossy,
                    redaction_policy,
                );
                let name_display =
                    nono::scrub_env_name_with_policy(&name_display, redaction_policy);
                CommandPolicyEnvAuditEntry {
                    name: bounded_display_str(name_display.as_ref(), 128),
                    value_display: bounded_display_str(value_display.as_ref(), 256),
                }
            })
        })
        .take(64)
        .collect()
}

fn cwd_display(cwd: &[u8], redaction_policy: &nono::ScrubPolicy) -> String {
    let lossy = String::from_utf8_lossy(cwd);
    let scrubbed = nono::scrub_value_with_policy(&lossy, redaction_policy);
    bounded_display_str(scrubbed.as_ref(), 256)
}

fn bounded_display_bytes(bytes: &[u8], max_chars: usize) -> String {
    let lossy = String::from_utf8_lossy(bytes);
    bounded_display_str(&lossy, max_chars)
}

fn bounded_display_str(value: &str, max_chars: usize) -> String {
    let truncated = value.chars().count() > max_chars;
    let mut display = value.chars().take(max_chars).collect::<String>();
    if truncated {
        display.push_str("...");
    }
    display
}

// ── Plan/runtime preparation helpers ─────────────────────────────────────

fn detect_supported_exec_gate_abi() -> Result<nono::DetectedAbi> {
    let abi = Sandbox::detect_abi()?;
    if !abi.has_execute() {
        return Err(NonoError::SandboxInit(format!(
            "session sandbox execute gate requires Landlock ABI V3+; detected {}",
            abi.version_string()
        )));
    }
    Ok(abi)
}

fn build_session_path(shim_dir: &Path) -> String {
    let original = std::env::var("PATH").unwrap_or_default();
    if original.is_empty() {
        shim_dir.display().to_string()
    } else {
        format!("{}:{original}", shim_dir.display())
    }
}

fn command_search_dirs(
    config: &CommandPoliciesConfig,
    path_env: Option<OsString>,
    outer_caps: &CapabilitySet,
) -> Result<Vec<PathBuf>> {
    let mut dirs = BTreeSet::new();
    if let Some(path_env) = path_env {
        for dir in std::env::split_paths(&path_env) {
            if dir.as_os_str().is_empty() || !dir.exists() {
                continue;
            }
            if let Ok(canonical) = dir.canonicalize()
                && canonical.is_dir()
                && implicit_executable_dir_is_trusted(&canonical, outer_caps)
            {
                dirs.insert(canonical);
            }
        }
    }

    for dir in &config.executable_dirs {
        let path = PathBuf::from(dir);
        let canonical = path
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization { path, source })?;
        if !canonical.is_dir() {
            return Err(NonoError::ExpectedDirectory(canonical));
        }
        dirs.insert(canonical);
    }

    Ok(dirs.into_iter().collect())
}

fn implicit_executable_dir_is_trusted(dir: &Path, outer_caps: &CapabilitySet) -> bool {
    let Ok(metadata) = fs::metadata(dir) else {
        return false;
    };
    metadata.permissions().mode() & 0o022 == 0 && !outer_caps_grant_write(outer_caps, dir)
}

fn validate_trusted_executable_dirs(dirs: &[PathBuf], outer_caps: &CapabilitySet) -> Result<()> {
    for dir in dirs {
        let metadata = fs::metadata(dir).map_err(|source| NonoError::ConfigRead {
            path: dir.clone(),
            source,
        })?;
        reject_group_or_world_writable_path(
            dir,
            &metadata,
            "policy-controlled executable directory",
        )?;
        if outer_caps_grant_write(outer_caps, dir) {
            return Err(NonoError::SandboxInit(format!(
                "command executable directory is writable by the session sandbox's capability set: {}",
                dir.display()
            )));
        }
    }
    Ok(())
}

fn resolve_deny_only_commands(
    config: &CommandPoliciesConfig,
    blocked_commands: &[String],
    allowed_commands: &[String],
    dirs: &[PathBuf],
) -> Result<BTreeMap<String, ResolvedDenyOnlyCommand>> {
    let allowed: HashSet<&String> = allowed_commands.iter().collect();
    let mut deny_only = BTreeMap::new();
    for name in blocked_commands {
        if allowed.contains(name) || config.commands.contains_key(name) {
            continue;
        }
        if let Some(path) = find_first_executable(name, dirs)? {
            let metadata = fs::metadata(&path).map_err(|source| NonoError::ConfigRead {
                path: path.clone(),
                source,
            })?;
            deny_only.insert(
                name.clone(),
                ResolvedDenyOnlyCommand {
                    path,
                    id: file_id(&metadata),
                },
            );
        }
    }
    Ok(deny_only)
}

fn validate_controlled_binary_immutability(
    config: &CommandPoliciesConfig,
    resolved: &ResolvedCommandBinaries,
    deny_only: &BTreeMap<String, ResolvedDenyOnlyCommand>,
    outer_caps: &CapabilitySet,
) -> Result<()> {
    for (command_name, binary) in &resolved.commands {
        let allow_writable_path = config.allow_writable_executables
            || config
                .commands
                .get(command_name)
                .is_some_and(command_allows_writable_executable);
        validate_controlled_file(
            &binary.canonical_path,
            outer_caps,
            "policy command",
            allow_writable_path,
        )?;
    }
    for entry in deny_only.values() {
        validate_controlled_file(
            &entry.path,
            outer_caps,
            "deny-only command",
            config.allow_writable_executables,
        )?;
    }
    Ok(())
}

/// Apply the same non-writable-executable trust gate to resolved `exec`
/// intercept helpers as to command binaries (see the macOS twin for rationale).
fn validate_controlled_exec_helper_immutability(
    config: &CommandPoliciesConfig,
    exec_helpers: &BTreeMap<PathBuf, ResolvedCommandBinary>,
    outer_caps: &CapabilitySet,
) -> Result<()> {
    for binary in exec_helpers.values() {
        let allow_writable_path = config.allow_writable_executables
            || super::policy::command_referencing_exec_helper_allows_writable(
                config,
                &binary.canonical_path,
            );
        validate_controlled_file(
            &binary.canonical_path,
            outer_caps,
            "exec intercept helper",
            allow_writable_path,
        )?;
    }
    Ok(())
}

fn command_allows_writable_executable(
    command: &crate::command_policy::CommandPolicyConfig,
) -> bool {
    command.allow_writable_executable
        && command
            .executable
            .as_ref()
            .is_some_and(|executable| Path::new(executable).is_absolute())
}

fn validate_controlled_file(
    path: &Path,
    outer_caps: &CapabilitySet,
    label: &str,
    allow_writable_path: bool,
) -> Result<()> {
    if !allow_writable_path && outer_caps_grant_file_write(outer_caps, path) {
        return Err(NonoError::SandboxInit(format!(
            "command {label} binary is writable by the session sandbox's capability set: {}",
            path.display()
        )));
    }
    let parent = path.parent().ok_or_else(|| {
        NonoError::SandboxInit(format!(
            "command {label} binary has no parent directory: {}",
            path.display()
        ))
    })?;
    if !allow_writable_path && outer_caps_grant_write(outer_caps, parent) {
        return Err(NonoError::SandboxInit(format!(
            "command {label} binary is replaceable through writable parent directory: {}",
            parent.display()
        )));
    }
    Ok(())
}

fn reject_group_or_world_writable_path(
    path: &Path,
    metadata: &fs::Metadata,
    label: &str,
) -> Result<()> {
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(NonoError::SandboxInit(format!(
            "command {label} is group/world writable: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Dirs the session sandbox capability set grants write/readwrite to (e.g. cwd). Kept
/// separate from `build_outer_exec_files`'s per-file enumeration since a
/// writable dir's contents can change after setup.
fn collect_outer_exec_writable_dirs(
    caps: &CapabilitySet,
    executable_dirs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = caps
        .fs_capabilities()
        .iter()
        .filter(|cap| !cap.is_file && cap.access.contains(AccessMode::Write))
        // `/dev/fd` and `/proc/self/fd` are process-relative aliases. Their
        // canonical paths contain the preparing parent's PID. Reopening that
        // path in the supervised child is rejected by Yama, and granting
        // Execute beneath a descriptor directory would be an unsafe bypass of
        // the per-file outer execution gate even where procfs permits it.
        .filter(|cap| {
            cap.original != Path::new("/dev/fd")
                && cap.original != Path::new("/proc/self/fd")
                && !cap.resolved.starts_with("/proc")
        })
        .map(|cap| cap.resolved.clone())
        .filter(|dir| !executable_dirs.contains(dir))
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs
}

fn outer_caps_grant_write(caps: &CapabilitySet, path: &Path) -> bool {
    caps.fs_capabilities().iter().any(|cap| {
        cap.access.contains(AccessMode::Write)
            && if cap.is_file {
                cap.resolved == path
            } else {
                path.starts_with(&cap.resolved)
            }
    })
}

fn outer_caps_grant_file_write(caps: &CapabilitySet, path: &Path) -> bool {
    caps.fs_capabilities()
        .iter()
        .any(|cap| cap.access.contains(AccessMode::Write) && cap.is_file && cap.resolved == path)
}

fn resolve_governance_denies(config: &CommandPoliciesConfig) -> Result<HashMap<FileId, PathBuf>> {
    let mut denies = HashMap::new();
    for entry in &config.deny_direct_exec_bypass {
        let path = PathBuf::from(entry);
        let canonical = path
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: path.clone(),
                source,
            })?;
        let metadata = fs::metadata(&canonical).map_err(|source| NonoError::ConfigRead {
            path: canonical.clone(),
            source,
        })?;
        if !metadata.is_file() {
            return Err(NonoError::ExpectedFile(canonical));
        }
        denies.insert(file_id(&metadata), canonical);
    }
    Ok(denies)
}

fn resolve_allowed_direct_bypasses(
    config: &CommandPoliciesConfig,
    resolved: &ResolvedCommandBinaries,
    deny_only: &BTreeMap<String, ResolvedDenyOnlyCommand>,
    governance_denies: &HashMap<FileId, PathBuf>,
) -> Result<Vec<PathBuf>> {
    let blocked_ids: HashSet<FileId> = deny_only.values().map(|entry| entry.id).collect();
    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    for (command_name, command) in &config.commands {
        let Some(policy_binary) = resolved.commands.get(command_name) else {
            // Command was skipped during resolution (not found on PATH); skip here too.
            continue;
        };
        let policy_id = FileId {
            dev: policy_binary.dev,
            ino: policy_binary.ino,
        };
        for entry in &command.allow_direct_exec_bypass {
            let path = PathBuf::from(entry);
            let canonical =
                path.canonicalize()
                    .map_err(|source| NonoError::PathCanonicalization {
                        path: path.clone(),
                        source,
                    })?;
            let metadata = fs::metadata(&canonical).map_err(|source| NonoError::ConfigRead {
                path: canonical.clone(),
                source,
            })?;
            if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
                return Err(NonoError::ConfigParse(format!(
                    "allow_direct_exec_bypass for '{command_name}' is not an executable file: {}",
                    canonical.display()
                )));
            }
            let id = file_id(&metadata);
            if id != policy_id {
                return Err(NonoError::ConfigParse(format!(
                    "allow_direct_exec_bypass for '{command_name}' must reference the resolved policy-controlled binary {}; got {}",
                    policy_binary.canonical_path.display(),
                    canonical.display()
                )));
            }
            if blocked_ids.contains(&id) {
                return Err(NonoError::ConfigParse(format!(
                    "allow_direct_exec_bypass for '{command_name}' intersects a deny-only blocked command: {}",
                    canonical.display()
                )));
            }
            if let Some(denied) = governance_denies.get(&id) {
                return Err(NonoError::ConfigParse(format!(
                    "allow_direct_exec_bypass for '{command_name}' intersects inherited deny_direct_exec_bypass {}",
                    denied.display()
                )));
            }
            if seen.insert(id) {
                paths.push(canonical);
            }
        }
    }
    Ok(paths)
}

fn resolve_file_ids(paths: &[PathBuf]) -> Result<HashSet<FileId>> {
    let mut ids = HashSet::new();
    for path in paths {
        let metadata = fs::metadata(path).map_err(|source| NonoError::ConfigRead {
            path: path.clone(),
            source,
        })?;
        ids.insert(file_id(&metadata));
    }
    Ok(ids)
}

fn find_first_executable(name: &str, dirs: &[PathBuf]) -> Result<Option<PathBuf>> {
    for dir in dirs {
        let candidate = dir.join(name);
        let Ok(metadata) = fs::metadata(&candidate) else {
            continue;
        };
        if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
            return candidate.canonicalize().map(Some).map_err(|source| {
                NonoError::PathCanonicalization {
                    path: candidate,
                    source,
                }
            });
        }
    }
    Ok(None)
}

fn create_runtime_dir() -> Result<PathBuf> {
    let base = std::env::temp_dir();
    for _ in 0..32 {
        let path = unique_runtime_path(&base, "nono-tool-sandbox", "");
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&path) {
            Ok(()) => return Ok(path),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => return Err(NonoError::ConfigWrite { path, source }),
        }
    }
    Err(NonoError::SandboxInit(
        "failed to allocate command-mediation runtime dir".to_string(),
    ))
}

fn unique_runtime_path(base: &Path, prefix: &str, suffix: &str) -> PathBuf {
    let nonce = rand::random::<u64>();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let mut name = format!("{prefix}-{}-{now}-{nonce:x}", std::process::id());
    if !suffix.is_empty() {
        name.push('.');
        name.push_str(suffix);
    }
    base.join(name)
}

fn bind_runtime_socket(socket_path: &Path) -> Result<UnixListener> {
    if socket_path.exists() {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation runtime socket already exists: {}",
            socket_path.display()
        )));
    }
    let listener = UnixListener::bind(socket_path).map_err(|err| {
        NonoError::SandboxInit(format!(
            "command-mediation bind socket {}: {err}",
            socket_path.display()
        ))
    })?;
    listener.set_nonblocking(true).map_err(|err| {
        NonoError::SandboxInit(format!(
            "command-mediation set nonblocking on socket {}: {err}",
            socket_path.display()
        ))
    })?;
    Ok(listener)
}

fn create_shim_dir(runtime_dir: &Path) -> Result<PathBuf> {
    let shim_dir = runtime_dir.join("shims");
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(&shim_dir)
        .map_err(|source| NonoError::ConfigWrite {
            path: shim_dir.clone(),
            source,
        })?;
    Ok(shim_dir)
}

fn materialize_shim_source(shim_dir: &Path) -> Result<PathBuf> {
    let nono_exe = std::env::current_exe().map_err(|err| {
        NonoError::SandboxInit(format!("command-mediation current_exe failed: {err}"))
    })?;
    let dest = shim_dir.join("nono-shim-src");
    fs::copy(&nono_exe, &dest).map_err(|source| NonoError::ConfigWrite {
        path: dest.clone(),
        source,
    })?;
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o500)).map_err(|source| {
        NonoError::ConfigWrite {
            path: dest.clone(),
            source,
        }
    })?;
    Ok(dest)
}

fn materialize_shim(shim_source: &Path, shim_dir: &Path, name: &str) -> Result<ShimIdentity> {
    let shim_path = shim_dir.join(name);
    fs::hard_link(shim_source, &shim_path).map_err(|source| NonoError::ConfigWrite {
        path: shim_path.clone(),
        source,
    })?;
    fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o500)).map_err(|source| {
        NonoError::ConfigWrite {
            path: shim_path.clone(),
            source,
        }
    })?;
    let canonical_path =
        shim_path
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: shim_path.clone(),
                source,
            })?;
    let metadata = fs::metadata(&canonical_path).map_err(|source| NonoError::ConfigRead {
        path: canonical_path.clone(),
        source,
    })?;
    Ok(ShimIdentity {
        path: canonical_path,
        id: file_id(&metadata),
    })
}

fn seal_shim_dir(shim_dir: &Path) -> Result<()> {
    fs::set_permissions(shim_dir, fs::Permissions::from_mode(0o500)).map_err(|source| {
        NonoError::ConfigWrite {
            path: shim_dir.to_path_buf(),
            source,
        }
    })
}

fn build_outer_exec_files<'a>(
    shims: impl IntoIterator<Item = &'a ShimIdentity>,
    plan: &ResolvedToolSandboxPlan,
    shim_source: &Path,
    outer_caps: &CapabilitySet,
    initial_program: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    let controlled_ids = controlled_exec_ids(plan);
    let mut seen = HashSet::new();
    let mut script_seen = HashSet::new();
    let mut paths = Vec::new();

    for shim in shims {
        add_outer_exec_file_with_deps(
            &shim.path,
            outer_caps,
            &mut seen,
            &mut script_seen,
            &mut paths,
        )?;
    }
    add_outer_exec_file_with_deps(
        shim_source,
        outer_caps,
        &mut seen,
        &mut script_seen,
        &mut paths,
    )?;
    for path in &plan.allowed_direct_bypasses {
        add_outer_exec_file_with_deps(path, outer_caps, &mut seen, &mut script_seen, &mut paths)?;
    }
    if let Some(path) = initial_program {
        let canonical = path
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: path.to_path_buf(),
                source,
            })?;
        let metadata = fs::metadata(&canonical).map_err(|source| NonoError::ConfigRead {
            path: canonical.clone(),
            source,
        })?;
        if !controlled_ids.contains(&file_id(&metadata)) {
            add_outer_exec_file_with_deps(
                &canonical,
                outer_caps,
                &mut seen,
                &mut script_seen,
                &mut paths,
            )?;
        }
    }

    for dir in &plan.executable_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries {
            let entry = entry.map_err(|source| NonoError::ConfigRead {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            let Ok(metadata) = fs::metadata(&path) else {
                continue;
            };
            if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
                continue;
            }
            if controlled_ids.contains(&file_id(&metadata)) {
                continue;
            }
            let canonical = path
                .canonicalize()
                .map_err(|source| NonoError::PathCanonicalization { path, source })?;
            if let Err(err) =
                validate_outer_exec_file_immutable(&canonical, outer_caps).and_then(|()| {
                    add_outer_exec_file_with_deps(
                        &canonical,
                        outer_caps,
                        &mut seen,
                        &mut script_seen,
                        &mut paths,
                    )
                })
            {
                debug!(
                    "session sandbox execute gate skipped {}: {}",
                    canonical.display(),
                    err
                );
            }
        }
    }

    Ok(paths)
}

fn controlled_exec_ids(plan: &ResolvedToolSandboxPlan) -> HashSet<FileId> {
    let mut ids = HashSet::new();
    for binary in plan.resolved.commands.values() {
        let id = FileId {
            dev: binary.dev,
            ino: binary.ino,
        };
        if !plan.allowed_direct_bypass_ids.contains(&id) {
            ids.insert(id);
        }
    }
    ids.extend(plan.deny_only.values().map(|entry| entry.id));
    ids
}

fn add_outer_exec_file_with_deps(
    path: &Path,
    outer_caps: &CapabilitySet,
    seen: &mut HashSet<FileId>,
    script_seen: &mut HashSet<FileId>,
    paths: &mut Vec<PathBuf>,
) -> Result<()> {
    // A script needs its shebang interpreter in Landlock's execute allowlist.
    let Some(header) = read_executable_header(path) else {
        return add_outer_exec_elf_closure(path, seen, paths);
    };
    let shape = classify_executable_shape(path, &header)?;
    if shape.kind != ResolvedExecutableKind::ShebangScript {
        return add_outer_exec_elf_closure(path, seen, paths);
    }
    let metadata = fs::metadata(path).map_err(|source| NonoError::ConfigRead {
        path: path.to_path_buf(),
        source,
    })?;
    let script_id = file_id(&metadata);
    if !script_seen.insert(script_id) {
        return Ok(());
    }
    let interpreter = shape.interpreter.ok_or_else(|| {
        NonoError::SandboxInit(format!(
            "command-mediation script {} has no resolved shebang interpreter",
            path.display()
        ))
    })?;
    let interpreter = trusted_outer_exec_interpreter(&interpreter, outer_caps)?;

    // `env` re-execs its target; grant that file, never a broad PATH.
    let target = env_shebang_target_interpreter(&interpreter, &shape.interpreter_args)
        .map(|target| trusted_outer_exec_interpreter(&target, outer_caps))
        .transpose()?;
    let wrapper_target = wrapper_exec_target(path)?
        .map(|target| trusted_outer_exec_interpreter(&target, outer_caps))
        .transpose()?;

    // Avoid partial grants when rejecting a wrapper.
    add_outer_exec_elf_closure(path, seen, paths)?;
    add_outer_exec_elf_closure(&interpreter, seen, paths)?;
    if let Some(target) = target {
        add_outer_exec_elf_closure(&target, seen, paths)?;
    }
    if let Some(target) = wrapper_target {
        add_outer_exec_file_with_deps(&target, outer_caps, seen, script_seen, paths)?;
    }
    script_seen.remove(&script_id);
    Ok(())
}

fn wrapper_exec_target(path: &Path) -> Result<Option<PathBuf>> {
    const MAX_WRAPPER_BYTES: u64 = 64 * 1024;
    let mut contents = Vec::new();
    File::open(path)
        .map_err(|source| NonoError::ConfigRead {
            path: path.to_path_buf(),
            source,
        })?
        .take(MAX_WRAPPER_BYTES)
        .read_to_end(&mut contents)
        .map_err(|source| NonoError::ConfigRead {
            path: path.to_path_buf(),
            source,
        })?;
    let Ok(contents) = std::str::from_utf8(&contents) else {
        return Ok(None);
    };
    for line in contents.lines().skip(1) {
        let mut tokens = line.split_whitespace();
        let mut command = tokens.next();
        while let Some(token) = command {
            let is_assignment = token.split_once('=').is_some_and(|(name, _)| {
                let mut chars = name.chars();
                matches!(chars.next(), Some(first) if first == '_' || first.is_ascii_alphabetic())
                    && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
            });
            if !is_assignment {
                break;
            }
            command = tokens.next();
        }
        if command != Some("exec") {
            continue;
        }
        // Only the program word of the `exec` line (the first
        // non-assignment token after `exec`) can be the wrapper target.
        // Absolute paths in the arguments must not be treated as the
        // target (#2303): `exec echo /abs/data.txt` must not select the
        // data file, or the script is distrusted because the file is
        // not executable.
        let mut program = tokens.next();
        while let Some(token) = program {
            let is_assignment = token.split_once('=').is_some_and(|(name, _)| {
                let mut chars = name.chars();
                matches!(chars.next(), Some(first) if first == '_' || first.is_ascii_alphabetic())
                    && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
            });
            if !is_assignment {
                break;
            }
            program = tokens.next();
        }
        if let Some(token) = program {
            let token = token.trim_matches(|c: char| matches!(c, '\'' | '"' | ';' | '(' | ')'));
            if token.starts_with('/') {
                return Ok(Some(PathBuf::from(token)));
            }
        }
    }
    Ok(None)
}

/// Reject mutable interpreters, including targets selected by `env`.
fn trusted_outer_exec_interpreter(path: &Path, outer_caps: &CapabilitySet) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation script interpreter is not absolute: {}",
            path.display()
        )));
    }
    let canonical = path
        .canonicalize()
        .map_err(|source| NonoError::PathCanonicalization {
            path: path.to_path_buf(),
            source,
        })?;
    validate_outer_exec_file_immutable(&canonical, outer_caps)?;
    Ok(canonical)
}

fn validate_outer_exec_file_immutable(path: &Path, outer_caps: &CapabilitySet) -> Result<()> {
    let metadata = fs::metadata(path).map_err(|source| NonoError::ConfigRead {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return Err(NonoError::SandboxInit(format!(
            "session executable is not an executable file: {}",
            path.display()
        )));
    }
    reject_group_or_world_writable_path(path, &metadata, "session executable")?;
    let parent = path.parent().ok_or_else(|| {
        NonoError::SandboxInit(format!(
            "session executable has no parent directory: {}",
            path.display()
        ))
    })?;
    let parent_metadata = fs::metadata(parent).map_err(|source| NonoError::ConfigRead {
        path: parent.to_path_buf(),
        source,
    })?;
    reject_group_or_world_writable_path(parent, &parent_metadata, "session executable directory")?;
    validate_controlled_file(path, outer_caps, "session executable", false)
}

fn add_outer_exec_elf_closure(
    path: &Path,
    seen: &mut HashSet<FileId>,
    paths: &mut Vec<PathBuf>,
) -> Result<()> {
    for dep in elf_dependency_closure(path)? {
        let metadata = fs::metadata(&dep).map_err(|source| NonoError::ConfigRead {
            path: dep.clone(),
            source,
        })?;
        if seen.insert(file_id(&metadata)) {
            paths.push(dep);
        }
    }
    Ok(())
}

/// Stack a Landlock layer that restricts execute to `paths` and `writable_dirs`.
///
/// Also grants bare `Refer` on `/`. Landlock requires Refer in every stacked
/// layer for rename/link, so omitting it here silently breaks same-FS
/// renames the session sandbox already permits (`command_policies` / #1689).
/// Bare `Refer` alone cannot widen access. Mirrors `restrict_execute`.
fn apply_outer_exec_gate(
    paths: &[PathBuf],
    writable_dirs: &[PathBuf],
    abi: nono::DetectedAbi,
) -> Result<()> {
    let status = prepare_outer_exec_gate(paths, writable_dirs, abi)?
        .restrict_self()
        .map_err(|err| NonoError::SandboxInit(format!("command-mediation restrict_self: {err}")))?;
    ensure_outer_exec_gate_fully_enforced(status.ruleset)
}

fn prepare_outer_exec_gate(
    paths: &[PathBuf],
    writable_dirs: &[PathBuf],
    abi: nono::DetectedAbi,
) -> Result<landlock::RulesetCreated> {
    if !abi.has_execute() {
        return Err(NonoError::SandboxInit(format!(
            "session sandbox execute gate requires Landlock ABI V3+; detected {}",
            abi.version_string()
        )));
    }

    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::Execute)
        .map_err(|err| {
            NonoError::SandboxInit(format!(
                "session sandbox execute gate cannot handle Landlock Execute: {err}"
            ))
        })?
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::Refer)
        .map_err(|err| {
            NonoError::SandboxInit(format!(
                "session sandbox execute gate cannot handle Refer: {err}"
            ))
        })?
        .create()
        .map_err(|err| {
            NonoError::SandboxInit(format!(
                "session sandbox execute gate ruleset create failed: {err}"
            ))
        })?;

    for path in paths {
        let fd = PathFd::new(path).map_err(|err| {
            NonoError::SandboxInit(format!(
                "session sandbox execute gate cannot open {}: {err}",
                path.display()
            ))
        })?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, AccessFs::Execute))
            .map_err(|err| {
                NonoError::SandboxInit(format!(
                    "session sandbox execute gate add_rule for {}: {err}",
                    path.display()
                ))
            })?;
    }

    // Subtree grant: files written into these dirs after setup must still run.
    for dir in writable_dirs {
        let fd = PathFd::new(dir).map_err(|err| {
            NonoError::SandboxInit(format!(
                "session sandbox execute gate cannot open {}: {err}",
                dir.display()
            ))
        })?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, AccessFs::Execute))
            .map_err(|err| {
                NonoError::SandboxInit(format!(
                    "session sandbox execute gate add_rule for {}: {err}",
                    dir.display()
                ))
            })?;
    }

    if abi.has_refer() {
        let root_fd = PathFd::new("/").map_err(|err| {
            NonoError::SandboxInit(format!(
                "session sandbox execute gate cannot open / for Refer grant: {err}"
            ))
        })?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(root_fd, AccessFs::Refer))
            .map_err(|err| {
                NonoError::SandboxInit(format!(
                    "session sandbox execute gate add_rule for / (Refer): {err}"
                ))
            })?;
    }

    Ok(ruleset)
}

fn ensure_outer_exec_gate_fully_enforced(status: landlock::RulesetStatus) -> Result<()> {
    match status {
        landlock::RulesetStatus::FullyEnforced => Ok(()),
        landlock::RulesetStatus::PartiallyEnforced => Err(NonoError::SandboxInit(
            "session sandbox execute gate was only partially enforced".to_string(),
        )),
        landlock::RulesetStatus::NotEnforced => Err(NonoError::SandboxInit(
            "session sandbox execute gate was not enforced".to_string(),
        )),
    }
}

fn send_fd_via_socket(socket_fd: RawFd, fd_to_send: RawFd) -> Result<()> {
    let mut byte = [0_u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    let mut control = vec![0_u8; cmsg_space(std::mem::size_of::<RawFd>())];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len() as MsgControlLen;

    unsafe {
        let cmsg = msg.msg_control.cast::<libc::cmsghdr>();
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = cmsg_len(std::mem::size_of::<RawFd>());
        let data = cmsg_data(cmsg).cast::<RawFd>();
        *data = fd_to_send;
        msg.msg_controllen = (*cmsg).cmsg_len;
    }

    let sent = unsafe { libc::sendmsg(socket_fd, &msg, 0) };
    if sent < 0 {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation sendmsg(SCM_RIGHTS) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn recv_fd_via_socket(socket_fd: RawFd) -> Result<OwnedFd> {
    let mut byte = [0_u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    let mut control = vec![0_u8; cmsg_space(std::mem::size_of::<RawFd>())];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len() as MsgControlLen;

    let received = unsafe { libc::recvmsg(socket_fd, &mut msg, 0) };
    if received < 0 {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation recvmsg(SCM_RIGHTS) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if received == 0 {
        return Err(NonoError::SandboxInit(
            "command-mediation recvmsg(SCM_RIGHTS) received EOF".to_string(),
        ));
    }

    let cmsg = msg.msg_control.cast::<libc::cmsghdr>();
    if msg.msg_controllen < std::mem::size_of::<libc::cmsghdr>() as MsgControlLen
        || unsafe { (*cmsg).cmsg_level } != libc::SOL_SOCKET
        || unsafe { (*cmsg).cmsg_type } != libc::SCM_RIGHTS
        || unsafe { (*cmsg).cmsg_len } < cmsg_len(std::mem::size_of::<RawFd>())
    {
        return Err(NonoError::SandboxInit(
            "command-mediation recvmsg(SCM_RIGHTS) missing file descriptor".to_string(),
        ));
    }

    let fd = unsafe { *cmsg_data(cmsg).cast::<RawFd>() };
    if fd < 0 {
        return Err(NonoError::SandboxInit(
            "command-mediation recvmsg(SCM_RIGHTS) received invalid file descriptor".to_string(),
        ));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

// msghdr::msg_controllen and cmsghdr::cmsg_len are usize on glibc and u32 on
// musl. This alias lets the cmsg helpers compile correctly on both without
// per-site casts.
#[cfg(target_env = "musl")]
type MsgControlLen = u32;
#[cfg(not(target_env = "musl"))]
type MsgControlLen = usize;

fn cmsg_align(len: usize) -> usize {
    let align = std::mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

fn cmsg_space(data_len: usize) -> usize {
    cmsg_align(std::mem::size_of::<libc::cmsghdr>()) + cmsg_align(data_len)
}

fn cmsg_len(data_len: usize) -> MsgControlLen {
    (cmsg_align(std::mem::size_of::<libc::cmsghdr>()) + data_len) as MsgControlLen
}

unsafe fn cmsg_data(cmsg: *mut libc::cmsghdr) -> *mut u8 {
    unsafe {
        cmsg.cast::<u8>()
            .add(cmsg_align(std::mem::size_of::<libc::cmsghdr>()))
    }
}

struct ChildLaunchContext<'a> {
    caller: &'a Caller,
    proxy_scope: &'a str,
}

fn build_child_launch_spec(
    state: &ToolSandboxState,
    request: &ToolSandboxShimRequest,
    policy: &CommandSandboxConfig,
    context: &ChildLaunchContext<'_>,
) -> Result<ToolSandboxChildLaunchSpec> {
    let binary = state
        .plan
        .resolved
        .commands
        .get(&request.command)
        .ok_or_else(|| {
            NonoError::SandboxInit(format!("missing resolved binary for {}", request.command))
        })?;
    build_child_launch_spec_for_binary(state, request, policy, binary, &[], true, context)
}

/// Build a child launch spec that runs `binary` (the command's real binary OR
/// an `exec` intercept helper) inside the matched command's sandbox (`policy`).
/// `extra_args` are inserted between argv[0] and the forwarded original args —
/// used by the `exec` action for the helper's fixed leading args.
/// `preserve_caller_argv0` is true for the command's own binary, false for
/// `exec` helpers. The fs-read cap, Landlock execute
/// allowlist (binary + its ELF/interpreter closure), runtime baseline, and
/// identity expectations are all bound to `binary`, while
/// network/credentials/proxy/fs/env come from `policy`.
fn build_child_launch_spec_for_binary(
    state: &ToolSandboxState,
    request: &ToolSandboxShimRequest,
    policy: &CommandSandboxConfig,
    binary: &ResolvedCommandBinary,
    extra_args: &[Vec<u8>],
    preserve_caller_argv0: bool,
    context: &ChildLaunchContext<'_>,
) -> Result<ToolSandboxChildLaunchSpec> {
    let start_vbi = std::time::Instant::now();
    verify_binary_identity(binary)?;
    tool_sandbox_profile_log!(
        "verify_binary_identity({}): {:?}",
        binary.canonical_path.display(),
        start_vbi.elapsed()
    );
    let cwd = PathBuf::from(OsString::from_vec(request.cwd.clone()));
    let cwd = cwd
        .canonicalize()
        .map_err(|source| NonoError::PathCanonicalization {
            path: cwd.clone(),
            source,
        })?;

    // Bound the command's live cwd to the agent's own granted filesystem;
    // rejects a cwd outside it (write non-escalation for cwd-scoped policy
    // grants is enforced per-path in add_policy_fs).
    super::admit_command_cwd(
        &request.command,
        &cwd,
        &state.policy_root,
        &state.outer_caps,
        &state.deny_paths,
    )?;

    let start_caps = std::time::Instant::now();
    let mut caps = build_child_caps(state, binary, policy, request, &cwd, context.proxy_scope)?;
    tool_sandbox_profile_log!("build_child_caps total: {:?}", start_caps.elapsed());
    caps.deduplicate();

    let env = filter_child_env(state, request, policy, context.caller, context.proxy_scope)?;

    // Build the execute allowlist. AccessMode::Read includes
    // AccessFs::Execute in the Landlock mapping; without an explicit
    // execute restriction, fs_read:["."] grants exec on arbitrary workspace
    // binaries. We list only what the child is permitted to exec.
    //
    // For dynamically-linked ELF binaries the kernel must also exec the ELF
    // interpreter (dynamic linker, e.g. ld-linux-x86-64.so.2) recorded in
    // PT_INTERP. The Landlock Execute layer applies to that exec too; if the
    // linker path is not in the allowlist, the kernel returns ENOENT and the
    // shell reports "command not found" (exit 127). Include the full ELF
    // dependency closure (which the baseline cache already captures) so
    // every dynamically-linked binary we permit to exec can actually load.
    let mut allowed_exec_paths: Vec<Vec<u8>> =
        vec![binary.canonical_path.as_os_str().as_bytes().to_vec()];
    if let Some(closure) = state.baseline_cache.closures.get(&binary.canonical_path) {
        for dep in closure {
            allowed_exec_paths.push(dep.as_os_str().as_bytes().to_vec());
        }
    }
    if let Some(interp) = binary.shape.interpreter.as_ref() {
        allowed_exec_paths.push(interp.as_os_str().as_bytes().to_vec());
        if let Ok(canonical_interp) = interp.canonicalize()
            && let Some(closure) = state.baseline_cache.closures.get(&canonical_interp)
        {
            for dep in closure {
                allowed_exec_paths.push(dep.as_os_str().as_bytes().to_vec());
            }
        }
        // `env` re-exec's `<interp>`, so grant it and its ELF closure too.
        if let Some(real_interp) =
            env_shebang_target_interpreter(interp, &binary.shape.interpreter_args)
        {
            debug!(
                "env-shebang: granting re-exec target {} (interp {}, args {:?})",
                real_interp.display(),
                interp.display(),
                binary.shape.interpreter_args
            );
            allowed_exec_paths.push(real_interp.as_os_str().as_bytes().to_vec());
            if let Ok(canonical_real) = real_interp.canonicalize()
                && let Some(closure) = state.baseline_cache.closures.get(&canonical_real)
            {
                for dep in closure {
                    allowed_exec_paths.push(dep.as_os_str().as_bytes().to_vec());
                }
            }
        }
    }
    for shim in state.shims_by_command.values() {
        allowed_exec_paths.push(shim.path.as_os_str().as_bytes().to_vec());
    }
    // Allow execing the browser-open shim only when this command may open URLs
    // without direct LaunchServices (which is macOS-only and a no-op here).
    if policy.open_urls.is_some()
        && !policy.allow_launch_services
        && let Some(shim) = state.url_open_shim.as_ref()
    {
        allowed_exec_paths.push(shim.path.as_os_str().as_bytes().to_vec());
    }
    // All shims are hard links to the same nono binary; include the shim's
    // ELF dependency closure once so the dynamic linker can be exec'd when
    // a child process (e.g. sh) execs a shim.
    if let Some(shim) = state.shims_by_command.values().next()
        && let Some(closure) = state.baseline_cache.closures.get(&shim.path)
    {
        for dep in closure {
            allowed_exec_paths.push(dep.as_os_str().as_bytes().to_vec());
        }
    }
    // Let multi-call tools (e.g. git) exec the helpers they invoke by
    // absolute path.
    for path in resolve_exec_paths(
        &policy.exec_paths,
        &state.policy_root,
        &cwd,
        &state.outer_caps,
    )? {
        allowed_exec_paths.push(path.as_os_str().as_bytes().to_vec());
    }

    Ok(ToolSandboxChildLaunchSpec {
        real_binary: binary.canonical_path.as_os_str().as_bytes().to_vec(),
        executable_kind: format!("{:?}", binary.shape.kind),
        interpreter: binary
            .shape
            .interpreter
            .as_ref()
            .map(|path| path.as_os_str().as_bytes().to_vec()),
        interpreter_args: binary.shape.interpreter_args.clone(),
        argv: effective_argv_for_binary(
            binary,
            request,
            policy,
            extra_args,
            preserve_caller_argv0,
        )?,
        env,
        cwd: cwd.as_os_str().as_bytes().to_vec(),
        stdio_mode: selected_stdio_mode(request).to_string(),
        stdio_limits: stdio_limits_from_policy(policy),
        caps: caps_to_spec(&caps),
        session_netns: state.session_netns.get().is_some() && joins_session_netns(&caps),
        allowed_exec_paths,
        expected_dev: binary.dev,
        expected_ino: binary.ino,
        expected_size: binary.size,
        expected_mtime_nanos: binary.mtime_nanos,
        expected_sha256: binary.sha256.clone(),
    })
}

fn stdio_limits_from_policy(policy: &CommandSandboxConfig) -> Option<StdioLimitSpec> {
    let stdio = policy.stdio.as_ref()?;
    Some(StdioLimitSpec {
        stdout: stdio.stdout.as_ref().map(stdio_stream_limit_from_policy),
        stderr: stdio.stderr.as_ref().map(stdio_stream_limit_from_policy),
    })
}

fn stdio_stream_limit_from_policy(
    stream: &crate::command_policy::CommandStdioStreamConfig,
) -> StdioStreamLimitSpec {
    StdioStreamLimitSpec {
        max_bytes: stream.max_bytes,
        on_limit: match stream.on_limit {
            crate::command_policy::CommandStdioLimitAction::Truncate => {
                StdioLimitActionSpec::Truncate
            }
            crate::command_policy::CommandStdioLimitAction::Terminate => {
                StdioLimitActionSpec::Terminate
            }
            crate::command_policy::CommandStdioLimitAction::Deny => StdioLimitActionSpec::Deny,
        },
    }
}

fn build_child_caps(
    state: &ToolSandboxState,
    binary: &ResolvedCommandBinary,
    policy: &CommandSandboxConfig,
    request: &ToolSandboxShimRequest,
    cwd: &Path,
    proxy_scope: &str,
) -> Result<CapabilitySet> {
    let mut caps = CapabilitySet::new().block_network();
    caps.add_fs(FsCapability::new_file(
        &binary.canonical_path,
        AccessMode::Read,
    )?);
    add_runtime_baseline(&mut caps, &state.baseline_cache, &binary.canonical_path)?;
    add_executable_shape_baseline(&mut caps, state, binary)?;
    add_interpreted_script_read(&mut caps, state, binary, request)?;
    add_chaining_control_caps(&mut caps, state)?;
    add_policy_fs(
        &mut caps,
        policy,
        &state.policy_root,
        cwd,
        &state.outer_caps,
        &state.deny_paths,
    )?;
    add_policy_unix_sockets(
        &mut caps,
        policy,
        &state.policy_root,
        cwd,
        &state.outer_caps,
        &state.deny_paths,
    )?;
    add_policy_network(&mut caps, policy)?;
    add_policy_proxy_network(&mut caps, state, request, policy, proxy_scope)?;
    add_proxy_trust_bundle_caps(&mut caps, state, policy)?;
    add_policy_credentials(&mut caps, state, policy)?;
    add_url_open_caps(&mut caps, state, policy)?;
    crate::approval_runtime::reject_child_replaceable_approval_sockets(
        &caps,
        &state.approval_sockets,
    )?;
    Ok(caps)
}

/// Grant the brokered child connect access to the URL listener socket and read
/// access to the open shim, when the command declares `open_urls` and did not
/// opt into direct LaunchServices. The shim is added to the Landlock execute
/// allowlist in `build_child_launch_spec`.
fn add_url_open_caps(
    caps: &mut CapabilitySet,
    state: &ToolSandboxState,
    policy: &CommandSandboxConfig,
) -> Result<()> {
    if policy.open_urls.is_none() || policy.allow_launch_services {
        return Ok(());
    }
    let (Some(url_socket_path), Some(shim)) =
        (state.url_socket_path.as_ref(), state.url_open_shim.as_ref())
    else {
        return Ok(());
    };
    caps.add_unix_socket(UnixSocketCapability::new_file(
        url_socket_path,
        UnixSocketMode::Connect,
    )?);
    caps.add_fs(FsCapability::new_file(url_socket_path, AccessMode::Read)?);
    caps.add_fs(FsCapability::new_file(&shim.path, AccessMode::Read)?);
    add_runtime_baseline(caps, &state.baseline_cache, &shim.path)?;
    Ok(())
}

fn add_executable_shape_baseline(
    caps: &mut CapabilitySet,
    state: &ToolSandboxState,
    binary: &ResolvedCommandBinary,
) -> Result<()> {
    if binary.shape.kind != ResolvedExecutableKind::ShebangScript {
        return Ok(());
    }
    let Some(interpreter) = binary.shape.interpreter.as_ref() else {
        return Ok(());
    };
    let interpreter =
        interpreter
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: interpreter.clone(),
                source,
            })?;
    caps.add_fs(FsCapability::new_file(&interpreter, AccessMode::Read)?);
    add_runtime_baseline(caps, &state.baseline_cache, &interpreter)?;
    // Landlock intersects the filesystem and execute layers, so the re-exec'd
    // `<interp>` (and its ELF closure) must be present in the fs layer too.
    if let Some(real_interp) =
        env_shebang_target_interpreter(&interpreter, &binary.shape.interpreter_args)
        && let Ok(canonical_real) = real_interp.canonicalize()
    {
        caps.add_fs(FsCapability::new_file(&canonical_real, AccessMode::Read)?);
        add_runtime_baseline(caps, &state.baseline_cache, &canonical_real)?;
    }
    Ok(())
}

/// Grant a re-exec'd interpreter read of the shebang script it is running.
///
/// A `#!/usr/bin/env <interp>` script re-exec's `<interp>` (e.g. `node`),
/// which the exec gate launches as its own binary with the script as an argv
/// path — not `binary.canonical_path`. Its child domain therefore never grants
/// the script, and module runtimes fail to read the script and its co-located
/// dependency tree (`EACCES`).
///
/// Scope is deliberately narrow: an argv path is treated as the interpreter's
/// script only when it is a shebang script whose resolved interpreter is the
/// launched binary. This excludes ordinary file arguments to non-interpreter
/// commands (e.g. `curl /path/file`), which must not gain a read grant or the
/// proxy trust bundle. For a matched script, re-grant the covering outer read
/// grant(s) so the dependency tree resolves — bounded by `outer_caps`, so the
/// interpreter never gains read access the caller did not already have — plus
/// the session TLS-intercept trust bundle (otherwise granted only to commands
/// with their own proxy route) so the interpreter can make the caller's HTTPS
/// calls.
fn add_interpreted_script_read(
    caps: &mut CapabilitySet,
    state: &ToolSandboxState,
    binary: &ResolvedCommandBinary,
    request: &ToolSandboxShimRequest,
) -> Result<()> {
    let cwd = PathBuf::from(OsString::from_vec(request.cwd.clone()));
    add_interpreted_script_read_inner(
        caps,
        &state.outer_caps,
        &binary.canonical_path,
        &request.argv,
        &cwd,
        &state.proxy_trust_bundle_paths,
    )
}

/// Read up to the first 256 bytes of `path` for shebang classification.
fn read_executable_header(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut file = fs::File::open(path).ok()?;
    let mut buf = [0u8; 256];
    let n = file.read(&mut buf).ok()?;
    Some(buf[..n].to_vec())
}

/// True when `arg_path` is a shebang script whose resolved interpreter shares a
/// file name with `binary_path` (the binary being launched to run it).
fn is_shebang_script_for(binary_path: &Path, arg_path: &Path) -> bool {
    let Some(header) = read_executable_header(arg_path) else {
        return false;
    };
    let Ok(shape) = classify_executable_shape(arg_path, &header) else {
        return false;
    };
    if shape.kind != ResolvedExecutableKind::ShebangScript {
        return false;
    }
    let Some(shebang_interp) = shape.interpreter.as_ref() else {
        return false;
    };
    // `#!/usr/bin/env <interp>` records `env`; resolve the real target.
    let resolved = env_shebang_target_interpreter(shebang_interp, &shape.interpreter_args)
        .unwrap_or_else(|| shebang_interp.clone());
    resolved.file_name().is_some() && resolved.file_name() == binary_path.file_name()
}

fn add_interpreted_script_read_inner(
    caps: &mut CapabilitySet,
    outer_caps: &CapabilitySet,
    binary_path: &Path,
    argv: &[Vec<u8>],
    cwd: &Path,
    proxy_trust_bundle_paths: &[PathBuf],
) -> Result<()> {
    let mut granted_script = false;
    for arg in argv {
        let raw = PathBuf::from(OsString::from_vec(arg.clone()));
        let raw = if raw.is_absolute() {
            raw
        } else {
            cwd.join(raw)
        };
        let Ok(canon) = raw.canonicalize() else {
            continue;
        };
        if !canon.is_file() {
            continue;
        }
        // Determine the covering outer read grant(s) before reading the file's
        // header, so a path outside `outer_caps` is never opened by the
        // unsandboxed supervisor on the strength of argv alone.
        let covering: Vec<FsCapability> = outer_caps
            .fs_capabilities()
            .iter()
            .filter(|outer| {
                matches!(outer.access, AccessMode::Read | AccessMode::ReadWrite)
                    && if outer.is_file {
                        outer.resolved == canon
                    } else {
                        canon.starts_with(&outer.resolved)
                    }
            })
            .cloned()
            .collect();
        if covering.is_empty() || !is_shebang_script_for(binary_path, &canon) {
            continue;
        }
        for outer in covering {
            if outer.is_file {
                caps.add_fs(FsCapability::new_file(&outer.resolved, AccessMode::Read)?);
            } else {
                caps.add_fs(FsCapability::new_dir(&outer.resolved, AccessMode::Read)?);
            }
            granted_script = true;
        }
    }
    if granted_script {
        for path in proxy_trust_bundle_paths {
            caps.add_fs(FsCapability::new_file(path, AccessMode::Read)?);
        }
    }
    Ok(())
}

fn add_chaining_control_caps(caps: &mut CapabilitySet, state: &ToolSandboxState) -> Result<()> {
    caps.add_fs(FsCapability::new_dir(&state.shim_dir, AccessMode::Read)?);
    for shim in state.shims_by_command.values() {
        caps.add_fs(FsCapability::new_file(&shim.path, AccessMode::Read)?);
    }
    if let Some(shim) = state.shims_by_command.values().next() {
        add_runtime_baseline(caps, &state.baseline_cache, &shim.path)?;
    }
    caps.add_unix_socket(UnixSocketCapability::new_file(
        &state.socket_path,
        UnixSocketMode::Connect,
    )?);
    caps.add_fs(FsCapability::new_file(
        &state.socket_path,
        AccessMode::Read,
    )?);
    Ok(())
}

fn add_policy_fs(
    caps: &mut CapabilitySet,
    policy: &CommandSandboxConfig,
    policy_root: &Path,
    cwd: &Path,
    outer_caps: &CapabilitySet,
    deny_paths: &[PathBuf],
) -> Result<()> {
    use super::dynamic_providers::expand_dynamic_tokens;
    // A write grant that resolves under the live cwd is downgraded to read
    // unless the agent itself can write that exact resolved path, so a
    // command's cwd access never exceeds the agent's own (write
    // non-escalation). Checked per resolved path, not just the cwd as a
    // whole, so a subdirectory the agent can explicitly write stays
    // writable even when the surrounding cwd itself is not. Grants outside
    // the cwd (e.g. `$WORKDIR`, absolute paths) are unaffected.
    let write_access = |path: &Path| {
        let normalized = super::lexically_normalize(path);
        if normalized.starts_with(cwd)
            && !super::agent_can_write(&normalized, policy_root, outer_caps, deny_paths)
        {
            AccessMode::Read
        } else {
            AccessMode::ReadWrite
        }
    };
    // `@git:*` tokens run git in the command's live cwd so they resolve to the
    // repo the command is actually operating in (e.g. its worktree / .git
    // common-dir), not the repo the agent was launched in.
    for entry in &expand_dynamic_tokens(&policy.fs_read, Some(cwd), outer_caps)? {
        let path = resolve_policy_path(entry, policy_root, cwd)?;
        add_optional_dir(caps, path, AccessMode::Read)?;
    }
    for entry in &expand_dynamic_tokens(&policy.fs_write, Some(cwd), outer_caps)? {
        let path = resolve_policy_path(entry, policy_root, cwd)?;
        let access = write_access(&path);
        add_optional_dir(caps, path, access)?;
    }
    for entry in &expand_dynamic_tokens(&policy.fs_read_file, Some(cwd), outer_caps)? {
        let path = resolve_policy_path(entry, policy_root, cwd)?;
        add_optional_read_file(caps, path)?;
    }
    for entry in &expand_dynamic_tokens(&policy.fs_write_file, Some(cwd), outer_caps)? {
        let path = resolve_policy_path(entry, policy_root, cwd)?;
        if matches!(write_access(&path), AccessMode::Read) {
            add_optional_read_file(caps, path)?;
        } else {
            super::add_optional_write_file(caps, path)?;
        }
    }
    Ok(())
}

fn add_policy_unix_sockets(
    caps: &mut CapabilitySet,
    policy: &CommandSandboxConfig,
    policy_root: &Path,
    cwd: &Path,
    outer_caps: &CapabilitySet,
    deny_paths: &[PathBuf],
) -> Result<()> {
    use super::dynamic_providers::expand_dynamic_tokens;
    // Must canonicalize cwd to match dynamic-token providers, or a symlinked
    // cwd escapes the write non-escalation downgrade.
    let canonical_cwd = cwd
        .canonicalize()
        .unwrap_or_else(|_| super::lexically_normalize(cwd));
    let write_access = |path: &Path| {
        let normalized = super::lexically_normalize(path);
        // `normalized` is only lexically cleaned, not canonicalized, so it
        // must be compared against both the raw and canonical cwd or a
        // symlinked cwd bypasses the downgrade below.
        if (normalized.starts_with(cwd) || normalized.starts_with(&canonical_cwd))
            && !super::agent_can_write(&normalized, policy_root, outer_caps, deny_paths)
        {
            AccessMode::Read
        } else {
            AccessMode::ReadWrite
        }
    };
    for entry in &expand_dynamic_tokens(&policy.unix_socket_bind, Some(cwd), outer_caps)? {
        let path = resolve_policy_path(entry, policy_root, cwd)?;
        let access = write_access(&path);
        add_optional_unix_socket_bind(caps, path, access)?;
    }
    Ok(())
}

fn add_optional_unix_socket_bind(
    caps: &mut CapabilitySet,
    path: PathBuf,
    access: AccessMode,
) -> Result<()> {
    // Dangling-symlink guard: bind(2) would punch through to the link
    // target, so reject rather than silently skip.
    if path.symlink_metadata().is_ok() && !path.exists() {
        return Err(NonoError::SandboxInit(format!(
            "unix_socket_bind rejects dangling symlink (bind would punch \
             through to the link target): '{}'",
            path.display()
        )));
    }
    match UnixSocketCapability::new_file(&path, UnixSocketMode::ConnectBind) {
        Ok(capability) => {
            caps.add_unix_socket(capability);
            // bind(2) creates the socket if absent, so grant the parent dir
            // when it doesn't exist yet, or the exact file when it does.
            if path.exists() {
                caps.add_fs(FsCapability::new_file(&path, access)?);
            } else if let Some(parent) = path.parent()
                && !crate::query_ext::is_sensitive_root(parent)
            {
                add_optional_dir(caps, parent.to_path_buf(), access)?;
            }
            Ok(())
        }
        Err(NonoError::PathNotFound(_)) => Ok(()),
        Err(err) => Err(err),
    }
}

fn add_optional_dir(caps: &mut CapabilitySet, path: PathBuf, access: AccessMode) -> Result<()> {
    match FsCapability::new_dir(&path, access) {
        Ok(capability) => {
            caps.add_fs(capability);
            Ok(())
        }
        Err(NonoError::PathNotFound(_)) => Ok(()),
        Err(err) => Err(err),
    }
}

fn add_optional_read_file(caps: &mut CapabilitySet, path: PathBuf) -> Result<()> {
    match FsCapability::new_file(&path, AccessMode::Read) {
        Ok(capability) => {
            caps.add_fs(capability);
            Ok(())
        }
        Err(NonoError::PathNotFound(_)) => Ok(()),
        Err(err) => Err(err),
    }
}

fn resolve_policy_path(entry: &str, workdir: &Path, cwd: &Path) -> Result<PathBuf> {
    let expanded = profile::expand_vars(entry, workdir)?;
    if expanded.is_absolute() {
        Ok(expanded)
    } else {
        Ok(cwd.join(expanded))
    }
}

/// Resolve a command's `exec_paths` for the execute allowlist. Non-existent
/// paths are skipped so a profile can list per-distro candidates.
fn resolve_exec_paths(
    exec_paths: &[String],
    policy_root: &Path,
    cwd: &Path,
    outer_caps: &CapabilitySet,
) -> Result<Vec<PathBuf>> {
    let mut resolved = Vec::new();
    for entry in
        &super::dynamic_providers::expand_dynamic_tokens(exec_paths, Some(cwd), outer_caps)?
    {
        let path = resolve_policy_path(entry, policy_root, cwd)?;
        if path.exists() {
            resolved.push(path);
        } else {
            warn!(
                "command-mediation: skipping exec_path '{}' (resolved from '{}'): path does not exist",
                path.display(),
                entry
            );
        }
    }
    Ok(resolved)
}

fn add_policy_network(caps: &mut CapabilitySet, policy: &CommandSandboxConfig) -> Result<()> {
    let Some(network) = &policy.network else {
        return Ok(());
    };
    // Localhost bind grants (e.g. an OAuth callback listener) compose with
    // ProxyOnly mode via localhost_port_ranges → proxy_bind_port_ranges. Only
    // ranges are carried in the child spec, so singles are widened.
    for &port in &network.open_port {
        caps.add_localhost_port_range(port, port)?;
    }
    for &[start, end] in &network.open_port_range {
        caps.add_localhost_port_range(start, end)?;
    }
    if network.allow_all {
        caps.set_network_mode_mut(NetworkMode::AllowAll);
        return Ok(());
    }
    for port in &network.tcp_connect_ports {
        caps.add_tcp_connect_port(*port);
    }
    for port in &network.tcp_bind_ports {
        caps.add_tcp_bind_port(*port);
    }
    Ok(())
}

fn add_policy_proxy_network(
    caps: &mut CapabilitySet,
    state: &ToolSandboxState,
    request: &ToolSandboxShimRequest,
    policy: &CommandSandboxConfig,
    proxy_scope: &str,
) -> Result<()> {
    if !super::policy_uses_proxy_route(policy, &state.credential_handles) {
        return Ok(());
    }
    super::validate_scoped_proxy_network(
        caps,
        policy,
        &state.reserved_proxy_ports,
        &request.command,
    )?;
    let scoped_env = super::required_scoped_proxy_env(
        &state.scoped_proxy_env_vars,
        proxy_scope,
        &request.command,
    )?;
    let port = super::proxy_port_from_vars(scoped_env).ok_or_else(|| {
        NonoError::SandboxInit(
            "command sandbox proxy policy was granted but no loopback proxy environment was present"
                .to_string(),
        )
    })?;
    caps.set_network_mode_mut(NetworkMode::ProxyOnly {
        port,
        bind_ports: Vec::new(),
    });
    Ok(())
}

fn scoped_proxy_key(command: &str, caller: &Caller, intercept_index: Option<usize>) -> String {
    let caller = match caller {
        Caller::Session { .. } => "session",
        Caller::Command {
            command: parent, ..
        } => parent,
    };
    super::proxy_scope_key(command, caller, intercept_index)
}

fn add_proxy_trust_bundle_caps(
    caps: &mut CapabilitySet,
    state: &ToolSandboxState,
    policy: &CommandSandboxConfig,
) -> Result<()> {
    if !super::policy_uses_proxy_route(policy, &state.credential_handles) {
        return Ok(());
    }
    for path in &state.proxy_trust_bundle_paths {
        caps.add_fs(FsCapability::new_file(path, AccessMode::Read)?);
    }
    Ok(())
}

fn add_policy_credentials(
    caps: &mut CapabilitySet,
    state: &ToolSandboxState,
    policy: &CommandSandboxConfig,
) -> Result<()> {
    for handle in super::policy_credential_names(policy) {
        match state.credential_handles.get(handle) {
            Some(ResolvedCredential::LocalSocket {
                path: Some(socket_path),
                ..
            }) => {
                caps.add_unix_socket(UnixSocketCapability::new_file(
                    socket_path,
                    UnixSocketMode::Connect,
                )?);
                caps.add_fs(FsCapability::new_file(socket_path, AccessMode::Read)?);
            }
            Some(ResolvedCredential::LocalSocket {
                path: None,
                unavailable_reason,
                ..
            }) => {
                let reason = unavailable_reason
                    .as_deref()
                    .unwrap_or("local socket unavailable");
                return Err(NonoError::ConfigParse(format!(
                    "command sandbox credential '{handle}' is unavailable: {reason}"
                )));
            }
            Some(ResolvedCredential::RawFile { path }) => {
                caps.add_fs(FsCapability::new_file(path, AccessMode::Read)?);
            }
            Some(ResolvedCredential::Proxy) => {}
            Some(ResolvedCredential::Ambient { .. }) => {}
            None => {
                return Err(NonoError::SandboxInit(format!(
                    "command sandbox credential handle '{handle}' was not resolved"
                )));
            }
        }
    }
    Ok(())
}

fn add_runtime_baseline(
    caps: &mut CapabilitySet,
    baseline: &BaselineCache,
    binary: &Path,
) -> Result<()> {
    let start_baseline = std::time::Instant::now();
    let closure = baseline.closures.get(binary).ok_or_else(|| {
        NonoError::SandboxInit(format!(
            "command-mediation runtime baseline cache missing entry for {}",
            binary.display()
        ))
    })?;
    for file in closure {
        caps.add_fs(FsCapability::new_file(file, AccessMode::Read)?);
    }
    for (path, access) in &baseline.system_files {
        caps.add_fs(FsCapability::new_file(path, *access)?);
    }
    tool_sandbox_profile_log!(
        "add_runtime_baseline({}): {:?} ({} closure files)",
        binary.display(),
        start_baseline.elapsed(),
        closure.len()
    );
    Ok(())
}

fn build_baseline_cache<'a>(
    plan: &ResolvedToolSandboxPlan,
    shims: impl IntoIterator<Item = &'a ShimIdentity>,
    shim_source: &Path,
) -> Result<BaselineCache> {
    let system_files = compute_system_baseline_files()?;
    let mut closures: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();

    // Command binaries and exec intercept helpers are launched the same way, so
    // cache the ELF dependency closure for both (plus their script interpreters).
    let cacheable = plan
        .resolved
        .commands
        .values()
        .chain(plan.exec_helpers.values());
    for binary in cacheable {
        if !closures.contains_key(&binary.canonical_path) {
            closures.insert(
                binary.canonical_path.clone(),
                elf_dependency_closure(&binary.canonical_path)?,
            );
        }
        if let Some(interpreter) = binary.shape.interpreter.as_ref() {
            let canonical =
                interpreter
                    .canonicalize()
                    .map_err(|source| NonoError::PathCanonicalization {
                        path: interpreter.clone(),
                        source,
                    })?;
            if !closures.contains_key(&canonical) {
                closures.insert(canonical.clone(), elf_dependency_closure(&canonical)?);
            }
            // Cache the re-exec'd `<interp>`'s closure so the exec allowlist can
            // grant it.
            if let Some(real_interp) =
                env_shebang_target_interpreter(interpreter, &binary.shape.interpreter_args)
                && let Ok(canonical_real) = real_interp.canonicalize()
                && !closures.contains_key(&canonical_real)
            {
                closures.insert(
                    canonical_real.clone(),
                    elf_dependency_closure(&canonical_real)?,
                );
            }
        }
    }

    let shim_closure = elf_dependency_closure(shim_source)?;
    for shim in shims {
        closures.insert(shim.path.clone(), shim_closure.clone());
    }

    Ok(BaselineCache {
        closures,
        system_files,
    })
}

fn compute_system_baseline_files() -> Result<Vec<(PathBuf, AccessMode)>> {
    let mut files = Vec::new();
    for file in [
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/nsswitch.conf",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/passwd",
        "/etc/group",
    ] {
        let path = Path::new(file);
        if path.exists() && path.is_file() {
            files.push((path.to_path_buf(), AccessMode::Read));
        }
    }
    for (file, access) in [
        ("/dev/null", AccessMode::ReadWrite),
        ("/dev/zero", AccessMode::Read),
        ("/dev/urandom", AccessMode::Read),
    ] {
        let path = Path::new(file);
        if path.exists() {
            files.push((path.to_path_buf(), access));
        }
    }
    if Path::new("/etc/ld.so.conf.d").is_dir() {
        for entry in fs::read_dir("/etc/ld.so.conf.d").map_err(|source| NonoError::ConfigRead {
            path: PathBuf::from("/etc/ld.so.conf.d"),
            source,
        })? {
            let entry = entry.map_err(|source| NonoError::ConfigRead {
                path: PathBuf::from("/etc/ld.so.conf.d"),
                source,
            })?;
            let path = entry.path();
            if path.is_file() {
                files.push((path, AccessMode::Read));
            }
        }
    }
    Ok(files)
}

fn filter_child_env(
    state: &ToolSandboxState,
    request: &ToolSandboxShimRequest,
    policy: &CommandSandboxConfig,
    caller: &Caller,
    proxy_scope: &str,
) -> Result<Vec<Vec<u8>>> {
    let allowed_patterns: Vec<String> = policy
        .environment
        .as_ref()
        .and_then(|env| env.allow_vars.clone())
        .unwrap_or_else(default_env_allow_patterns);

    let broker = state.token_broker.lock().map_err(|_| {
        NonoError::SandboxInit("command-mediation token broker lock poisoned".to_string())
    })?;

    let mut env = Vec::new();
    let mut has_path = false;
    for entry in &request.env {
        let Some((key, _value)) = split_env_entry(entry) else {
            continue;
        };
        let key_str = std::str::from_utf8(key).map_err(|_| {
            NonoError::SandboxInit("command-mediation env var name is not UTF-8".to_string())
        })?;
        if key_str.starts_with("NONO_") {
            continue;
        }
        // Drop linker/shell/interpreter injection vectors regardless of policy
        // allow_vars. A broad pattern like "*" or "LD_*" must NOT let
        // LD_PRELOAD / PYTHONPATH / NODE_OPTIONS / BASH_ENV / etc. through to
        // a credential-bearing command sandbox.
        if crate::exec_strategy::env_sanitization::is_dangerous_env_var(key_str) {
            continue;
        }
        if key_str == "PATH" {
            has_path = true;
        }
        if crate::exec_strategy::is_env_var_allowed(key_str, &allowed_patterns) {
            // Resolve broker nonces to real values immediately before execve.
            let consumer = format!("cmd.{}", request.command);
            let resolved = broker.resolve_env_entry(entry, &consumer);
            env.push(resolved.unwrap_or_else(|| entry.clone()));
        }
    }
    drop(broker);
    // Runs before PATH/set_vars/creds so nono-injected vars still win.
    apply_export_env(
        &mut env,
        request,
        caller_export_env(&state.plan.config, caller),
    );
    if !has_path {
        env.push(format!("PATH={}", state.session_path).into_bytes());
    } else {
        env.retain(|entry| !entry.starts_with(b"PATH="));
        env.push(format!("PATH={}", state.session_path).into_bytes());
    }
    inject_url_open_env(
        &mut env,
        policy,
        state.url_socket_path.as_deref(),
        state.url_open_shim.as_ref().map(|shim| shim.path.as_path()),
    );
    apply_environment_set_vars(&mut env, policy)?;
    for handle in super::policy_credential_names(policy) {
        match state.credential_handles.get(handle) {
            Some(ResolvedCredential::LocalSocket {
                path: Some(socket_path),
                env_var,
                ..
            }) => {
                if let Some(env_var) = env_var {
                    let prefix = format!("{env_var}=").into_bytes();
                    env.retain(|entry| !entry.starts_with(&prefix));
                    env.push(format!("{env_var}={}", socket_path.display()).into_bytes());
                }
            }
            Some(ResolvedCredential::LocalSocket {
                path: None,
                unavailable_reason,
                ..
            }) => {
                let reason = unavailable_reason
                    .as_deref()
                    .unwrap_or("local socket unavailable");
                return Err(NonoError::ConfigParse(format!(
                    "command sandbox credential '{handle}' is unavailable: {reason}"
                )));
            }
            Some(ResolvedCredential::RawFile { .. }) => {}
            Some(ResolvedCredential::Proxy) => {}
            Some(ResolvedCredential::Ambient { .. }) => {}
            None => {
                return Err(NonoError::SandboxInit(format!(
                    "command sandbox credential handle '{handle}' was not resolved"
                )));
            }
        }
    }
    // Apply this last so main-proxy transport and credential URLs cannot
    // overwrite the narrower authority selected for this effective command sandbox.
    if super::policy_uses_proxy_route(policy, &state.credential_handles) {
        let vars = super::required_scoped_proxy_env(
            &state.scoped_proxy_env_vars,
            proxy_scope,
            &request.command,
        )?;
        super::env::override_proxy_env(&mut env, vars);
    }
    Ok(env)
}

/// Make the child self-attach to its command's cgroup pre-exec, so every descendant
/// (including a daemon reparented to pid 1) carries the marker. No-op when disabled.
fn install_lineage_attach(
    state: &ToolSandboxState,
    command_name: &str,
    command: &mut Command,
) -> Result<()> {
    let Some(procs_fd) = state.lineage.command_procs_fd(command_name)? else {
        return Ok(());
    };
    // SAFETY: runs post-fork/pre-exec, so must be async-signal-safe; child_self_attach
    // is (getpid + itoa + write) and _exit(126)s on failure (fail closed). procs_fd is
    // O_CLOEXEC so it never reaches the sandboxed program.
    unsafe {
        command.pre_exec(move || {
            if !crate::resource_cgroup::child_self_attach(procs_fd.as_raw_fd()) {
                libc::_exit(126);
            }
            Ok(())
        });
    }
    Ok(())
}

/// Proxy-routed commands join the session netns; direct TCP grants need the host network.
fn joins_session_netns(caps: &CapabilitySet) -> bool {
    matches!(caps.network_mode(), NetworkMode::ProxyOnly { .. })
        && caps.tcp_connect_ports().is_empty()
        && caps.tcp_bind_ports().is_empty()
}

fn install_session_netns_join(
    state: &ToolSandboxState,
    join: bool,
    command: &mut Command,
) -> Result<()> {
    if !join {
        return Ok(());
    }
    let (user, net) = state
        .session_netns
        .get()
        .map(|(user, net)| (user.as_raw_fd(), net.as_raw_fd()))
        .ok_or_else(|| {
            NonoError::SandboxInit(
                "command-mediation session network namespace is unavailable".to_string(),
            )
        })?;
    // SAFETY: setns is async-signal-safe; an error fails the spawn, so the command never runs outside the namespace.
    unsafe {
        command.pre_exec(move || {
            for (fd, kind) in [(user, libc::CLONE_NEWUSER), (net, libc::CLONE_NEWNET)] {
                if libc::setns(fd, kind) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(())
}

fn launch_child(
    state: &ToolSandboxState,
    command_name: &str,
    launch_caller: &Caller,
    spec: ToolSandboxChildLaunchSpec,
    stdio: StdioFds,
) -> Result<ChildLaunchResult> {
    let start_total = std::time::Instant::now();
    let start_spawn_wait = std::time::Instant::now();
    let result = match spec.stdio_mode.as_str() {
        "pty" => launch_child_with_pty(state, command_name, launch_caller, &spec, stdio),
        "direct_fds" => {
            launch_child_with_direct_fds(state, command_name, launch_caller, &spec, stdio)
        }
        other => Err(NonoError::ConfigParse(format!(
            "invalid command-mediation stdio mode '{other}'"
        ))),
    };
    tool_sandbox_profile_log!(
        "launch_child:spawn_and_wait: {:?}",
        start_spawn_wait.elapsed()
    );
    tool_sandbox_profile_log!("launch_child:total: {:?}", start_total.elapsed());
    result
}

fn launch_child_with_direct_fds(
    state: &ToolSandboxState,
    command_name: &str,
    launch_caller: &Caller,
    spec: &ToolSandboxChildLaunchSpec,
    stdio: StdioFds,
) -> Result<ChildLaunchResult> {
    if spec.stdio_limits.is_some() {
        return launch_child_with_brokered_stdio(state, command_name, launch_caller, spec, stdio);
    }
    let mut command = prepare_launcher_command(state, spec)?;
    command
        .stdin(Stdio::from(File::from(stdio.stdin)))
        .stdout(Stdio::from(File::from(stdio.stdout)))
        .stderr(Stdio::from(File::from(stdio.stderr)));
    install_lineage_attach(state, command_name, &mut command)?;
    let mut child =
        crate::owned_children::spawn(&mut command).map_err(NonoError::CommandExecution)?;
    drop(command);
    let exit_code = wait_for_tracked_child(state, command_name, launch_caller, &mut child)?;
    Ok(ChildLaunchResult {
        exit_code,
        stdio: None,
        blocked_reason: None,
    })
}

fn launch_child_with_brokered_stdio(
    state: &ToolSandboxState,
    command_name: &str,
    launch_caller: &Caller,
    spec: &ToolSandboxChildLaunchSpec,
    stdio: StdioFds,
) -> Result<ChildLaunchResult> {
    let limits = spec.stdio_limits.clone().ok_or_else(|| {
        NonoError::SandboxInit("command-mediation brokered stdio missing limits".to_string())
    })?;
    let (stdout_read, stdout_write) = create_pipe("stdout")?;
    let (stderr_read, stderr_write) = create_pipe("stderr")?;
    let StdioFds {
        stdin,
        stdout,
        stderr,
    } = stdio;

    let mut command = prepare_launcher_command(state, spec)?;
    command
        .stdin(Stdio::from(File::from(stdin)))
        .stdout(Stdio::from(File::from(stdout_write)))
        .stderr(Stdio::from(File::from(stderr_write)));
    install_lineage_attach(state, command_name, &mut command)?;

    let mut child =
        crate::owned_children::spawn(&mut command).map_err(NonoError::CommandExecution)?;
    drop(command);
    track_spawned_child(state, command_name, launch_caller, &mut child)?;

    let exceeded = Arc::new(AtomicBool::new(false));
    let stdout_exceeded = exceeded.clone();
    let stdout_limit = limits.stdout;
    let stdout_thread = std::thread::spawn(move || {
        relay_limited_output("stdout", stdout_read, stdout, stdout_limit, stdout_exceeded)
    });
    let stderr_exceeded = exceeded.clone();
    let stderr_limit = limits.stderr;
    let stderr_thread = std::thread::spawn(move || {
        relay_limited_output("stderr", stderr_read, stderr, stderr_limit, stderr_exceeded)
    });

    let status = loop {
        if exceeded.load(Ordering::SeqCst) {
            let _ = child.kill();
            break child.wait().map_err(NonoError::CommandExecution)?;
        }
        if let Some(status) = child.try_wait().map_err(NonoError::CommandExecution)? {
            break status;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    untrack_child(state, child.id())?;

    let stdout_result = join_relay_thread(stdout_thread, "stdout")?;
    let stderr_result = join_relay_thread(stderr_thread, "stderr")?;
    let stdio_audit = Some(CommandPolicyStdioAudit {
        stdout: Some(stdout_result.audit()),
        stderr: Some(stderr_result.audit()),
    });
    let blocked_reason = if stdout_result.should_deny() || stderr_result.should_deny() {
        Some(format!(
            "stdio limit exceeded: stdout={} bytes, stderr={} bytes",
            stdout_result.total_bytes, stderr_result.total_bytes
        ))
    } else {
        None
    };

    Ok(ChildLaunchResult {
        exit_code: exit_status_code(status),
        stdio: stdio_audit,
        blocked_reason,
    })
}

struct OutputRelayResult {
    total_bytes: u64,
    forwarded_bytes: u64,
    max_bytes: Option<u64>,
    limit_exceeded: bool,
    on_limit: Option<StdioLimitActionSpec>,
}

impl OutputRelayResult {
    fn audit(&self) -> CommandPolicyStdioStreamAudit {
        CommandPolicyStdioStreamAudit {
            total_bytes: self.total_bytes,
            forwarded_bytes: self.forwarded_bytes,
            max_bytes: self.max_bytes,
            limit_exceeded: self.limit_exceeded,
            on_limit: self.on_limit.map(stdio_limit_action_name),
        }
    }

    fn should_deny(&self) -> bool {
        self.limit_exceeded
            && self
                .on_limit
                .map(|action| action != StdioLimitActionSpec::Truncate)
                .unwrap_or(false)
    }
}

fn create_pipe(stream_name: &str) -> Result<(OwnedFd, OwnedFd)> {
    let mut pipe_fds = [-1i32; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation brokered stdio {stream_name} pipe() failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: pipe() returned fresh file descriptors.
    let read = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
    // SAFETY: pipe() returned fresh file descriptors.
    let write = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
    Ok((read, write))
}

fn relay_limited_output(
    stream_name: &'static str,
    source: OwnedFd,
    target: OwnedFd,
    limit: Option<StdioStreamLimitSpec>,
    exceeded: Arc<AtomicBool>,
) -> Result<OutputRelayResult> {
    let mut source = File::from(source);
    let mut target = File::from(target);
    let mut buf = [0_u8; 8192];
    let mut total_bytes = 0_u64;
    let mut forwarded_bytes = 0_u64;
    let mut limit_exceeded = false;

    loop {
        let n = source.read(&mut buf).map_err(|err| {
            NonoError::SandboxInit(format!(
                "command-mediation brokered stdio {stream_name} read failed: {err}"
            ))
        })?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        let allowed = limit
            .map(|limit| limit.max_bytes.saturating_sub(forwarded_bytes))
            .unwrap_or(n as u64);
        let to_forward = usize::try_from(allowed.min(n as u64)).unwrap_or(n);
        if to_forward > 0 {
            target.write_all(&buf[..to_forward]).map_err(|err| {
                NonoError::SandboxInit(format!(
                    "command-mediation brokered stdio {stream_name} write failed: {err}"
                ))
            })?;
            forwarded_bytes = forwarded_bytes.saturating_add(to_forward as u64);
        }
        if let Some(limit) = limit
            && total_bytes > limit.max_bytes
        {
            limit_exceeded = true;
            if limit.on_limit != StdioLimitActionSpec::Truncate {
                exceeded.store(true, Ordering::SeqCst);
            }
        }
    }

    Ok(OutputRelayResult {
        total_bytes,
        forwarded_bytes,
        max_bytes: limit.map(|limit| limit.max_bytes),
        limit_exceeded,
        on_limit: limit.map(|limit| limit.on_limit),
    })
}

fn stdio_limit_action_name(action: StdioLimitActionSpec) -> String {
    match action {
        StdioLimitActionSpec::Truncate => "truncate",
        StdioLimitActionSpec::Terminate => "terminate",
        StdioLimitActionSpec::Deny => "deny",
    }
    .to_string()
}

fn join_relay_thread(
    handle: std::thread::JoinHandle<Result<OutputRelayResult>>,
    stream_name: &str,
) -> Result<OutputRelayResult> {
    handle.join().map_err(|_| {
        NonoError::SandboxInit(format!(
            "command-mediation brokered stdio {stream_name} relay panicked"
        ))
    })?
}

/// Re-derives a nonce by re-reading `credential`'s statically configured
/// source; `None` means it has none, so the caller re-runs the capture.
fn issue_existing_ambient_credential_nonce(
    state: &ToolSandboxState,
    credential: &str,
    grants: crate::tool_sandbox::token_broker::GrantSet,
) -> Result<Option<String>> {
    let Some(value) = load_ambient_credential_source(state, credential)? else {
        return Ok(None);
    };
    let template = state
        .credential_handles
        .get(credential)
        .and_then(ResolvedCredential::phantom_template);
    let mut broker = state.token_broker.lock().map_err(|_| {
        NonoError::SandboxInit("command-mediation token broker lock poisoned".to_string())
    })?;
    Ok(Some(broker.store_named(
        credential.to_string(),
        value,
        grants,
        template,
        crate::tool_sandbox::token_broker::NamedValuePolicy::SingleActiveValue,
    )))
}

fn load_ambient_credential_source(
    state: &ToolSandboxState,
    credential: &str,
) -> Result<Option<Vec<u8>>> {
    match state.credential_handles.get(credential) {
        Some(ResolvedCredential::Ambient {
            source: Some(source),
            ..
        }) => Ok(Some(super::load_supervisor_credential_source(
            source,
            &state.outer_caps,
        )?)),
        Some(ResolvedCredential::Ambient { source: None, .. }) => Ok(None),
        Some(_) => Err(NonoError::SandboxInit(format!(
            "command sandbox credential '{credential}' is not ambient"
        ))),
        None => Err(NonoError::SandboxInit(format!(
            "command sandbox credential handle '{credential}' was not resolved"
        ))),
    }
}

fn normalize_captured_credential(mut output: Vec<u8>) -> Vec<u8> {
    if output.ends_with(b"\n") {
        output.pop();
        if output.ends_with(b"\r") {
            output.pop();
        }
    }
    output
}

/// No appended newline: a caller that captures raw stdout and reuses it
/// verbatim (e.g. in an HTTP header) would otherwise get a corrupted value.
fn nonce_stdout(nonce: String) -> Vec<u8> {
    nonce.into_bytes()
}

fn launch_child_with_capture(
    state: &ToolSandboxState,
    command_name: &str,
    launch_caller: &Caller,
    spec: ToolSandboxChildLaunchSpec,
    stdio: StdioFds,
) -> Result<(i32, Vec<u8>)> {
    use std::io::Read;
    use std::os::unix::io::FromRawFd;

    let mut pipe_fds = [-1i32; 2]; // [read_end, write_end]
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation Capture: pipe() failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: pipe() returned fresh file descriptors above.
    let pipe_read = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
    let pipe_write = unsafe { File::from_raw_fd(pipe_fds[1]) };

    let mut command = prepare_launcher_command(state, &spec)?;
    command
        .stdin(Stdio::from(File::from(stdio.stdin)))
        .stdout(Stdio::from(pipe_write))
        .stderr(Stdio::from(File::from(stdio.stderr)));
    // stdio.stdout is not used for capture; drop it so the fd is closed.
    drop(stdio.stdout);
    install_lineage_attach(state, command_name, &mut command)?;

    let mut child =
        crate::owned_children::spawn(&mut command).map_err(NonoError::CommandExecution)?;
    drop(command);
    // The write end was moved into the child's Stdio and is now closed in
    // the parent, so reading from pipe_read will yield EOF when the child
    // closes its stdout (on exit or explicit close).

    track_spawned_child(state, command_name, launch_caller, &mut child)?;

    let mut captured = Vec::new();
    let mut pipe_reader =
        std::io::BufReader::new(File::from(pipe_read)).take((MAX_CAPTURE_STDOUT as u64) + 1);
    let read_result = pipe_reader.read_to_end(&mut captured);
    // Drop the reader (closes the read end) before waiting.
    drop(pipe_reader);

    let status = child.wait().map_err(NonoError::CommandExecution);
    untrack_child(state, child.id())?;

    read_result.map_err(|e| {
        NonoError::SandboxInit(format!("command-mediation Capture: pipe read failed: {e}"))
    })?;
    if captured.len() > MAX_CAPTURE_STDOUT {
        return Err(NonoError::SandboxInit(
            "command-mediation Capture: output exceeds limit".to_string(),
        ));
    }

    Ok((exit_status_code(status?), captured))
}

fn launch_child_with_pty(
    state: &ToolSandboxState,
    command_name: &str,
    launch_caller: &Caller,
    spec: &ToolSandboxChildLaunchSpec,
    stdio: StdioFds,
) -> Result<ChildLaunchResult> {
    let pty = crate::pty_proxy::open_pty()?;
    let stdin_slave = nix::unistd::dup(&pty.slave).map_err(|err| {
        NonoError::SandboxInit(format!("command-mediation PTY dup stdin failed: {err}"))
    })?;
    let stdout_slave = nix::unistd::dup(&pty.slave).map_err(|err| {
        NonoError::SandboxInit(format!("command-mediation PTY dup stdout failed: {err}"))
    })?;
    let stderr_slave = nix::unistd::dup(&pty.slave).map_err(|err| {
        NonoError::SandboxInit(format!("command-mediation PTY dup stderr failed: {err}"))
    })?;
    let mut command = prepare_launcher_command(state, spec)?;
    command
        .stdin(Stdio::from(File::from(stdin_slave)))
        .stdout(Stdio::from(File::from(stdout_slave)))
        .stderr(Stdio::from(File::from(stderr_slave)));
    install_lineage_attach(state, command_name, &mut command)?;
    let mut child =
        crate::owned_children::spawn(&mut command).map_err(NonoError::CommandExecution)?;
    drop(command);
    drop(pty.slave);
    track_spawned_child(state, command_name, launch_caller, &mut child)?;
    let status = relay_pty_and_wait(&mut child, pty.master, stdio);
    untrack_child(state, child.id())?;
    Ok(ChildLaunchResult {
        exit_code: status?,
        stdio: None,
        blocked_reason: None,
    })
}

fn wait_for_tracked_child(
    state: &ToolSandboxState,
    command_name: &str,
    launch_caller: &Caller,
    child: &mut Child,
) -> Result<i32> {
    track_spawned_child(state, command_name, launch_caller, child)?;
    let status = child.wait().map_err(NonoError::CommandExecution);
    untrack_child(state, child.id())?;
    status.map(exit_status_code)
}

fn track_spawned_child(
    state: &ToolSandboxState,
    command_name: &str,
    launch_caller: &Caller,
    child: &mut Child,
) -> Result<()> {
    if let Err(err) = track_child(state, child.id(), command_name, launch_caller) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    Ok(())
}

fn track_child(
    state: &ToolSandboxState,
    child_pid: u32,
    command_name: &str,
    launch_caller: &Caller,
) -> Result<()> {
    let pidfd = open_pidfd(child_pid)?;
    let mut map = state.active_children.lock().map_err(|_| {
        NonoError::SandboxInit("command-mediation pid map lock poisoned".to_string())
    })?;
    map.insert(
        child_pid,
        ActiveChild {
            command: command_name.to_string(),
            pidfd,
            launch_caller: launch_caller.clone(),
        },
    );
    Ok(())
}

fn untrack_child(state: &ToolSandboxState, child_pid: u32) -> Result<()> {
    let mut map = state.active_children.lock().map_err(|_| {
        NonoError::SandboxInit("command-mediation pid map lock poisoned".to_string())
    })?;
    map.remove(&child_pid);
    Ok(())
}

fn open_pidfd(pid: u32) -> Result<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd >= 0 {
        // SAFETY: pidfd_open returned a fresh owned file descriptor on success.
        return Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) });
    }
    let err = std::io::Error::last_os_error();
    let reason = match err.raw_os_error() {
        Some(code) if code == libc::ENOSYS => {
            "kernel does not support pidfd_open (requires Linux 5.3+)"
        }
        Some(code) if code == libc::EINVAL => "pidfd_open rejected flags",
        _ => "pidfd_open failed",
    };
    Err(NonoError::SandboxInit(format!(
        "command sandbox liveness requires pidfd_open for pid {pid} to avoid PID reuse races; {reason}: {err}"
    )))
}

fn relay_pty_and_wait(child: &mut Child, master: OwnedFd, stdio: StdioFds) -> Result<i32> {
    let master_fd = master.as_raw_fd();
    let stdin_fd = stdio.stdin.as_raw_fd();
    let stdout_fd = stdio.stdout.as_raw_fd();
    let _raw_guard = TerminalRawGuard::enter(stdin_fd);
    set_nonblocking_fd(master_fd)?;
    let mut stdin_active = true;
    let mut master_active = true;
    let mut last_winsize = None;

    loop {
        apply_terminal_winsize(stdin_fd, master_fd, &mut last_winsize);
        let mut pfds = [
            libc::pollfd {
                fd: if stdin_active { stdin_fd } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if master_active { master_fd } else { -1 },
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            },
        ];
        let poll_status = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as _, 50) };
        if poll_status < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(NonoError::SandboxInit(format!(
                    "command-mediation PTY poll failed: {err}"
                )));
            }
        } else if poll_status > 0 {
            if stdin_active && pfds[0].revents & libc::POLLIN != 0 {
                match read_fd(stdin_fd)? {
                    Some(bytes) if bytes.is_empty() => stdin_active = false,
                    Some(bytes) => write_all_fd(master_fd, &bytes)?,
                    None => {}
                }
            }
            if master_active && pfds[1].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                match read_fd(master_fd)? {
                    Some(bytes) if bytes.is_empty() => master_active = false,
                    Some(bytes) => write_all_fd(stdout_fd, &bytes)?,
                    None => {}
                }
            }
        }

        if let Some(status) = child.try_wait().map_err(NonoError::CommandExecution)? {
            drain_pty(master_fd, stdout_fd)?;
            return Ok(exit_status_code(status));
        }
    }
}

struct TerminalRawGuard {
    fd: i32,
    original: libc::termios,
    original_flags: i32,
    active: bool,
}

impl TerminalRawGuard {
    fn enter(fd: i32) -> Option<Self> {
        if !is_tty(fd) {
            return None;
        }
        let mut termios = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(fd, &mut termios) } != 0 {
            return None;
        }
        let original_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if original_flags < 0 {
            return None;
        }
        let original = termios;
        unsafe {
            libc::cfmakeraw(&mut termios);
        }
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &termios) } != 0 {
            return None;
        }
        Some(Self {
            fd,
            original,
            original_flags,
            active: true,
        })
    }
}

impl Drop for TerminalRawGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
                libc::fcntl(self.fd, libc::F_SETFL, self.original_flags);
            }
        }
    }
}

fn drain_pty(master_fd: i32, stdout_fd: i32) -> Result<()> {
    for _ in 0..16 {
        match read_fd(master_fd)? {
            Some(bytes) if bytes.is_empty() => break,
            Some(bytes) => write_all_fd(stdout_fd, &bytes)?,
            None => break,
        }
    }
    Ok(())
}

fn read_fd(fd: i32) -> Result<Option<Vec<u8>>> {
    let mut buf = [0_u8; 8192];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            return Ok(Some(buf[..n as usize].to_vec()));
        }
        if n == 0 {
            return Ok(Some(Vec::new()));
        }
        let err = std::io::Error::last_os_error();
        match err.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock => return Ok(None),
            _ if err.raw_os_error() == Some(libc::EIO) => return Ok(Some(Vec::new())),
            _ => {
                return Err(NonoError::SandboxInit(format!(
                    "command-mediation PTY fd read failed: {err}"
                )));
            }
        }
    }
}

fn write_all_fd(fd: i32, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if n > 0 {
            bytes = &bytes[n as usize..];
            continue;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(NonoError::SandboxInit(format!(
            "command-mediation PTY fd write failed: {err}"
        )));
    }
    Ok(())
}

fn set_nonblocking_fd(fd: i32) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation fcntl(F_GETFL) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation fcntl(F_SETFL) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn apply_terminal_winsize(stdin_fd: i32, pty_master_fd: i32, last: &mut Option<(u16, u16)>) {
    let mut ws = unsafe { std::mem::zeroed::<libc::winsize>() };
    if unsafe { libc::ioctl(stdin_fd, libc::TIOCGWINSZ, &mut ws) } != 0 {
        return;
    }
    if ws.ws_row == 0 || ws.ws_col == 0 {
        return;
    }
    let current = (ws.ws_row, ws.ws_col);
    if *last == Some(current) {
        return;
    }
    unsafe {
        libc::ioctl(pty_master_fd, libc::TIOCSWINSZ, &ws);
    }
    *last = Some(current);
}

fn verify_binary_identity(binary: &ResolvedCommandBinary) -> Result<()> {
    let metadata =
        fs::metadata(&binary.canonical_path).map_err(|source| NonoError::ConfigRead {
            path: binary.canonical_path.clone(),
            source,
        })?;
    if metadata.dev() != binary.dev || metadata.ino() != binary.ino {
        return Err(NonoError::SandboxInit(format!(
            "command sandbox binary changed inode before launch: {}",
            binary.canonical_path.display()
        )));
    }
    if metadata.size() != binary.size || mtime_nanos(&metadata) != binary.mtime_nanos {
        return Err(NonoError::SandboxInit(format!(
            "command sandbox binary changed metadata before launch: {}",
            binary.canonical_path.display()
        )));
    }
    Ok(())
}

fn mtime_nanos(metadata: &fs::Metadata) -> i128 {
    let secs = metadata.mtime() as i128;
    let nanos = metadata.mtime_nsec() as i128;
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

fn file_id(metadata: &fs::Metadata) -> FileId {
    FileId {
        dev: metadata.dev(),
        ino: metadata.ino(),
    }
}

/// Core gate for `validate_initial_exec` after the caller has resolved the
/// canonical path to a `FileId`. Extracted so the ordering invariant (bypass
/// before policy-command rejection) can be tested without touching the
/// filesystem.
fn check_exec_gate(
    allowed_bypass_ids: &HashSet<FileId>,
    resolved_commands: &BTreeMap<String, ResolvedCommandBinary>,
    deny_only: &BTreeMap<String, ResolvedDenyOnlyCommand>,
    original_program: &str,
    _resolved_program: &Path,
    id: FileId,
) -> Option<NonoError> {
    if allowed_bypass_ids.contains(&id) {
        return None;
    }
    for (name, command) in resolved_commands {
        if command.dev == id.dev && command.ino == id.ino {
            return Some(NonoError::BlockedCommand {
                command: original_program.to_string(),
                reason: format!(
                    "command policy direct exec bypass denied for policy-controlled command '{name}'"
                ),
            });
        }
    }
    for (name, command) in deny_only {
        if command.id == id {
            return Some(NonoError::BlockedCommand {
                command: original_program.to_string(),
                reason: format!(
                    "command policy direct exec denied for legacy blocked command '{name}'"
                ),
            });
        }
    }
    None
}

fn is_tty(fd: i32) -> bool {
    unsafe { libc::isatty(fd) == 1 }
}

fn selected_stdio_mode(request: &ToolSandboxShimRequest) -> &'static str {
    if request.stdio_tty.iter().all(|value| *value) {
        "pty"
    } else {
        "direct_fds"
    }
}

fn caps_to_spec(caps: &CapabilitySet) -> ChildCapsSpec {
    ChildCapsSpec {
        fs: caps
            .fs_capabilities()
            .iter()
            .map(|cap| FsGrantSpec {
                path: cap.resolved.as_os_str().as_bytes().to_vec(),
                original_path: (cap.original.is_absolute() && cap.original != cap.resolved)
                    .then(|| cap.original.as_os_str().as_bytes().to_vec()),
                access: cap.access.to_string(),
                is_file: cap.is_file,
            })
            .collect(),
        unix_sockets: caps
            .unix_socket_capabilities()
            .iter()
            .map(|cap| UnixSocketGrantSpec {
                path: cap.resolved.as_os_str().as_bytes().to_vec(),
                original_path: (cap.original.is_absolute() && cap.original != cap.resolved)
                    .then(|| cap.original.as_os_str().as_bytes().to_vec()),
                mode: cap.mode.to_string(),
                is_directory: cap.is_directory(),
            })
            .collect(),
        platform_rules: caps.platform_rules().to_vec(),
        network_blocked: caps.is_network_blocked(),
        proxy_port: match caps.network_mode() {
            NetworkMode::ProxyOnly { port, .. } => Some(*port),
            _ => None,
        },
        proxy_bind_ports: match caps.network_mode() {
            NetworkMode::ProxyOnly { bind_ports, .. } => bind_ports.clone(),
            _ => Vec::new(),
        },
        proxy_bind_port_ranges: caps.localhost_port_ranges().to_vec(),
        tcp_connect_ports: caps.tcp_connect_ports().to_vec(),
        tcp_bind_ports: caps.tcp_bind_ports().to_vec(),
    }
}

fn caps_from_spec(spec: &ChildCapsSpec) -> Result<CapabilitySet> {
    let mut caps = CapabilitySet::new();
    if let Some(port) = spec.proxy_port {
        caps.set_network_mode_mut(NetworkMode::ProxyOnly {
            port,
            bind_ports: spec.proxy_bind_ports.clone(),
        });
    } else if spec.network_blocked {
        caps.set_network_mode_mut(NetworkMode::Blocked);
    }
    for &(start, end) in &spec.proxy_bind_port_ranges {
        caps.add_localhost_port_range(start, end)?;
    }
    for fs_grant in &spec.fs {
        caps.add_fs(fs_cap_from_spec(fs_grant)?);
    }
    for socket_grant in &spec.unix_sockets {
        caps.add_unix_socket(unix_socket_cap_from_spec(socket_grant)?);
    }
    for rule in &spec.platform_rules {
        caps.add_platform_rule(rule.clone())?;
    }
    for port in &spec.tcp_connect_ports {
        caps.add_tcp_connect_port(*port);
    }
    for port in &spec.tcp_bind_ports {
        caps.add_tcp_bind_port(*port);
    }
    Ok(caps)
}

fn fs_cap_from_spec(fs_grant: &FsGrantSpec) -> Result<FsCapability> {
    let access = parse_access(&fs_grant.access)?;
    let path = PathBuf::from(OsString::from_vec(fs_grant.path.clone()));
    let mut cap = if fs_grant.is_file {
        FsCapability::new_file(&path, access)?
    } else {
        FsCapability::new_dir(&path, access)?
    };
    if let Some(original) = &fs_grant.original_path {
        let original = PathBuf::from(OsString::from_vec(original.clone()));
        if !original.is_absolute() {
            return Err(NonoError::SandboxInit(format!(
                "command sandbox filesystem grant original path {} is not absolute",
                original.display()
            )));
        }
        let original_resolved =
            original
                .canonicalize()
                .map_err(|source| NonoError::PathCanonicalization {
                    path: original.clone(),
                    source,
                })?;
        if original_resolved != cap.resolved {
            return Err(NonoError::SandboxInit(format!(
                "command sandbox filesystem grant original path {} resolves to {}, expected {}",
                original.display(),
                original_resolved.display(),
                cap.resolved.display()
            )));
        }
        cap.original = original;
    }
    Ok(cap)
}

fn unix_socket_cap_from_spec(socket_grant: &UnixSocketGrantSpec) -> Result<UnixSocketCapability> {
    let mode = parse_socket_mode(&socket_grant.mode)?;
    let path = PathBuf::from(OsString::from_vec(socket_grant.path.clone()));
    let mut cap = if socket_grant.is_directory {
        UnixSocketCapability::new_dir(&path, mode)?
    } else {
        UnixSocketCapability::new_file(&path, mode)?
    };
    if let Some(original) = &socket_grant.original_path {
        let original = PathBuf::from(OsString::from_vec(original.clone()));
        if !original.is_absolute() {
            return Err(NonoError::SandboxInit(format!(
                "command sandbox Unix socket grant original path {} is not absolute",
                original.display()
            )));
        }
        let original_cap = if socket_grant.is_directory {
            UnixSocketCapability::new_dir(&original, mode)?
        } else {
            UnixSocketCapability::new_file(&original, mode)?
        };
        if original_cap.resolved != cap.resolved {
            return Err(NonoError::SandboxInit(format!(
                "command sandbox Unix socket grant original path {} resolves to {}, expected {}",
                original.display(),
                original_cap.resolved.display(),
                cap.resolved.display()
            )));
        }
        cap.original = original;
    }
    Ok(cap)
}

fn parse_access(value: &str) -> Result<AccessMode> {
    match value {
        "read" => Ok(AccessMode::Read),
        "write" => Ok(AccessMode::Write),
        "read+write" => Ok(AccessMode::ReadWrite),
        other => Err(NonoError::ConfigParse(format!(
            "invalid command-mediation access mode '{other}'"
        ))),
    }
}

fn parse_socket_mode(value: &str) -> Result<UnixSocketMode> {
    match value {
        "connect" => Ok(UnixSocketMode::Connect),
        "connect+bind" => Ok(UnixSocketMode::ConnectBind),
        other => Err(NonoError::ConfigParse(format!(
            "invalid command-mediation unix socket mode '{other}'"
        ))),
    }
}

fn guarded_remove_runtime_dir(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|source| NonoError::ConfigRead {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || (metadata.permissions().mode() & 0o077) != 0
    {
        return Err(NonoError::SandboxInit(format!(
            "unsafe command-mediation runtime dir shape: {}",
            path.display()
        )));
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if !file_name.starts_with("nono-tool-sandbox-") {
        return Err(NonoError::SandboxInit(format!(
            "refusing to clean non-command-mediation dir {}",
            path.display()
        )));
    }
    // The `shims` subdir is sealed to 0o500; re-grant owner-write across the
    // tree so `remove_dir_all` can unlink the sealed shim copies inside it.
    crate::tool_sandbox::restore_dir_tree_writable(path);
    fs::remove_dir_all(path).map_err(|source| NonoError::ConfigWrite {
        path: path.to_path_buf(),
        source,
    })
}

thread_local! {
    /// Memoizes `canonicalize` during a single command-sandbox preparation pass.
    ///
    /// Shared-library resolution canonicalizes the same system paths (libc,
    /// ld-linux, libglib, …) inside *every* binary's dependency closure, and the
    /// closure is recomputed per command/interpreter/shim. Without this cache a
    /// dense NSS/glib dependency graph re-canonicalizes the same handful of libs
    /// tens of thousands of times — a readlink/statx storm that dominates Linux
    /// launch latency. Canonicalization is a pure function of the (read-only,
    /// during prep) filesystem, so caching is safe within a pass.
    static ELF_CANON_CACHE: RefCell<HashMap<PathBuf, PathBuf>> = RefCell::new(HashMap::new());
    /// Memoizes shared-library name resolution, keyed by
    /// `(soname, search_dirs, interpreter_dir)` — the only inputs that
    /// determine the result.
    static ELF_LIB_CACHE: RefCell<HashMap<ElfLibCacheKey, PathBuf>> =
        RefCell::new(HashMap::new());
    /// Memoizes `parse_elf` keyed by canonical path, so each shared object is
    /// read+parsed once per pass rather than once per dependency closure that
    /// references it.
    static ELF_PARSE_CACHE: RefCell<HashMap<PathBuf, ParsedElf>> = RefCell::new(HashMap::new());
    /// Memoizes file identity (dev+ino) keyed by canonical path, so the per-edge
    /// `statx` used for closure dedup runs once per file per pass.
    static ELF_FILEID_CACHE: RefCell<HashMap<PathBuf, FileId>> = RefCell::new(HashMap::new());
}

type ElfLibCacheKey = (String, Vec<String>, Option<PathBuf>);

/// Clears the per-pass ELF-resolution memo caches. Called at the start of each
/// batch that computes dependency closures so a fresh pass (or a later run in
/// the same process, e.g. tests) never observes a stale resolution.
fn reset_elf_resolution_cache() {
    ELF_CANON_CACHE.with(|cache| cache.borrow_mut().clear());
    ELF_LIB_CACHE.with(|cache| cache.borrow_mut().clear());
    ELF_PARSE_CACHE.with(|cache| cache.borrow_mut().clear());
    ELF_FILEID_CACHE.with(|cache| cache.borrow_mut().clear());
}

/// Canonicalize `path`, memoized via [`ELF_CANON_CACHE`] for the current pass.
fn cached_canonicalize(path: &Path) -> Result<PathBuf> {
    if let Some(canonical) = ELF_CANON_CACHE.with(|cache| cache.borrow().get(path).cloned()) {
        return Ok(canonical);
    }
    let canonical = path
        .canonicalize()
        .map_err(|source| NonoError::PathCanonicalization {
            path: path.to_path_buf(),
            source,
        })?;
    ELF_CANON_CACHE.with(|cache| {
        cache
            .borrow_mut()
            .insert(path.to_path_buf(), canonical.clone());
    });
    Ok(canonical)
}

/// File identity (dev+ino) for `canonical`, memoized via [`ELF_FILEID_CACHE`].
fn cached_file_id(canonical: &Path) -> Result<FileId> {
    if let Some(id) = ELF_FILEID_CACHE.with(|cache| cache.borrow().get(canonical).copied()) {
        return Ok(id);
    }
    let metadata = fs::metadata(canonical).map_err(|source| NonoError::ConfigRead {
        path: canonical.to_path_buf(),
        source,
    })?;
    let id = file_id(&metadata);
    ELF_FILEID_CACHE.with(|cache| {
        cache.borrow_mut().insert(canonical.to_path_buf(), id);
    });
    Ok(id)
}

fn elf_dependency_closure(binary: &Path) -> Result<Vec<PathBuf>> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    let interpreter_dir = interpreter_dir_of(binary)?;
    resolve_elf_recursive(binary, interpreter_dir.as_deref(), &mut seen, &mut result)?;
    Ok(result)
}

/// Directory containing `binary`'s own ELF interpreter (`PT_INTERP`), if any.
///
/// A dynamic linker built by Nix (`ld-linux-x86-64.so.2` under a specific
/// `glibc` store path) resolves `NEEDED` entries that carry no
/// `DT_RPATH`/`DT_RUNPATH` of their own — e.g. `libgcc_s.so.1` depending on
/// `libc.so.6` — by falling back to its own compiled-in default search path,
/// which is the directory it itself lives in. Threading that directory
/// through as an extra fallback mirrors what the real dynamic linker does at
/// runtime, without hard-coding anything Nix-specific: on FHS systems it is
/// already covered by the standard defaults below.
///
/// Verified directly: on a NixOS system, `libgcc_s.so.1` (from the
/// `gcc-*-libgcc` package) carries an empty `DT_RUNPATH` and needs
/// `libc.so.6` by bare soname; `ldd` still resolves it, via the interpreter
/// named in the requesting binary's own `PT_INTERP`
/// (`<glibc>/lib/ld-linux-x86-64.so.2`), to `libc.so.6` sitting right next to
/// that same interpreter in `<glibc>/lib`.
fn interpreter_dir_of(binary: &Path) -> Result<Option<PathBuf>> {
    let canonical = cached_canonicalize(binary)?;
    let parsed = parse_elf_cached(&canonical)?;
    // `parsed.interpreter` is already canonicalized by `read_cstr_path`.
    Ok(parsed
        .interpreter
        .and_then(|i| i.parent().map(Path::to_path_buf)))
}

/// Recursively walks `path`'s ELF dependency graph into `result`.
///
/// `interpreter_dir` is fixed for the whole closure — it comes from the
/// top-level binary's own `PT_INTERP` (see [`interpreter_dir_of`]) and must
/// be threaded through unchanged at every recursion depth, not recomputed
/// per nested file: a real process has exactly one dynamic linker instance,
/// so its default search path fallback applies uniformly to every
/// transitively `NEEDED` library, not just the top-level binary's direct
/// dependencies.
fn resolve_elf_recursive(
    path: &Path,
    interpreter_dir: Option<&Path>,
    seen: &mut HashSet<FileId>,
    result: &mut Vec<PathBuf>,
) -> Result<()> {
    let canonical = cached_canonicalize(path)?;
    if !seen.insert(cached_file_id(&canonical)?) {
        return Ok(());
    }
    result.push(canonical.clone());
    let parsed = parse_elf_cached(&canonical)?;
    if let Some(interpreter) = parsed.interpreter {
        resolve_elf_recursive(&interpreter, interpreter_dir, seen, result)?;
    }
    for needed in parsed.needed {
        let dep =
            resolve_shared_library(&needed, &parsed.search_dirs, interpreter_dir, &canonical)?;
        resolve_elf_recursive(&dep, interpreter_dir, seen, result)?;
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
struct ParsedElf {
    interpreter: Option<PathBuf>,
    needed: Vec<String>,
    search_dirs: Vec<String>,
}

/// `parse_elf`, memoized via [`ELF_PARSE_CACHE`] for the current pass. `canonical`
/// must already be canonicalized (the cache key is the canonical path).
fn parse_elf_cached(canonical: &Path) -> Result<ParsedElf> {
    if let Some(parsed) = ELF_PARSE_CACHE.with(|cache| cache.borrow().get(canonical).cloned()) {
        return Ok(parsed);
    }
    let parsed = parse_elf(canonical)?;
    ELF_PARSE_CACHE.with(|cache| {
        cache
            .borrow_mut()
            .insert(canonical.to_path_buf(), parsed.clone());
    });
    Ok(parsed)
}

#[derive(Clone, Copy)]
struct LoadSegment {
    vaddr: u64,
    offset: u64,
    filesz: u64,
}

/// Upper bounds on each region [`parse_elf`] reads. A region over its bound is a
/// parse error, so the file is skipped (or the launch fails) rather than read
/// without limit.
///
/// The program header table: the kernel refuses an executable whose table is
/// over 64 KiB (`load_elf_phdrs`); real tables are under 1 KiB.
const ELF_MAX_PHDRS_BYTES: usize = 64 * 1024;
/// The interpreter path: the kernel refuses a `PT_INTERP` longer than `PATH_MAX`.
const ELF_MAX_INTERP_BYTES: usize = libc::PATH_MAX as usize;
/// `PT_DYNAMIC`: 65,536 64-bit entries; real objects have well under a hundred.
const ELF_MAX_DYNAMIC_BYTES: usize = 1024 * 1024;
/// The dynamic string table: large C++ libraries reach a few MiB
/// (`libclang-cpp.so`: 3.7 MiB). It bounds an explicit `DT_STRSZ`, and how much
/// of the file is read as the table when `DT_STRSZ` is absent.
const ELF_MAX_DYNSTR_BYTES: usize = 64 * 1024 * 1024;

/// Reads the ELF header, program headers, `PT_INTERP`, `PT_DYNAMIC` and the
/// dynamic string table of `path`, and no other part of the file: executables on
/// `PATH` reach hundreds of MiB, and the session gate parses every one of them.
fn parse_elf(path: &Path) -> Result<ParsedElf> {
    let file = File::open(path).map_err(|source| NonoError::ConfigRead {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_elf_region(&file, path, 0, 64, 64)?;
    if header.len() < 64 || &header[0..4] != b"\x7fELF" {
        return Ok(ParsedElf {
            interpreter: None,
            needed: Vec::new(),
            search_dirs: Vec::new(),
        });
    }
    if header[5] != 1 {
        return Err(NonoError::SandboxInit(format!(
            "command-mediation supports little-endian ELF only: {}",
            path.display()
        )));
    }
    match header[4] {
        1 => parse_elf32(path, &file, &header),
        2 => parse_elf64(path, &file, &header),
        _ => Err(NonoError::SandboxInit(format!(
            "unknown ELF class for {}",
            path.display()
        ))),
    }
}

/// Reads `len` bytes of `file` at `offset`, or fewer at end of file. A short
/// region makes the parsers' bounds checks fail exactly where they would on the
/// whole file; `len` over `max_len` is an error.
fn read_elf_region(
    file: &File,
    path: &Path,
    offset: u64,
    len: usize,
    max_len: usize,
) -> Result<Vec<u8>> {
    if len > max_len {
        return Err(NonoError::SandboxInit(format!(
            "ELF region of {len} bytes exceeds the {max_len}-byte limit: {}",
            path.display()
        )));
    }
    let mut buf = vec![0; len];
    let mut filled = 0;
    while filled < len {
        match file.read_at(&mut buf[filled..], offset.saturating_add(filled as u64)) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(source) => {
                return Err(NonoError::ConfigRead {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

fn parse_elf64(path: &Path, file: &File, header: &[u8]) -> Result<ParsedElf> {
    let phoff = le_u64(header, 32)?;
    let phentsize = le_u16(header, 54)? as usize;
    let phnum = le_u16(header, 56)? as usize;
    // Offsets below are relative to `phoff`. The region ends at the last entry's
    // `p_filesz`, the last field read.
    let phdrs_len = phnum
        .checked_sub(1)
        .map_or(0, |last| last.saturating_mul(phentsize).saturating_add(40));
    let data = read_elf_region(file, path, phoff, phdrs_len, ELF_MAX_PHDRS_BYTES)?;
    let mut interpreter = None;
    let mut dynamic = None;
    let mut loads = Vec::new();
    for idx in 0..phnum {
        let off = idx.saturating_mul(phentsize);
        let p_type = le_u32(&data, off)?;
        let p_offset = le_u64(&data, off + 8)?;
        let p_vaddr = le_u64(&data, off + 16)?;
        let p_filesz = le_u64(&data, off + 32)?;
        match p_type {
            1 => loads.push(LoadSegment {
                vaddr: p_vaddr,
                offset: p_offset,
                filesz: p_filesz,
            }),
            2 => dynamic = Some((p_offset as usize, p_filesz as usize)),
            3 => interpreter = Some(read_elf_interpreter(path, file, p_offset, p_filesz)?),
            _ => {}
        }
    }
    parse_dynamic(path, file, dynamic, &loads, interpreter, 16)
}

fn parse_elf32(path: &Path, file: &File, header: &[u8]) -> Result<ParsedElf> {
    let phoff = le_u32(header, 28)? as u64;
    let phentsize = le_u16(header, 42)? as usize;
    let phnum = le_u16(header, 44)? as usize;
    // Offsets below are relative to `phoff`. The region ends at the last entry's
    // `p_filesz`, the last field read.
    let phdrs_len = phnum
        .checked_sub(1)
        .map_or(0, |last| last.saturating_mul(phentsize).saturating_add(20));
    let data = read_elf_region(file, path, phoff, phdrs_len, ELF_MAX_PHDRS_BYTES)?;
    let mut interpreter = None;
    let mut dynamic = None;
    let mut loads = Vec::new();
    for idx in 0..phnum {
        let off = idx.saturating_mul(phentsize);
        let p_type = le_u32(&data, off)?;
        let p_offset = le_u32(&data, off + 4)? as u64;
        let p_vaddr = le_u32(&data, off + 8)? as u64;
        let p_filesz = le_u32(&data, off + 16)? as u64;
        match p_type {
            1 => loads.push(LoadSegment {
                vaddr: p_vaddr,
                offset: p_offset,
                filesz: p_filesz,
            }),
            2 => dynamic = Some((p_offset as usize, p_filesz as usize)),
            3 => interpreter = Some(read_elf_interpreter(path, file, p_offset, p_filesz)?),
            _ => {}
        }
    }
    parse_dynamic(path, file, dynamic, &loads, interpreter, 8)
}

/// The `PT_INTERP` path: the string at `p_offset`, which (as the kernel requires)
/// ends within `PATH_MAX` bytes.
fn read_elf_interpreter(path: &Path, file: &File, p_offset: u64, p_filesz: u64) -> Result<PathBuf> {
    let data = read_elf_region(
        file,
        path,
        p_offset,
        ELF_MAX_INTERP_BYTES,
        ELF_MAX_INTERP_BYTES,
    )?;
    read_cstr_path(&data, 0, p_filesz as usize)
}

fn parse_dynamic(
    path: &Path,
    file: &File,
    dynamic: Option<(usize, usize)>,
    loads: &[LoadSegment],
    interpreter: Option<PathBuf>,
    entry_size: usize,
) -> Result<ParsedElf> {
    let Some((dyn_off, dyn_size)) = dynamic else {
        return Ok(ParsedElf {
            interpreter,
            needed: Vec::new(),
            search_dirs: Vec::new(),
        });
    };
    // `cursor` is relative to `dyn_off`.
    let data = read_elf_region(file, path, dyn_off as u64, dyn_size, ELF_MAX_DYNAMIC_BYTES)?;
    let mut needed_offsets = Vec::new();
    let mut rpath_offsets = Vec::new();
    let mut strtab = None;
    let mut strsz = None;
    let mut cursor: usize = 0;
    while cursor.saturating_add(entry_size) <= dyn_size {
        let (tag, value) = if entry_size == 16 {
            (le_u64(&data, cursor)? as i64, le_u64(&data, cursor + 8)?)
        } else {
            (
                le_u32(&data, cursor)? as i32 as i64,
                le_u32(&data, cursor + 4)? as u64,
            )
        };
        match tag {
            0 => break,
            1 => needed_offsets.push(value as usize),
            5 => strtab = vaddr_to_offset(value, loads),
            10 => strsz = Some(value as usize),
            15 | 29 => rpath_offsets.push(value as usize),
            _ => {}
        }
        cursor = cursor.saturating_add(entry_size);
    }
    let strtab = strtab.ok_or_else(|| {
        NonoError::SandboxInit(format!(
            "ELF dynamic string table missing for {}",
            path.display()
        ))
    })?;
    // No string to look up: leave the table unread (and its size unchecked).
    if needed_offsets.is_empty() && rpath_offsets.is_empty() {
        return Ok(ParsedElf {
            interpreter,
            needed: Vec::new(),
            search_dirs: Vec::new(),
        });
    }
    // An explicit `DT_STRSZ` over the limit is refused below. Without one the
    // table runs to the end of the file, as it did, but only the limit's worth
    // is read: a string past that fails its lookup like one past a short region.
    let strsz = match strsz {
        Some(strsz) => strsz,
        None => {
            let len = file
                .metadata()
                .map_err(|source| NonoError::ConfigRead {
                    path: path.to_path_buf(),
                    source,
                })?
                .len();
            usize::try_from(len)
                .unwrap_or(usize::MAX)
                .saturating_sub(strtab)
                .min(ELF_MAX_DYNSTR_BYTES)
        }
    };
    let strings = read_elf_region(file, path, strtab as u64, strsz, ELF_MAX_DYNSTR_BYTES)?;
    let mut needed = Vec::new();
    for offset in needed_offsets {
        needed.push(read_cstr_string(&strings, offset)?);
    }
    let mut search_dirs = Vec::new();
    for offset in rpath_offsets {
        let value = read_cstr_string(&strings, offset)?;
        for entry in value.split(':') {
            if entry.is_empty() {
                continue;
            }
            let origin = path.parent().unwrap_or_else(|| Path::new("/"));
            let expanded = entry.replace("$ORIGIN", &origin.display().to_string());
            search_dirs.push(expanded);
        }
    }
    Ok(ParsedElf {
        interpreter,
        needed,
        search_dirs,
    })
}

/// Resolves the `NEEDED` soname `name` to a file, searching in order:
/// `search_dirs` (the referencing object's own `DT_RPATH`/`DT_RUNPATH`),
/// then `interpreter_dir` (see [`interpreter_dir_of`]), then the standard
/// FHS default directories.
fn resolve_shared_library(
    name: &str,
    search_dirs: &[String],
    interpreter_dir: Option<&Path>,
    binary: &Path,
) -> Result<PathBuf> {
    // The result depends only on (soname, search_dirs, interpreter_dir);
    // memoize it so a library referenced by many objects in the closure is
    // searched + canonicalized once rather than once per referencing edge.
    let cache_key = (
        name.to_string(),
        search_dirs.to_vec(),
        interpreter_dir.map(Path::to_path_buf),
    );
    if let Some(resolved) = ELF_LIB_CACHE.with(|cache| cache.borrow().get(&cache_key).cloned()) {
        return Ok(resolved);
    }
    let defaults = [
        "/lib",
        "/lib64",
        "/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib",
        "/usr/lib64",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/local/lib",
        "/usr/local/lib64",
    ];
    let search_dir_paths = search_dirs.iter().map(|dir| Path::new(dir.as_str()));
    let default_paths = defaults.iter().copied().map(Path::new);
    for dir in search_dir_paths.chain(interpreter_dir).chain(default_paths) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            let resolved = cached_canonicalize(&candidate)?;
            ELF_LIB_CACHE.with(|cache| {
                cache.borrow_mut().insert(cache_key, resolved.clone());
            });
            return Ok(resolved);
        }
    }
    Err(NonoError::SandboxInit(format!(
        "failed to resolve ELF dependency '{name}' for {}",
        binary.display()
    )))
}

fn vaddr_to_offset(vaddr: u64, loads: &[LoadSegment]) -> Option<usize> {
    loads.iter().find_map(|load| {
        let end = load.vaddr.checked_add(load.filesz)?;
        if vaddr >= load.vaddr && vaddr < end {
            Some(load.offset.saturating_add(vaddr.saturating_sub(load.vaddr)) as usize)
        } else {
            None
        }
    })
}

fn read_cstr_path(data: &[u8], offset: usize, max_len: usize) -> Result<PathBuf> {
    PathBuf::from(read_cstr_string(data, offset.min(data.len()))?)
        .canonicalize()
        .map_err(|source| NonoError::PathCanonicalization {
            path: PathBuf::from(
                String::from_utf8_lossy(
                    &data[offset..offset.saturating_add(max_len).min(data.len())],
                )
                .to_string(),
            ),
            source,
        })
}

fn read_cstr_string(data: &[u8], offset: usize) -> Result<String> {
    if offset >= data.len() {
        return Err(NonoError::SandboxInit(
            "ELF string offset out of range".to_string(),
        ));
    }
    let end = data[offset..]
        .iter()
        .position(|byte| *byte == 0)
        .map(|pos| offset + pos)
        .ok_or_else(|| NonoError::SandboxInit("unterminated ELF string".to_string()))?;
    String::from_utf8(data[offset..end].to_vec())
        .map_err(|err| NonoError::SandboxInit(format!("ELF string is not UTF-8: {err}")))
}

fn le_u16(data: &[u8], offset: usize) -> Result<u16> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or_else(|| NonoError::SandboxInit("ELF read out of range".to_string()))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le_u32(data: &[u8], offset: usize) -> Result<u32> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| NonoError::SandboxInit("ELF read out of range".to_string()))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn le_u64(data: &[u8], offset: usize) -> Result<u64> {
    let bytes = data
        .get(offset..offset + 8)
        .ok_or_else(|| NonoError::SandboxInit("ELF read out of range".to_string()))?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::command_policy::{
        CommandEnvironmentConfig, CommandPolicyConfig, CommandSandboxConfig, InterceptActionConfig,
        InterceptRuleConfig, ResolvedCommandBinaries, ResolvedCommandBinary,
        ResolvedExecutableKind, ResolvedExecutableShape,
    };

    #[test]
    fn env_display_redacts_values_matching_profile_patterns() {
        // The audit path for a mediated child dumps its whole environment.
        // A profile-supplied pattern must reach this choke point, or a
        // credential a deployment knows about is written out in cleartext.
        let mut redactions = nono::ScrubPolicy::secure_default();
        redactions.add_env_var_pattern("ACME_*");

        let env = vec![
            b"ACME_API_KEY=super-secret".to_vec(),
            b"acme_app_key=also-secret".to_vec(),
            b"PATH=/usr/bin".to_vec(),
        ];

        let entries = env_display(&env, &redactions);

        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].value_display, "[REDACTED]");
        assert_eq!(entries[1].value_display, "[REDACTED]");
        assert_eq!(
            entries[2].value_display, "/usr/bin",
            "non-matching variables stay visible"
        );
    }

    #[test]
    fn env_display_without_patterns_matches_secure_default() {
        let redactions = nono::ScrubPolicy::secure_default();
        let env = vec![
            b"ACME_API_KEY=super-secret".to_vec(),
            b"OPENAI_API_KEY=provider-secret".to_vec(),
        ];

        let entries = env_display(&env, &redactions);

        assert_eq!(
            entries[0].value_display, "super-secret",
            "patterns are opt-in; behavior is unchanged without a profile"
        );
        assert_eq!(entries[1].value_display, "[REDACTED]");
    }

    use std::collections::BTreeMap;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    fn make_binary(dev: u64, ino: u64) -> ResolvedCommandBinary {
        ResolvedCommandBinary {
            name: "cmd".to_string(),
            canonical_path: PathBuf::from("/usr/bin/cmd"),
            dev,
            ino,
            size: 0,
            mtime_nanos: 0,
            sha256: String::new(),
            duplicate_paths: vec![],
            shape: ResolvedExecutableShape {
                kind: ResolvedExecutableKind::Elf,
                interpreter: None,
                interpreter_args: vec![],
            },
        }
    }

    fn make_deny_only(dev: u64, ino: u64) -> ResolvedDenyOnlyCommand {
        ResolvedDenyOnlyCommand {
            path: PathBuf::from("/usr/bin/cmd"),
            id: FileId { dev, ino },
        }
    }

    fn test_tempdir() -> Result<tempfile::TempDir> {
        tempfile::tempdir().map_err(|source| NonoError::ConfigWrite {
            path: PathBuf::from("/tmp"),
            source,
        })
    }

    #[test]
    fn guarded_remove_deletes_runtime_dir_with_sealed_shims() -> Result<()> {
        let tmp = test_tempdir()?;
        let runtime = tmp.path().join("nono-tool-sandbox-test");
        std::fs::create_dir(&runtime).map_err(|source| NonoError::ConfigWrite {
            path: runtime.clone(),
            source,
        })?;
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).map_err(
            |source| NonoError::ConfigWrite {
                path: runtime.clone(),
                source,
            },
        )?;
        let shim_dir = create_shim_dir(&runtime)?;
        let shim = shim_dir.join("git");
        std::fs::write(&shim, b"shim").map_err(|source| NonoError::ConfigWrite {
            path: shim.clone(),
            source,
        })?;
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o500)).map_err(
            |source| NonoError::ConfigWrite {
                path: shim.clone(),
                source,
            },
        )?;
        // Seal the shim dir to 0o500 exactly as the live runtime does.
        seal_shim_dir(&shim_dir)?;

        // Regression: with the shim dir sealed, a naive remove_dir_all cannot
        // unlink its contents, so cleanup must first re-grant owner-write.
        guarded_remove_runtime_dir(&runtime)?;

        assert!(!runtime.exists(), "sealed runtime dir was not removed");
        Ok(())
    }

    fn create_dir(path: &Path) -> Result<()> {
        fs::create_dir(path).map_err(|source| NonoError::ConfigWrite {
            path: path.to_path_buf(),
            source,
        })
    }

    #[test]
    fn resolve_exec_paths_includes_existing_and_skips_missing() -> Result<()> {
        let tmp = test_tempdir()?;
        let present = tmp.path().join("git-core");
        create_dir(&present)?;
        let missing = tmp.path().join("does-not-exist");

        let resolved = resolve_exec_paths(
            &[
                present.to_string_lossy().into_owned(),
                missing.to_string_lossy().into_owned(),
            ],
            tmp.path(),
            tmp.path(),
            &CapabilitySet::default(),
        )?;

        assert!(
            resolved.contains(&present),
            "existing exec_path must be included: {resolved:?}"
        );
        assert!(
            !resolved.iter().any(|p| p == &missing),
            "missing exec_path must be skipped, not fatal: {resolved:?}"
        );
        Ok(())
    }

    #[test]
    fn interpreted_script_read_grants_covered_script_and_trust_bundle() -> Result<()> {
        let tmp = test_tempdir()?;
        let pkg = tmp.path().join("pkg");
        create_dir(&pkg)?;
        // A shebang script whose interpreter basename is `myinterp` (direct
        // path, no PATH resolution needed).
        let script = pkg.join("cli.js");
        fs::write(&script, b"#!/opt/tools/bin/myinterp\n// script").map_err(|source| {
            NonoError::ConfigWrite {
                path: script.clone(),
                source,
            }
        })?;
        let ca = tmp.path().join("intercept-ca.pem");
        fs::write(&ca, b"cert").map_err(|source| NonoError::ConfigWrite {
            path: ca.clone(),
            source,
        })?;
        // Session sandbox grants the package tree (read) — but nothing outside it.
        let outer = CapabilitySet::new().allow_path(tmp.path(), AccessMode::Read)?;
        let tmp_canon = tmp.path().canonicalize().expect("canonicalize tmp");
        let ca_canon = ca.canonicalize().expect("canonicalize ca");
        let binary = PathBuf::from("/opt/tools/bin/myinterp");

        // Interpreter (myinterp) invoked with its shebang script under the tree.
        let mut caps = CapabilitySet::new();
        let argv = vec![
            b"myinterp".to_vec(),
            script.to_string_lossy().into_owned().into_bytes(),
        ];
        add_interpreted_script_read_inner(
            &mut caps,
            &outer,
            &binary,
            &argv,
            tmp.path(),
            std::slice::from_ref(&ca),
        )?;
        let granted: Vec<_> = caps
            .fs_capabilities()
            .iter()
            .map(|c| c.resolved.clone())
            .collect();
        assert!(
            granted.contains(&tmp_canon),
            "covering outer read subtree must be re-granted: {granted:?}"
        );
        assert!(
            granted.contains(&ca_canon),
            "trust bundle must be granted when a shebang script is matched: {granted:?}"
        );

        // Not a shebang script for this interpreter: a plain data file arg (the
        // `curl /path/file` case) must grant nothing — no read, no trust bundle.
        let data = pkg.join("data.txt");
        fs::write(&data, b"plain data").map_err(|source| NonoError::ConfigWrite {
            path: data.clone(),
            source,
        })?;
        let mut caps_data = CapabilitySet::new();
        let argv_data = vec![
            b"myinterp".to_vec(),
            data.to_string_lossy().into_owned().into_bytes(),
        ];
        add_interpreted_script_read_inner(
            &mut caps_data,
            &outer,
            &binary,
            &argv_data,
            tmp.path(),
            std::slice::from_ref(&ca),
        )?;
        assert!(
            caps_data.fs_capabilities().is_empty(),
            "non-shebang file arg must grant nothing: {:?}",
            caps_data.fs_capabilities()
        );

        // A shebang script for a DIFFERENT interpreter must not match this
        // binary (prevents unrelated commands gaining the grant / trust bundle).
        let other = pkg.join("other.sh");
        fs::write(&other, b"#!/bin/otherinterp\necho hi").map_err(|source| {
            NonoError::ConfigWrite {
                path: other.clone(),
                source,
            }
        })?;
        let mut caps_other = CapabilitySet::new();
        let argv_other = vec![
            b"myinterp".to_vec(),
            other.to_string_lossy().into_owned().into_bytes(),
        ];
        add_interpreted_script_read_inner(
            &mut caps_other,
            &outer,
            &binary,
            &argv_other,
            tmp.path(),
            std::slice::from_ref(&ca),
        )?;
        assert!(
            caps_other.fs_capabilities().is_empty(),
            "shebang script for a different interpreter must grant nothing: {:?}",
            caps_other.fs_capabilities()
        );
        Ok(())
    }

    #[test]
    fn interpreted_script_read_resolves_relative_argv_against_cwd() -> Result<()> {
        let tmp = test_tempdir()?;
        let pkg = tmp.path().join("pkg");
        create_dir(&pkg)?;
        let script = pkg.join("cli.js");
        fs::write(&script, b"#!/opt/tools/bin/myinterp\n// script").map_err(|source| {
            NonoError::ConfigWrite {
                path: script.clone(),
                source,
            }
        })?;
        let outer = CapabilitySet::new().allow_path(tmp.path(), AccessMode::Read)?;
        let pkg_canon = pkg.canonicalize().expect("canonicalize pkg");
        let binary = PathBuf::from("/opt/tools/bin/myinterp");

        // Interpreter invoked with a script path relative to the request cwd
        // (e.g. `node cli.js`), not an absolute argv path.
        let mut caps = CapabilitySet::new();
        let argv = vec![b"myinterp".to_vec(), b"cli.js".to_vec()];
        add_interpreted_script_read_inner(&mut caps, &outer, &binary, &argv, &pkg, &[])?;
        let granted: Vec<_> = caps
            .fs_capabilities()
            .iter()
            .map(|c| c.resolved.clone())
            .collect();
        assert!(
            granted.contains(&pkg_canon) || granted.iter().any(|p| pkg_canon.starts_with(p)),
            "relative script path must resolve against cwd and be granted: {granted:?}"
        );
        Ok(())
    }

    #[test]
    fn interpreted_script_read_grants_nothing_for_an_uncovered_script() -> Result<()> {
        // A path outside `outer_caps` must never be classified, let alone
        // granted, regardless of whether it looks like a matching shebang
        // script — the coverage check must gate the file read, not follow it.
        let tmp = test_tempdir()?;
        let allowed = tmp.path().join("allowed");
        create_dir(&allowed)?;
        let outside = tmp.path().join("outside");
        create_dir(&outside)?;
        let script = outside.join("cli.js");
        fs::write(&script, b"#!/opt/tools/bin/myinterp\n// script").map_err(|source| {
            NonoError::ConfigWrite {
                path: script.clone(),
                source,
            }
        })?;

        let outer = CapabilitySet::new().allow_path(&allowed, AccessMode::Read)?;
        let binary = PathBuf::from("/opt/tools/bin/myinterp");
        let mut caps = CapabilitySet::new();
        let argv = vec![
            b"myinterp".to_vec(),
            script.to_string_lossy().into_owned().into_bytes(),
        ];
        add_interpreted_script_read_inner(&mut caps, &outer, &binary, &argv, tmp.path(), &[])?;
        assert!(
            caps.fs_capabilities().is_empty(),
            "uncovered path must grant nothing: {:?}",
            caps.fs_capabilities()
        );
        Ok(())
    }

    #[test]
    fn open_port_grants_localhost_bind_ranges() -> Result<()> {
        // A proxy-routed command's open_port must reach the child via
        // localhost_port_ranges (→ proxy_bind_port_ranges), so an OAuth
        // callback listener can bind. Singles are widened to [port, port].
        let policy = CommandSandboxConfig {
            network: Some(crate::command_policy::CommandNetworkConfig {
                allow_domain: vec!["example.com".to_string()],
                open_port: vec![8250],
                open_port_range: vec![[8251, 8255]],
                ..Default::default()
            }),
            ..CommandSandboxConfig::default()
        };
        let mut caps = CapabilitySet::new();
        add_policy_network(&mut caps, &policy)?;
        let ranges = caps.localhost_port_ranges();
        assert!(
            ranges.contains(&(8250, 8250)),
            "single open_port widened to a range: {ranges:?}"
        );
        assert!(
            ranges.contains(&(8251, 8255)),
            "open_port_range preserved: {ranges:?}"
        );
        Ok(())
    }

    #[test]
    fn resolve_exec_paths_empty_yields_empty() -> Result<()> {
        let tmp = test_tempdir()?;
        assert!(
            resolve_exec_paths(&[], tmp.path(), tmp.path(), &CapabilitySet::default())?.is_empty()
        );
        Ok(())
    }

    fn create_executable(path: &Path) -> Result<()> {
        File::create(path).map_err(|source| NonoError::ConfigWrite {
            path: path.to_path_buf(),
            source,
        })?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| {
            NonoError::ConfigWrite {
                path: path.to_path_buf(),
                source,
            }
        })
    }

    fn test_binary(name: &str, path: &Path) -> Result<ResolvedCommandBinary> {
        let canonical = path
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: path.to_path_buf(),
                source,
            })?;
        let metadata = fs::metadata(&canonical).map_err(|source| NonoError::ConfigRead {
            path: canonical.clone(),
            source,
        })?;
        Ok(ResolvedCommandBinary {
            name: name.to_string(),
            canonical_path: canonical,
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.size(),
            mtime_nanos: mtime_nanos(&metadata),
            sha256: String::new(),
            duplicate_paths: vec![],
            shape: ResolvedExecutableShape {
                kind: ResolvedExecutableKind::Elf,
                interpreter: None,
                interpreter_args: vec![],
            },
        })
    }

    #[test]
    fn verify_binary_identity_accepts_unchanged_binary() -> Result<()> {
        let dir = test_tempdir()?;
        let path = dir.path().join("multitool");
        fs::write(&path, b"#!/bin/sh\nbasename \"$0\"\n").map_err(|source| {
            NonoError::ConfigWrite {
                path: path.clone(),
                source,
            }
        })?;
        let binary = test_binary("multitool", &path)?;
        verify_binary_identity(&binary)?;
        Ok(())
    }

    #[test]
    fn verify_binary_identity_rejects_swapped_binary() -> Result<()> {
        // Preserving argv[0] must not weaken the anti-swap guard.
        let dir = test_tempdir()?;
        let path = dir.path().join("multitool");
        fs::write(&path, b"original").map_err(|source| NonoError::ConfigWrite {
            path: path.clone(),
            source,
        })?;
        let binary = test_binary("multitool", &path)?;

        // swap the on-disk file (changes size + mtime)
        fs::write(&path, b"swapped-larger-content").map_err(|source| NonoError::ConfigWrite {
            path: path.clone(),
            source,
        })?;

        assert!(
            verify_binary_identity(&binary).is_err(),
            "verify_binary_identity must reject a binary changed after resolution"
        );
        Ok(())
    }

    fn symlink_path(target: &Path, link: &Path) -> Result<()> {
        std::os::unix::fs::symlink(target, link).map_err(|source| NonoError::ConfigWrite {
            path: link.to_path_buf(),
            source,
        })
    }

    fn test_state_with_chaining_paths(
        runtime_dir: PathBuf,
        socket_path: PathBuf,
        shim_dir: PathBuf,
        shim: ShimIdentity,
    ) -> ToolSandboxState {
        ToolSandboxState {
            session_socket_auth: false,
            runtime_dir,
            socket_path,
            url_socket_path: None,
            shim_dir: shim_dir.clone(),
            url_open_shim: None,
            session_path: format!("{}:/usr/bin", shim_dir.display()),
            profile_display_name: None,
            redaction_policy: nono::ScrubPolicy::secure_default(),
            policy_root: PathBuf::from("/tmp"),
            outer_caps: CapabilitySet::new(),
            deny_paths: Vec::new(),
            approval_sockets: Vec::new(),
            plan: ResolvedToolSandboxPlan {
                config: CommandPoliciesConfig::default(),
                resolved: ResolvedCommandBinaries {
                    commands: BTreeMap::new(),
                    warnings: Vec::new(),
                },
                exec_helpers: BTreeMap::new(),
                executable_dirs: Vec::new(),
                deny_only: BTreeMap::new(),
                allowed_direct_bypasses: Vec::new(),
                allowed_direct_bypass_ids: HashSet::new(),
                outer_exec_writable_dirs: Vec::new(),
            },
            shims_by_command: BTreeMap::from([("git".to_string(), shim.clone())]),
            credential_handles: BTreeMap::new(),
            allowed_outer_exec_files: Vec::new(),
            landlock_abi: nono::DetectedAbi::new(landlock::ABI::V3),
            baseline_cache: BaselineCache {
                closures: BTreeMap::from([(shim.path, Vec::new())]),
                system_files: Vec::new(),
            },
            proxy_trust_bundle_paths: Vec::new(),
            scoped_proxy_env_vars: BTreeMap::new(),
            reserved_proxy_ports: BTreeSet::new(),
            session_netns: std::sync::OnceLock::new(),
            active_children: Mutex::new(HashMap::new()),
            lineage: LineageMarker::disabled_for_test(),
            active_count: AtomicUsize::new(0),
            queued_requests: AtomicUsize::new(0),
            emitted_error_response: AtomicBool::new(false),
            token_broker: crate::tool_sandbox::token_broker::new_shared_broker(),
            approval_backends: nono_proxy::approval::ApprovalBackendRegistry::singleton(Arc::new(
                crate::terminal_approval::TerminalApproval,
            )),
            deny_vsock: false,
        }
    }

    #[test]
    fn outer_exec_gate_rejects_partial_enforcement() {
        let result =
            ensure_outer_exec_gate_fully_enforced(landlock::RulesetStatus::PartiallyEnforced);
        assert!(matches!(result, Err(err) if err.to_string().contains("partially enforced")));
    }

    #[test]
    fn outer_exec_gate_does_not_break_same_fs_rename_from_child_dir() {
        // Regression for #1689: the stacked session sandbox execute gate must keep Refer so
        // pending/result.json -> result.json succeeds on the same filesystem.
        let detected = match nono::detect_abi() {
            Ok(detected) => detected,
            Err(_) => return,
        };
        if !detected.has_execute() {
            return;
        }

        let root = std::env::temp_dir().join(format!(
            "nono-outer-exec-rename-test-{}",
            std::process::id()
        ));
        let pending = root.join("pending");
        if let Err(err) = std::fs::create_dir_all(&pending) {
            panic!("create pending dir: {err}");
        }
        let src = pending.join("result.json");
        if let Err(err) = std::fs::write(&src, b"{}") {
            let _ = std::fs::remove_dir_all(&root);
            panic!("create pending/result.json: {err}");
        }

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork() failed");

        if pid == 0 {
            let cap = match FsCapability::new_dir(&root, AccessMode::ReadWrite) {
                Ok(cap) => cap,
                Err(_) => unsafe { libc::_exit(2) },
            };
            let mut caps = CapabilitySet::new();
            caps.add_fs(cap);

            if Sandbox::apply_landlock(&caps).is_err() {
                unsafe { libc::_exit(2) };
            }
            if apply_outer_exec_gate(&["/usr/bin".into()], &[], detected).is_err() {
                unsafe { libc::_exit(3) };
            }

            let dst = root.join("result.json");
            match std::fs::rename(&src, &dst) {
                Ok(()) => unsafe { libc::_exit(0) },
                Err(_) => unsafe { libc::_exit(1) },
            }
        }

        let mut status: i32 = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(waited, pid, "waitpid() failed");
        assert!(
            libc::WIFEXITED(status),
            "child did not exit normally: status={status}"
        );
        let code = libc::WEXITSTATUS(status);
        assert_eq!(
            code, 0,
            "same-FS rename pending/result.json -> result.json failed under stacked session sandbox execute gate \
             (exit code {code}; 1=rename EXDEV/denied, 2=apply_landlock failed, \
             3=apply_outer_exec_gate failed)"
        );
    }

    #[test]
    fn outer_exec_writable_dirs_exclude_process_relative_descriptor_paths() -> Result<()> {
        let writable = test_tempdir()?;
        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability::new_dir("/dev/fd", AccessMode::ReadWrite)?);
        let writable_cap = FsCapability::new_dir(writable.path(), AccessMode::ReadWrite)?;
        let writable_path = writable_cap.resolved.clone();
        caps.add_fs(writable_cap);

        let dirs = collect_outer_exec_writable_dirs(&caps, &[]);
        assert!(dirs.contains(&writable_path));
        assert!(!dirs.iter().any(|path| path.starts_with("/proc")));
        Ok(())
    }

    #[test]
    fn resolve_caller_prefers_active_command_for_different_invocation() -> Result<()> {
        let state = test_state_with_chaining_paths(
            PathBuf::from("/tmp/nono-tool-sandbox-test"),
            PathBuf::from("/tmp/nono-tool-sandbox-test/supervisor.sock"),
            PathBuf::from("/tmp/nono-tool-sandbox-test/shims"),
            ShimIdentity {
                path: PathBuf::from("/tmp/nono-tool-sandbox-test/shims/git"),
                id: FileId { dev: 1, ino: 1 },
            },
        );
        let pid = std::process::id();
        track_child(&state, pid, "git", &Caller::Session { pid })?;

        let caller = resolve_caller(pid, pid, &state, "ssh")?;

        assert!(matches!(caller, Caller::Command { command, .. } if command == "git"));
        Ok(())
    }

    #[test]
    fn resolve_caller_uses_launch_caller_for_self_invocation() -> Result<()> {
        let state = test_state_with_chaining_paths(
            PathBuf::from("/tmp/nono-tool-sandbox-test"),
            PathBuf::from("/tmp/nono-tool-sandbox-test/supervisor.sock"),
            PathBuf::from("/tmp/nono-tool-sandbox-test/shims"),
            ShimIdentity {
                path: PathBuf::from("/tmp/nono-tool-sandbox-test/shims/git"),
                id: FileId { dev: 1, ino: 1 },
            },
        );
        let pid = std::process::id();
        track_child(&state, pid, "git", &Caller::Session { pid })?;

        let caller = resolve_caller(pid, pid, &state, "git")?;

        assert!(matches!(caller, Caller::Session { .. }));
        Ok(())
    }

    #[test]
    fn resolve_caller_honors_explicit_self_edge() -> Result<()> {
        let mut state = test_state_with_chaining_paths(
            PathBuf::from("/tmp/nono-tool-sandbox-test"),
            PathBuf::from("/tmp/nono-tool-sandbox-test/supervisor.sock"),
            PathBuf::from("/tmp/nono-tool-sandbox-test/shims"),
            ShimIdentity {
                path: PathBuf::from("/tmp/nono-tool-sandbox-test/shims/git"),
                id: FileId { dev: 1, ino: 1 },
            },
        );
        state.plan.config.commands.insert(
            "git".to_string(),
            CommandPolicyConfig {
                can_use: vec!["git".to_string()],
                ..Default::default()
            },
        );
        let pid = std::process::id();
        track_child(&state, pid, "git", &Caller::Session { pid })?;

        let caller = resolve_caller(pid, pid, &state, "git")?;

        assert!(matches!(caller, Caller::Command { command, .. } if command == "git"));
        Ok(())
    }

    fn test_state_for_membership(socket_path: PathBuf) -> ToolSandboxState {
        let runtime_dir = PathBuf::from("/tmp/nono-tool-sandbox-test");
        test_state_with_chaining_paths(
            runtime_dir.clone(),
            socket_path,
            runtime_dir.join("shims"),
            ShimIdentity {
                path: runtime_dir.join("shims/git"),
                id: FileId { dev: 1, ino: 1 },
            },
        )
    }

    #[test]
    fn only_proxy_routed_commands_join_the_session_namespace() -> Result<()> {
        let proxied = CapabilitySet::new().set_network_mode(NetworkMode::ProxyOnly {
            port: 3128,
            bind_ports: Vec::new(),
        });
        assert!(joins_session_netns(&proxied));
        let mut local = proxied.clone();
        local.add_localhost_port_range(40_000, 40_100)?;
        assert!(joins_session_netns(&local));
        assert!(!joins_session_netns(&CapabilitySet::new().block_network()));
        let mut direct = proxied.clone();
        direct.add_tcp_connect_port(5432);
        assert!(!joins_session_netns(&direct));
        let mut inbound = proxied;
        inbound.add_tcp_bind_port(8080);
        assert!(!joins_session_netns(&inbound));
        assert!(!joins_session_netns(&CapabilitySet::new()));
        Ok(())
    }

    #[test]
    fn session_netns_join_fails_closed_without_a_namespace() {
        let state =
            test_state_for_membership(PathBuf::from("/tmp/nono-tool-sandbox-test/supervisor.sock"));
        let mut command = Command::new("/bin/true");
        assert!(install_session_netns_join(&state, false, &mut command).is_ok());
        assert!(install_session_netns_join(&state, true, &mut command).is_err());
    }

    #[test]
    fn session_netns_join_runs_the_command_in_that_namespace() -> Result<()> {
        let spec = nono::NamespaceSpec::new().network(true);
        if nono::Sandbox::probe_namespaces(&spec)? != nono::NamespaceProbe::Available {
            eprintln!("skipping: unprivileged network namespaces unavailable");
            return Ok(());
        }
        let mut holder = Command::new("/bin/sleep");
        holder.arg("30");
        // SAFETY: unshare is async-signal-safe and touches only the forked child.
        unsafe {
            holder.pre_exec(|| {
                if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        let mut holder = holder.spawn().map_err(NonoError::CommandExecution)?;
        let pid = holder.id();
        let ns = |name: &str| format!("/proc/{pid}/ns/{name}");
        let joined = (|| -> Result<(PathBuf, Vec<u8>)> {
            nono::sandbox::write_id_maps(pid as libc::pid_t)?;
            let open = |name: &str| {
                File::open(ns(name))
                    .map(OwnedFd::from)
                    .map_err(NonoError::Io)
            };
            let state = test_state_for_membership(PathBuf::from(
                "/tmp/nono-tool-sandbox-test/supervisor.sock",
            ));
            let netns = (open("user")?, open("net")?);
            assert!(state.session_netns.set(netns).is_ok());
            let mut command = Command::new("/bin/readlink");
            command.arg("/proc/self/ns/net");
            install_session_netns_join(&state, true, &mut command)?;
            let output = command.output().map_err(NonoError::CommandExecution)?;
            assert!(output.status.success(), "{output:?}");
            Ok((
                fs::read_link(ns("net")).map_err(NonoError::Io)?,
                output.stdout,
            ))
        })();
        let _ = holder.kill();
        let _ = holder.wait();
        let (expected, stdout) = joined?;
        assert_eq!(
            String::from_utf8_lossy(&stdout).trim(),
            expected.to_string_lossy()
        );
        Ok(())
    }

    // Peer pid 1 with an unrelated root: the walk ends before the root (as after a
    // daemonized reparent), forcing the severed-ancestry fallback.
    const DAEMONIZED_PEER: u32 = 1;
    const UNRELATED_ROOT: u32 = 2;

    #[test]
    fn resolve_caller_attributes_daemonized_caller_to_its_command() -> Result<()> {
        let state =
            test_state_for_membership(PathBuf::from("/tmp/nono-tool-sandbox-test/supervisor.sock"));
        // Marker resolves the severed caller to its command, never the session.
        let caller = resolve_caller_with(DAEMONIZED_PEER, UNRELATED_ROOT, &state, "git", |_| {
            Some(Caller::Command {
                command: "tmux".to_string(),
                pid: DAEMONIZED_PEER,
            })
        })?;

        assert!(matches!(caller, Caller::Command { command, .. } if command == "tmux"));
        Ok(())
    }

    #[test]
    fn resolve_caller_blocks_daemonized_caller_the_marker_cannot_attribute() -> Result<()> {
        let state =
            test_state_for_membership(PathBuf::from("/tmp/nono-tool-sandbox-test/supervisor.sock"));
        // Marker cannot attribute: fail closed rather than fall back to the session.
        let denied = resolve_caller_with(DAEMONIZED_PEER, UNRELATED_ROOT, &state, "git", |_| None);
        assert!(matches!(denied, Err(NonoError::SandboxInit(_))));
        Ok(())
    }

    #[test]
    fn caller_export_env_selects_the_resolved_callers_own_list() {
        let mut config = CommandPoliciesConfig {
            session_export_env: vec!["SESSION_*".to_string()],
            ..Default::default()
        };
        config.commands.insert(
            "git".to_string(),
            CommandPolicyConfig {
                export_env: vec!["GIT_*".to_string()],
                ..Default::default()
            },
        );

        assert_eq!(
            caller_export_env(&config, &Caller::Session { pid: 1 }),
            ["SESSION_*".to_string()]
        );
        assert_eq!(
            caller_export_env(
                &config,
                &Caller::Command {
                    command: "git".to_string(),
                    pid: 2,
                }
            ),
            ["GIT_*".to_string()]
        );
        // A caller with no policy of its own must not fall back to the session
        // list, or an unmediated wrapper would inherit the session's exports.
        assert!(
            caller_export_env(
                &config,
                &Caller::Command {
                    command: "unknown".to_string(),
                    pid: 3,
                }
            )
            .is_empty()
        );
    }

    #[test]
    fn writable_policy_command_override_is_explicit_for_sandbox_writable_paths() -> Result<()> {
        let temp = test_tempdir()?;
        let bin_dir = temp.path().join("bin");
        create_dir(&bin_dir)?;
        let tool = bin_dir.join("tool");
        create_executable(&tool)?;

        let mut config = CommandPoliciesConfig::default();
        config.commands.insert(
            "tool".to_string(),
            CommandPolicyConfig {
                executable: Some(tool.to_string_lossy().into_owned()),
                ..Default::default()
            },
        );
        let mut resolved = ResolvedCommandBinaries {
            commands: BTreeMap::new(),
            warnings: Vec::new(),
        };
        resolved
            .commands
            .insert("tool".to_string(), test_binary("tool", &tool)?);

        let caps = CapabilitySet::new();
        validate_controlled_binary_immutability(&config, &resolved, &BTreeMap::new(), &caps)?;

        let mut file_write_caps = CapabilitySet::new();
        file_write_caps.add_fs(FsCapability::new_file(&tool, AccessMode::ReadWrite)?);
        let err = validate_controlled_binary_immutability(
            &config,
            &resolved,
            &BTreeMap::new(),
            &file_write_caps,
        )
        .err()
        .ok_or_else(|| {
            NonoError::SandboxInit("expected sandbox-writable executable rejection".to_string())
        })?;
        assert!(
            err.to_string()
                .contains("writable by the session sandbox's capability set")
        );

        let mut parent_write_caps = CapabilitySet::new();
        parent_write_caps.add_fs(FsCapability::new_dir(&bin_dir, AccessMode::ReadWrite)?);
        let err = validate_controlled_binary_immutability(
            &config,
            &resolved,
            &BTreeMap::new(),
            &parent_write_caps,
        )
        .err()
        .ok_or_else(|| {
            NonoError::SandboxInit("expected sandbox-writable parent rejection".to_string())
        })?;
        assert!(
            err.to_string()
                .contains("replaceable through writable parent directory")
        );

        config.allow_writable_executables = true;
        validate_controlled_binary_immutability(
            &config,
            &resolved,
            &BTreeMap::new(),
            &parent_write_caps,
        )?;
        config.allow_writable_executables = false;

        let command = config
            .commands
            .get_mut("tool")
            .ok_or_else(|| NonoError::SandboxInit("missing test command policy".to_string()))?;
        command.allow_writable_executable = true;

        validate_controlled_binary_immutability(
            &config,
            &resolved,
            &BTreeMap::new(),
            &file_write_caps,
        )?;

        Ok(())
    }

    #[test]
    fn writable_exec_helper_override_is_explicit_for_sandbox_writable_paths() -> Result<()> {
        let temp = test_tempdir()?;
        let bin_dir = temp.path().join("bin");
        create_dir(&bin_dir)?;
        let helper = bin_dir.join("helper");
        create_executable(&helper)?;

        let mut config = CommandPoliciesConfig::default();
        config.commands.insert(
            "tool".to_string(),
            CommandPolicyConfig {
                intercept: vec![InterceptRuleConfig {
                    args: Some(vec![]),
                    match_config: None,
                    action: InterceptActionConfig::Exec {
                        command: vec![helper.to_string_lossy().into_owned()],
                    },
                    sandbox: None,
                }],
                ..Default::default()
            },
        );

        let mut exec_helpers = BTreeMap::new();
        exec_helpers.insert(helper.clone(), test_binary("helper", &helper)?);

        let caps = CapabilitySet::new();
        validate_controlled_exec_helper_immutability(&config, &exec_helpers, &caps)?;

        let mut file_write_caps = CapabilitySet::new();
        file_write_caps.add_fs(FsCapability::new_file(&helper, AccessMode::ReadWrite)?);
        let err =
            validate_controlled_exec_helper_immutability(&config, &exec_helpers, &file_write_caps)
                .err()
                .ok_or_else(|| {
                    NonoError::SandboxInit("expected sandbox-writable helper rejection".to_string())
                })?;
        assert!(
            err.to_string()
                .contains("writable by the session sandbox's capability set")
        );

        let mut parent_write_caps = CapabilitySet::new();
        parent_write_caps.add_fs(FsCapability::new_dir(&bin_dir, AccessMode::ReadWrite)?);
        let err = validate_controlled_exec_helper_immutability(
            &config,
            &exec_helpers,
            &parent_write_caps,
        )
        .err()
        .ok_or_else(|| {
            NonoError::SandboxInit("expected sandbox-writable parent rejection".to_string())
        })?;
        assert!(
            err.to_string()
                .contains("replaceable through writable parent directory")
        );

        config.allow_writable_executables = true;
        validate_controlled_exec_helper_immutability(&config, &exec_helpers, &parent_write_caps)?;
        config.allow_writable_executables = false;

        let command = config
            .commands
            .get_mut("tool")
            .ok_or_else(|| NonoError::SandboxInit("missing test command policy".to_string()))?;
        command.allow_writable_executable = true;

        validate_controlled_exec_helper_immutability(&config, &exec_helpers, &file_write_caps)?;

        Ok(())
    }

    // ── check_exec_gate: bypass ordering ──────────────────────────────────

    #[test]
    fn bypass_wins_over_policy_command_same_inode() {
        // The resolver ensures bypass IDs can equal policy command inodes.
        // After the fix, bypass is checked first so the exec is allowed.
        let id = FileId { dev: 1, ino: 42 };
        let mut bypass = HashSet::new();
        bypass.insert(id);
        let mut resolved = BTreeMap::new();
        resolved.insert("python".to_string(), make_binary(1, 42));
        let deny_only = BTreeMap::new();

        let result = check_exec_gate(
            &bypass,
            &resolved,
            &deny_only,
            "/usr/bin/python3",
            Path::new("/usr/bin/python3"),
            id,
        );
        assert!(result.is_none(), "bypass id must be allowed: {result:?}");
    }

    #[test]
    fn policy_command_without_bypass_is_blocked() {
        let id = FileId { dev: 1, ino: 99 };
        let bypass = HashSet::new();
        let mut resolved = BTreeMap::new();
        resolved.insert("node".to_string(), make_binary(1, 99));
        let deny_only = BTreeMap::new();

        let result = check_exec_gate(
            &bypass,
            &resolved,
            &deny_only,
            "/usr/bin/node",
            Path::new("/usr/bin/node"),
            id,
        );
        assert!(result.is_some(), "policy command must be blocked");
    }

    #[test]
    fn deny_only_command_is_blocked() {
        let id = FileId { dev: 2, ino: 77 };
        let bypass = HashSet::new();
        let resolved = BTreeMap::new();
        let mut deny_only = BTreeMap::new();
        deny_only.insert("bash".to_string(), make_deny_only(2, 77));

        let result = check_exec_gate(
            &bypass,
            &resolved,
            &deny_only,
            "/bin/bash",
            Path::new("/bin/bash"),
            id,
        );
        assert!(result.is_some(), "deny_only command must be blocked");
    }

    #[test]
    fn unknown_inode_is_allowed_as_non_controlled_executable() {
        let id = FileId { dev: 3, ino: 1 };
        let bypass = HashSet::new();
        let resolved = BTreeMap::new();
        let deny_only = BTreeMap::new();

        let result = check_exec_gate(
            &bypass,
            &resolved,
            &deny_only,
            "/tmp/unknown",
            Path::new("/tmp/unknown"),
            id,
        );
        assert!(
            result.is_none(),
            "non-controlled executable identities must not be blocked by command policy"
        );
    }

    #[test]
    fn child_cap_spec_serializes_resolved_filesystem_paths() -> Result<()> {
        let temp = test_tempdir()?;
        let real = temp.path().join("real");
        let link = temp.path().join("link");
        create_dir(&real)?;
        symlink_path(&real, &link)?;
        let resolved = real
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: real.clone(),
                source,
            })?;

        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability::new_dir(&link, AccessMode::Read)?);

        let spec = caps_to_spec(&caps);
        let grant = spec.fs.first().ok_or_else(|| {
            NonoError::SandboxInit("missing filesystem grant in child spec".to_string())
        })?;
        let serialized_path = PathBuf::from(OsString::from_vec(grant.path.clone()));
        assert_eq!(serialized_path, resolved);
        assert_ne!(serialized_path, link);
        let serialized_original = grant
            .original_path
            .as_ref()
            .map(|path| PathBuf::from(OsString::from_vec(path.clone())))
            .ok_or_else(|| {
                NonoError::SandboxInit("missing filesystem original path in child spec".to_string())
            })?;
        assert_eq!(serialized_original, link);

        let restored = caps_from_spec(&spec)?;
        let restored_cap = restored.fs_capabilities().first().ok_or_else(|| {
            NonoError::SandboxInit("missing restored filesystem grant".to_string())
        })?;
        assert_eq!(restored_cap.original, link);
        assert_eq!(restored_cap.resolved, resolved);

        Ok(())
    }

    #[test]
    fn child_cap_spec_serializes_resolved_unix_socket_paths() -> Result<()> {
        let temp = test_tempdir()?;
        let real = temp.path().join("sockets-real");
        let link = temp.path().join("sockets-link");
        create_dir(&real)?;
        symlink_path(&real, &link)?;
        let resolved = real
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: real.clone(),
                source,
            })?;

        let mut caps = CapabilitySet::new();
        caps.add_unix_socket(UnixSocketCapability::new_dir(
            &link,
            UnixSocketMode::Connect,
        )?);

        let spec = caps_to_spec(&caps);
        let grant = spec.unix_sockets.first().ok_or_else(|| {
            NonoError::SandboxInit("missing unix socket grant in child spec".to_string())
        })?;
        let serialized_path = PathBuf::from(OsString::from_vec(grant.path.clone()));
        assert_eq!(serialized_path, resolved);
        assert_ne!(serialized_path, link);
        let serialized_original = grant
            .original_path
            .as_ref()
            .map(|path| PathBuf::from(OsString::from_vec(path.clone())))
            .ok_or_else(|| {
                NonoError::SandboxInit(
                    "missing unix socket original path in child spec".to_string(),
                )
            })?;
        assert_eq!(serialized_original, link);

        let restored = caps_from_spec(&spec)?;
        let restored_cap = restored.unix_socket_capabilities().first().ok_or_else(|| {
            NonoError::SandboxInit("missing restored unix socket grant".to_string())
        })?;
        assert_eq!(restored_cap.original, link);
        assert_eq!(restored_cap.resolved, resolved);

        Ok(())
    }

    #[test]
    fn add_optional_unix_socket_bind_rejects_dangling_symlink() -> Result<()> {
        let temp = test_tempdir()?;
        let link = temp.path().join("dangling.sock");
        let missing_target = temp.path().join("does-not-exist");
        symlink_path(&missing_target, &link)?;

        let mut caps = CapabilitySet::new();
        let err = add_optional_unix_socket_bind(&mut caps, link, AccessMode::ReadWrite)
            .expect_err("dangling symlink must be rejected");
        assert!(
            format!("{err}").contains("dangling symlink"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn add_optional_unix_socket_bind_accepts_nonexistent_path_and_widens_fs_to_parent() -> Result<()>
    {
        let temp = test_tempdir()?;
        let pending = temp.path().join("future.sock");
        assert!(!pending.exists(), "test precondition: path must not exist");

        let mut caps = CapabilitySet::new();
        add_optional_unix_socket_bind(&mut caps, pending.clone(), AccessMode::ReadWrite)?;

        let socks = caps.unix_socket_capabilities();
        assert_eq!(socks.len(), 1);
        assert_eq!(socks[0].mode, UnixSocketMode::ConnectBind);

        let canonical_parent =
            temp.path()
                .canonicalize()
                .map_err(|source| NonoError::PathCanonicalization {
                    path: temp.path().to_path_buf(),
                    source,
                })?;
        let parent_grant = caps
            .fs_capabilities()
            .iter()
            .find(|c| !c.is_file && c.resolved == canonical_parent)
            .expect("implied parent-dir fs grant missing");
        assert_eq!(parent_grant.access, AccessMode::ReadWrite);
        Ok(())
    }

    #[test]
    fn add_optional_unix_socket_bind_existing_grants_readwrite_fs() -> Result<()> {
        let temp = test_tempdir()?;
        let sock = temp.path().join("existing.sock");
        std::os::unix::net::UnixListener::bind(&sock).expect("create socket");

        let mut caps = CapabilitySet::new();
        add_optional_unix_socket_bind(&mut caps, sock.clone(), AccessMode::ReadWrite)?;

        let socks = caps.unix_socket_capabilities();
        assert_eq!(socks.len(), 1);
        assert_eq!(socks[0].mode, UnixSocketMode::ConnectBind);

        let canonical_sock =
            sock.canonicalize()
                .map_err(|source| NonoError::PathCanonicalization {
                    path: sock.clone(),
                    source,
                })?;
        let fs_match = caps
            .fs_capabilities()
            .iter()
            .find(|c| c.is_file && c.resolved == canonical_sock)
            .expect("implied fs grant not found");
        assert_eq!(fs_match.access, AccessMode::ReadWrite);
        Ok(())
    }

    #[test]
    fn add_policy_unix_sockets_expands_git_fsmonitor_socket_token() -> Result<()> {
        // Serialize with tests that temporarily replace PATH with a git stub.
        let _env_lock = crate::test_env::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let temp = test_tempdir()?;
        let repo = temp.path().join("repo");
        create_dir(&repo)?;
        assert!(
            std::process::Command::new("git")
                .arg("init")
                .arg("-q")
                .current_dir(&repo)
                .status()
                .expect("run git init")
                .success()
        );

        let policy = CommandSandboxConfig {
            unix_socket_bind: vec!["@git:fsmonitor-socket".to_string()],
            ..Default::default()
        };
        let outer_caps = CapabilitySet::new();
        let mut caps = CapabilitySet::new();
        add_policy_unix_sockets(&mut caps, &policy, &repo, &repo, &outer_caps, &[])?;

        let socks = caps.unix_socket_capabilities();
        assert_eq!(socks.len(), 1);
        assert_eq!(socks[0].mode, UnixSocketMode::ConnectBind);
        assert!(
            socks[0].resolved.ends_with("fsmonitor--daemon.ipc"),
            "expected fsmonitor socket path, got {:?}",
            socks[0].resolved
        );
        Ok(())
    }

    #[test]
    fn add_policy_unix_sockets_grants_none_when_undeclared() -> Result<()> {
        let temp = test_tempdir()?;
        let repo = temp.path().join("repo");
        create_dir(&repo)?;

        let policy = CommandSandboxConfig::default();
        let outer_caps = CapabilitySet::new();
        let mut caps = CapabilitySet::new();
        add_policy_unix_sockets(&mut caps, &policy, &repo, &repo, &outer_caps, &[])?;

        assert!(
            caps.unix_socket_capabilities().is_empty(),
            "a command with no unix_socket_bind entries must get no socket capability"
        );
        Ok(())
    }

    /// A symlinked `cwd` must not escape the write non-escalation check.
    /// Mirrors the macOS parity test.
    #[test]
    fn add_policy_unix_sockets_downgrades_to_read_when_cwd_resolves_through_symlink() -> Result<()>
    {
        // Serialize with tests that temporarily replace PATH with a git stub.
        let _env_lock = crate::test_env::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let temp = test_tempdir()?;
        let repo = temp.path().join("repo");
        create_dir(&repo)?;
        assert!(
            std::process::Command::new("git")
                .arg("init")
                .arg("-q")
                .current_dir(&repo)
                .status()
                .expect("run git init")
                .success()
        );

        // policy_root (the agent's own --workdir) is a sibling of the repo,
        // so the agent itself has no write authority under the repo.
        let policy_root = temp.path().join("agent-workdir");
        create_dir(&policy_root)?;

        let policy = CommandSandboxConfig {
            unix_socket_bind: vec!["@git:fsmonitor-socket".to_string()],
            ..Default::default()
        };
        let outer_caps = CapabilitySet::new();
        let mut caps = CapabilitySet::new();
        // `repo` is passed raw (un-canonicalized), exactly as a real
        // command's `cwd` would be.
        add_policy_unix_sockets(&mut caps, &policy, &policy_root, &repo, &outer_caps, &[])?;

        let canonical_git_dir =
            repo.join(".git")
                .canonicalize()
                .map_err(|source| NonoError::PathCanonicalization {
                    path: repo.join(".git"),
                    source,
                })?;
        let parent_grant = caps
            .fs_capabilities()
            .iter()
            .find(|c| !c.is_file && c.resolved == canonical_git_dir)
            .expect("implied parent-dir fs grant for the socket missing");
        assert_eq!(
            parent_grant.access,
            AccessMode::Read,
            "socket under a cwd the agent cannot write must be downgraded to \
             Read even when cwd resolves through a symlink"
        );
        Ok(())
    }

    /// A literal (non-`@git:`) relative `unix_socket_bind` entry is resolved
    /// against the raw `cwd`, so `normalized` is never canonicalized even
    /// when `cwd` resolves through a symlink. The downgrade check must still
    /// catch it by also comparing against the raw `cwd`.
    #[test]
    fn add_policy_unix_sockets_downgrades_to_read_for_literal_relative_socket_under_symlinked_cwd()
    -> Result<()> {
        let temp = test_tempdir()?;
        let repo = temp.path().join("repo");
        create_dir(&repo)?;

        // policy_root (the agent's own --workdir) is a sibling of the repo,
        // so the agent itself has no write authority under the repo.
        let policy_root = temp.path().join("agent-workdir");
        create_dir(&policy_root)?;

        let policy = CommandSandboxConfig {
            unix_socket_bind: vec!["my.sock".to_string()],
            ..Default::default()
        };
        let outer_caps = CapabilitySet::new();
        let mut caps = CapabilitySet::new();
        // `repo` is passed raw (un-canonicalized), exactly as a real
        // command's `cwd` would be.
        add_policy_unix_sockets(&mut caps, &policy, &policy_root, &repo, &outer_caps, &[])?;

        let canonical_repo =
            repo.canonicalize()
                .map_err(|source| NonoError::PathCanonicalization {
                    path: repo.clone(),
                    source,
                })?;
        let parent_grant = caps
            .fs_capabilities()
            .iter()
            .find(|c| !c.is_file && c.resolved == canonical_repo)
            .expect("implied parent-dir fs grant for the socket missing");
        assert_eq!(
            parent_grant.access,
            AccessMode::Read,
            "a literal relative socket path under a cwd the agent cannot \
             write must be downgraded to Read even when cwd resolves \
             through a symlink"
        );
        Ok(())
    }

    #[test]
    fn add_optional_unix_socket_bind_sensitive_root_parent_skips_fs_widening() -> Result<()> {
        let _guard = crate::test_env::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp = test_tempdir()?;
        let home = temp.path().join("home");
        create_dir(&home)?;
        // is_sensitive_root compares against a canonicalized $HOME, so match it.
        let home = home
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: home.clone(),
                source,
            })?;
        let home_str = home.to_string_lossy().into_owned();
        let _env = crate::test_env::EnvVarGuard::set_all(&[("HOME", home_str.as_str())]);

        let pending = home.join("fsmonitor--daemon.ipc");
        assert!(!pending.exists(), "test precondition: path must not exist");

        let mut caps = CapabilitySet::new();
        add_optional_unix_socket_bind(&mut caps, pending, AccessMode::ReadWrite)?;

        assert_eq!(
            caps.unix_socket_capabilities().len(),
            1,
            "socket capability itself must still be granted"
        );
        assert!(
            caps.fs_capabilities().is_empty(),
            "must not widen a filesystem grant onto a sensitive root like $HOME"
        );
        Ok(())
    }

    #[test]
    fn add_optional_unix_socket_bind_downgrades_to_read_outside_agent_write_authority() -> Result<()>
    {
        let temp = test_tempdir()?;
        // policy_root is a sibling of cwd, so the agent has no write
        // authority under cwd — mirrors a cwd outside the writable root.
        let policy_root = temp.path().join("agent-workdir");
        create_dir(&policy_root)?;
        let repo = temp.path().join("repo");
        create_dir(&repo)?;
        let pending = repo.join("future.sock");

        // Mirrors add_policy_fs's write non-escalation check: a path under
        // cwd that the agent itself cannot write is downgraded to Read.
        let outer_caps = CapabilitySet::new();
        let write_access = |path: &Path| {
            let normalized = crate::tool_sandbox::lexically_normalize(path);
            if normalized.starts_with(&repo)
                && !crate::tool_sandbox::agent_can_write(
                    &normalized,
                    &policy_root,
                    &outer_caps,
                    &[],
                )
            {
                AccessMode::Read
            } else {
                AccessMode::ReadWrite
            }
        };
        let access = write_access(&pending);
        assert_eq!(access, AccessMode::Read);

        let mut caps = CapabilitySet::new();
        add_optional_unix_socket_bind(&mut caps, pending, access)?;

        let canonical_parent =
            repo.canonicalize()
                .map_err(|source| NonoError::PathCanonicalization {
                    path: repo.clone(),
                    source,
                })?;
        let parent_grant = caps
            .fs_capabilities()
            .iter()
            .find(|c| !c.is_file && c.resolved == canonical_parent)
            .expect("implied parent-dir fs grant missing");
        assert_eq!(parent_grant.access, AccessMode::Read);
        Ok(())
    }

    #[test]
    fn child_cap_spec_rejects_mismatched_filesystem_original_path() -> Result<()> {
        let temp = test_tempdir()?;
        let real = temp.path().join("real");
        let other = temp.path().join("other");
        create_dir(&real)?;
        create_dir(&other)?;
        let resolved = real
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: real.clone(),
                source,
            })?;

        let spec = ChildCapsSpec {
            fs: vec![FsGrantSpec {
                path: resolved.as_os_str().as_bytes().to_vec(),
                original_path: Some(other.as_os_str().as_bytes().to_vec()),
                access: AccessMode::Read.to_string(),
                is_file: false,
            }],
            unix_sockets: Vec::new(),
            platform_rules: Vec::new(),
            network_blocked: false,
            proxy_port: None,
            proxy_bind_ports: Vec::new(),
            proxy_bind_port_ranges: Vec::new(),
            tcp_connect_ports: Vec::new(),
            tcp_bind_ports: Vec::new(),
        };

        let err = caps_from_spec(&spec).err().ok_or_else(|| {
            NonoError::SandboxInit(
                "expected mismatched filesystem original path to fail".to_string(),
            )
        })?;
        assert!(err.to_string().contains("resolves to"));

        Ok(())
    }

    #[test]
    fn child_chaining_caps_do_not_grant_private_runtime_state() -> Result<()> {
        let runtime_dir = create_runtime_dir()?;
        let _cleanup = RuntimeDirCleanup::new(runtime_dir.clone());
        let socket_path = runtime_dir.join("supervisor.sock");
        let _listener = bind_runtime_socket(&socket_path)?;
        let shim_dir = create_shim_dir(&runtime_dir)?;
        let shim_source = materialize_shim_source(&shim_dir)?;
        let shim = materialize_shim(&shim_source, &shim_dir, "git")?;
        let private_state = runtime_dir.join("private-state.json");
        fs::write(&private_state, br#"{"secret":"must-not-be-readable"}"#).map_err(|source| {
            NonoError::ConfigWrite {
                path: private_state.clone(),
                source,
            }
        })?;
        let state = test_state_with_chaining_paths(
            runtime_dir.clone(),
            socket_path,
            shim_dir.clone(),
            shim,
        );
        let mut caps = CapabilitySet::new();

        add_chaining_control_caps(&mut caps, &state)?;
        let spec = caps_to_spec(&caps);

        assert!(
            spec.fs.iter().any(|grant| {
                !grant.is_file && grant.path.as_slice() == shim_dir.as_os_str().as_bytes()
            }),
            "child must retain read access to immutable shim directory"
        );
        assert!(
            !spec.fs.iter().any(|grant| {
                !grant.is_file
                    && matches!(grant.access.as_str(), "read" | "read+write")
                    && private_state.starts_with(Path::new(OsStr::from_bytes(&grant.path)))
            }),
            "child must not receive a recursive read grant covering private runtime state"
        );
        Ok(())
    }

    // ── apply_environment_set_vars: dangerous key rejection ───────────────

    fn policy_with_set_var(key: &str, val: &str) -> CommandSandboxConfig {
        let mut set_vars = BTreeMap::new();
        set_vars.insert(key.to_string(), val.to_string());
        CommandSandboxConfig {
            environment: Some(CommandEnvironmentConfig {
                allow_vars: None,
                set_vars,
            }),
            ..CommandSandboxConfig::default()
        }
    }

    #[test]
    fn set_vars_rejects_ld_preload() {
        let policy = policy_with_set_var("LD_PRELOAD", "/evil.so");
        let result = apply_environment_set_vars(&mut vec![], &policy);
        assert!(result.is_err(), "LD_PRELOAD in set_vars must be rejected");
    }

    #[test]
    fn set_vars_rejects_pythonpath() {
        let policy = policy_with_set_var("PYTHONPATH", "/evil");
        let result = apply_environment_set_vars(&mut vec![], &policy);
        assert!(result.is_err(), "PYTHONPATH in set_vars must be rejected");
    }

    #[test]
    fn set_vars_rejects_node_options() {
        let policy = policy_with_set_var("NODE_OPTIONS", "--require /evil.js");
        let result = apply_environment_set_vars(&mut vec![], &policy);
        assert!(result.is_err(), "NODE_OPTIONS in set_vars must be rejected");
    }

    #[test]
    fn set_vars_allows_safe_var() {
        let policy = policy_with_set_var("MY_APP_CONFIG", "value");
        let mut env = vec![];
        let result = apply_environment_set_vars(&mut env, &policy);
        assert!(result.is_ok());
        assert!(env.iter().any(|e| e == b"MY_APP_CONFIG=value"));
    }

    #[test]
    fn nonce_stdout_appends_no_trailing_newline() {
        let phantom = format!("nono_{}", "a".repeat(64));
        let stdout = nonce_stdout(phantom.clone());
        assert_eq!(stdout, phantom.into_bytes());
    }

    #[test]
    fn outer_exec_gate_includes_wrapper_target_after_env_assignment() -> Result<()> {
        let tmp = test_tempdir()?;
        let script = tmp.path().join("env-assigned-wrapper");
        fs::write(
            &script,
            b"#!/bin/sh\nHELIX_RUNTIME=/usr/lib/helix/runtime exec /bin/true \"$@\"\n",
        )
        .map_err(|source| NonoError::ConfigWrite {
            path: script.clone(),
            source,
        })?;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o500)).map_err(|source| {
            NonoError::ConfigWrite {
                path: script.clone(),
                source,
            }
        })?;

        reset_elf_resolution_cache();
        let mut seen = HashSet::new();
        let mut script_seen = HashSet::new();
        let mut paths = Vec::new();
        add_outer_exec_file_with_deps(
            &script,
            &CapabilitySet::new(),
            &mut seen,
            &mut script_seen,
            &mut paths,
        )?;

        let target = Path::new("/bin/true").canonicalize().map_err(|source| {
            NonoError::PathCanonicalization {
                path: PathBuf::from("/bin/true"),
                source,
            }
        })?;
        assert!(
            paths.contains(&target),
            "outer gate must permit the wrapper's exec target: {paths:?}"
        );
        Ok(())
    }

    #[test]
    fn wrapper_exec_target_ignores_env_assignments_without_exec() -> Result<()> {
        let tmp = test_tempdir()?;
        let script = tmp.path().join("non-exec-wrapper");
        fs::write(
            &script,
            b"#!/bin/sh\nHELIX_RUNTIME=/usr/lib/helix/runtime echo /usr/lib/helix/hx\n",
        )
        .map_err(|source| NonoError::ConfigWrite {
            path: script.clone(),
            source,
        })?;

        assert_eq!(wrapper_exec_target(&script)?, None);
        Ok(())
    }

    #[test]
    fn outer_exec_gate_includes_direct_shebang_interpreter() -> Result<()> {
        let tmp = test_tempdir()?;
        let script = tmp.path().join("wrapped-tool");
        fs::write(&script, b"#!/bin/sh\nprintf wrapped-tool\\n").map_err(|source| {
            NonoError::ConfigWrite {
                path: script.clone(),
                source,
            }
        })?;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o500)).map_err(|source| {
            NonoError::ConfigWrite {
                path: script.clone(),
                source,
            }
        })?;

        reset_elf_resolution_cache();
        let mut seen = HashSet::new();
        let mut script_seen = HashSet::new();
        let mut paths = Vec::new();
        add_outer_exec_file_with_deps(
            &script,
            &CapabilitySet::new(),
            &mut seen,
            &mut script_seen,
            &mut paths,
        )?;

        let script = script
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: script,
                source,
            })?;
        let shell = Path::new("/bin/sh").canonicalize().map_err(|source| {
            NonoError::PathCanonicalization {
                path: PathBuf::from("/bin/sh"),
                source,
            }
        })?;
        assert!(
            paths.contains(&script),
            "outer gate must permit the script itself"
        );
        assert!(
            paths.contains(&shell),
            "outer gate must permit the script's interpreter: {paths:?}"
        );
        Ok(())
    }

    #[test]
    fn wrapper_exec_target_ignores_absolute_exec_arguments() -> Result<()> {
        let tmp = test_tempdir()?;
        let data = tmp.path().join("relay.mjs");
        fs::write(&data, b"data\n").map_err(|source| NonoError::ConfigWrite {
            path: data.clone(),
            source,
        })?;
        fs::set_permissions(&data, fs::Permissions::from_mode(0o400)).map_err(|source| {
            NonoError::ConfigWrite {
                path: data.clone(),
                source,
            }
        })?;
        let script = tmp.path().join("arg-wrapper");
        fs::write(
            &script,
            format!("#!/bin/sh\nexec echo {}\n", data.display()),
        )
        .map_err(|source| NonoError::ConfigWrite {
            path: script.clone(),
            source,
        })?;

        assert_eq!(wrapper_exec_target(&script)?, None);
        Ok(())
    }

    #[test]
    fn wrapper_exec_target_selects_program_word_over_absolute_arguments() -> Result<()> {
        let tmp = test_tempdir()?;
        let data = tmp.path().join("relay.mjs");
        let plain = tmp.path().join("plain-wrapper");
        let assigned = tmp.path().join("assigned-wrapper");
        fs::write(
            &plain,
            format!("#!/bin/sh\nexec /bin/true {} \"$@\"\n", data.display()),
        )
        .map_err(|source| NonoError::ConfigWrite {
            path: plain.clone(),
            source,
        })?;
        fs::write(
            &assigned,
            format!(
                "#!/bin/sh\nexec FOO=bar /bin/true {} \"$@\"\n",
                data.display()
            ),
        )
        .map_err(|source| NonoError::ConfigWrite {
            path: assigned.clone(),
            source,
        })?;

        assert_eq!(
            wrapper_exec_target(&plain)?,
            Some(PathBuf::from("/bin/true"))
        );
        assert_eq!(
            wrapper_exec_target(&assigned)?,
            Some(PathBuf::from("/bin/true"))
        );
        Ok(())
    }

    #[test]
    fn outer_exec_gate_trusts_script_with_absolute_exec_argument() -> Result<()> {
        let tmp = test_tempdir()?;
        let data = tmp.path().join("relay.mjs");
        fs::write(&data, b"data\n").map_err(|source| NonoError::ConfigWrite {
            path: data.clone(),
            source,
        })?;
        fs::set_permissions(&data, fs::Permissions::from_mode(0o400)).map_err(|source| {
            NonoError::ConfigWrite {
                path: data.clone(),
                source,
            }
        })?;
        let script = tmp.path().join("arg-wrapper");
        fs::write(
            &script,
            format!("#!/bin/sh\nexec echo {}\n", data.display()),
        )
        .map_err(|source| NonoError::ConfigWrite {
            path: script.clone(),
            source,
        })?;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o500)).map_err(|source| {
            NonoError::ConfigWrite {
                path: script.clone(),
                source,
            }
        })?;

        reset_elf_resolution_cache();
        let mut seen = HashSet::new();
        let mut script_seen = HashSet::new();
        let mut paths = Vec::new();
        add_outer_exec_file_with_deps(
            &script,
            &CapabilitySet::new(),
            &mut seen,
            &mut script_seen,
            &mut paths,
        )?;

        let script = script
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: script,
                source,
            })?;
        assert!(
            paths.contains(&script),
            "outer gate must still trust a script with an absolute exec argument: {paths:?}"
        );
        Ok(())
    }

    #[test]
    fn outer_exec_gate_includes_env_shebang_reexec_target() -> Result<()> {
        let env = Path::new("/usr/bin/env");
        if !env.is_file() {
            return Ok(());
        }
        let Some(target) = env_shebang_target_interpreter(env, &["sh".to_string()]) else {
            return Ok(());
        };
        let tmp = test_tempdir()?;
        let script = tmp.path().join("env-wrapped-tool");
        fs::write(&script, b"#!/usr/bin/env sh\nprintf env-wrapped-tool\\n").map_err(|source| {
            NonoError::ConfigWrite {
                path: script.clone(),
                source,
            }
        })?;

        reset_elf_resolution_cache();
        let mut seen = HashSet::new();
        let mut script_seen = HashSet::new();
        let mut paths = Vec::new();
        add_outer_exec_file_with_deps(
            &script,
            &CapabilitySet::new(),
            &mut seen,
            &mut script_seen,
            &mut paths,
        )?;

        let env = env
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: env.to_path_buf(),
                source,
            })?;
        let target = target
            .canonicalize()
            .map_err(|source| NonoError::PathCanonicalization {
                path: target,
                source,
            })?;
        assert!(paths.contains(&env), "outer gate must permit /usr/bin/env");
        assert!(
            paths.contains(&target),
            "outer gate must permit env's re-exec target: {paths:?}"
        );
        Ok(())
    }

    #[test]
    fn outer_exec_gate_rejects_an_env_shebang_target_writable_by_outer_caps() -> Result<()> {
        let tmp = test_tempdir()?;
        let interpreter_dir = tmp.path().join("trusted-interpreter-dir");
        fs::create_dir(&interpreter_dir).map_err(|source| NonoError::ConfigWrite {
            path: interpreter_dir.clone(),
            source,
        })?;
        fs::set_permissions(&interpreter_dir, fs::Permissions::from_mode(0o700)).map_err(
            |source| NonoError::ConfigWrite {
                path: interpreter_dir.clone(),
                source,
            },
        )?;
        let interpreter = interpreter_dir.join("interpreter");
        fs::copy("/bin/sh", &interpreter).map_err(|source| NonoError::ConfigWrite {
            path: interpreter.clone(),
            source,
        })?;
        fs::set_permissions(&interpreter, fs::Permissions::from_mode(0o500)).map_err(|source| {
            NonoError::ConfigWrite {
                path: interpreter.clone(),
                source,
            }
        })?;
        let script = tmp.path().join("wrapped-tool");
        fs::write(
            &script,
            format!(
                "#!/usr/bin/env -S PATH={} interpreter\nexit 0\n",
                interpreter_dir.display()
            ),
        )
        .map_err(|source| NonoError::ConfigWrite {
            path: script.clone(),
            source,
        })?;

        let mut outer_caps = CapabilitySet::new();
        outer_caps.add_fs(FsCapability::new_file(&interpreter, AccessMode::ReadWrite)?);
        let mut seen = HashSet::new();
        let mut script_seen = HashSet::new();
        let mut paths = Vec::new();
        let err = add_outer_exec_file_with_deps(
            &script,
            &outer_caps,
            &mut seen,
            &mut script_seen,
            &mut paths,
        )
        .expect_err("an env target mutable to the outer session must not enter the allowlist");
        assert!(
            err.to_string().contains("writable by the session sandbox"),
            "unexpected rejection: {err}"
        );
        assert!(
            paths.is_empty(),
            "a rejected wrapper must add no partial grant"
        );
        Ok(())
    }

    #[test]
    fn interpreter_dir_of_reads_a_real_binarys_own_pt_interp() -> Result<()> {
        // Exercises the actual PT_INTERP-parsing path (interpreter_dir_of /
        // elf_dependency_closure), which the resolve_shared_library-focused
        // tests below don't reach: the current test binary itself is a real
        // dynamically linked ELF, so no synthetic ELF bytes are needed.
        reset_elf_resolution_cache();
        let exe = std::env::current_exe().map_err(|source| NonoError::ConfigRead {
            path: PathBuf::from("/proc/self/exe"),
            source,
        })?;

        let Some(dir) = interpreter_dir_of(&exe)? else {
            // A statically linked test binary (e.g. a musl target) has no
            // PT_INTERP at all — nothing to verify here, and returning
            // `None` is the correct, already-handled production behavior
            // for that case.
            return Ok(());
        };
        assert!(
            dir.is_dir(),
            "interpreter directory must resolve to a real directory: {dir:?}"
        );

        let closure = elf_dependency_closure(&exe)?;
        assert!(
            closure.len() > 1,
            "a real binary's dependency closure must include more than itself: {closure:?}"
        );
        Ok(())
    }

    /// The whole-file parser that `parse_elf` replaced, unchanged but for its
    /// names: the oracle `parse_elf`'s bounded reads must agree with.
    fn whole_file_parse_elf(path: &Path) -> Result<ParsedElf> {
        let data = fs::read(path).map_err(|source| NonoError::ConfigRead {
            path: path.to_path_buf(),
            source,
        })?;
        if data.len() < 64 || &data[0..4] != b"\x7fELF" {
            return Ok(ParsedElf {
                interpreter: None,
                needed: Vec::new(),
                search_dirs: Vec::new(),
            });
        }
        if data[5] != 1 {
            return Err(NonoError::SandboxInit(format!(
                "command-mediation supports little-endian ELF only: {}",
                path.display()
            )));
        }
        match data[4] {
            1 => whole_file_parse_elf32(path, &data),
            2 => whole_file_parse_elf64(path, &data),
            _ => Err(NonoError::SandboxInit(format!(
                "unknown ELF class for {}",
                path.display()
            ))),
        }
    }

    fn whole_file_parse_elf64(path: &Path, data: &[u8]) -> Result<ParsedElf> {
        let phoff = le_u64(data, 32)? as usize;
        let phentsize = le_u16(data, 54)? as usize;
        let phnum = le_u16(data, 56)? as usize;
        let mut interpreter = None;
        let mut dynamic = None;
        let mut loads = Vec::new();
        for idx in 0..phnum {
            let off = phoff.saturating_add(idx.saturating_mul(phentsize));
            let p_type = le_u32(data, off)?;
            let p_offset = le_u64(data, off + 8)?;
            let p_vaddr = le_u64(data, off + 16)?;
            let p_filesz = le_u64(data, off + 32)?;
            match p_type {
                1 => loads.push(LoadSegment {
                    vaddr: p_vaddr,
                    offset: p_offset,
                    filesz: p_filesz,
                }),
                2 => dynamic = Some((p_offset as usize, p_filesz as usize)),
                3 => {
                    interpreter = Some(read_cstr_path(data, p_offset as usize, p_filesz as usize)?)
                }
                _ => {}
            }
        }
        whole_file_parse_dynamic(path, data, dynamic, &loads, interpreter, 16)
    }

    fn whole_file_parse_elf32(path: &Path, data: &[u8]) -> Result<ParsedElf> {
        let phoff = le_u32(data, 28)? as usize;
        let phentsize = le_u16(data, 42)? as usize;
        let phnum = le_u16(data, 44)? as usize;
        let mut interpreter = None;
        let mut dynamic = None;
        let mut loads = Vec::new();
        for idx in 0..phnum {
            let off = phoff.saturating_add(idx.saturating_mul(phentsize));
            let p_type = le_u32(data, off)?;
            let p_offset = le_u32(data, off + 4)? as u64;
            let p_vaddr = le_u32(data, off + 8)? as u64;
            let p_filesz = le_u32(data, off + 16)? as u64;
            match p_type {
                1 => loads.push(LoadSegment {
                    vaddr: p_vaddr,
                    offset: p_offset,
                    filesz: p_filesz,
                }),
                2 => dynamic = Some((p_offset as usize, p_filesz as usize)),
                3 => {
                    interpreter = Some(read_cstr_path(data, p_offset as usize, p_filesz as usize)?)
                }
                _ => {}
            }
        }
        whole_file_parse_dynamic(path, data, dynamic, &loads, interpreter, 8)
    }

    fn whole_file_parse_dynamic(
        path: &Path,
        data: &[u8],
        dynamic: Option<(usize, usize)>,
        loads: &[LoadSegment],
        interpreter: Option<PathBuf>,
        entry_size: usize,
    ) -> Result<ParsedElf> {
        let Some((dyn_off, dyn_size)) = dynamic else {
            return Ok(ParsedElf {
                interpreter,
                needed: Vec::new(),
                search_dirs: Vec::new(),
            });
        };
        let mut needed_offsets = Vec::new();
        let mut rpath_offsets = Vec::new();
        let mut strtab = None;
        let mut strsz = None;
        let mut cursor = dyn_off;
        while cursor.saturating_add(entry_size) <= dyn_off.saturating_add(dyn_size) {
            let (tag, value) = if entry_size == 16 {
                (le_u64(data, cursor)? as i64, le_u64(data, cursor + 8)?)
            } else {
                (
                    le_u32(data, cursor)? as i32 as i64,
                    le_u32(data, cursor + 4)? as u64,
                )
            };
            match tag {
                0 => break,
                1 => needed_offsets.push(value as usize),
                5 => strtab = vaddr_to_offset(value, loads),
                10 => strsz = Some(value as usize),
                15 | 29 => rpath_offsets.push(value as usize),
                _ => {}
            }
            cursor = cursor.saturating_add(entry_size);
        }
        let strtab = strtab.ok_or_else(|| {
            NonoError::SandboxInit(format!(
                "ELF dynamic string table missing for {}",
                path.display()
            ))
        })?;
        let strsz = strsz.unwrap_or(data.len().saturating_sub(strtab));
        let str_end = strtab.saturating_add(strsz).min(data.len());
        let strings = &data[strtab..str_end];
        let mut needed = Vec::new();
        for offset in needed_offsets {
            needed.push(read_cstr_string(strings, offset)?);
        }
        let mut search_dirs = Vec::new();
        for offset in rpath_offsets {
            let value = read_cstr_string(strings, offset)?;
            for entry in value.split(':') {
                if entry.is_empty() {
                    continue;
                }
                let origin = path.parent().unwrap_or_else(|| Path::new("/"));
                let expanded = entry.replace("$ORIGIN", &origin.display().to_string());
                search_dirs.push(expanded);
            }
        }
        Ok(ParsedElf {
            interpreter,
            needed,
            search_dirs,
        })
    }

    /// A minimal little-endian ELF: a `PT_LOAD` mapping the whole file at
    /// `TEST_ELF_BASE`, then `PT_INTERP` and `PT_DYNAMIC` when asked for. The
    /// dynamic string table comes before the dynamic section, so no truncation of
    /// the file leaves `DT_STRTAB` readable but past its end.
    #[derive(Clone, Copy)]
    struct TestElf<'a> {
        is64: bool,
        interpreter: Option<&'a [u8]>,
        dynamic: bool,
        needed: &'a [&'a str],
        rpath: Option<&'a str>,
        runpath: Option<&'a str>,
    }

    const TEST_ELF_BASE: u64 = 0x10000;

    fn put_le(bytes: &mut [u8], offset: usize, width: usize, value: u64) {
        bytes[offset..offset + width].copy_from_slice(&value.to_le_bytes()[..width]);
    }

    fn build_test_elf(elf: &TestElf<'_>) -> Vec<u8> {
        // (header size, program header size, dynamic entry size, word size)
        let (ehsize, phentsize, dynent, word) = if elf.is64 {
            (64, 56, 16, 8)
        } else {
            (52, 32, 8, 4)
        };
        let phnum = 1 + usize::from(elf.interpreter.is_some()) + usize::from(elf.dynamic);
        let mut interp = elf.interpreter.map(<[u8]>::to_vec).unwrap_or_default();
        if elf.interpreter.is_some() {
            interp.push(0);
        }
        let mut dynstr = vec![0u8];
        let mut entries = Vec::new();
        let strings = elf
            .needed
            .iter()
            .map(|name| (1, *name))
            .chain(elf.rpath.map(|value| (15, value)))
            .chain(elf.runpath.map(|value| (29, value)));
        for (tag, value) in strings {
            entries.push((tag, dynstr.len() as u64));
            dynstr.extend_from_slice(value.as_bytes());
            dynstr.push(0);
        }
        let interp_off = ehsize + phnum * phentsize;
        let dynstr_off = interp_off + interp.len();
        let dynamic_off = dynstr_off + dynstr.len();
        entries.push((5, TEST_ELF_BASE + dynstr_off as u64));
        entries.push((10, dynstr.len() as u64));
        entries.push((0, 0));
        let dynamic_len = if elf.dynamic {
            entries.len() * dynent
        } else {
            0
        };
        let total = dynamic_off + dynamic_len;

        let mut out = vec![0u8; total];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = if elf.is64 { 2 } else { 1 };
        out[5] = 1;
        out[6] = 1;
        put_le(&mut out, 16, 2, 3); // ET_DYN
        let (phoff_at, phentsize_at) = if elf.is64 { (32, 54) } else { (28, 42) };
        put_le(&mut out, phoff_at, word, ehsize as u64);
        put_le(&mut out, phentsize_at, 2, phentsize as u64);
        put_le(&mut out, phentsize_at + 2, 2, phnum as u64);

        let mut phdrs = vec![(1, 0, total)];
        if elf.interpreter.is_some() {
            phdrs.push((3, interp_off, interp.len()));
        }
        if elf.dynamic {
            phdrs.push((2, dynamic_off, dynamic_len));
        }
        for (idx, (p_type, offset, filesz)) in phdrs.into_iter().enumerate() {
            let at = ehsize + idx * phentsize;
            // (p_offset, p_vaddr, p_filesz) field offsets
            let (off_at, vaddr_at, filesz_at) = if elf.is64 { (8, 16, 32) } else { (4, 8, 16) };
            put_le(&mut out, at, 4, p_type);
            put_le(&mut out, at + off_at, word, offset as u64);
            put_le(&mut out, at + vaddr_at, word, TEST_ELF_BASE + offset as u64);
            put_le(&mut out, at + filesz_at, word, filesz as u64);
        }
        out[interp_off..dynstr_off].copy_from_slice(&interp);
        out[dynstr_off..dynamic_off].copy_from_slice(&dynstr);
        if elf.dynamic {
            for (idx, (tag, value)) in entries.into_iter().enumerate() {
                let at = dynamic_off + idx * dynent;
                put_le(&mut out, at, word, tag);
                put_le(&mut out, at + word, word, value);
            }
        }
        out
    }

    fn write_test_file(path: &Path, bytes: &[u8]) -> Result<()> {
        fs::write(path, bytes).map_err(|source| NonoError::ConfigWrite {
            path: path.to_path_buf(),
            source,
        })
    }

    fn assert_parse_matches_whole_file(path: &Path) {
        match (whole_file_parse_elf(path), parse_elf(path)) {
            (Ok(whole), Ok(bounded)) => assert_eq!(whole, bounded, "{}", path.display()),
            (Err(_), Err(_)) => {}
            (whole, bounded) => panic!(
                "parse_elf disagrees with the whole-file parse for {}: {whole:?} vs {bounded:?}",
                path.display()
            ),
        }
    }

    #[test]
    fn parse_elf_matches_the_whole_file_parse() -> Result<()> {
        let tmp = test_tempdir()?;
        let interpreter = tmp.path().join("ld-test.so");
        write_test_file(&interpreter, b"stand-in interpreter")?;
        let interpreter_bytes = interpreter.as_os_str().as_bytes();
        let fixture = tmp.path().join("fixture");
        let origin = tmp.path().display().to_string();

        // `is64` and `interpreter` vary below.
        let base = TestElf {
            is64: true,
            interpreter: None,
            dynamic: true,
            needed: &[],
            rpath: None,
            runpath: None,
        };
        let one = &["libone.so.1"];
        let shapes = [
            TestElf {
                dynamic: false,
                ..base
            },
            base,
            TestElf {
                needed: &["libone.so.1", "libtwo.so.2"],
                ..base
            },
            TestElf {
                needed: one,
                rpath: Some("$ORIGIN/../lib:/opt/rpath"),
                ..base
            },
            TestElf {
                needed: one,
                runpath: Some("/opt/runpath::$ORIGIN"),
                ..base
            },
            TestElf {
                needed: one,
                rpath: Some("/opt/rpath"),
                runpath: Some("/opt/runpath"),
                ..base
            },
        ];
        for is64 in [true, false] {
            for with_interpreter in [false, true] {
                for shape in &shapes {
                    let elf = TestElf {
                        is64,
                        interpreter: with_interpreter.then_some(interpreter_bytes),
                        ..*shape
                    };
                    let bytes = build_test_elf(&elf);
                    write_test_file(&fixture, &bytes)?;
                    // The fixture parses to what it was built from, so the
                    // agreement below is not two parsers failing alike.
                    let parsed = parse_elf(&fixture)?;
                    let expected_dirs: Vec<String> = elf
                        .rpath
                        .into_iter()
                        .chain(elf.runpath)
                        .flat_map(|value| value.split(':'))
                        .filter(|entry| !entry.is_empty())
                        .map(|entry| entry.replace("$ORIGIN", &origin))
                        .collect();
                    assert_eq!(
                        parsed,
                        ParsedElf {
                            interpreter: with_interpreter
                                .then(|| interpreter.canonicalize())
                                .transpose()
                                .map_err(|source| NonoError::PathCanonicalization {
                                    path: interpreter.clone(),
                                    source,
                                })?,
                            needed: elf.needed.iter().map(|name| name.to_string()).collect(),
                            search_dirs: expected_dirs,
                        }
                    );
                    // The whole file and every truncation of it.
                    for len in (0..=bytes.len()).rev() {
                        write_test_file(&fixture, &bytes[..len])?;
                        assert_parse_matches_whole_file(&fixture);
                    }
                }
            }
        }

        // Without DT_STRSZ the table runs to the end of the file (here well
        // within ELF_MAX_DYNSTR_BYTES).
        for is64 in [true, false] {
            let mut bytes = build_test_elf(&TestElf {
                is64,
                interpreter: None,
                dynamic: true,
                needed: &["libone.so.1"],
                rpath: None,
                runpath: Some("/opt/runpath"),
            });
            // DT_STRSZ is the entry before the closing DT_NULL; make it DT_DEBUG.
            let dynent = if is64 { 16 } else { 8 };
            let strsz_at = bytes.len() - 2 * dynent;
            put_le(&mut bytes, strsz_at, dynent / 2, 21);
            write_test_file(&fixture, &bytes)?;
            let parsed = parse_elf(&fixture)?;
            assert_eq!(parsed.needed, ["libone.so.1"]);
            assert_eq!(parsed.search_dirs, ["/opt/runpath"]);
            for len in (0..=bytes.len()).rev() {
                write_test_file(&fixture, &bytes[..len])?;
                assert_parse_matches_whole_file(&fixture);
            }
        }

        write_test_file(&fixture, b"#!/bin/sh\nexit 0\n")?;
        assert_parse_matches_whole_file(&fixture);

        // A real binary, this test executable, and its dependency closure.
        reset_elf_resolution_cache();
        let exe = std::env::current_exe().map_err(|source| NonoError::ConfigRead {
            path: PathBuf::from("/proc/self/exe"),
            source,
        })?;
        for dep in elf_dependency_closure(&exe)? {
            assert_parse_matches_whole_file(&dep);
        }
        Ok(())
    }

    #[test]
    fn parse_elf_refuses_a_truncated_region() -> Result<()> {
        let tmp = test_tempdir()?;
        let interpreter = tmp.path().join("ld-test.so");
        write_test_file(&interpreter, b"stand-in interpreter")?;
        let fixture = tmp.path().join("fixture");
        let bytes = build_test_elf(&TestElf {
            is64: true,
            interpreter: Some(interpreter.as_os_str().as_bytes()),
            dynamic: true,
            needed: &["libone.so.1"],
            rpath: None,
            runpath: Some("/opt/runpath"),
        });
        let interp_at = 64 + 3 * 56;
        // Inside the program headers, the interpreter path, and the last
        // dynamic entry (`DT_NULL`).
        for len in [64 + 56, interp_at + 4, bytes.len() - 1] {
            write_test_file(&fixture, &bytes[..len])?;
            assert!(
                parse_elf(&fixture).is_err(),
                "a file cut at byte {len} must not parse"
            );
        }
        Ok(())
    }

    #[test]
    fn parse_elf_refuses_a_region_over_its_limit() -> Result<()> {
        let tmp = test_tempdir()?;
        let fixture = tmp.path().join("fixture");
        let elf = TestElf {
            is64: true,
            interpreter: None,
            dynamic: true,
            needed: &["libone.so.1"],
            rpath: None,
            runpath: None,
        };
        let bytes = build_test_elf(&elf);
        // The second program header is PT_DYNAMIC; DT_STRSZ is the entry
        // before the closing DT_NULL.
        let dynamic_filesz_at = 64 + 56 + 32;
        let strsz_at = bytes.len() - 2 * 16 + 8;
        let mut oversized = Vec::new();
        let mut dynamic = bytes.clone();
        put_le(
            &mut dynamic,
            dynamic_filesz_at,
            8,
            ELF_MAX_DYNAMIC_BYTES as u64 + 16,
        );
        oversized.push(dynamic);
        let mut strings = bytes.clone();
        put_le(&mut strings, strsz_at, 8, ELF_MAX_DYNSTR_BYTES as u64 + 1);
        oversized.push(strings);
        for bytes in oversized {
            write_test_file(&fixture, &bytes)?;
            // The whole-file parse accepts it: the limit alone refuses it.
            whole_file_parse_elf(&fixture)?;
            let err = parse_elf(&fixture).expect_err("a region over its limit must not parse");
            assert!(err.to_string().contains("limit"), "unexpected error: {err}");
        }

        let mut phdrs = bytes.clone();
        put_le(&mut phdrs, 56, 2, u64::from(u16::MAX));
        write_test_file(&fixture, &phdrs)?;
        let err = parse_elf(&fixture).expect_err("a program header table over its limit");
        assert!(err.to_string().contains("limit"), "unexpected error: {err}");

        // An interpreter path with no end within PATH_MAX bytes.
        let long_interpreter = vec![b'/'; ELF_MAX_INTERP_BYTES + 1];
        write_test_file(
            &fixture,
            &build_test_elf(&TestElf {
                interpreter: Some(&long_interpreter),
                ..elf
            }),
        )?;
        assert!(parse_elf(&fixture).is_err());
        Ok(())
    }

    #[test]
    fn parse_elf_reads_a_table_without_dt_strsz_up_to_its_limit() -> Result<()> {
        let tmp = test_tempdir()?;
        let fixture = tmp.path().join("fixture");
        let mut bytes = build_test_elf(&TestElf {
            is64: true,
            interpreter: None,
            dynamic: true,
            needed: &["libone.so.1"],
            rpath: None,
            runpath: Some("/opt/runpath"),
        });
        // Entries: DT_NEEDED, DT_RUNPATH, DT_STRTAB, DT_STRSZ, DT_NULL. Make
        // DT_STRSZ a DT_DEBUG.
        let needed_at = bytes.len() - 5 * 16 + 8;
        let strtab_at = bytes.len() - 3 * 16 + 8;
        let strsz_tag_at = bytes.len() - 2 * 16;
        put_le(&mut bytes, strsz_tag_at, 8, 21);
        let strtab = le_u64(&bytes, strtab_at)? - TEST_ELF_BASE;
        let limit = ELF_MAX_DYNSTR_BYTES as u64;
        // A sparse file, so the rest of the file past `DT_STRTAB` is over the
        // limit without the test writing it.
        let write_sparse = |bytes: &[u8], extra: Option<(u64, &[u8])>| -> Result<()> {
            write_test_file(&fixture, bytes)?;
            File::options()
                .write(true)
                .open(&fixture)
                .and_then(|file| {
                    file.set_len(strtab + limit + 4096)?;
                    match extra {
                        Some((offset, data)) => file.write_all_at(data, strtab + offset),
                        None => Ok(()),
                    }
                })
                .map_err(|source| NonoError::ConfigWrite {
                    path: fixture.clone(),
                    source,
                })
        };

        write_sparse(&bytes, None)?;
        let parsed = parse_elf(&fixture)?;
        assert_eq!(parsed.needed, ["libone.so.1"]);
        assert_eq!(parsed.search_dirs, ["/opt/runpath"]);

        // A string at or across the limit is in the file, and the whole-file
        // parse would find it, but it is past what is read: the lookup fails.
        for offset in [limit, limit - 4] {
            let mut far = bytes.clone();
            put_le(&mut far, needed_at, 8, offset);
            write_sparse(&far, Some((offset, b"libfar.so.1\0")))?;
            assert!(
                parse_elf(&fixture).is_err(),
                "a string at table offset {offset} must not be found"
            );
        }
        Ok(())
    }

    #[test]
    fn resolve_shared_library_falls_back_to_interpreter_dir_when_runpath_empty() -> Result<()> {
        // Regression for the Nix/NixOS case: a NEEDED entry with no RPATH/
        // RUNPATH of its own (e.g. `libgcc_s.so.1` needing `libc.so.6`) is
        // resolved by the real dynamic linker via its own default search
        // path, which is the directory the interpreter itself lives in.
        reset_elf_resolution_cache();
        let tmp = test_tempdir()?;
        let interp_dir = tmp.path().join("interp-dir");
        create_dir(&interp_dir)?;
        let lib_path = interp_dir.join("libneeded.so.1");
        fs::write(&lib_path, b"stand-in for a real shared object").map_err(|source| {
            NonoError::ConfigWrite {
                path: lib_path.clone(),
                source,
            }
        })?;
        let lib_canon =
            lib_path
                .canonicalize()
                .map_err(|source| NonoError::PathCanonicalization {
                    path: lib_path.clone(),
                    source,
                })?;

        let resolved =
            resolve_shared_library("libneeded.so.1", &[], Some(&interp_dir), Path::new("/prog"))?;

        assert_eq!(
            resolved, lib_canon,
            "NEEDED entry with no RPATH/RUNPATH must resolve via the interpreter's own directory"
        );
        Ok(())
    }

    #[test]
    fn resolve_shared_library_prefers_search_dirs_over_interpreter_dir() -> Result<()> {
        // Pins the documented precedence: a NEEDED entry's own RPATH/RUNPATH
        // (search_dirs) must win over the interpreter-dir fallback when both
        // provide a same-named candidate.
        reset_elf_resolution_cache();
        let tmp = test_tempdir()?;
        let rpath_dir = tmp.path().join("rpath-dir");
        create_dir(&rpath_dir)?;
        let rpath_lib = rpath_dir.join("libneeded.so.1");
        fs::write(&rpath_lib, b"from rpath").map_err(|source| NonoError::ConfigWrite {
            path: rpath_lib.clone(),
            source,
        })?;
        let rpath_canon =
            rpath_lib
                .canonicalize()
                .map_err(|source| NonoError::PathCanonicalization {
                    path: rpath_lib.clone(),
                    source,
                })?;

        let interp_dir = tmp.path().join("interp-dir");
        create_dir(&interp_dir)?;
        let interp_lib = interp_dir.join("libneeded.so.1");
        fs::write(&interp_lib, b"from interpreter dir").map_err(|source| {
            NonoError::ConfigWrite {
                path: interp_lib.clone(),
                source,
            }
        })?;

        let resolved = resolve_shared_library(
            "libneeded.so.1",
            &[rpath_dir.to_string_lossy().into_owned()],
            Some(&interp_dir),
            Path::new("/prog"),
        )?;

        assert_eq!(
            resolved, rpath_canon,
            "search_dirs (RPATH/RUNPATH) must take precedence over the interpreter-dir fallback"
        );
        Ok(())
    }

    #[test]
    fn resolve_shared_library_still_fails_when_absent_from_interpreter_dir() -> Result<()> {
        // The interpreter-dir fallback must not paper over a genuinely
        // missing dependency: nothing in RPATH, the (empty) interpreter dir,
        // or the FHS defaults provides `libmissing.so.1`, so resolution must
        // still report a clear error rather than silently succeeding.
        reset_elf_resolution_cache();
        let tmp = test_tempdir()?;
        let interp_dir = tmp.path().join("interp-dir");
        create_dir(&interp_dir)?;

        let err = resolve_shared_library(
            "libmissing.so.1",
            &[],
            Some(&interp_dir),
            Path::new("/prog"),
        )
        .expect_err("missing NEEDED entry must error");

        assert!(
            err.to_string().contains("libmissing.so.1"),
            "error must name the unresolved dependency: {err}"
        );
        Ok(())
    }
}
