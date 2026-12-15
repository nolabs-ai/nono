//! `nono host serve`: the host side of a split supervisor (NEP-0007) for one
//! VM, as a process a platform starts beside the VM's VMM.
//!
//! It answers the guest's `nono run --host` on a Unix socket, the host end of
//! the VM's hybrid vsock port. Each session's policy is a profile file the
//! platform writes before the session starts, named after the session. The
//! profile's own approval backends decide, here on the host, and every
//! decision is recorded in the VM's audit log. With `--egress-listen`, each
//! session also gets nono's credential proxy, run here from the same profile,
//! so the guest holds no credentials.

use crate::cli::{HostServeArgs, ProxyArgs};
use crate::command_policy::ApprovalBackendConfig;
use clap::Parser;
use nono::supervisor::remote::{RemoteAssignment, RemotePolicyRequest};
use nono::{ApprovalBackend, ApprovalDecision, ApprovalRequest, NonoError, Result};
use nono_host::{
    Decider, EgressProvider, HostEgress, Identity, PolicySource, ServedBundle, VmHost,
};
use std::collections::{BTreeMap, HashMap};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Policy file served to a VM's guest that claims no session.
const DEFAULT_SESSION_FILE: &str = "default.json";
/// Longest session name accepted from a guest.
const MAX_SESSION_LEN: usize = 128;
/// Name recorded in the audit log for decisions made by the profile's backends.
const DECIDER_NAME: &str = "profile";

/// Serve one VM until the process is stopped.
pub(crate) fn run_host_serve(args: HostServeArgs) -> Result<()> {
    let sessions = Arc::new(Sessions::new(args.policy_dir.clone()));
    let mut host = VmHost::new(
        args.vm.clone(),
        args.audit_dir.clone(),
        Arc::clone(&sessions) as Arc<dyn PolicySource>,
        Arc::clone(&sessions) as Arc<dyn Decider>,
    )?;
    let proxies = Arc::new(Proxies::new(Arc::clone(&sessions)));
    let egress = match (&args.egress_listen, args.egress_port) {
        (Some(path), Some(port)) => {
            host = host.with_egress(Arc::clone(&proxies) as Arc<dyn EgressProvider>, port);
            Some(bind(path)?)
        }
        (None, None) => None,
        _ => {
            return Err(NonoError::ConfigParse(
                "--egress-listen and --egress-port go together".to_string(),
            ));
        }
    };
    let listener = bind(&args.listen)?;
    let host = Arc::new(host);
    proxies.record_to(&host);
    tracing::info!(vm = %args.vm, listen = %args.listen.display(), egress = egress.is_some(), "Serving guest supervisors");
    if let Some(egress) = egress {
        let host = Arc::clone(&host);
        std::thread::spawn(move || host.serve_egress(egress));
    }
    host.serve(listener);
    Err(NonoError::SandboxInit(
        "the guest supervisor listener stopped".to_string(),
    ))
}

/// Bind a Unix listener at `path`, replacing a stale socket from an earlier
/// run, never another kind of file.
fn bind(path: &Path) -> Result<UnixListener> {
    use std::os::unix::fs::FileTypeExt;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(NonoError::ConfigParse(format!(
                "{} exists and is not a socket",
                path.display()
            )));
        }
        std::fs::remove_file(path)
            .map_err(|e| NonoError::SandboxInit(format!("remove {}: {e}", path.display())))?;
    }
    UnixListener::bind(path)
        .map_err(|e| NonoError::SandboxInit(format!("bind {}: {e}", path.display())))
}

/// The policy file for `session`, which a guest names: refused unless it is a
/// plain file name.
fn policy_file(dir: &Path, session: Option<&str>) -> Result<PathBuf> {
    let Some(session) = session else {
        return Ok(dir.join(DEFAULT_SESSION_FILE));
    };
    let valid = !session.is_empty()
        && session.len() <= MAX_SESSION_LEN
        && !session.starts_with('.')
        && session
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        return Err(NonoError::ConfigParse(format!(
            "invalid session name {session:?}"
        )));
    }
    Ok(dir.join(format!("{session}.json")))
}

/// What a session's profile decides with.
struct SessionPolicy {
    /// The profile file served, for the credential proxy.
    file: PathBuf,
    content_digest: String,
    capability: Option<Arc<dyn ApprovalBackend>>,
    network: Option<Arc<dyn ApprovalBackend>>,
    commands: Option<nono_proxy::approval::ApprovalBackendRegistry>,
}

impl SessionPolicy {
    fn load(file: PathBuf, content_digest: String) -> Result<Self> {
        let path = file.to_string_lossy().into_owned();
        let profile = crate::profile::load_profile_with_extends(&path, &[])?;
        let backend = |backends: &BTreeMap<String, ApprovalBackendConfig>,
                       default: Option<String>| {
            crate::approval_runtime::resolve_supervised_approval_backend(backends, default)
        };
        let capability = backend(
            &profile.security.approval_backends,
            profile
                .security
                .approval_defaults
                .as_ref()
                .and_then(|d| d.backend.clone()),
        )?;
        let network = backend(
            &profile.network.approval_backends,
            profile
                .network
                .approval_defaults
                .as_ref()
                .and_then(|d| d.backend.clone()),
        )?;
        let commands = profile
            .command_policies
            .as_ref()
            .filter(|config| !config.approval_backends.is_empty())
            .map(crate::approval_runtime::build_approval_registry)
            .transpose()?;
        Ok(Self {
            file,
            content_digest,
            capability,
            network,
            commands,
        })
    }

    /// The backend for `request`: the one the guest's policy named, or the
    /// policy's default for that kind of request.
    fn backend_for(
        &self,
        named: Option<&str>,
        request: &ApprovalRequest,
    ) -> Option<Arc<dyn ApprovalBackend>> {
        if let Some(name) = named {
            return self
                .commands
                .as_ref()
                .and_then(|registry| registry.resolve(Some(name)).ok())
                .map(|(_, backend)| backend);
        }
        match request {
            ApprovalRequest::Capability { .. } => self.capability.clone(),
            ApprovalRequest::Network { .. } | ApprovalRequest::UnixSocket { .. } => {
                self.network.clone()
            }
            ApprovalRequest::Command { .. } | ApprovalRequest::Endpoint { .. } => self
                .commands
                .as_ref()
                .and_then(|registry| registry.resolve(None).ok())
                .map(|(_, backend)| backend)
                .or_else(|| self.network.clone()),
        }
    }
}

/// The sessions of one VM: serves their policies and decides with them.
struct Sessions {
    dir: PathBuf,
    loaded: Mutex<HashMap<Option<String>, Arc<SessionPolicy>>>,
}

impl Sessions {
    fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            loaded: Mutex::new(HashMap::new()),
        }
    }

    fn get(&self, session: &Option<String>) -> Option<Arc<SessionPolicy>> {
        self.loaded
            .lock()
            .ok()
            .and_then(|loaded| loaded.get(session).cloned())
    }
}

impl PolicySource for Sessions {
    fn policy(&self, identity: &Identity, _: &RemotePolicyRequest) -> Result<ServedBundle> {
        let file = policy_file(&self.dir, identity.session.as_deref())?;
        let export = crate::profile::bundle::files::export(&file)?;
        let document = serde_json::to_vec(&export)
            .map_err(|e| NonoError::ProfileParse(format!("bundle export: {e}")))?;
        let profile_id = identity
            .session
            .clone()
            .unwrap_or_else(|| "default".to_string());
        let bundle = ServedBundle::from_unsigned_export(&document, profile_id, 1)?;
        let policy = SessionPolicy::load(file, bundle.assignment.content_digest.clone())?;
        if let Ok(mut loaded) = self.loaded.lock() {
            loaded.insert(identity.session.clone(), Arc::new(policy));
        }
        Ok(bundle)
    }
}

impl Decider for Sessions {
    fn decide(
        &self,
        identity: &Identity,
        policy: &RemoteAssignment,
        backend: Option<&str>,
        request: &ApprovalRequest,
    ) -> ApprovalDecision {
        let denied = |reason: String| ApprovalDecision::Denied { reason };
        let Some(session) = self.get(&identity.session) else {
            return denied("no policy was served to this session".to_string());
        };
        if session.content_digest != policy.content_digest {
            return denied("the session's policy has changed".to_string());
        }
        let Some(approver) = session.backend_for(backend, request) else {
            return denied(match backend {
                Some(name) => format!("the policy has no approval backend named {name:?}"),
                None => "the policy configures no approval backend for this request".to_string(),
            });
        };
        match approver.request_approval(request) {
            Ok(decision) => decision,
            Err(e) => denied(format!("approval backend failed: {e}")),
        }
    }

    fn name(&self) -> &str {
        DECIDER_NAME
    }
}

/// Runs nono's credential proxy for each session, from its policy.
struct Proxies {
    sessions: Arc<Sessions>,
    running: Mutex<HashMap<Option<String>, RunningProxy>>,
    /// The host whose audit log records each proxy's network decisions.
    host: std::sync::OnceLock<std::sync::Weak<VmHost>>,
}

struct RunningProxy {
    /// The policy the proxy was started from.
    content_digest: String,
    started: crate::proxy_command::StartedProxy,
    egress: HostEgress,
}

impl Proxies {
    fn new(sessions: Arc<Sessions>) -> Self {
        Self {
            sessions,
            running: Mutex::new(HashMap::new()),
            host: std::sync::OnceLock::new(),
        }
    }

    /// Record every proxy's network decisions in `host`'s audit log.
    fn record_to(&self, host: &Arc<VmHost>) {
        let _ = self.host.set(Arc::downgrade(host));
    }

    fn start(file: &Path, content_digest: &str) -> Result<Option<RunningProxy>> {
        let profile = file.to_string_lossy().into_owned();
        let args = ProxyArgs::try_parse_from([
            "nono-host-proxy",
            "--profile",
            &profile,
            "--listen",
            "127.0.0.1",
            "--port",
            "0",
            "--no-auth",
        ])
        .map_err(|e| NonoError::ConfigParse(format!("credential proxy arguments: {e}")))?;
        let started = crate::proxy_command::start_remote_client_proxy(&args)?;
        if !started.launch.is_active() {
            started.handle.shutdown();
            return Ok(None);
        }
        let info = crate::proxy_command::connection_info(&started)?;
        let egress = HostEgress {
            proxy: std::net::SocketAddr::from(([127, 0, 0, 1], info.port)),
            env: info.env,
            ca_pem: info.ca_pem,
            ca_env: info.ca_env,
        };
        Ok(Some(RunningProxy {
            content_digest: content_digest.to_string(),
            started,
            egress,
        }))
    }
}

impl EgressProvider for Proxies {
    fn egress(&self, identity: &Identity, policy: &RemoteAssignment) -> Result<Option<HostEgress>> {
        let mut running = self
            .running
            .lock()
            .map_err(|_| NonoError::SandboxInit("proxy table poisoned".to_string()))?;
        if let Some(proxy) = running.get(&identity.session)
            && proxy.content_digest == policy.content_digest
        {
            return Ok(Some(proxy.egress.clone()));
        }
        if let Some(old) = running.remove(&identity.session) {
            old.started.handle.shutdown();
        }
        let session = self.sessions.get(&identity.session).ok_or_else(|| {
            NonoError::SandboxInit("no policy was served to this session".to_string())
        })?;
        let Some(proxy) = Self::start(&session.file, &policy.content_digest)? else {
            return Ok(None);
        };
        // Each decision goes to the VM's audit log as it happens; one the log
        // refuses stays in the proxy's buffer, marked unrecorded.
        if let Some(host) = self.host.get().cloned() {
            let session_name = identity.session.clone();
            proxy.started.handle.attach_audit_sink(Arc::new(
                move |event: &nono::undo::NetworkAuditEvent| {
                    let host = host.upgrade().ok_or_else(|| {
                        NonoError::SandboxInit("the host has stopped".to_string())
                    })?;
                    host.record_network_event(session_name.as_deref(), event)
                },
            ));
        }
        tracing::info!(
            session = identity.session.as_deref().unwrap_or("-"),
            port = proxy.egress.proxy.port(),
            "Started the session's credential proxy"
        );
        let egress = proxy.egress.clone();
        running.insert(identity.session.clone(), proxy);
        Ok(Some(egress))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_names_are_plain_file_names() {
        let dir = Path::new("/policies");
        assert_eq!(
            policy_file(dir, Some("launch-1f2e")).expect("valid"),
            dir.join("launch-1f2e.json")
        );
        assert_eq!(
            policy_file(dir, None).expect("default"),
            dir.join(DEFAULT_SESSION_FILE)
        );
        for bad in ["", "../x", "a/b", ".hidden", "x y", &"a".repeat(129)] {
            assert!(
                policy_file(dir, Some(bad)).is_err(),
                "{bad:?} must be refused"
            );
        }
    }
}
