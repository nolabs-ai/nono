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
use crate::command_policy::{
    ArgvMatcherConfig, CommandCredentialGrantConfig, CommandFromConfig, CommandPoliciesConfig,
    CommandSandboxConfig, PolicyDecision, PolicyDecisionConfig,
};
use clap::Parser;
use nono::supervisor::remote::{RemoteAssignment, RemotePolicyRequest};
use nono::{ApprovalBackend, ApprovalDecision, ApprovalRequest, NonoError, Result};
use nono_host::{
    Decided, Decider, EgressProvider, HostEgress, Identity, PolicySource, ServedBundle, VmHost,
};
use nono_proxy::config::{
    CompiledEndpointPolicy, ENDPOINT_ROUTE_PREFIX, EndpointPolicyOutcome, EndpointRequest,
};
use std::collections::HashMap;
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

/// Policy-determined outcome when routing a guest approval request on the host.
enum ApprovalRoute {
    /// Forward the request to this host-selected approval backend.
    Backend(Arc<dyn ApprovalBackend>),
    /// Deny the request immediately without consulting an approval backend.
    Denied(String),
    /// The profile configures no approval backend for this request category.
    Unconfigured,
}

/// Aggregated host evaluation across compiled endpoint policies for one route.
enum EndpointMatch {
    Denied(String),
    Approve(Option<String>),
    Default,
}

/// What a session's profile decides with.
struct SessionPolicy {
    /// The profile file served, for the credential proxy.
    file: PathBuf,
    content_digest: String,
    capability: Option<Arc<dyn ApprovalBackend>>,
    network: Option<Arc<dyn ApprovalBackend>>,
    network_registry: Option<nono_proxy::approval::ApprovalBackendRegistry>,
    commands: Option<nono_proxy::approval::ApprovalBackendRegistry>,
    command_policies: Option<CommandPoliciesConfig>,
    endpoint_policies: HashMap<String, Vec<CompiledEndpointPolicy>>,
}

impl SessionPolicy {
    fn load(file: PathBuf, content_digest: String) -> Result<Self> {
        let path = file.to_string_lossy().into_owned();
        let profile = crate::profile::load_profile_with_extends(&path, &[])?;
        let capability = crate::approval_runtime::resolve_supervised_approval_backend(
            &profile.security.approval_backends,
            profile
                .security
                .approval_defaults
                .as_ref()
                .and_then(|d| d.backend.clone()),
        )?;
        let (network, network_registry) = if profile.network.approval_backends.is_empty() {
            (None, None)
        } else {
            let registry = crate::approval_runtime::build_approval_registry_from(
                &profile.network.approval_backends,
                profile
                    .network
                    .approval_defaults
                    .as_ref()
                    .and_then(|d| d.backend.clone()),
            )?;
            let (_, default) = registry.resolve(None)?;
            (Some(default), Some(registry))
        };
        let commands = profile
            .command_policies
            .as_ref()
            .filter(|config| !config.approval_backends.is_empty())
            .map(crate::approval_runtime::build_approval_registry)
            .transpose()?;
        let endpoint_policies = compile_session_endpoint_policies(&profile)?;
        Ok(Self {
            file,
            content_digest,
            capability,
            network,
            network_registry,
            commands,
            command_policies: profile.command_policies,
            endpoint_policies,
        })
    }

    /// Resolve which host approval backend answers `request`.
    ///
    /// Routing is derived strictly from the host-loaded profile and request
    /// category — never from an unverified guest `backend` hint.
    fn route_request(&self, request: &ApprovalRequest) -> ApprovalRoute {
        match request {
            ApprovalRequest::Capability { .. } | ApprovalRequest::UnixSocket { .. } => {
                match &self.capability {
                    Some(backend) => ApprovalRoute::Backend(Arc::clone(backend)),
                    None => ApprovalRoute::Unconfigured,
                }
            }
            ApprovalRequest::Network { .. } => match &self.network {
                Some(backend) => ApprovalRoute::Backend(Arc::clone(backend)),
                None => ApprovalRoute::Unconfigured,
            },
            ApprovalRequest::Command {
                command,
                args,
                caller,
                ..
            } => self.route_command(command, args, caller),
            ApprovalRequest::Endpoint {
                route_id,
                credential_route,
                method,
                path,
                operation,
                ..
            } => self.route_endpoint(
                route_id,
                credential_route.as_deref(),
                method,
                path,
                operation.as_deref(),
            ),
        }
    }

    /// Route an `ApprovalRequest::Command` against host `command_policies`.
    fn route_command(&self, command: &str, args: &[String], caller: &str) -> ApprovalRoute {
        let Some(registry) = &self.commands else {
            return ApprovalRoute::Unconfigured;
        };
        let policy_args = command_policy_args(command, args);
        let from_entry = self
            .command_policies
            .as_ref()
            .and_then(|cfg| cfg.commands.get(command))
            .and_then(|cmd| cmd.from.get(caller));

        let invocation_policy = match from_entry {
            Some(CommandFromConfig::Deny(value)) if value == "deny" => {
                return ApprovalRoute::Denied(format!("from.{caller} explicit deny"));
            }
            Some(CommandFromConfig::Edge(edge)) => edge.invocation_policy.as_ref(),
            _ => None,
        };

        let Some(policy) = invocation_policy else {
            return resolve_registry_route(registry, None);
        };

        for (index, rule) in policy.deny.iter().enumerate() {
            if rule.env.is_empty() && invocation_argv_matches(rule.argv.as_ref(), policy_args) {
                return ApprovalRoute::Denied(
                    rule.reason
                        .clone()
                        .unwrap_or_else(|| format!("invocation_policy.deny[{index}]")),
                );
            }
        }

        let mut env_gated_approve_candidate = false;
        for rule in &policy.approve {
            if !invocation_argv_matches(rule.argv.as_ref(), policy_args) {
                continue;
            }
            if rule.env.is_empty() {
                return resolve_registry_route(registry, rule.backend.as_deref());
            }
            // The host cannot verify child environment predicates from
            // ApprovalRequest::Command, so never honor a rule-specific backend
            // override from an env-gated rule; fall back to the default backend.
            env_gated_approve_candidate = true;
        }

        let mut env_gated_allow_candidate = false;
        for rule in &policy.allow {
            if !invocation_argv_matches(rule.argv.as_ref(), policy_args) {
                continue;
            }
            if rule.env.is_empty() {
                // invocation_policy allowed this command; any approval request
                // must come from an intercept Approve rule, which uses the
                // default command backend.
                return resolve_registry_route(registry, None);
            }
            env_gated_allow_candidate = true;
        }

        match &policy.default {
            PolicyDecisionConfig::Decision(PolicyDecision::Allow) => {
                resolve_registry_route(registry, None)
            }
            PolicyDecisionConfig::Decision(PolicyDecision::Deny) => {
                if env_gated_approve_candidate || env_gated_allow_candidate {
                    resolve_registry_route(registry, None)
                } else {
                    ApprovalRoute::Denied("invocation_policy.default deny".to_string())
                }
            }
            PolicyDecisionConfig::Decision(PolicyDecision::Approve) => {
                resolve_registry_route(registry, None)
            }
            PolicyDecisionConfig::RoutedApproval(route) => match route.decision {
                PolicyDecision::Allow => resolve_registry_route(registry, None),
                PolicyDecision::Deny => {
                    if env_gated_approve_candidate || env_gated_allow_candidate {
                        resolve_registry_route(registry, None)
                    } else {
                        ApprovalRoute::Denied("invocation_policy.default deny".to_string())
                    }
                }
                PolicyDecision::Approve => {
                    if env_gated_approve_candidate {
                        resolve_registry_route(registry, None)
                    } else {
                        resolve_registry_route(registry, route.backend.as_deref())
                    }
                }
            },
        }
    }

    /// Route an `ApprovalRequest::Endpoint` against host compiled endpoint
    /// policies using `command_policies` backends when declared, otherwise
    /// `network` backends.
    fn route_endpoint(
        &self,
        route_id: &str,
        credential_route: Option<&str>,
        method: &str,
        path: &str,
        operation: Option<&str>,
    ) -> ApprovalRoute {
        let Some(registry) = self.commands.as_ref().or(self.network_registry.as_ref()) else {
            return ApprovalRoute::Unconfigured;
        };
        let req = EndpointRequest {
            method,
            path,
            operation,
        };

        // Never let an approval request bypass an explicit deny on its
        // associated credential route.
        if let Some(cred_route) = credential_route
            && cred_route != route_id
            && let Some(cred_policies) = self.endpoint_policies.get(cred_route)
            && let EndpointMatch::Denied(reason) = evaluate_endpoint_policies(cred_policies, &req)
        {
            return ApprovalRoute::Denied(reason);
        }

        let Some(policies) = self.endpoint_policies.get(route_id) else {
            return resolve_registry_route(registry, None);
        };

        match evaluate_endpoint_policies(policies, &req) {
            EndpointMatch::Denied(reason) => ApprovalRoute::Denied(reason),
            EndpointMatch::Approve(backend) => resolve_registry_route(registry, backend.as_deref()),
            EndpointMatch::Default => {
                if let Some(cred_route) = credential_route
                    && cred_route != route_id
                    && let Some(cred_policies) = self.endpoint_policies.get(cred_route)
                {
                    return match evaluate_endpoint_policies(cred_policies, &req) {
                        EndpointMatch::Denied(reason) => ApprovalRoute::Denied(reason),
                        EndpointMatch::Approve(backend) => {
                            resolve_registry_route(registry, backend.as_deref())
                        }
                        EndpointMatch::Default => resolve_registry_route(registry, None),
                    };
                }
                resolve_registry_route(registry, None)
            }
        }
    }
}

fn resolve_registry_route(
    registry: &nono_proxy::approval::ApprovalBackendRegistry,
    backend: Option<&str>,
) -> ApprovalRoute {
    match registry.resolve(backend) {
        Ok((_, approver)) => ApprovalRoute::Backend(approver),
        Err(e) => ApprovalRoute::Denied(format!("approval backend resolution failed: {e}")),
    }
}

/// Strip a leading `argv[0]` matching `command` (by exact name or basename) so
/// host-side rule matching aligns with `tool_sandbox::evaluate_invocation_policy`
/// while also accepting requests whose `args` already omit `argv[0]`.
fn command_policy_args<'a>(command: &str, args: &'a [String]) -> &'a [String] {
    let Some(first) = args.first() else {
        return args;
    };
    let matches_command = first == command
        || Path::new(first)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == command);
    if matches_command { &args[1..] } else { args }
}

fn invocation_argv_matches(matcher: Option<&ArgvMatcherConfig>, args: &[String]) -> bool {
    matcher.is_none_or(|m| crate::tool_sandbox::argv_matcher_matches(m, args))
}

fn evaluate_endpoint_policies(
    policies: &[CompiledEndpointPolicy],
    req: &EndpointRequest<'_>,
) -> EndpointMatch {
    let mut deny_reason: Option<String> = None;
    let mut all_denied = !policies.is_empty();
    let mut approve_backends: Vec<Option<String>> = Vec::new();

    for policy in policies {
        match policy.evaluate_request(req) {
            EndpointPolicyOutcome::Deny { reason, rule_label } => {
                if deny_reason.is_none() {
                    deny_reason = Some(reason.map(str::to_owned).unwrap_or(rule_label));
                }
            }
            EndpointPolicyOutcome::Approve { backend, .. } => {
                all_denied = false;
                approve_backends.push(backend.map(str::to_owned));
            }
            EndpointPolicyOutcome::Allow { .. } => {
                all_denied = false;
            }
        }
    }

    if all_denied {
        return EndpointMatch::Denied(
            deny_reason.unwrap_or_else(|| "endpoint policy denied".to_string()),
        );
    }
    if let Some(first) = approve_backends.first()
        && approve_backends.iter().all(|backend| backend == first)
    {
        return EndpointMatch::Approve(first.clone());
    }
    EndpointMatch::Default
}

/// Compile every L7 endpoint policy declared in `profile`, indexed by the
/// `route_id` carried in `ApprovalRequest::Endpoint`.
fn compile_session_endpoint_policies(
    profile: &crate::profile::Profile,
) -> Result<HashMap<String, Vec<CompiledEndpointPolicy>>> {
    let mut policies: HashMap<String, Vec<CompiledEndpointPolicy>> = HashMap::new();

    for (route_name, cred) in &profile.network.custom_credentials {
        if cred.endpoint_policy.is_some() || !cred.endpoint_rules.is_empty() {
            let compiled = CompiledEndpointPolicy::compile(
                cred.endpoint_policy.as_ref(),
                &cred.endpoint_rules,
            )
            .map_err(|e| {
                NonoError::ProfileParse(format!(
                    "custom credential '{route_name}' endpoint policy: {e}"
                ))
            })?;
            policies
                .entry(route_name.clone())
                .or_default()
                .push(compiled);
        }
    }

    for entry in &profile.network.allow_domain {
        if let crate::profile::AllowDomainEntry::WithEndpoints {
            domain,
            endpoints,
            endpoint_policy,
        } = entry
            && entry.has_endpoint_restrictions()
        {
            let proxy_policy = endpoint_policy
                .as_ref()
                .map(crate::profile::AllowDomainEndpointPolicy::to_proxy);
            let compiled = CompiledEndpointPolicy::compile(proxy_policy.as_ref(), endpoints)
                .map_err(|e| {
                    NonoError::ProfileParse(format!("allow_domain '{domain}' endpoint policy: {e}"))
                })?;
            let route_id = format!("{ENDPOINT_ROUTE_PREFIX}{domain}");
            policies.entry(route_id).or_default().push(compiled);
        }
    }

    for route in &profile.credential_routes {
        let Some(endpoint_policy) = route.endpoint_policy.as_ref() else {
            continue;
        };
        let host_count = profile
            .credential_providers
            .get(&route.provider)
            .map_or(1, |provider| provider.api_hosts.len().max(1));
        for index in 0..host_count {
            let compiled =
                CompiledEndpointPolicy::compile(Some(endpoint_policy), &[]).map_err(|e| {
                    NonoError::ProfileParse(format!(
                        "credential route '{}' endpoint policy: {e}",
                        route.name
                    ))
                })?;
            let route_id =
                crate::proxy_runtime::provider_route_prefix(&route.name, index, host_count);
            policies.entry(route_id).or_default().push(compiled);
        }
    }

    if let Some(config) = &profile.command_policies {
        for command in config.commands.values() {
            let sandboxes = command
                .sandbox
                .iter()
                .chain(command.from.values().filter_map(CommandFromConfig::sandbox))
                .chain(
                    command
                        .intercept
                        .iter()
                        .filter_map(|rule| rule.sandbox.as_ref()),
                );
            for sandbox in sandboxes {
                collect_command_sandbox_endpoint_policies(config, sandbox, &mut policies)?;
            }
        }
    }

    Ok(policies)
}

fn collect_command_sandbox_endpoint_policies(
    config: &CommandPoliciesConfig,
    sandbox: &CommandSandboxConfig,
    policies: &mut HashMap<String, Vec<CompiledEndpointPolicy>>,
) -> Result<()> {
    for grant in &sandbox.credentials {
        let CommandCredentialGrantConfig::Policy(grant) = grant else {
            continue;
        };
        let Some(endpoint_policy) = grant.endpoint_policy.as_ref() else {
            continue;
        };
        let proxy_policy =
            crate::proxy_runtime::endpoint_policy_to_proxy_policy(config, endpoint_policy);
        let compiled = CompiledEndpointPolicy::compile(Some(&proxy_policy), &[]).map_err(|e| {
            NonoError::ProfileParse(format!(
                "command credential '{}' endpoint policy: {e}",
                grant.name
            ))
        })?;
        policies
            .entry(grant.name.clone())
            .or_default()
            .push(compiled);
    }
    Ok(())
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
        self.decide_named(identity, policy, backend, request)
            .decision
    }

    fn decide_named(
        &self,
        identity: &Identity,
        policy: &RemoteAssignment,
        backend: Option<&str>,
        request: &ApprovalRequest,
    ) -> Decided {
        let denied = |reason: String| Decided {
            decision: ApprovalDecision::Denied { reason },
            backend: DECIDER_NAME.to_string(),
        };
        let Some(session) = self.get(&identity.session) else {
            return denied("no policy was served to this session".to_string());
        };
        if session.content_digest != policy.content_digest {
            return denied("the session's policy has changed".to_string());
        }
        let approver = match session.route_request(request) {
            ApprovalRoute::Backend(approver) => approver,
            ApprovalRoute::Denied(reason) => return denied(reason),
            ApprovalRoute::Unconfigured => {
                return denied(
                    "the policy configures no approval backend for this request".to_string(),
                );
            }
        };
        let resolved_name = approver.backend_name().to_string();
        if let Some(requested) = backend
            && requested != resolved_name
        {
            tracing::warn!(
                session = identity.session.as_deref().unwrap_or("-"),
                requested_backend = requested,
                resolved_backend = %resolved_name,
                "Ignoring guest approval backend hint that does not match host policy"
            );
        }
        let decision = match approver.request_approval(request) {
            Ok(decision) => decision,
            Err(e) => ApprovalDecision::Denied {
                reason: format!("approval backend failed: {e}"),
            },
        };
        Decided {
            decision,
            backend: resolved_name,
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
    use crate::command_policy::{
        ApprovalRouteConfig, CommandEdgeConfig, CommandPolicyConfig, EnvMatcherConfig,
        InvocationPolicyConfig, InvocationRuleConfig,
    };
    use nono::{AccessMode, UnixSocketOp};
    use nono_proxy::approval::ApprovalBackendRegistry;
    use nono_proxy::config::{
        EndpointPolicyConfig as ProxyEndpointPolicyConfig, EndpointPolicyDecision,
        EndpointPolicyDefault, EndpointPolicyRule,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct RecordingBackend {
        name: String,
        decision: ApprovalDecision,
        calls: AtomicUsize,
    }

    impl RecordingBackend {
        fn new(name: &str, decision: ApprovalDecision) -> Arc<Self> {
            Arc::new(Self {
                name: name.to_string(),
                decision,
                calls: AtomicUsize::new(0),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl ApprovalBackend for RecordingBackend {
        fn request_approval(&self, _request: &ApprovalRequest) -> Result<ApprovalDecision> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.decision.clone())
        }

        fn backend_name(&self) -> &str {
            &self.name
        }
    }

    fn assignment(digest: &str) -> RemoteAssignment {
        RemoteAssignment {
            profile_id: "s1".to_string(),
            name: Some("s1".to_string()),
            revision: 1,
            content_digest: digest.to_string(),
        }
    }

    fn identity() -> Identity {
        Identity {
            vm: "vm-1".to_string(),
            session: Some("s1".to_string()),
        }
    }

    fn sessions_with(policy: SessionPolicy) -> Sessions {
        let sessions = Sessions::new(PathBuf::from("/policies"));
        if let Ok(mut loaded) = sessions.loaded.lock() {
            loaded.insert(Some("s1".to_string()), Arc::new(policy));
        }
        sessions
    }

    fn cap_req() -> ApprovalRequest {
        ApprovalRequest::Capability {
            request_id: "req-cap".to_string(),
            path: PathBuf::from("/ws/target.txt"),
            access: AccessMode::Read,
            reason: None,
            child_pid: 100,
            session_id: "s1".to_string(),
        }
    }

    fn net_req() -> ApprovalRequest {
        ApprovalRequest::Network {
            request_id: "req-net".to_string(),
            host: "example.invalid".to_string(),
            port: 443,
            protocol: "https".to_string(),
            resolved_ips: vec!["93.184.216.34".to_string()],
            reason: None,
            child_pid: 0,
            session_id: "s1".to_string(),
        }
    }

    fn unix_req() -> ApprovalRequest {
        ApprovalRequest::UnixSocket {
            request_id: "req-unix".to_string(),
            path: PathBuf::from("/ws/other.sock"),
            op: UnixSocketOp::Connect,
            reason: None,
            child_pid: 100,
            session_id: "s1".to_string(),
        }
    }

    fn cmd_req(command: &str, args: &[&str], caller: &str) -> ApprovalRequest {
        ApprovalRequest::Command {
            request_id: "req-cmd".to_string(),
            command: command.to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
            caller: caller.to_string(),
            intercept_rule: "r1".to_string(),
            reason: None,
            child_pid: 100,
            session_id: "s1".to_string(),
        }
    }

    fn ep_req(
        route_id: &str,
        credential_route: Option<&str>,
        method: &str,
        path: &str,
    ) -> ApprovalRequest {
        ApprovalRequest::Endpoint {
            request_id: "req-ep".to_string(),
            route_id: route_id.to_string(),
            credential_route: credential_route.map(str::to_string),
            upstream: "https://api.example.invalid".to_string(),
            method: method.to_string(),
            path: path.to_string(),
            rule_label: "endpoint_policy.default".to_string(),
            operation: None,
            reason: None,
            child_pid: 0,
            session_id: "s1".to_string(),
        }
    }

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

    #[test]
    fn guest_backend_hints_cannot_override_category_or_default_routing() {
        let strict_cap = RecordingBackend::new(
            "strict_cap",
            ApprovalDecision::Denied {
                reason: "cap denied".to_string(),
            },
        );
        let strict_net = RecordingBackend::new(
            "strict_net",
            ApprovalDecision::Denied {
                reason: "net denied".to_string(),
            },
        );
        let strict_cmd = RecordingBackend::new(
            "strict_cmd",
            ApprovalDecision::Denied {
                reason: "cmd denied".to_string(),
            },
        );
        let cmd_auto = RecordingBackend::new("cmd_auto", ApprovalDecision::Granted);

        let mut cmd_backends: BTreeMap<String, Arc<dyn ApprovalBackend>> = BTreeMap::new();
        cmd_backends.insert("strict_cmd".to_string(), Arc::clone(&strict_cmd) as _);
        cmd_backends.insert("cmd_auto".to_string(), Arc::clone(&cmd_auto) as _);

        let mut net_backends: BTreeMap<String, Arc<dyn ApprovalBackend>> = BTreeMap::new();
        net_backends.insert("strict_net".to_string(), Arc::clone(&strict_net) as _);

        let sessions = sessions_with(SessionPolicy {
            file: PathBuf::from("/policies/s1.json"),
            content_digest: "sha256:abc".to_string(),
            capability: Some(Arc::clone(&strict_cap) as _),
            network: Some(Arc::clone(&strict_net) as _),
            network_registry: Some(ApprovalBackendRegistry::new(
                Some("strict_net".to_string()),
                net_backends,
            )),
            commands: Some(ApprovalBackendRegistry::new(
                Some("strict_cmd".to_string()),
                cmd_backends,
            )),
            command_policies: None,
            endpoint_policies: HashMap::new(),
        });

        let id = identity();
        let policy = assignment("sha256:abc");

        let cases = [
            (cap_req(), "strict_cap"),
            (net_req(), "strict_net"),
            (unix_req(), "strict_cap"),
            (cmd_req("git", &["status"], "sh"), "strict_cmd"),
            (
                ep_req("api-route", None, "DELETE", "/v1/items/1"),
                "strict_cmd",
            ),
        ];

        for (request, expected_backend) in cases {
            for hint in [
                None,
                Some("cmd_auto"),
                Some("does_not_exist"),
                Some("strict_cap"),
            ] {
                let decided = sessions.decide_named(&id, &policy, hint, &request);
                assert!(
                    decided.decision.is_denied(),
                    "request {request:?} with hint {hint:?} must stay denied"
                );
                assert_eq!(
                    decided.backend, expected_backend,
                    "audit backend for {request:?} with hint {hint:?}"
                );
            }
        }

        assert_eq!(cmd_auto.calls(), 0, "cmd_auto must never be invoked");
        assert_eq!(strict_cap.calls(), 8, "capability + unix_socket x 4 hints");
        assert_eq!(strict_net.calls(), 4, "network only x 4 hints");
        assert_eq!(strict_cmd.calls(), 8, "command + endpoint x 4 hints");
    }

    #[test]
    fn unix_socket_and_command_do_not_fall_back_to_network() {
        let strict_net = RecordingBackend::new("strict_net", ApprovalDecision::Granted);
        let mut net_backends: BTreeMap<String, Arc<dyn ApprovalBackend>> = BTreeMap::new();
        net_backends.insert("strict_net".to_string(), Arc::clone(&strict_net) as _);

        let sessions = sessions_with(SessionPolicy {
            file: PathBuf::from("/policies/s1.json"),
            content_digest: "sha256:abc".to_string(),
            capability: None,
            network: Some(Arc::clone(&strict_net) as _),
            network_registry: Some(ApprovalBackendRegistry::new(
                Some("strict_net".to_string()),
                net_backends,
            )),
            commands: None,
            command_policies: None,
            endpoint_policies: HashMap::new(),
        });

        let id = identity();
        let policy = assignment("sha256:abc");

        let unix = sessions.decide_named(&id, &policy, None, &unix_req());
        assert!(unix.decision.is_denied());
        assert_eq!(unix.backend, DECIDER_NAME);

        let cmd =
            sessions.decide_named(&id, &policy, None, &cmd_req("git", &["status"], "session"));
        assert!(cmd.decision.is_denied());
        assert_eq!(cmd.backend, DECIDER_NAME);

        assert_eq!(strict_net.calls(), 0);

        // Endpoint requests DO fall back to network backends when command_policies
        // declares no approval_backends (per approval-webhook-v1.md).
        let ep = sessions.decide_named(
            &id,
            &policy,
            None,
            &ep_req("custom-api", None, "POST", "/v1/items"),
        );
        assert!(ep.decision.is_granted());
        assert_eq!(ep.backend, "strict_net");
        assert_eq!(strict_net.calls(), 1);
    }

    #[test]
    fn command_routing_matches_host_invocation_policy_rules() {
        let strict_cmd = RecordingBackend::new(
            "strict_cmd",
            ApprovalDecision::Denied {
                reason: "strict".to_string(),
            },
        );
        let cmd_auto = RecordingBackend::new("cmd_auto", ApprovalDecision::Granted);

        let mut cmd_backends: BTreeMap<String, Arc<dyn ApprovalBackend>> = BTreeMap::new();
        cmd_backends.insert("strict_cmd".to_string(), Arc::clone(&strict_cmd) as _);
        cmd_backends.insert("cmd_auto".to_string(), Arc::clone(&cmd_auto) as _);

        let mut env_pred = BTreeMap::new();
        env_pred.insert(
            "CI".to_string(),
            EnvMatcherConfig {
                equals: Some("1".to_string()),
                one_of: Vec::new(),
            },
        );

        let invocation_policy = InvocationPolicyConfig {
            default: PolicyDecisionConfig::RoutedApproval(ApprovalRouteConfig {
                decision: PolicyDecision::Approve,
                backend: None,
                timeout_secs: None,
            }),
            deny: vec![InvocationRuleConfig {
                argv: Some(ArgvMatcherConfig {
                    exact: None,
                    prefix: Some(vec!["reset".to_string()]),
                    contains: None,
                }),
                env: BTreeMap::new(),
                backend: None,
                timeout_secs: None,
                reason: Some("git reset is forbidden".to_string()),
            }],
            approve: vec![
                InvocationRuleConfig {
                    argv: Some(ArgvMatcherConfig {
                        exact: Some(vec!["status".to_string()]),
                        prefix: None,
                        contains: None,
                    }),
                    env: BTreeMap::new(),
                    backend: Some("cmd_auto".to_string()),
                    timeout_secs: None,
                    reason: None,
                },
                InvocationRuleConfig {
                    argv: Some(ArgvMatcherConfig {
                        exact: Some(vec!["diff".to_string()]),
                        prefix: None,
                        contains: None,
                    }),
                    env: env_pred,
                    backend: Some("cmd_auto".to_string()),
                    timeout_secs: None,
                    reason: None,
                },
            ],
            allow: Vec::new(),
        };

        let mut from = BTreeMap::new();
        from.insert(
            "session".to_string(),
            CommandFromConfig::Edge(Box::new(CommandEdgeConfig {
                sandbox: CommandSandboxConfig::default(),
                invocation_policy: Some(invocation_policy),
            })),
        );
        from.insert(
            "blocked_caller".to_string(),
            CommandFromConfig::Deny("deny".to_string()),
        );

        let mut commands = BTreeMap::new();
        commands.insert(
            "git".to_string(),
            CommandPolicyConfig {
                from,
                ..CommandPolicyConfig::default()
            },
        );

        let sessions = sessions_with(SessionPolicy {
            file: PathBuf::from("/policies/s1.json"),
            content_digest: "sha256:abc".to_string(),
            capability: None,
            network: None,
            network_registry: None,
            commands: Some(ApprovalBackendRegistry::new(
                Some("strict_cmd".to_string()),
                cmd_backends,
            )),
            command_policies: Some(CommandPoliciesConfig {
                commands,
                ..CommandPoliciesConfig::default()
            }),
            endpoint_policies: HashMap::new(),
        });

        let id = identity();
        let policy = assignment("sha256:abc");

        // Matching approve rule routes to cmd_auto (both with and without argv[0]).
        let with_argv0 = sessions.decide_named(
            &id,
            &policy,
            None,
            &cmd_req("git", &["git", "status"], "session"),
        );
        assert!(with_argv0.decision.is_granted());
        assert_eq!(with_argv0.backend, "cmd_auto");

        let without_argv0 =
            sessions.decide_named(&id, &policy, None, &cmd_req("git", &["status"], "session"));
        assert!(without_argv0.decision.is_granted());
        assert_eq!(without_argv0.backend, "cmd_auto");

        // Non-matching args cannot escalate to cmd_auto even with a guest hint.
        let push = sessions.decide_named(
            &id,
            &policy,
            Some("cmd_auto"),
            &cmd_req("git", &["git", "push", "--force"], "session"),
        );
        assert!(push.decision.is_denied());
        assert_eq!(push.backend, "strict_cmd");

        // Env-predicated approve rule cannot be verified host-side; falls back to default.
        let diff = sessions.decide_named(
            &id,
            &policy,
            Some("cmd_auto"),
            &cmd_req("git", &["git", "diff"], "session"),
        );
        assert!(diff.decision.is_denied());
        assert_eq!(diff.backend, "strict_cmd");

        // Host deny rule denies directly without invoking any backend.
        let reset = sessions.decide_named(
            &id,
            &policy,
            Some("cmd_auto"),
            &cmd_req("git", &["git", "reset", "--hard"], "session"),
        );
        assert!(reset.decision.is_denied());
        assert_eq!(reset.backend, DECIDER_NAME);

        // Explicitly denied caller edge denies directly without invoking any backend.
        let denied_caller = sessions.decide_named(
            &id,
            &policy,
            Some("cmd_auto"),
            &cmd_req("git", &["git", "status"], "blocked_caller"),
        );
        assert!(denied_caller.decision.is_denied());
        assert_eq!(denied_caller.backend, DECIDER_NAME);

        assert_eq!(cmd_auto.calls(), 2);
        assert_eq!(strict_cmd.calls(), 2);
    }

    #[test]
    fn endpoint_routing_matches_host_endpoint_policy_rules() {
        let strict_cmd = RecordingBackend::new(
            "strict_cmd",
            ApprovalDecision::Denied {
                reason: "strict".to_string(),
            },
        );
        let cmd_auto = RecordingBackend::new("cmd_auto", ApprovalDecision::Granted);

        let mut cmd_backends: BTreeMap<String, Arc<dyn ApprovalBackend>> = BTreeMap::new();
        cmd_backends.insert("strict_cmd".to_string(), Arc::clone(&strict_cmd) as _);
        cmd_backends.insert("cmd_auto".to_string(), Arc::clone(&cmd_auto) as _);

        let api_policy = CompiledEndpointPolicy::compile(
            Some(&ProxyEndpointPolicyConfig {
                default: EndpointPolicyDefault {
                    decision: EndpointPolicyDecision::Approve,
                    backend: None,
                    timeout_secs: None,
                },
                deny: vec![EndpointPolicyRule {
                    method: "POST".to_string(),
                    path: "/v1/admin/**".into(),
                    backend: None,
                    reason: Some("admin denied".to_string()),
                    timeout_secs: None,
                    operations: None,
                }],
                approve: vec![EndpointPolicyRule {
                    method: "GET".to_string(),
                    path: "/v1/safe/**".into(),
                    backend: Some("cmd_auto".to_string()),
                    reason: None,
                    timeout_secs: None,
                    operations: None,
                }],
                allow: Vec::new(),
            }),
            &[],
        )
        .expect("compile api policy");

        let domain_policy = CompiledEndpointPolicy::compile(
            Some(&ProxyEndpointPolicyConfig {
                default: EndpointPolicyDefault {
                    decision: EndpointPolicyDecision::Approve,
                    backend: Some("cmd_auto".to_string()),
                    timeout_secs: None,
                },
                deny: Vec::new(),
                approve: Vec::new(),
                allow: Vec::new(),
            }),
            &[],
        )
        .expect("compile domain policy");

        let mut endpoint_policies = HashMap::new();
        endpoint_policies.insert("api-route".to_string(), vec![api_policy]);
        endpoint_policies.insert(
            format!("{ENDPOINT_ROUTE_PREFIX}api.example.invalid"),
            vec![domain_policy],
        );

        let sessions = sessions_with(SessionPolicy {
            file: PathBuf::from("/policies/s1.json"),
            content_digest: "sha256:abc".to_string(),
            capability: None,
            network: None,
            network_registry: None,
            commands: Some(ApprovalBackendRegistry::new(
                Some("strict_cmd".to_string()),
                cmd_backends,
            )),
            command_policies: None,
            endpoint_policies,
        });

        let id = identity();
        let policy = assignment("sha256:abc");

        // Matching approve rule selects cmd_auto on the host.
        let safe = sessions.decide_named(
            &id,
            &policy,
            None,
            &ep_req("api-route", Some("api-route"), "GET", "/v1/safe/items"),
        );
        assert!(safe.decision.is_granted());
        assert_eq!(safe.backend, "cmd_auto");

        // Unmatched DELETE falls to default (strict_cmd), ignoring guest cmd_auto hint.
        let delete = sessions.decide_named(
            &id,
            &policy,
            Some("cmd_auto"),
            &ep_req("api-route", Some("api-route"), "DELETE", "/v1/items/1"),
        );
        assert!(delete.decision.is_denied());
        assert_eq!(delete.backend, "strict_cmd");

        // Explicit deny refuses without invoking any backend.
        let admin = sessions.decide_named(
            &id,
            &policy,
            Some("cmd_auto"),
            &ep_req("api-route", Some("api-route"), "POST", "/v1/admin/reset"),
        );
        assert!(admin.decision.is_denied());
        assert_eq!(admin.backend, DECIDER_NAME);

        // Even when _ep_ route approves via cmd_auto, an explicit deny on the
        // credential route wins and denies without calling any backend.
        let blocked_by_cred = sessions.decide_named(
            &id,
            &policy,
            Some("cmd_auto"),
            &ep_req(
                &format!("{ENDPOINT_ROUTE_PREFIX}api.example.invalid"),
                Some("api-route"),
                "POST",
                "/v1/admin/reset",
            ),
        );
        assert!(blocked_by_cred.decision.is_denied());
        assert_eq!(blocked_by_cred.backend, DECIDER_NAME);

        assert_eq!(cmd_auto.calls(), 1);
        assert_eq!(strict_cmd.calls(), 1);
    }

    #[test]
    fn session_policy_load_wires_profile_endpoint_and_command_policies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).expect("ws dir");
        let profile_path = dir.path().join("s1.json");
        let profile = serde_json::json!({
            "meta": {"name": "s1", "version": "1.0.0"},
            "filesystem": {"allow": [ws.to_string_lossy()]},
            "security": {
                "capability_elevation": true,
                "approval_backends": {
                    "strict_cap": {"type": "webhook", "url": "http://127.0.0.1:1/cap", "timeout_secs": 1}
                },
                "approval_defaults": {"backend": "strict_cap"}
            },
            "network": {
                "approval_backends": {
                    "strict_net": {"type": "webhook", "url": "http://127.0.0.1:1/net", "timeout_secs": 1}
                },
                "approval_defaults": {"backend": "strict_net"},
                "allow_domain": [{
                    "domain": "api.example.com",
                    "endpoint_policy": {
                        "default": {"decision": "deny"},
                        "approve": [{"method": "GET", "path": "/v1/safe/**", "backend": "cmd_auto"}]
                    }
                }]
            },
            "command_policies": {
                "approval_backends": {
                    "strict_cmd": {"type": "webhook", "url": "http://127.0.0.1:1/cmd", "timeout_secs": 1},
                    "cmd_auto": {"type": "webhook", "url": "http://127.0.0.1:1/auto", "timeout_secs": 1}
                },
                "approval_defaults": {"backend": "strict_cmd"},
                "commands": {
                    "git": {"executable": "/usr/bin/git"}
                }
            }
        });
        std::fs::write(
            &profile_path,
            serde_json::to_string_pretty(&profile).expect("json"),
        )
        .expect("write profile");

        let loaded = SessionPolicy::load(profile_path, "sha256:test".to_string())
            .expect("load session policy");

        assert!(matches!(
            loaded.route_request(&unix_req()),
            ApprovalRoute::Backend(ref b) if b.backend_name() == "strict_cap"
        ));
        assert!(matches!(
            loaded.route_request(&net_req()),
            ApprovalRoute::Backend(ref b) if b.backend_name() == "strict_net"
        ));
        assert!(matches!(
            loaded.route_request(&ep_req(
                &format!("{ENDPOINT_ROUTE_PREFIX}api.example.com"),
                None,
                "GET",
                "/v1/safe/info"
            )),
            ApprovalRoute::Backend(ref b) if b.backend_name() == "cmd_auto"
        ));
        assert!(matches!(
            loaded.route_request(&ep_req(
                &format!("{ENDPOINT_ROUTE_PREFIX}api.example.com"),
                None,
                "DELETE",
                "/v1/danger"
            )),
            ApprovalRoute::Denied(_)
        ));
    }
}
