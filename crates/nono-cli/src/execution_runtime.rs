use crate::audit_attestation::prepare_audit_signer;
#[cfg(unix)]
use crate::hook_runtime;
use crate::launch_runtime::{ExecutionFlags, LaunchPlan, select_threading_context};
use crate::proxy_runtime::start_proxy_runtime;
use crate::supervised_runtime::{SupervisedRuntimeContext, execute_supervised_runtime};
use crate::{
    DETACHED_SESSION_ID_ENV, command_blocking_deprecation, config, exec_strategy, network_policy,
    output, sandbox_state, session,
};
use nono::undo::{ContentHash, ExecutableIdentity};
use nono::{AccessMode, CapabilitySet, FsCapability, NonoError, Result, Sandbox};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;
use tracing::{error, info, warn};

fn apply_pre_fork_sandbox(
    strategy: exec_strategy::ExecStrategy,
    caps: &CapabilitySet,
    silent: bool,
    #[cfg(target_os = "linux")] sandbox_policy: crate::profile::LinuxSandboxPolicy,
    #[cfg(target_os = "linux")] deny_vsock: bool,
) -> Result<()> {
    if matches!(strategy, exec_strategy::ExecStrategy::Direct) {
        output::print_applying_sandbox(silent);

        #[cfg(target_os = "linux")]
        {
            use crate::profile::LinuxSandboxPolicy;
            let detected = Sandbox::detect_abi()?;
            info!("Direct mode: detected {}", detected);
            match sandbox_policy {
                LinuxSandboxPolicy::Auto => {
                    Sandbox::apply_seccomp_with_abi(
                        caps,
                        &detected,
                        nono::sandbox::SeccompOpts::network_baseline(),
                    )?;
                }
                LinuxSandboxPolicy::Landlock => {
                    Sandbox::apply_landlock_with_abi(caps, &detected)?;
                }
                LinuxSandboxPolicy::External => {
                    Sandbox::apply_seccomp_with_abi(
                        caps,
                        &detected,
                        nono::sandbox::SeccompOpts::external_tcp(),
                    )?;
                    Sandbox::apply_external()?;
                }
            }
            if deny_vsock {
                nono::sandbox::install_seccomp_deny_vsock()?;
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            Sandbox::apply_auto(caps)?;
        }
    }
    Ok(())
}

fn cleanup_capability_state_file(cap_file_path: &std::path::Path) {
    if cap_file_path.exists() {
        let _ = std::fs::remove_file(cap_file_path);
    }
}

fn next_capability_state_file_path() -> std::path::PathBuf {
    use rand::RngExt;

    let mut rng = rand::rng();
    let bytes: [u8; 8] = rng.random();
    let suffix = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    std::env::temp_dir().join(format!(".nono-{suffix}.json"))
}

fn compute_executable_identity(resolved_program: &std::path::Path) -> Result<ExecutableIdentity> {
    let canonical_path = resolved_program.canonicalize().map_err(|e| {
        NonoError::CommandExecution(std::io::Error::new(
            e.kind(),
            format!(
                "Failed to canonicalize executable {}: {e}",
                resolved_program.display()
            ),
        ))
    })?;
    let mut file = File::open(&canonical_path).map_err(|e| {
        NonoError::CommandExecution(std::io::Error::new(
            e.kind(),
            format!(
                "Failed to open executable {}: {e}",
                canonical_path.display()
            ),
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = file.read(&mut buffer).map_err(|e| {
            NonoError::CommandExecution(std::io::Error::new(
                e.kind(),
                format!(
                    "Failed to read executable {}: {e}",
                    canonical_path.display()
                ),
            ))
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    Ok(ExecutableIdentity {
        resolved_path: canonical_path,
        sha256: ContentHash::from_bytes(hasher.finalize().into()),
    })
}

pub(crate) fn execution_start_dir(
    workdir: &std::path::Path,
    caps: &CapabilitySet,
) -> Result<std::path::PathBuf> {
    let workdir_canonical =
        workdir
            .canonicalize()
            .map_err(|e| NonoError::PathCanonicalization {
                path: workdir.to_path_buf(),
                source: e,
            })?;

    if caps.path_covered(&workdir_canonical) {
        Ok(workdir_canonical)
    } else {
        Ok(std::path::PathBuf::from("/"))
    }
}

/// A child's `$PWD` that differs from the parent's.
fn child_pwd_for(
    spelt: &std::path::Path,
    requested_canonical: &std::path::Path,
    start_dir: &std::path::Path,
    launch_cwd: Option<&std::path::Path>,
) -> Option<std::path::PathBuf> {
    // `launch_cwd` comes from `getcwd`, so it is the resolved spelling of the
    // invoking shell's logical `$PWD`.
    if launch_cwd == Some(start_dir) {
        return None;
    }
    if requested_canonical == start_dir
        && let Some(logical) = logical_workdir(spelt, launch_cwd)
    {
        return Some(logical);
    }
    Some(start_dir.to_path_buf())
}

/// The `--workdir` spelling as an absolute path, with symlinks left unresolved.
///
/// A relative spelling is anchored to the launch directory the same way
/// [`crate::sandbox_prepare`]'s `resolved_workdir` anchors one, so `--workdir ./link`
/// and `--workdir /abs/cwd/link` reach the child as the same `$PWD`. Symlinks in the
/// spelling survive, as a shell's logical `$PWD` does; `..` cannot be normalised away
/// without resolving them, so such a spelling is discarded in favour of the directory
/// the child actually starts in.
fn logical_workdir(
    spelt: &std::path::Path,
    launch_cwd: Option<&std::path::Path>,
) -> Option<std::path::PathBuf> {
    let absolute = if spelt.is_absolute() {
        spelt.to_path_buf()
    } else {
        launch_cwd?.join(spelt)
    };
    if absolute
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return None;
    }
    Some(absolute.components().collect())
}

fn recommended_pack_profile(program: &Path) -> Option<(&'static str, &'static [&'static str])> {
    let name = program.file_name()?.to_str()?;
    match name {
        "claude" => Some(("nolabs-ai/claude", &[])),
        "codex" => Some(("nolabs-ai/codex", &[])),
        "opencode" => Some(("nolabs-ai/opencode", &["--standalone"])),
        "openclaw" => Some(("nolabs-ai/openclaw", &[])),
        // swival ships under the creator's own namespace, not nolabs-ai.
        "swival" => Some(("jedisct1/swival", &[])),
        _ => None,
    }
}

pub(crate) fn execute_sandboxed(plan: LaunchPlan) -> Result<()> {
    let LaunchPlan {
        program,
        cmd_args,
        mut caps,
        deny_paths,
        loaded_secrets,
        mut flags,
    } = plan;
    let rollback = &flags.rollback;
    let trust = &flags.trust;
    let network = &flags.network;
    let proxy = network.proxy_options();
    let session = &flags.session;
    let tool_sandbox_active = flags
        .command_policies
        .as_ref()
        .is_some_and(crate::command_policy::CommandPoliciesConfig::is_active);
    if tool_sandbox_active {
        validate_command_policy_execution_support()?;
    }

    if !tool_sandbox_active
        && let Some(blocked) = config::check_blocked_command(
            &program,
            caps.allowed_commands(),
            caps.blocked_commands(),
        )?
    {
        return Err(NonoError::BlockedCommand {
            command: blocked,
            reason: command_blocking_deprecation::BLOCKED_COMMAND_REASON.to_string(),
        });
    }

    let command: Vec<std::ffi::OsString> = std::iter::once(program.clone())
        .chain(cmd_args.iter().cloned())
        .collect();

    if command.is_empty() {
        return Err(NonoError::NoCommand);
    }

    let resolved_program = exec_strategy::resolve_program(&command[0])?;

    // Lossy is sound for the policy lookups below because every key they match
    // against comes from JSON, so it is valid UTF-8.
    let program_display = command[0].to_string_lossy().into_owned();

    let known_pack_profile = recommended_pack_profile(&resolved_program);
    let recommended_profile = if flags.session.profile_name.is_none() {
        known_pack_profile
    } else {
        None
    };
    let recommended_profile_ref = recommended_profile.map(|(pack_ref, _)| pack_ref);

    let recommended_program_name = resolved_program
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(&program_display);

    if let Some((pack_ref, command_args)) = recommended_profile {
        output::print_profile_hint(
            recommended_program_name,
            pack_ref,
            command_args,
            flags.silent,
        );
    }
    let plain_domain_entries = proxy
        .and_then(|p| p.domain_filter.as_ref())
        .map(|d| d.allow_domain.as_slice())
        .unwrap_or(&[]);
    let endpoint_domain_entries = proxy
        .and_then(|p| p.endpoint_filter.as_ref())
        .map(|e| e.routes.as_slice())
        .unwrap_or(&[]);
    let all_domain_entries: Vec<_> = plain_domain_entries
        .iter()
        .chain(endpoint_domain_entries.iter())
        .collect();
    // Expand network_profile hosts and domain group aliases into the sandbox state
    // so that `nono why --self` sees the same allowlist the proxy enforces at runtime.
    let plain_domain_strs: Vec<String> = all_domain_entries
        .iter()
        .map(|e| e.domain().to_string())
        .collect();
    let domain_filter = proxy.and_then(|p| p.domain_filter.as_ref());
    let allowed_domain_strs: Vec<String> = if domain_filter.is_some() {
        let policy_json = config::embedded::embedded_network_policy_json();
        match network_policy::load_network_policy(policy_json) {
            Ok(net_policy) => {
                let mut domains =
                    network_policy::expand_proxy_allow(&net_policy, &plain_domain_strs);
                if let Some(profile_name) = domain_filter.and_then(|d| d.network_profile.as_deref())
                {
                    match network_policy::resolve_network_profile(&net_policy, profile_name) {
                        Ok(resolved) => {
                            domains.extend(resolved.hosts);
                            for suffix in &resolved.suffixes {
                                let wildcard = if suffix.starts_with('.') {
                                    format!("*{suffix}")
                                } else {
                                    format!("*.{suffix}")
                                };
                                domains.push(wildcard);
                            }
                        }
                        Err(e) => {
                            warn!("failed to resolve network_profile for sandbox state: {e}");
                        }
                    }
                }
                domains
            }
            Err(e) => {
                warn!("failed to load network policy for sandbox state: {e}");
                plain_domain_strs
            }
        }
    } else {
        plain_domain_strs
    };
    // Expand `deny_domain` the same way for `nono why --self`.
    let denied_domain_strs: Vec<String> = domain_filter
        .map(|d| d.deny_domain.as_slice())
        .map(|deny_domain| {
            let policy_json = config::embedded::embedded_network_policy_json();
            match network_policy::load_network_policy(policy_json) {
                Ok(net_policy) => network_policy::expand_proxy_deny(&net_policy, deny_domain),
                Err(e) => {
                    warn!("failed to load network policy for sandbox state: {e}");
                    deny_domain.to_vec()
                }
            }
        })
        .unwrap_or_default();
    let domain_endpoints: Vec<sandbox_state::DomainEndpointState> = all_domain_entries
        .iter()
        .filter_map(|e| sandbox_state::DomainEndpointState::from_allow_domain(e))
        .collect();
    let cap_file = write_capability_state_file(
        &caps,
        &flags.bypass_protection_paths,
        &deny_paths,
        &allowed_domain_strs,
        &denied_domain_strs,
        &domain_endpoints,
        &flags,
    );
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut cap_file = cap_file;
    let cap_file_path = cap_file
        .as_ref()
        .map_or_else(|| std::path::PathBuf::from("/dev/null"), |f| f.path.clone());
    if cap_file_path != Path::new("/dev/null") {
        caps.add_fs(FsCapability::new_file(&cap_file_path, AccessMode::Read)?);
    }

    for secret in &loaded_secrets {
        if exec_strategy::is_dangerous_env_var(&secret.env_var) {
            return Err(NonoError::ConfigParse(format!(
                "secret mapping targets dangerous environment variable: {}",
                secret.env_var
            )));
        }
    }

    let strategy = flags.strategy;
    if tool_sandbox_active && !matches!(strategy, exec_strategy::ExecStrategy::Supervised) {
        return Err(NonoError::ConfigParse(
            "command policies require supervised execution".to_string(),
        ));
    }

    if matches!(strategy, exec_strategy::ExecStrategy::Supervised) {
        output::print_supervised_info(flags.silent, rollback.requested, network.is_proxy_active());
    }

    // `unix://` approval helpers on every surface. Neither the agent nor a
    // mediated command may be able to replace one of these sockets. Under a
    // host supervisor the host calls them, on its own filesystem, so the
    // guest has none to protect.
    let approval_sockets = if flags.host.is_some() {
        Vec::new()
    } else {
        crate::approval_runtime::approval_socket_paths(
            [&flags.approval_backends]
                .into_iter()
                .chain(
                    flags
                        .command_policies
                        .as_ref()
                        .map(|config| &config.approval_backends),
                )
                .chain(
                    network
                        .proxy_options()
                        .map(|proxy| &proxy.network_approval_backends),
                ),
        )
    };

    // One registry per session collects every credential value nono resolves
    // so the supervisor can redact it from terminal recordings (NEP-0010
    // §3.1). Environment credentials are registered before any proxy starts;
    // the proxies register route, refreshed, and captured values as they
    // obtain them.
    let secret_registry = nono_proxy::SecretRegistry::new();
    for secret in &loaded_secrets {
        secret_registry.register(&secret.env_var, secret.value.as_str());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let shared_broker = crate::tool_sandbox::token_broker::new_shared_broker();
    let host_egress = flags
        .host
        .as_ref()
        .and_then(|host| host.egress.as_ref().map(|egress| (host, egress)));
    let active_proxy = match (host_egress, network.proxy_options()) {
        // The host holds the credentials: bridge to its proxy instead of
        // starting one here.
        (Some((host, egress)), Some(proxy)) if proxy.is_active() => {
            crate::host_egress::start(host, egress, proxy, &mut caps)?
        }
        (Some(_), _) => {
            return Err(NonoError::ConfigParse(
                "the host offered a credential proxy, but its policy configures no proxied \
                 network access"
                    .to_string(),
            ));
        }
        (None, _) => start_proxy_runtime(
            network,
            &mut caps,
            &secret_registry,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Some(shared_broker.clone()),
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            None,
        )?,
    };
    if let Some(effect) = active_proxy.provider_network_effect.as_ref() {
        output::print_provider_network_effect(flags.silent, effect);
    }
    let proxy_env_vars = active_proxy.env_vars;
    let tool_sandbox_proxy_credentials = active_proxy.tool_sandbox_proxy_credentials;
    let scoped_proxy_env_vars = active_proxy.scoped_proxy_env_vars;
    let tool_sandbox_trust_bundle_paths = active_proxy.tool_sandbox_trust_bundle_paths;
    let scrub_env_vars = active_proxy.scrub_env_vars;
    // Host variables behind active env:// credential routes hold real secrets.
    // Deny them like inherited env filters; injected phantom values in
    // `proxy_env_vars` still override the deny list when applied below.
    if !scrub_env_vars.is_empty() {
        let denied = flags.denied_env_vars.get_or_insert_with(Vec::new);
        for name in scrub_env_vars {
            if !denied.contains(&name) {
                denied.push(name);
            }
        }
    }
    let reserved_proxy_ports: std::collections::BTreeSet<u16> = active_proxy
        .handle
        .iter()
        .chain(active_proxy.scoped_handles.iter())
        .map(|handle| handle.port)
        .collect();
    let proxy_handle = active_proxy.handle;
    let scoped_proxy_handles = active_proxy.scoped_handles;

    let requested_workdir =
        flags
            .workdir
            .canonicalize()
            .map_err(|e| NonoError::PathCanonicalization {
                path: flags.workdir.to_path_buf(),
                source: e,
            })?;
    let current_dir = if tool_sandbox_active {
        requested_workdir.clone()
    } else {
        execution_start_dir(&flags.workdir, &caps)?
    };
    let launch_cwd = std::env::current_dir().ok();
    let child_pwd = child_pwd_for(
        &flags.workdir,
        &requested_workdir,
        &current_dir,
        launch_cwd.as_deref(),
    );
    let host_pwd = exec_strategy::env_sanitization::host_pwd_before_sandbox(launch_cwd.as_deref());
    #[cfg(target_os = "linux")]
    let tool_sandbox_runtime = if let Some(command_policies) = flags
        .command_policies
        .as_ref()
        .filter(|config| config.is_active())
    {
        let runtime = crate::tool_sandbox::PreparedToolSandboxRuntime::prepare(
            crate::tool_sandbox::ToolSandboxPrepare {
                config: command_policies,
                session_socket_auth: flags.session_socket_auth,
                initial_program: &resolved_program,
                resolved_command_binaries: flags.resolved_command_binaries.as_ref(),
                audit_context: crate::tool_sandbox::ToolSandboxAuditContext::new(
                    flags.profile_display_name.clone(),
                    flags.redaction_policy.clone(),
                ),
                allowed_commands: caps.allowed_commands(),
                blocked_commands: caps.blocked_commands(),
                outer_caps: &caps,
                deny_paths: &deny_paths,
                approval_sockets: &approval_sockets,
                policy_root: &requested_workdir,
                proxy_credentials: &tool_sandbox_proxy_credentials,
                reserved_proxy_ports: &reserved_proxy_ports,
                scoped_proxy_env_vars: &scoped_proxy_env_vars,
                proxy_trust_bundle_paths: &tool_sandbox_trust_bundle_paths,
                shared_broker: Some(shared_broker.clone()),
                deny_vsock: flags.host.is_some(),
                host_approval: flags
                    .host
                    .as_ref()
                    .map(|host| std::sync::Arc::new(crate::host_approval::HostApproval::new(host))),
            },
        )?;
        runtime.grant_outer_caps(&mut caps)?;
        Some(runtime)
    } else {
        None
    };
    #[cfg(target_os = "macos")]
    let tool_sandbox_runtime = if let Some(command_policies) = flags
        .command_policies
        .as_ref()
        .filter(|config| config.is_active())
    {
        let runtime = crate::tool_sandbox::PreparedToolSandboxRuntime::prepare(
            crate::tool_sandbox::ToolSandboxPrepare {
                config: command_policies,
                session_socket_auth: flags.session_socket_auth,
                resolved_command_binaries: flags.resolved_command_binaries.as_ref(),
                audit_context: crate::tool_sandbox::ToolSandboxAuditContext::new(
                    flags.profile_display_name.clone(),
                    flags.redaction_policy.clone(),
                ),
                allowed_commands: caps.allowed_commands(),
                blocked_commands: caps.blocked_commands(),
                outer_caps: &caps,
                deny_paths: &deny_paths,
                approval_sockets: &approval_sockets,
                bypass_protection_paths: &flags.bypass_protection_paths,
                policy_root: &requested_workdir,
                proxy_credentials: &tool_sandbox_proxy_credentials,
                reserved_proxy_ports: &reserved_proxy_ports,
                scoped_proxy_env_vars: &scoped_proxy_env_vars,
                proxy_trust_bundle_paths: &tool_sandbox_trust_bundle_paths,
                shared_broker: Some(shared_broker),
            },
        )?;
        runtime.grant_outer_caps(&mut caps)?;
        Some(runtime)
    } else {
        None
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let tool_sandbox_runtime: Option<crate::tool_sandbox::PreparedToolSandboxRuntime> = None;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let tool_sandbox_initial_shim = tool_sandbox_runtime
        .as_ref()
        .and_then(|runtime| runtime.shim_for_initial_command(&program_display))
        .map(std::path::Path::to_path_buf);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let exec_resolved_program = tool_sandbox_initial_shim
        .clone()
        .unwrap_or_else(|| resolved_program.clone());
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let exec_resolved_program = resolved_program.clone();

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(runtime) = tool_sandbox_runtime.as_ref()
        && let Some(err) = runtime.validate_initial_exec(&program_display, &resolved_program)?
    {
        return Err(err);
    }

    let executable_identity = if matches!(strategy, exec_strategy::ExecStrategy::Supervised) {
        Some(compute_executable_identity(&exec_resolved_program)?)
    } else {
        None
    };
    let audit_signer = prepare_audit_signer(rollback.audit_sign_key.as_deref())?;
    if audit_signer.is_some() && !matches!(strategy, exec_strategy::ExecStrategy::Supervised) {
        return Err(NonoError::ConfigParse(
            "--audit-sign-key requires supervised execution".to_string(),
        ));
    }

    // `caps` is final here: the proxy and tool-sandbox grants are in. Check
    // before the sandbox applies and before any approval can be requested.
    crate::approval_runtime::reject_child_replaceable_approval_sockets(&caps, &approval_sockets)?;

    apply_pre_fork_sandbox(
        strategy,
        &caps,
        flags.silent,
        #[cfg(target_os = "linux")]
        flags.sandbox_policy,
        #[cfg(target_os = "linux")]
        flags.host.is_some(),
    )?;

    // Session id shared across before- and after-hook so paired setup/teardown
    // scripts see the same NONO_SESSION_ID. Only allocated when at least one
    // hook is configured.
    let hook_session_id: Option<String> =
        (flags.session_hooks.before.is_some() || flags.session_hooks.after.is_some()).then(|| {
            std::env::var(DETACHED_SESSION_ID_ENV)
                .ok()
                .filter(|id| !id.is_empty())
                .unwrap_or_else(session::generate_session_id)
        });

    // ---- Before-hook execution (Unix-only) ----
    #[cfg(unix)]
    let hook_env_vars_owned: Vec<(String, String)> = flags
        .session_hooks
        .before
        .as_ref()
        .zip(hook_session_id.as_deref())
        .map(|(before, session_id)| {
            match hook_runtime::execute_before_hook(before, session_id, &current_dir) {
                Ok(env) => {
                    if !env.is_empty() {
                        info!(
                            "Before-hook exported {} env vars (script: {})",
                            env.len(),
                            before.script.display()
                        );
                    }
                    env
                }
                Err(e) => {
                    warn!("Before-hook failed (continuing): {e}");
                    Vec::new()
                }
            }
        })
        .unwrap_or_default();
    #[cfg(not(unix))]
    let hook_env_vars_owned: Vec<(String, String)> = Vec::new();

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let brokered_secret_env_vars = if let Some(runtime) = tool_sandbox_runtime.as_ref() {
        runtime.broker_secret_env_vars(&loaded_secrets)?
    } else {
        Vec::new()
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut env_vars: Vec<(&str, &str)> = if tool_sandbox_runtime.is_some() {
        brokered_secret_env_vars
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect()
    } else {
        loaded_secrets
            .iter()
            .map(|secret| (secret.env_var.as_str(), secret.value.as_str()))
            .collect()
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let mut env_vars: Vec<(&str, &str)> = loaded_secrets
        .iter()
        .map(|secret| (secret.env_var.as_str(), secret.value.as_str()))
        .collect();
    for (key, value) in &proxy_env_vars {
        env_vars.push((key.as_str(), value.as_str()));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let tool_sandbox_env_vars = tool_sandbox_runtime
        .as_ref()
        .map(crate::tool_sandbox::PreparedToolSandboxRuntime::env_overrides)
        .unwrap_or_default();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    for (key, value) in &tool_sandbox_env_vars {
        env_vars.push((key.as_str(), value.as_str()));
    }

    // Hook env vars have lowest priority: prepend so secrets and proxy override.
    for (key, value) in hook_env_vars_owned.iter().rev() {
        env_vars.insert(0, (key.as_str(), value.as_str()));
    }

    let threading = select_threading_context(
        !loaded_secrets.is_empty(),
        network.is_proxy_active(),
        trust.scan_performed,
        trust.interception_active,
    );

    info!(
        "Executing with strategy: {:?}, threading: {:?}",
        strategy, threading
    );

    #[cfg(target_os = "linux")]
    let seccomp_proxy_fallback = {
        let needs_proxy = matches!(caps.network_mode(), nono::NetworkMode::ProxyOnly { .. });
        // Landlock policy opts out of seccomp-notify entirely (see its docs);
        // honor that even though it leaves ProxyOnly's destination check unenforced.
        let no_seccomp_fallback = matches!(
            flags.sandbox_policy,
            crate::profile::LinuxSandboxPolicy::External
                | crate::profile::LinuxSandboxPolicy::Landlock
        );
        if no_seccomp_fallback {
            false
        } else if needs_proxy && nono::is_wsl2() {
            let needs_seccomp_fallback = !Sandbox::detect_abi()
                .ok()
                .is_some_and(|abi| abi.has_network());
            if needs_seccomp_fallback {
                match flags.wsl2_proxy_policy {
                    crate::profile::Wsl2ProxyPolicy::Error => {
                        return Err(NonoError::SandboxInit(
                            "WSL2: proxy-only network mode cannot be kernel-enforced. \
                             seccomp user notification returns EBUSY on WSL2 and Landlock V4 \
                             (per-port TCP filtering) is not available on this kernel.\n\n\
                             The sandboxed process would be able to bypass the credential proxy \
                             and open arbitrary outbound connections.\n\n\
                             To allow degraded execution (credential proxy without network lockdown), \
                             set wsl2_proxy_policy: \"insecure_proxy\" in your profile's security config.\n\n\
                             See: https://nono.sh/docs/cli/internals/wsl2"
                                .to_string(),
                        ));
                    }
                    crate::profile::Wsl2ProxyPolicy::InsecureProxy => {
                        eprintln!(
                            "  [nono] WARNING: WSL2 insecure proxy mode — credential proxy active \
                             but network is NOT kernel-enforced. The sandboxed process can bypass \
                             the proxy and open arbitrary outbound connections."
                        );
                    }
                }
            }
            false
        } else if needs_proxy {
            // Landlock's AccessNet filters by port only, never by destination
            // address, on any ABI version — so this must always run, not just
            // as a pre-V4 fallback, or the proxy's host allowlist is bypassable.
            true
        } else {
            false
        }
    };

    // Opt-in namespace isolation: validated against the final network mode
    // and probed on this host before anything is forked. Never downgraded.
    #[cfg(target_os = "linux")]
    let namespaces = if flags.isolate.is_empty() {
        None
    } else {
        Some(crate::isolation::prepare_namespaces(&flags.isolate, &caps)?)
    };
    // The mount mask is built from the final capability set, so every grant
    // (including the sandbox state file) is re-bound through the masks.
    #[cfg(target_os = "linux")]
    let mount_mask = if namespaces
        .as_ref()
        .is_some_and(nono::NamespaceSpec::has_mounts)
    {
        let plan = crate::isolation::prepare_mount_mask(&flags.isolate, &caps, &requested_workdir)?;
        crate::output::print_mount_mask(&plan, flags.silent);
        crate::isolation::reject_hidden_workdir(&plan, &current_dir)?;
        // Record exactly what this plan masks and re-binds, so `nono why
        // --self` answers from the applied plan rather than recomputing it.
        if let Some(CapabilityStateFile { path, file, state }) = cap_file.as_mut()
            && let Some(isolation) = state.isolation.as_mut()
        {
            (isolation.masked_paths, isolation.rebound_paths) = crate::isolation::mount_view(&plan);
            if let Err(error) = state.rewrite(file, path) {
                warn!("cannot record the mount mask in the sandbox state file: {error}");
            }
        }
        Some(plan)
    } else {
        None
    };

    // With `linux.isolate.loopback` the validated network namespace confines
    // TCP to its own loopback, so the supervisor's connect destination check
    // (which allows only localhost:<proxy port>) is lifted with the Landlock
    // TCP rules. Derived from the probed spec, never from the request alone.
    #[cfg(target_os = "linux")]
    let seccomp_proxy_fallback = seccomp_proxy_fallback
        && !namespaces
            .as_ref()
            .is_some_and(|spec| spec.has_network() && spec.loopback_tcp_enabled());

    #[cfg(target_os = "linux")]
    if flags.af_unix_mediation.is_pathname() && nono::sandbox::is_wsl2() {
        return Err(NonoError::SandboxInit(
            "WSL2: linux.af_unix_mediation = \"pathname\" requires seccomp user notification, \
             but WSL2 reports EBUSY for seccomp notify listeners. Disable AF_UNIX mediation or \
             run on native Linux."
                .to_string(),
        ));
    }

    #[cfg(target_os = "linux")]
    if flags.proc_comm_notify && nono::sandbox::is_wsl2() {
        return Err(NonoError::SandboxInit(
            "WSL2: NVIDIA GPU thread-name mediation requires seccomp user notification, \
             but WSL2 reports EBUSY for seccomp notify listeners. Disable --allow-gpu \
             or run on native Linux."
                .to_string(),
        ));
    }

    let config = exec_strategy::ExecConfig {
        command: &command,
        resolved_program: &exec_resolved_program,
        caps: &caps,
        env_vars,
        cap_file: &cap_file_path,
        current_dir: &current_dir,
        child_pwd: child_pwd.as_deref(),
        host_pwd: host_pwd.as_deref(),
        no_diagnostics: flags.no_diagnostics || flags.silent,
        diagnostics_json: flags.diagnostics_json,
        proxy_diagnostics: proxy_handle.as_ref().and_then(|handle| {
            let diagnostics = handle.diagnostics();
            if diagnostics.is_empty() {
                None
            } else {
                Some(diagnostics)
            }
        }),
        diagnostic_verbosity: flags.diagnostic_verbosity,
        threading,
        protected_paths: &trust.protected_paths,
        profile_save_base: flags
            .session
            .profile_name
            .as_deref()
            .or(recommended_profile_ref),
        ignored_denial_paths: &flags.ignored_denial_paths,
        suppressed_system_service_operations: &flags.suppressed_system_service_operations,
        show_approval_view: flags.show_approval_view,
        startup_timeout: flags
            .startup_timeout_secs
            .filter(|&secs| secs > 0)
            .map(|secs| exec_strategy::StartupTimeoutConfig {
                timeout: Duration::from_secs(secs),
                program: recommended_program_name,
                recommended_profile: known_pack_profile.map(|(pack_ref, _)| pack_ref),
            }),
        #[cfg(target_os = "linux")]
        seccomp_policy: exec_strategy::SeccompPolicy {
            capability_elevation: flags.capability_elevation,
            proxy_fallback: seccomp_proxy_fallback,
            af_unix_mediation: flags.af_unix_mediation.is_pathname(),
            proc_comm_notify: flags.proc_comm_notify,
        },
        #[cfg(target_os = "linux")]
        sandbox_policy: flags.sandbox_policy,
        #[cfg(target_os = "linux")]
        deny_vsock: flags.host.is_some(),
        #[cfg(target_os = "linux")]
        namespaces,
        #[cfg(target_os = "linux")]
        mount_mask: mount_mask.as_ref(),
        #[cfg(target_os = "linux")]
        scoped_proxy_handles: &scoped_proxy_handles,
        allowed_env_vars: flags.allowed_env_vars,
        denied_env_vars: flags.denied_env_vars,
        case_insensitive_env_vars: flags.case_insensitive_env_vars,
        set_vars: flags.set_vars.unwrap_or_default(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        tool_sandbox_runtime: tool_sandbox_runtime.as_ref(),
    };

    match strategy {
        exec_strategy::ExecStrategy::Direct => {
            // Direct execution has no supervisor to record the terminal.
            crate::terminal_capture::check_unsupervised(flags.session_recording.as_ref())?;
            exec_strategy::execute_direct(&config)?;
            unreachable!("execute_direct only returns on error");
        }
        exec_strategy::ExecStrategy::Supervised => {
            let command_display: Vec<String> = command
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            // Look up the approval backend for supervised file/capability
            // prompts. It lives under the profile `security` section, kept
            // separate from `command_policies` so it does not switch on
            // command mediation. Fail closed: if a backend is configured but cannot
            // be built or picked, error out — never quietly drop back to the
            // terminal prompt. Nothing configured returns `None`, keeping the
            // prompt.
            let default_approval_backend = flags
                .approval_defaults
                .as_ref()
                .and_then(|d| d.backend.clone());
            // With a host, every decision is the host's: the profile's
            // backends run there, and the host connection answers
            // concurrently.
            let (approval_backend, concurrent_approvals) = match &flags.host {
                Some(host) => (
                    Some(
                        std::sync::Arc::new(crate::host_approval::HostApproval::new(host))
                            as std::sync::Arc<dyn nono::ApprovalBackend>,
                    ),
                    true,
                ),
                None => (
                    crate::approval_runtime::resolve_supervised_approval_backend(
                        &flags.approval_backends,
                        default_approval_backend.clone(),
                    )?,
                    crate::approval_runtime::supervised_backend_is_concurrent(
                        &flags.approval_backends,
                        default_approval_backend.as_deref(),
                    ),
                ),
            };
            let exit_result = execute_supervised_runtime(SupervisedRuntimeContext {
                session_socket_auth: flags.session_socket_auth,
                config: &config,
                caps: &caps,
                deny_paths: &deny_paths,
                command: &command_display,
                session,
                rollback,
                trust,
                proxy,
                proxy_handle: proxy_handle.as_ref(),
                executable_identity: executable_identity.as_ref(),
                audit_signer: audit_signer.as_ref(),
                redaction_policy: &flags.redaction_policy,
                approval_backend,
                concurrent_approvals,
                #[cfg(target_os = "linux")]
                network_denial_audit: flags.network_denial_audit,
                silent: flags.silent,
                secret_registry,
                session_recording: flags.session_recording.clone(),
            });

            // Runtime dir cleanup must run on both Ok and Err paths because
            // `process::exit` (below for Ok, in main.rs for Err) bypasses Drop
            // chains, leaking the per-invocation /run/user/$UID/nono-tool-sandbox-* or
            // /tmp/nono-tool-sandbox-* dir otherwise.
            if let Some(rt) = tool_sandbox_runtime.as_ref() {
                rt.cleanup_runtime_dir();
            }

            let exit_code = exit_result?;

            // ---- After-hook execution (Unix-only) ----
            #[cfg(unix)]
            if let (Some(after), Some(session_id)) = (
                flags.session_hooks.after.as_ref(),
                hook_session_id.as_deref(),
            ) && let Err(e) =
                hook_runtime::execute_after_hook(after, session_id, &current_dir, exit_code)
            {
                warn!("After-hook failed: {e}");
            }

            cleanup_capability_state_file(&cap_file_path);
            drop(config);
            drop(loaded_secrets);
            // `std::process::exit` does NOT run destructors, so we must drop
            // the proxy handle explicitly to fire its `Drop` impl — that's
            // what removes the TLS-intercept trust bundle and its parent
            // session directory under `~/.nono/sessions/`. Without this
            // every supervised-mode session leaks a file + directory.
            drop(proxy_handle);
            drop(scoped_proxy_handles);
            crate::tool_sandbox::log_main_total();
            std::process::exit(exit_code);
        }
    }
}

fn validate_command_policy_execution_support() -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(NonoError::UnsupportedPlatform(
            "command policies are only supported on Linux and macOS".to_string(),
        ))
    }
}

/// A written sandbox state file, kept open so launch-time facts decided after
/// it was granted (the applied mount mask) can still be recorded in it.
struct CapabilityStateFile {
    path: std::path::PathBuf,
    // Only the Linux mount mask is recorded after the file is written.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    file: std::fs::File,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    state: sandbox_state::SandboxState,
}

fn write_capability_state_file(
    caps: &CapabilitySet,
    bypass_protection_paths: &[crate::policy::AppliedBypass],
    deny_paths: &[std::path::PathBuf],
    allowed_domains: &[String],
    denied_domains: &[String],
    domain_endpoints: &[sandbox_state::DomainEndpointState],
    flags: &ExecutionFlags,
) -> Option<CapabilityStateFile> {
    let mut state = sandbox_state::SandboxState::from_caps_with_denies(
        caps,
        bypass_protection_paths,
        deny_paths,
        allowed_domains,
        denied_domains,
        domain_endpoints,
    );
    state.network_approvals = flags
        .network
        .proxy_options()
        .is_some_and(|proxy| !proxy.network_approval_backends.is_empty());
    #[cfg(target_os = "linux")]
    let linux_af_unix_mediation = flags.af_unix_mediation.is_pathname();
    #[cfg(not(target_os = "linux"))]
    let linux_af_unix_mediation = false;
    state.pathname_socket_enforcement =
        sandbox_state::pathname_socket_enforcement(linux_af_unix_mediation);
    #[cfg(target_os = "linux")]
    if !flags.isolate.is_empty() {
        state.isolation = Some(sandbox_state::IsolationState {
            namespaces: flags
                .isolate
                .labels()
                .into_iter()
                .map(str::to_string)
                .collect(),
            // Filled in from the applied plan once it is built.
            masked_paths: Vec::new(),
            rebound_paths: Vec::new(),
        });
    }

    for _ in 0..8 {
        let cap_file = next_capability_state_file_path();
        match state.create_file(&cap_file) {
            Ok(file) => {
                return Some(CapabilityStateFile {
                    path: cap_file,
                    file,
                    state,
                });
            }
            Err(NonoError::ConfigWrite { source, .. })
                if source.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                continue;
            }
            Err(e) => {
                error!(
                    "Failed to write capability state file: {}. \
                     Sandboxed processes will not be able to query their own capabilities using 'nono why --self'.",
                    e
                );
                if !flags.silent {
                    eprintln!(
                        "  WARNING: Capability state file could not be written.\n  \
                         The sandbox is active, but 'nono why --self' will not work inside this sandbox."
                    );
                }
                return None;
            }
        }
    }

    error!(
        "Failed to allocate a unique capability state file after repeated collisions. \
         Sandboxed processes will not be able to query their own capabilities using 'nono why --self'."
    );
    if !flags.silent {
        eprintln!(
            "  WARNING: Capability state file could not be written.\n  \
             The sandbox is active, but 'nono why --self' will not work inside this sandbox."
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        child_pwd_for, compute_executable_identity, recommended_pack_profile,
        validate_command_policy_execution_support,
    };
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::Path;

    #[test]
    fn child_pwd_for_relative_workdir_is_absolute() {
        // `--workdir ./my-project`: the spelling reaches us unresolved, so
        // preferring it verbatim would hand the child a relative `$PWD`.
        let pwd = child_pwd_for(
            Path::new("./my-project"),
            Path::new("/abs/cwd/my-project"),
            Path::new("/abs/cwd/my-project"),
            Some(Path::new("/abs/cwd")),
        );
        assert_eq!(pwd.as_deref(), Some(Path::new("/abs/cwd/my-project")));
    }

    #[test]
    fn child_pwd_for_spells_relative_and_absolute_workdirs_alike() {
        // `/abs/cwd/link` resolves elsewhere, so both spellings of the same
        // directory must reach the child as the logical path, not the resolved
        // one. Anchoring the relative spelling to the launch dir is what keeps
        // the two forms from disagreeing.
        let canonical = Path::new("/private/tmp/real");
        for spelt in ["./link", "link", "/abs/cwd/link"] {
            let pwd = child_pwd_for(
                Path::new(spelt),
                canonical,
                canonical,
                Some(Path::new("/abs/cwd")),
            );
            assert_eq!(
                pwd.as_deref(),
                Some(Path::new("/abs/cwd/link")),
                "spelling {spelt} should reach the child as /abs/cwd/link"
            );
        }
    }

    #[test]
    fn child_pwd_for_falls_back_when_the_launch_dir_is_unknown() {
        // `getcwd` failed, so a relative spelling cannot be anchored and the
        // child is told where it actually starts.
        let canonical = Path::new("/private/tmp/real");
        assert_eq!(
            child_pwd_for(Path::new("./link"), canonical, canonical, None).as_deref(),
            Some(canonical)
        );
        // An absolute spelling needs no anchor, so it still survives.
        assert_eq!(
            child_pwd_for(Path::new("/tmp/link"), canonical, canonical, None).as_deref(),
            Some(Path::new("/tmp/link"))
        );
    }

    #[test]
    fn child_pwd_for_keeps_absolute_spelling_of_symlinked_workdir() {
        // `--workdir /tmp/link` where the link resolves elsewhere: keep the
        // logical path, as a shell would.
        let pwd = child_pwd_for(
            Path::new("/tmp/link"),
            Path::new("/private/tmp/real"),
            Path::new("/private/tmp/real"),
            Some(Path::new("/abs/cwd")),
        );
        assert_eq!(pwd.as_deref(), Some(Path::new("/tmp/link")));
    }

    #[test]
    fn child_pwd_for_uses_start_dir_when_workdir_is_not_covered() {
        // `execution_start_dir` fell back to `/` because the capability set does
        // not cover the requested directory; `$PWD` must name where the child
        // actually lands.
        let pwd = child_pwd_for(
            Path::new("/abs/cwd/my-project"),
            Path::new("/abs/cwd/my-project"),
            Path::new("/"),
            Some(Path::new("/abs/cwd")),
        );
        assert_eq!(pwd.as_deref(), Some(Path::new("/")));
    }

    #[test]
    fn child_pwd_for_leaves_env_alone_when_child_stays_in_launch_dir() {
        let start = Path::new("/private/tmp/project");
        assert_eq!(
            child_pwd_for(start, start, start, Some(start)),
            None,
            "same directory, no rewrite"
        );

        assert_eq!(
            child_pwd_for(Path::new("."), start, start, Some(start)),
            None
        );
    }

    #[test]
    fn child_pwd_for_normalizes_noise_in_the_workdir_spelling() {
        // `/tmp/link` resolves elsewhere, so the expected values differ from the
        // start dir: each case can only pass by normalizing the spelling, not by
        // falling back to the directory the child actually lands in.
        let canonical = Path::new("/private/tmp/real");
        let cases = [
            ("/tmp/./link/", "/tmp/link"),
            ("/tmp//link", "/tmp/link"),
            ("/tmp/link/.", "/tmp/link"),
        ];
        for (spelt, expected) in cases {
            let pwd = child_pwd_for(
                Path::new(spelt),
                canonical,
                canonical,
                Some(Path::new("/abs/cwd")),
            );
            assert_eq!(
                pwd.as_deref().map(Path::as_os_str),
                Some(std::ffi::OsStr::new(expected)),
                "spelling {spelt} should reach the child as {expected}"
            );
        }
    }

    #[test]
    fn child_pwd_for_discards_parent_dir_spelling() {
        // `..` cannot be normalized away without resolving symlinks, so the
        // spelling is dropped in favour of where the child actually starts —
        // including when the `..` only appears once the relative spelling has
        // been anchored to the launch dir.
        let canonical = Path::new("/private/tmp/real");
        for spelt in ["/tmp/other/../link", "../link", "./other/../link"] {
            let pwd = child_pwd_for(
                Path::new(spelt),
                canonical,
                canonical,
                Some(Path::new("/abs/cwd")),
            );
            assert_eq!(
                pwd.as_deref(),
                Some(canonical),
                "spelling {spelt} should not reach the child"
            );
        }
    }

    #[test]
    fn recommended_pack_profile_matches_known_agent_commands() {
        assert_eq!(
            recommended_pack_profile(Path::new("/usr/local/bin/claude")),
            Some(("nolabs-ai/claude", &[] as &[&str]))
        );
        assert_eq!(
            recommended_pack_profile(Path::new("/usr/local/bin/codex")),
            Some(("nolabs-ai/codex", &[] as &[&str]))
        );
        assert_eq!(
            recommended_pack_profile(Path::new("/usr/local/bin/opencode")),
            Some(("nolabs-ai/opencode", &["--standalone"] as &[&str]))
        );
    }

    #[test]
    fn recommended_pack_profile_ignores_unknown_commands() {
        assert_eq!(recommended_pack_profile(Path::new("/usr/bin/env")), None);
    }

    #[test]
    fn compute_executable_identity_hashes_canonical_binary_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let binary = dir.path().join("tool");
        fs::write(&binary, b"#!/bin/sh\necho hello\n").expect("write binary");

        let identity = compute_executable_identity(&binary).expect("compute identity");
        let expected = Sha256::digest(b"#!/bin/sh\necho hello\n");

        assert_eq!(
            identity.resolved_path,
            binary.canonicalize().expect("canonical")
        );
        assert_eq!(identity.sha256.as_bytes(), &<[u8; 32]>::from(expected));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn command_policy_execution_supported_on_current_platform() {
        assert!(validate_command_policy_execution_support().is_ok());
    }
}
