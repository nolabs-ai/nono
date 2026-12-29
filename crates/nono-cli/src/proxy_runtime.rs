use crate::cli::SandboxArgs;

pub(crate) mod oauth_store;

use crate::command_policy::{
    CommandCredentialGrantConfig, CommandCredentialType, CommandFromConfig, CommandPoliciesConfig,
    CommandSandboxConfig, EndpointPolicyConfig, PolicyDecision, PolicyDecisionConfig,
};
use crate::launch_runtime::{
    CredentialProxyIntent, DomainFilterIntent, EndpointFilterIntent, NetworkIntent, OpenUrlIntent,
    ProxyLaunchOptions, TlsInterceptIntent, UpstreamProxyIntent,
};
use crate::network_policy;
use crate::sandbox_prepare::{PreparedSandbox, validate_external_proxy_bypass};
#[cfg(not(target_os = "macos"))]
use nono::AccessMode;
use nono::{CapabilitySet, NonoError, Result};
use nono_proxy::config::{
    EndpointPolicyConfig as ProxyEndpointPolicyConfig,
    EndpointPolicyDecision as ProxyEndpointPolicyDecision,
    EndpointPolicyDefault as ProxyEndpointPolicyDefault,
    EndpointPolicyRule as ProxyEndpointPolicyRule, InjectMode,
};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

pub(crate) struct ActiveProxyRuntime {
    pub(crate) env_vars: Vec<(String, String)>,
    pub(crate) tool_sandbox_proxy_credentials: BTreeSet<String>,
    pub(crate) scoped_proxy_env_vars: BTreeMap<String, Vec<(String, String)>>,
    pub(crate) tool_sandbox_trust_bundle_paths: Vec<std::path::PathBuf>,
    pub(crate) handle: Option<nono_proxy::server::ProxyHandle>,
    pub(crate) scoped_handles: Vec<nono_proxy::server::ProxyHandle>,
    /// Host environment variables consumed by active `env://` credential
    /// routes. The sandboxed child must not inherit them, even when the route's
    /// phantom destination is a different variable.
    pub(crate) scrub_env_vars: Vec<String>,
    /// What credential providers did to the session's domain allowlist.
    pub(crate) provider_network_effect: Option<ProviderNetworkEffect>,
}

type ScopedProxyRuntimes = (
    BTreeMap<String, Vec<(String, String)>>,
    Vec<nono_proxy::server::ProxyHandle>,
);

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct EffectiveProxySettings {
    pub(crate) network_profile: Option<String>,
    pub(crate) allow_domain: Vec<crate::profile::AllowDomainEntry>,
    pub(crate) deny_domain: Vec<String>,
    pub(crate) credentials: Vec<String>,
    pub(crate) no_proxy: Vec<String>,
}

#[derive(Debug, Clone)]
enum ResolvedCredentialCaptureSource {
    Command {
        command_path: PathBuf,
        args: Vec<String>,
    },
    Provider {
        command_path: PathBuf,
        args: Vec<String>,
        config: serde_json::Value,
    },
}

#[derive(Debug, Clone)]
struct ResolvedCredentialCaptureEntry {
    source: ResolvedCredentialCaptureSource,
    timeout: Duration,
    ttl: Duration,
    cache_path_regex: Option<Regex>,
    stdin_mode: crate::profile::CredentialCaptureStdinMode,
    output_format: crate::profile::CredentialCaptureOutputFormat,
    allow_headers: HashSet<String>,
    interactive: bool,
    stdio: bool,
    inherit_stdin: bool,
    open_urls: Option<CaptureOpenUrlPolicy>,
    allow_launch_services: bool,
}

#[derive(Debug, Clone)]
struct CaptureOpenUrlPolicy {
    allow_origins: Vec<String>,
    allow_localhost: bool,
}

#[derive(Debug)]
struct CachedCapturedCredential {
    material: nono_proxy::capture::CredentialCaptureMaterial,
    stdout_bytes: usize,
    expires_at: Instant,
}

#[derive(Debug)]
struct CaptureErrorDetails {
    action: &'static str,
    exit_status: Option<i32>,
    duration: Duration,
    stdout_bytes: Option<usize>,
    stderr_redacted: Option<String>,
    reason: Option<String>,
}

impl CaptureErrorDetails {
    fn new(action: &'static str, duration: Duration) -> Self {
        Self {
            action,
            exit_status: None,
            duration,
            stdout_bytes: None,
            stderr_redacted: None,
            reason: None,
        }
    }

    fn exit_status(mut self, exit_status: Option<i32>) -> Self {
        self.exit_status = exit_status;
        self
    }

    fn stdout_bytes(mut self, stdout_bytes: usize) -> Self {
        self.stdout_bytes = Some(stdout_bytes);
        self
    }

    fn stderr_redacted(mut self, stderr_redacted: Option<String>) -> Self {
        self.stderr_redacted = stderr_redacted;
        self
    }

    fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

#[derive(Debug)]
struct ProxyCredentialCaptureBackend {
    session_socket_auth: bool,
    session_id: String,
    entries: HashMap<String, ResolvedCredentialCaptureEntry>,
    cache: Mutex<HashMap<String, CachedCapturedCredential>>,
    active: Mutex<HashSet<String>>,
    active_cv: Condvar,
    redaction_policy: nono::ScrubPolicy,
    /// The sandbox's write policy, used to strip sandbox-writable
    /// directories from PATH before the credential-capture browser helper
    /// (an unsandboxed host-side process) resolves `open`/`xdg-open`.
    outer_caps: CapabilitySet,
    /// Session secret registry (NEP-0010 §3.1). Every successfully captured
    /// value is registered so terminal recordings can redact it.
    secret_registry: Option<nono_proxy::SecretRegistry>,
}

struct ActiveCaptureGuard<'a> {
    active: &'a Mutex<HashSet<String>>,
    active_cv: &'a Condvar,
    key: String,
}

impl Drop for ActiveCaptureGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.lock() {
            active.remove(&self.key);
            self.active_cv.notify_all();
        }
    }
}

struct CaptureBrowserBridge {
    socket_path: PathBuf,
    shim: CaptureBrowserShim,
    _listener_dir: tempfile::TempDir,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for CaptureBrowserBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct CaptureBrowserShim {
    dir: tempfile::TempDir,
    launcher: PathBuf,
}

impl ResolvedCredentialCaptureSource {
    fn command_path(&self) -> &Path {
        match self {
            Self::Command { command_path, .. } | Self::Provider { command_path, .. } => {
                command_path
            }
        }
    }

    fn args(&self) -> &[String] {
        match self {
            Self::Command { args, .. } | Self::Provider { args, .. } => args,
        }
    }

    fn is_provider(&self) -> bool {
        matches!(self, Self::Provider { .. })
    }
}

impl ProxyCredentialCaptureBackend {
    fn new(
        entries: &HashMap<String, crate::profile::CredentialCaptureEntry>,
        session_id: String,
        outer_caps: CapabilitySet,
        session_socket_auth: bool,
    ) -> Result<Self> {
        let mut resolved = HashMap::new();
        for (name, entry) in entries {
            let source = if let Some(provider) = &entry.provider {
                let Some(command) = provider.command.first() else {
                    return Err(NonoError::ConfigParse(format!(
                        "credential_capture.{name}.provider.command must not be empty"
                    )));
                };
                let command_path = match resolve_capture_command(command, &outer_caps)? {
                    CaptureCommandResolution::Resolved(path) => path,
                    CaptureCommandResolution::Unavailable(reason) => {
                        warn!(
                            "credential_capture.{name}: {reason}; skipping (cmd://{name} routes are unavailable until the helper is installed)"
                        );
                        continue;
                    }
                };
                ResolvedCredentialCaptureSource::Provider {
                    command_path,
                    args: provider
                        .command
                        .iter()
                        .skip(1)
                        .map(|arg| crate::policy::expand_env_vars(arg))
                        .collect(),
                    config: provider.config.clone(),
                }
            } else {
                let Some(command) = entry.command.first() else {
                    return Err(NonoError::ConfigParse(format!(
                        "credential_capture.{name}.command must not be empty"
                    )));
                };
                let command_path = match resolve_capture_command(command, &outer_caps)? {
                    CaptureCommandResolution::Resolved(path) => path,
                    CaptureCommandResolution::Unavailable(reason) => {
                        warn!(
                            "credential_capture.{name}: {reason}; skipping (cmd://{name} routes are unavailable until the helper is installed)"
                        );
                        continue;
                    }
                };
                ResolvedCredentialCaptureSource::Command {
                    command_path,
                    args: entry
                        .command
                        .iter()
                        .skip(1)
                        .map(|arg| crate::policy::expand_env_vars(arg))
                        .collect(),
                }
            };
            let interaction = entry.interaction.as_ref();
            let open_urls = interaction.and_then(|interaction| {
                interaction
                    .open_urls
                    .as_ref()
                    .map(|open_urls| CaptureOpenUrlPolicy {
                        allow_origins: open_urls.allow_origins.clone(),
                        allow_localhost: open_urls.allow_localhost,
                    })
            });
            let stdio = interaction.is_some_and(|interaction| interaction.stdio);
            let inherit_stdin = interaction.is_some_and(|interaction| interaction.stdin);
            let allow_launch_services =
                interaction.is_some_and(|interaction| interaction.allow_launch_services);
            resolved.insert(
                name.clone(),
                ResolvedCredentialCaptureEntry {
                    source,
                    timeout: Duration::from_secs(entry.timeout_secs.unwrap_or(5)),
                    ttl: Duration::from_secs(
                        entry.cache_ttl_secs.or(entry.ttl_secs).unwrap_or(900),
                    ),
                    cache_path_regex: entry
                        .cache_path_regex
                        .as_deref()
                        .map(Regex::new)
                        .transpose()
                        .map_err(|err| {
                            NonoError::ConfigParse(format!(
                                "credential_capture.{name}.cache_path_regex is invalid: {err}"
                            ))
                        })?,
                    stdin_mode: entry.stdin,
                    output_format: credential_capture_output_format(&entry.output),
                    allow_headers: credential_capture_allow_headers(&entry.output),
                    interactive: stdio || open_urls.is_some() || allow_launch_services,
                    stdio,
                    inherit_stdin,
                    open_urls,
                    allow_launch_services,
                },
            );
        }
        Ok(Self {
            session_id,
            session_socket_auth,
            entries: resolved,
            cache: Mutex::new(HashMap::new()),
            active: Mutex::new(HashSet::new()),
            active_cv: Condvar::new(),
            redaction_policy: nono::ScrubPolicy::secure_default(),
            outer_caps,
            secret_registry: None,
        })
    }

    fn with_secret_registry(mut self, registry: Option<nono_proxy::SecretRegistry>) -> Self {
        self.secret_registry = registry;
        self
    }

    fn capture_cache_scope(
        entry: &ResolvedCredentialCaptureEntry,
        request: &nono_proxy::capture::CredentialCaptureRequest,
    ) -> String {
        if let Some(regex) = &entry.cache_path_regex
            && let Some(captures) = regex.captures(&request.request_path)
            && let Some(scope) = captures.get(1).or_else(|| captures.get(0))
        {
            return scope.as_str().to_string();
        }
        request.request_host.clone()
    }

    fn capture_cache_key(
        request: &nono_proxy::capture::CredentialCaptureRequest,
        cache_scope: &str,
    ) -> String {
        format!(
            "{}\0{}\0{}",
            request.credential_name, request.request_host, cache_scope
        )
    }

    fn try_enter_capture(
        &self,
        key: &str,
    ) -> std::result::Result<Option<ActiveCaptureGuard<'_>>, String> {
        let mut active = self
            .active
            .lock()
            .map_err(|_| "credential capture active-set lock poisoned".to_string())?;
        if !active.insert(key.to_string()) {
            return Ok(None);
        }
        Ok(Some(ActiveCaptureGuard {
            active: &self.active,
            active_cv: &self.active_cv,
            key: key.to_string(),
        }))
    }

    fn wait_for_active_capture(&self, key: &str) -> std::result::Result<(), String> {
        let mut active = self
            .active
            .lock()
            .map_err(|_| "credential capture active-set lock poisoned".to_string())?;
        while active.contains(key) {
            active = self
                .active_cv
                .wait(active)
                .map_err(|_| "credential capture active-set lock poisoned".to_string())?;
        }
        Ok(())
    }

    fn run_capture_command(
        &self,
        entry: &ResolvedCredentialCaptureEntry,
        request: &nono_proxy::capture::CredentialCaptureRequest,
    ) -> std::result::Result<
        nono_proxy::capture::CredentialCaptureResponse,
        nono_proxy::capture::CredentialCaptureError,
    > {
        let start = Instant::now();
        let mut command = Command::new(entry.source.command_path());
        let stdin = if entry.source.is_provider() {
            Stdio::piped()
        } else {
            match entry.stdin_mode {
                crate::profile::CredentialCaptureStdinMode::Null if entry.inherit_stdin => {
                    Stdio::inherit()
                }
                crate::profile::CredentialCaptureStdinMode::Null => Stdio::null(),
                crate::profile::CredentialCaptureStdinMode::RequestJson => Stdio::piped(),
            }
        };
        let stderr = if entry.stdio {
            Stdio::inherit()
        } else {
            Stdio::piped()
        };
        let browser_bridge = prepare_capture_browser_bridge(
            entry,
            request,
            &self.outer_caps,
            self.session_socket_auth,
        )
        .map_err(|err| {
            self.capture_error(
                entry,
                CaptureErrorDetails::new("browser_setup_failed", start.elapsed()).reason(format!(
                    "failed to prepare credential capture browser support: {err}"
                )),
            )
        })?;
        command
            .args(entry.source.args())
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(stderr)
            .env("NONO_SESSION_ID", &request.session_id)
            .env("NONO_REQUEST_HOST", &request.request_host)
            .env("NONO_REQUEST_PATH", &request.request_path)
            .env("NONO_REQUEST_METHOD", &request.request_method)
            .env("NONO_CACHE_SCOPE", &request.cache_scope)
            .env("NONO_CAPTURE_CREDENTIAL", &request.credential_name)
            .env("NONO_CAPTURE_ROUTE", &request.route_id);
        if entry.allow_launch_services {
            command.env("NONO_CAPTURE_ALLOW_LAUNCH_SERVICES", "1");
        }
        if let Some(bridge) = browser_bridge.as_ref() {
            command
                .env("NONO_SUPERVISOR_PATH", &bridge.socket_path)
                .env("BROWSER", &bridge.shim.launcher);
            let current_path = std::env::var_os("PATH").unwrap_or_default();
            let mut paths = vec![bridge.shim.dir.path().to_path_buf()];
            paths.extend(std::env::split_paths(&current_path));
            let joined = std::env::join_paths(paths).map_err(|err| {
                self.capture_error(
                    entry,
                    CaptureErrorDetails::new("browser_setup_failed", start.elapsed()).reason(
                        format!("failed to prepare credential capture browser PATH: {err}"),
                    ),
                )
            })?;
            command.env("PATH", joined);
        }
        for name in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "no_proxy",
            "NONO_PROXY_TOKEN",
            "NODE_USE_ENV_PROXY",
        ] {
            command.env_remove(name);
        }

        let mut child = crate::owned_children::spawn(&mut command).map_err(|err| {
            self.capture_error(
                entry,
                CaptureErrorDetails::new("spawn_failed", start.elapsed())
                    .reason(format!("failed to start credential capture command: {err}")),
            )
        })?;
        if let Some(stdin_payload) = capture_stdin_payload(entry, request, browser_bridge.as_ref())
            && let Some(mut stdin) = child.stdin.take()
        {
            let bytes = serde_json::to_vec(&stdin_payload).map_err(|err| {
                self.capture_error(
                    entry,
                    CaptureErrorDetails::new("stdin_failed", start.elapsed()).reason(format!(
                        "failed to serialize credential capture stdin: {err}"
                    )),
                )
            })?;
            stdin.write_all(&bytes).map_err(|err| {
                self.capture_error(
                    entry,
                    CaptureErrorDetails::new("stdin_failed", start.elapsed())
                        .reason(format!("failed to write credential capture stdin: {err}")),
                )
            })?;
        }

        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {}
                Err(err) => {
                    return Err(self.capture_error(
                        entry,
                        CaptureErrorDetails::new("wait_failed", start.elapsed()).reason(format!(
                            "failed to wait for credential capture command: {err}"
                        )),
                    ));
                }
            }
            if start.elapsed() >= entry.timeout {
                let _ = child.kill();
                let _ = child.wait();
                return Err(self.capture_error(
                    entry,
                    CaptureErrorDetails::new("timeout", start.elapsed()).reason(format!(
                        "credential capture command timed out after {}s",
                        entry.timeout.as_secs()
                    )),
                ));
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        const STDOUT_CAP: u64 = 64 * 1024;
        const STDERR_CAP: u64 = 4 * 1024;
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        if let Some(out) = child.stdout.take() {
            out.take(STDOUT_CAP + 1).read_to_end(&mut stdout_buf).ok();
        }
        if let Some(err) = child.stderr.take() {
            err.take(STDERR_CAP).read_to_end(&mut stderr_buf).ok();
        }
        let status = child.wait().map_err(|err| {
            self.capture_error(
                entry,
                CaptureErrorDetails::new("collect_failed", start.elapsed()).reason(format!(
                    "failed to collect credential capture command output: {err}"
                )),
            )
        })?;
        if stdout_buf.len() > STDOUT_CAP as usize {
            stdout_buf.truncate(STDOUT_CAP as usize);
            return Err(self.capture_error(
                entry,
                CaptureErrorDetails::new("output_too_large", start.elapsed()).reason(format!(
                    "credential capture command stdout exceeded {} bytes",
                    STDOUT_CAP
                )),
            ));
        }
        let output = std::process::Output {
            status,
            stdout: stdout_buf,
            stderr: stderr_buf,
        };
        let status_code = output.status.code();
        if !output.status.success() {
            let stderr_redacted = redacted_stderr(&output.stderr, &self.redaction_policy);
            return Err(self.capture_error(
                entry,
                CaptureErrorDetails::new("command_failed", start.elapsed())
                    .exit_status(status_code)
                    .stderr_redacted(stderr_redacted)
                    .reason(format!(
                        "credential capture command failed with exit code {}",
                        status_code.map_or_else(|| "unknown".to_string(), |code| code.to_string())
                    )),
            ));
        }
        let mut stdout = output.stdout;
        while matches!(stdout.last(), Some(b'\r' | b'\n')) {
            stdout.pop();
        }
        let stdout_bytes = stdout.len();
        if stdout.is_empty() {
            let stderr_redacted = redacted_stderr(&output.stderr, &self.redaction_policy);
            return Err(self.capture_error(
                entry,
                CaptureErrorDetails::new("empty_stdout", start.elapsed())
                    .exit_status(status_code)
                    .stdout_bytes(stdout_bytes)
                    .stderr_redacted(stderr_redacted)
                    .reason("credential capture command produced empty stdout"),
            ));
        }
        let value = String::from_utf8(stdout).map_err(|err| {
            let stderr_redacted = redacted_stderr(&output.stderr, &self.redaction_policy);
            self.capture_error(
                entry,
                CaptureErrorDetails::new("non_utf8_stdout", start.elapsed())
                    .exit_status(status_code)
                    .stderr_redacted(stderr_redacted)
                    .reason(format!(
                        "credential capture command produced non-UTF-8 stdout: {err}"
                    )),
            )
        })?;

        let (material, header_names) = parse_capture_material(entry, &value).map_err(|reason| {
            self.capture_error(
                entry,
                CaptureErrorDetails::new("invalid_json_output", start.elapsed())
                    .exit_status(status_code)
                    .stdout_bytes(stdout_bytes)
                    .reason(reason),
            )
        })?;

        Ok(nono_proxy::capture::CredentialCaptureResponse {
            material,
            metadata: nono_proxy::capture::CredentialCaptureMetadata {
                cache_action: "captured".to_string(),
                command: Some(entry.source.command_path().to_string_lossy().into_owned()),
                argv: scrub_capture_argv(entry.source.args(), &self.redaction_policy),
                exit_status: status_code,
                duration_ms: millis_u64(start.elapsed()),
                stdout_bytes: Some(stdout_bytes),
                stderr_redacted: None,
                cache_scope: Some(request.cache_scope.clone()),
                output_format: Some(capture_output_format_name(entry).to_string()),
                header_names,
                stdin_mode: Some(capture_stdin_mode_name(entry).to_string()),
                interactive: Some(entry.interactive),
            },
        })
    }

    fn capture_error(
        &self,
        entry: &ResolvedCredentialCaptureEntry,
        details: CaptureErrorDetails,
    ) -> nono_proxy::capture::CredentialCaptureError {
        nono_proxy::capture::CredentialCaptureError::new(
            details
                .reason
                .unwrap_or_else(|| "credential capture failed".to_string()),
            nono_proxy::capture::CredentialCaptureMetadata {
                cache_action: details.action.to_string(),
                command: Some(entry.source.command_path().to_string_lossy().into_owned()),
                argv: scrub_capture_argv(entry.source.args(), &self.redaction_policy),
                exit_status: details.exit_status,
                duration_ms: millis_u64(details.duration),
                stdout_bytes: details.stdout_bytes,
                stderr_redacted: details.stderr_redacted,
                cache_scope: None,
                output_format: Some(capture_output_format_name(entry).to_string()),
                header_names: Vec::new(),
                stdin_mode: Some(capture_stdin_mode_name(entry).to_string()),
                interactive: Some(entry.interactive),
            },
        )
    }
}

impl nono_proxy::capture::CredentialCaptureBackend for ProxyCredentialCaptureBackend {
    fn capture(
        &self,
        mut request: nono_proxy::capture::CredentialCaptureRequest,
    ) -> std::result::Result<
        nono_proxy::capture::CredentialCaptureResponse,
        nono_proxy::capture::CredentialCaptureError,
    > {
        let Some(entry) = self.entries.get(&request.credential_name) else {
            return Err(nono_proxy::capture::CredentialCaptureError::new(
                format!(
                    "credential capture '{}' is not configured",
                    request.credential_name
                ),
                nono_proxy::capture::CredentialCaptureMetadata {
                    cache_action: "unknown_credential".to_string(),
                    ..Default::default()
                },
            ));
        };
        let cache_scope = Self::capture_cache_scope(entry, &request);
        request.session_id = self.session_id.clone();
        request.cache_scope = cache_scope.clone();
        let key = Self::capture_cache_key(&request, &cache_scope);
        let guard = loop {
            let now = Instant::now();
            {
                let mut cache = self.cache.lock().map_err(|_| {
                    nono_proxy::capture::CredentialCaptureError::new(
                        "credential capture cache lock poisoned".to_string(),
                        nono_proxy::capture::CredentialCaptureMetadata {
                            cache_action: "cache_error".to_string(),
                            ..Default::default()
                        },
                    )
                })?;
                if let Some(cached) = cache.get(&key)
                    && cached.expires_at > now
                {
                    return Ok(nono_proxy::capture::CredentialCaptureResponse {
                        material: cached.material.clone(),
                        metadata: nono_proxy::capture::CredentialCaptureMetadata {
                            cache_action: "cache_hit".to_string(),
                            command: Some(
                                entry.source.command_path().to_string_lossy().into_owned(),
                            ),
                            argv: scrub_capture_argv(entry.source.args(), &self.redaction_policy),
                            exit_status: Some(0),
                            duration_ms: 0,
                            stdout_bytes: Some(cached.stdout_bytes),
                            stderr_redacted: None,
                            cache_scope: Some(cache_scope),
                            output_format: Some(capture_output_format_name(entry).to_string()),
                            header_names: capture_material_header_names(&cached.material),
                            stdin_mode: Some(capture_stdin_mode_name(entry).to_string()),
                            interactive: Some(entry.interactive),
                        },
                    });
                }
                cache.remove(&key);
            }

            if let Some(guard) = self.try_enter_capture(&key).map_err(|reason| {
                nono_proxy::capture::CredentialCaptureError::new(
                    reason,
                    nono_proxy::capture::CredentialCaptureMetadata {
                        cache_action: "active_set_error".to_string(),
                        command: Some(entry.source.command_path().to_string_lossy().into_owned()),
                        argv: scrub_capture_argv(entry.source.args(), &self.redaction_policy),
                        cache_scope: Some(cache_scope.clone()),
                        output_format: Some(capture_output_format_name(entry).to_string()),
                        stdin_mode: Some(capture_stdin_mode_name(entry).to_string()),
                        interactive: Some(entry.interactive),
                        ..Default::default()
                    },
                )
            })? {
                break guard;
            }

            self.wait_for_active_capture(&key).map_err(|reason| {
                nono_proxy::capture::CredentialCaptureError::new(
                    reason,
                    nono_proxy::capture::CredentialCaptureMetadata {
                        cache_action: "wait_failed".to_string(),
                        command: Some(entry.source.command_path().to_string_lossy().into_owned()),
                        argv: scrub_capture_argv(entry.source.args(), &self.redaction_policy),
                        cache_scope: Some(cache_scope.clone()),
                        output_format: Some(capture_output_format_name(entry).to_string()),
                        stdin_mode: Some(capture_stdin_mode_name(entry).to_string()),
                        interactive: Some(entry.interactive),
                        ..Default::default()
                    },
                )
            })?;
        };
        let response = self
            .run_capture_command(entry, &request)
            .map_err(|mut err| {
                if err.metadata.cache_scope.is_none() {
                    err.metadata.cache_scope = Some(cache_scope.clone());
                }
                err
            })?;
        // Register before the value is cached or returned for injection.
        if let Some(registry) = &self.secret_registry {
            register_capture_material(registry, &request.credential_name, &response.material);
        }
        if !entry.ttl.is_zero() {
            let mut cache = self.cache.lock().map_err(|_| {
                nono_proxy::capture::CredentialCaptureError::new(
                    "credential capture cache lock poisoned".to_string(),
                    nono_proxy::capture::CredentialCaptureMetadata {
                        cache_action: "cache_error".to_string(),
                        ..Default::default()
                    },
                )
            })?;
            cache.insert(
                key,
                CachedCapturedCredential {
                    material: response.material.clone(),
                    stdout_bytes: response.metadata.stdout_bytes.unwrap_or(0),
                    expires_at: Instant::now() + entry.ttl,
                },
            );
        }
        drop(guard);
        Ok(response)
    }
}

/// Register captured credential material under the credential name. Header
/// values are registered whole and, for `<scheme> <token>` values, as the
/// bare token too. Names are never secret.
fn register_capture_material(
    registry: &nono_proxy::SecretRegistry,
    credential_name: &str,
    material: &nono_proxy::capture::CredentialCaptureMaterial,
) {
    match material {
        nono_proxy::capture::CredentialCaptureMaterial::Secret(secret) => {
            registry.register(credential_name, secret.as_str());
        }
        nono_proxy::capture::CredentialCaptureMaterial::Headers(headers) => {
            for (header_name, value) in headers {
                let name = format!("{credential_name}:{header_name}");
                registry.register(&name, value.as_str());
                if let Some((_, token)) = value.split_once(' ') {
                    registry.register(&name, token.trim());
                }
            }
        }
    }
}

fn prepare_capture_browser_bridge(
    entry: &ResolvedCredentialCaptureEntry,
    request: &nono_proxy::capture::CredentialCaptureRequest,
    outer_caps: &CapabilitySet,
    session_socket_auth: bool,
) -> Result<Option<CaptureBrowserBridge>> {
    let Some(policy) = entry.open_urls.clone() else {
        return Ok(None);
    };
    let nono_exe = std::env::current_exe().map_err(|err| {
        NonoError::SandboxInit(format!(
            "failed to locate current executable for credential capture browser helper: {err}"
        ))
    })?;
    let listener_dir = tempfile::Builder::new()
        .prefix("nono-capture-url-sock-")
        .tempdir()
        .map_err(|err| {
            NonoError::SandboxInit(format!(
                "failed to create credential capture URL listener directory: {err}"
            ))
        })?;
    let socket_path = listener_dir.path().join("supervisor.sock");
    let listener = nono::supervisor::SupervisorListener::bind(&socket_path)?;
    let shim = create_capture_browser_shim(&nono_exe, &socket_path, entry.allow_launch_services)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_thread = Arc::clone(&stop);
    let credential_name = request.credential_name.clone();
    let route_id = request.route_id.clone();
    let session_id = request.session_id.clone();
    let outer_caps = outer_caps.clone();
    let thread = std::thread::spawn(move || {
        while !stop_for_thread.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok(Some(mut socket)) => {
                    handle_capture_url_connection(
                        &mut socket,
                        &policy,
                        &credential_name,
                        &route_id,
                        &session_id,
                        &outer_caps,
                        session_socket_auth,
                    );
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                Err(err) => {
                    warn!("credential capture URL listener failed: {err}");
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
    });
    Ok(Some(CaptureBrowserBridge {
        socket_path,
        shim,
        _listener_dir: listener_dir,
        stop,
        thread: Some(thread),
    }))
}

fn handle_capture_url_connection(
    socket: &mut nono::supervisor::SupervisorSocket,
    policy: &CaptureOpenUrlPolicy,
    credential_name: &str,
    route_id: &str,
    session_id: &str,
    outer_caps: &CapabilitySet,
    session_socket_auth: bool,
) {
    let peer_pid =
        match crate::session_auth::authenticate(socket.as_raw_fd(), session_socket_auth, |_| false)
        {
            Ok(pid) => pid,
            Err(err) => {
                warn!("Rejected credential capture URL connection: {err}");
                return;
            }
        };
    let msg = match socket.recv_message() {
        Ok(msg) => msg,
        Err(err) => {
            warn!("credential capture URL listener failed to read request: {err}");
            return;
        }
    };
    let nono::supervisor::types::SupervisorMessage::OpenUrl(mut request) = msg else {
        warn!("credential capture URL listener received non-OpenUrl request");
        return;
    };
    request.child_pid = peer_pid;
    request.session_id = session_id.to_string();
    let request_id = request.request_id.clone();
    let (success, error) = match validate_capture_url(&request.url, policy)
        .and_then(|()| crate::url_open::open_url_in_browser(&request.url, outer_caps))
    {
        Ok(()) => {
            info!(
                credential = credential_name,
                route = route_id,
                url = %request.url,
                "credential capture opened URL"
            );
            (true, None)
        }
        Err(reason) => {
            warn!(
                credential = credential_name,
                route = route_id,
                url = %request.url,
                reason = %reason,
                "credential capture URL open denied"
            );
            (false, Some(reason))
        }
    };
    let response = nono::supervisor::types::SupervisorResponse::UrlOpened {
        request_id,
        success,
        error,
    };
    if let Err(err) = socket.send_response(&response) {
        warn!("credential capture URL listener failed to send response: {err}");
    }
}

const MAX_CAPTURE_URL_LENGTH: usize = 8192;

fn validate_capture_url(
    url: &str,
    policy: &CaptureOpenUrlPolicy,
) -> std::result::Result<(), String> {
    if url.len() > MAX_CAPTURE_URL_LENGTH {
        return Err(format!(
            "URL exceeds maximum length ({} > {})",
            url.len(),
            MAX_CAPTURE_URL_LENGTH
        ));
    }
    let parsed = url::Url::parse(url).map_err(|err| format!("Invalid URL: {err}"))?;
    let scheme = parsed.scheme();
    let host = parsed.host_str().unwrap_or("");
    let is_localhost = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    if is_localhost {
        if scheme != "http" && scheme != "https" {
            return Err(format!(
                "Localhost URL must use http or https scheme, got: {scheme}"
            ));
        }
        if !policy.allow_localhost {
            return Err(
                "Localhost URLs are not allowed by this credential_capture interaction.open_urls policy"
                    .to_string(),
            );
        }
        return Ok(());
    }
    if scheme != "https" {
        return Err(format!(
            "Only https:// URLs are allowed (got {scheme}://). \
             file://, javascript:, data:, and other schemes are blocked."
        ));
    }
    let origin = parsed.origin().unicode_serialization();
    if policy.allow_origins.contains(&origin) {
        Ok(())
    } else {
        Err(format!(
            "Origin {origin} is not in credential_capture interaction.open_urls.allow_origins"
        ))
    }
}

fn create_capture_browser_shim(
    nono_exe: &Path,
    supervisor_socket_path: &Path,
    allow_launch_services: bool,
) -> Result<CaptureBrowserShim> {
    use std::os::unix::fs::PermissionsExt;

    let shim_dir = tempfile::Builder::new()
        .prefix("nono-capture-browser-")
        .tempdir()
        .map_err(|err| {
            NonoError::SandboxInit(format!(
                "failed to create credential capture browser shim directory: {err}"
            ))
        })?;
    let shim_dir_path = shim_dir.path();
    let launcher_name = if cfg!(target_os = "macos") {
        "open"
    } else {
        "nono-browser"
    };
    let launcher_path = shim_dir_path.join(launcher_name);
    let quoted_exe = shell_quote(&nono_exe.display().to_string());
    let quoted_socket_path = shell_quote(&supervisor_socket_path.display().to_string());
    let script = if cfg!(target_os = "macos") {
        let non_url_fallback = if allow_launch_services {
            r#"exec /usr/bin/open "$@""#
        } else {
            r#"printf '%s\n' 'nono: credential capture LaunchServices fallback is disabled for this command' >&2
exit 126"#
        };
        format!(
            r#"#!/bin/sh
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
    NONO_SUPERVISOR_PATH={quoted_socket_path} exec {quoted_exe} open-url-helper "$url_arg"
else
    {non_url_fallback}
fi
"#
        )
    } else {
        format!(
            r#"#!/bin/sh
NONO_SUPERVISOR_PATH={quoted_socket_path} exec {quoted_exe} open-url-helper "$@"
"#
        )
    };
    std::fs::write(&launcher_path, script).map_err(|err| {
        NonoError::SandboxInit(format!(
            "failed to write credential capture browser shim: {err}"
        ))
    })?;
    std::fs::set_permissions(&launcher_path, std::fs::Permissions::from_mode(0o755)).map_err(
        |err| {
            NonoError::SandboxInit(format!(
                "failed to make credential capture browser shim executable: {err}"
            ))
        },
    )?;
    Ok(CaptureBrowserShim {
        dir: shim_dir,
        launcher: launcher_path,
    })
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn scrub_capture_argv(args: &[String], policy: &nono::ScrubPolicy) -> Vec<String> {
    if args.is_empty() {
        Vec::new()
    } else {
        nono::scrub_argv_with_policy(args, policy)
    }
}

fn credential_capture_output_format(
    output: &crate::profile::CredentialCaptureOutput,
) -> crate::profile::CredentialCaptureOutputFormat {
    match output {
        crate::profile::CredentialCaptureOutput::Format(format) => *format,
        crate::profile::CredentialCaptureOutput::Config(config) => config.format,
    }
}

fn credential_capture_allow_headers(
    output: &crate::profile::CredentialCaptureOutput,
) -> HashSet<String> {
    match output {
        crate::profile::CredentialCaptureOutput::Format(_) => HashSet::new(),
        crate::profile::CredentialCaptureOutput::Config(config) => config
            .allow_headers
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect(),
    }
}

fn capture_stdin_payload(
    entry: &ResolvedCredentialCaptureEntry,
    request: &nono_proxy::capture::CredentialCaptureRequest,
    browser_bridge: Option<&CaptureBrowserBridge>,
) -> Option<serde_json::Value> {
    match &entry.source {
        ResolvedCredentialCaptureSource::Provider { config, .. } => {
            let mut interaction = serde_json::Map::new();
            if let Some(bridge) = browser_bridge {
                interaction.insert(
                    "open_url_helper".to_string(),
                    serde_json::Value::String(bridge.shim.launcher.to_string_lossy().into_owned()),
                );
                interaction.insert(
                    "supervisor_socket".to_string(),
                    serde_json::Value::String(bridge.socket_path.to_string_lossy().into_owned()),
                );
            }
            Some(serde_json::json!(request.provider_request(
                config,
                &interaction,
                None::<()>,
            )))
        }
        ResolvedCredentialCaptureSource::Command { .. }
            if entry.stdin_mode == crate::profile::CredentialCaptureStdinMode::RequestJson =>
        {
            Some(serde_json::json!({
                "session_id": request.session_id,
                "credential_name": request.credential_name,
                "route_id": request.route_id,
                "request_host": request.request_host,
                "request_path": request.request_path,
                "request_method": request.request_method,
                "cache_scope": request.cache_scope,
            }))
        }
        ResolvedCredentialCaptureSource::Command { .. } => None,
    }
}

fn parse_capture_material(
    entry: &ResolvedCredentialCaptureEntry,
    value: &str,
) -> std::result::Result<(nono_proxy::capture::CredentialCaptureMaterial, Vec<String>), String> {
    match &entry.source {
        ResolvedCredentialCaptureSource::Provider { .. } => {
            parse_provider_capture_response(value, &entry.allow_headers)
        }
        ResolvedCredentialCaptureSource::Command { .. } => match entry.output_format {
            crate::profile::CredentialCaptureOutputFormat::Text => Ok((
                nono_proxy::capture::CredentialCaptureMaterial::Secret(Zeroizing::new(
                    value.to_string(),
                )),
                Vec::new(),
            )),
            crate::profile::CredentialCaptureOutputFormat::Json => {
                let headers = parse_capture_headers_json(value, &entry.allow_headers)?;
                let names = headers.iter().map(|(name, _)| name.clone()).collect();
                Ok((
                    nono_proxy::capture::CredentialCaptureMaterial::Headers(headers),
                    names,
                ))
            }
        },
    }
}

fn parse_provider_capture_response(
    value: &str,
    allow_headers: &HashSet<String>,
) -> std::result::Result<(nono_proxy::capture::CredentialCaptureMaterial, Vec<String>), String> {
    let parsed: serde_json::Value = serde_json::from_str(value)
        .map_err(|err| format!("credential provider JSON output could not be parsed: {err}"))?;
    let material = parsed
        .get("material")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            "credential provider JSON output must include an object field 'material'".to_string()
        })?;
    let material_type = material
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "credential provider material.type must be a string".to_string())?;
    match material_type {
        "secret" => {
            let value = material
                .get("value")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    "credential provider secret material must include string field 'value'"
                        .to_string()
                })?;
            Ok((
                nono_proxy::capture::CredentialCaptureMaterial::Secret(validate_provider_secret(
                    value,
                    "credential provider secret",
                )?),
                Vec::new(),
            ))
        }
        "headers" => {
            let headers_value = material.get("headers").ok_or_else(|| {
                "credential provider headers material must include object field 'headers'"
                    .to_string()
            })?;
            let wrapped = serde_json::json!({ "headers": headers_value });
            let headers = parse_capture_headers_json(&wrapped.to_string(), allow_headers)?;
            let names = headers.iter().map(|(name, _)| name.clone()).collect();
            Ok((
                nono_proxy::capture::CredentialCaptureMaterial::Headers(headers),
                names,
            ))
        }
        other => Err(format!(
            "credential provider material.type '{other}' is not supported"
        )),
    }
}

fn validate_provider_secret(
    value: &str,
    label: &str,
) -> std::result::Result<Zeroizing<String>, String> {
    if value.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if value.contains('\r') || value.contains('\n') {
        return Err(format!("{label} must not contain CR or LF"));
    }
    Ok(Zeroizing::new(value.to_string()))
}

fn capture_output_format_name(entry: &ResolvedCredentialCaptureEntry) -> &'static str {
    if entry.source.is_provider() {
        return "provider_json";
    }
    match entry.output_format {
        crate::profile::CredentialCaptureOutputFormat::Text => "text",
        crate::profile::CredentialCaptureOutputFormat::Json => "json",
    }
}

fn capture_stdin_mode_name(entry: &ResolvedCredentialCaptureEntry) -> &'static str {
    if entry.source.is_provider() {
        return "provider_json";
    }
    match entry.stdin_mode {
        crate::profile::CredentialCaptureStdinMode::Null => "null",
        crate::profile::CredentialCaptureStdinMode::RequestJson => "request_json",
    }
}

fn capture_material_header_names(
    material: &nono_proxy::capture::CredentialCaptureMaterial,
) -> Vec<String> {
    match material {
        nono_proxy::capture::CredentialCaptureMaterial::Secret(_) => Vec::new(),
        nono_proxy::capture::CredentialCaptureMaterial::Headers(headers) => {
            headers.iter().map(|(name, _)| name.clone()).collect()
        }
    }
}

fn parse_capture_headers_json(
    value: &str,
    allow_headers: &HashSet<String>,
) -> std::result::Result<Vec<(String, Zeroizing<String>)>, String> {
    let parsed: serde_json::Value = serde_json::from_str(value)
        .map_err(|err| format!("credential capture JSON output could not be parsed: {err}"))?;
    let headers = parsed
        .get("headers")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            "credential capture JSON output must include an object field 'headers'".to_string()
        })?;
    if headers.is_empty() {
        return Err("credential capture JSON output headers must not be empty".to_string());
    }

    let mut result = Vec::new();
    for (name, raw_value) in headers {
        let lower = name.to_ascii_lowercase();
        if !is_safe_capture_header_name(name) {
            return Err(format!(
                "credential capture JSON output contains invalid or forbidden header '{name}'"
            ));
        }
        if !allow_headers.contains(&lower) {
            return Err(format!(
                "credential capture JSON output header '{name}' is not in output.allow_headers"
            ));
        }
        let Some(header_value) = raw_value.as_str() else {
            return Err(format!(
                "credential capture JSON output header '{name}' must have a string value"
            ));
        };
        if header_value.is_empty() || header_value.contains('\r') || header_value.contains('\n') {
            return Err(format!(
                "credential capture JSON output header '{name}' has an invalid value"
            ));
        }
        result.push((name.clone(), Zeroizing::new(header_value.to_string())));
    }
    Ok(result)
}

fn is_safe_capture_header_name(name: &str) -> bool {
    if !nono_proxy::config::is_http_header_token(name) {
        return false;
    }
    !matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "upgrade"
            | "te"
            | "trailer"
            | "keep-alive"
    )
}

fn millis_u64(duration: Duration) -> u64 {
    let millis = duration.as_millis();
    if millis > u128::from(u64::MAX) {
        u64::MAX
    } else {
        millis as u64
    }
}

fn redacted_stderr(stderr: &[u8], policy: &nono::ScrubPolicy) -> Option<String> {
    if stderr.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(stderr);
    Some(nono::scrub_value_with_policy(&text, policy).into_owned())
}

/// Outcome of resolving a `credential_capture` command's executable.
///
/// `Unavailable` covers helper binaries that are legitimately optional on a given
/// machine (not on PATH, not executable, etc.) so the caller can skip the entry
/// with a warning instead of aborting proxy startup entirely.
#[derive(Debug)]
enum CaptureCommandResolution {
    Resolved(PathBuf),
    Unavailable(String),
}

fn resolve_capture_command(
    command: &str,
    outer_caps: &CapabilitySet,
) -> Result<CaptureCommandResolution> {
    resolve_capture_command_with_path(command, std::env::var_os("PATH").as_deref(), outer_caps)
}

/// Core of [`resolve_capture_command`], taking the PATH value as a parameter
/// rather than reading the process environment, so tests can exercise PATH
/// resolution without mutating global process state (which is unsafe to do
/// under a parallel test runner).
fn resolve_capture_command_with_path(
    command: &str,
    path_var: Option<&std::ffi::OsStr>,
    outer_caps: &CapabilitySet,
) -> Result<CaptureCommandResolution> {
    resolve_expanded_capture_command_with_path(
        &crate::policy::expand_env_vars(command),
        path_var,
        outer_caps,
    )
}

fn resolve_expanded_capture_command_with_path(
    command: &str,
    path_var: Option<&std::ffi::OsStr>,
    outer_caps: &CapabilitySet,
) -> Result<CaptureCommandResolution> {
    let path = PathBuf::from(command);
    if path.is_absolute() {
        return validate_capture_command_path(path);
    }
    if command.contains('/') || command.contains('\\') {
        return Err(NonoError::ConfigParse(format!(
            "credential_capture command '{command}' must be an absolute path or bare command name"
        )));
    }
    let Some(path_var) = path_var else {
        return Ok(CaptureCommandResolution::Unavailable(format!(
            "credential_capture command '{command}' could not be resolved because PATH is unset"
        )));
    };
    // A bare command name is resolved by walking PATH, same as any shell
    // would. If a directory earlier on PATH than the real binary is
    // sandbox-writable (e.g. `$HOME/go/bin`, commonly both on PATH and
    // granted write access), the sandboxed process could plant a binary
    // there and this broker — which runs host-side, unsandboxed — would
    // pick it up instead of the real one. Only resolve within directories
    // proven read-only to the sandbox.
    let Some(safe_path) =
        nono::safe_broker_path_for_binary(&path_var.to_string_lossy(), command, outer_caps)
    else {
        return Ok(CaptureCommandResolution::Unavailable(format!(
            "credential_capture command '{command}' could not be resolved because no PATH entry \
             is safe for this sandbox"
        )));
    };
    for dir in std::env::split_paths(&safe_path) {
        let candidate = dir.join(command);
        if candidate.is_file() {
            return validate_capture_command_path(candidate);
        }
    }
    Ok(CaptureCommandResolution::Unavailable(format!(
        "credential_capture command '{command}' was not found on a sandbox-read-only PATH directory"
    )))
}

fn validate_capture_command_path(path: PathBuf) -> Result<CaptureCommandResolution> {
    let canonical = match path.canonicalize() {
        Ok(canonical) => canonical,
        Err(source) => {
            return Ok(CaptureCommandResolution::Unavailable(
                NonoError::PathCanonicalization {
                    path: path.clone(),
                    source,
                }
                .to_string(),
            ));
        }
    };
    if !canonical.is_file() {
        return Ok(CaptureCommandResolution::Unavailable(
            NonoError::ExpectedFile(canonical).to_string(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = canonical
            .metadata()
            .map_err(NonoError::Io)?
            .permissions()
            .mode();
        if mode & 0o111 == 0 {
            return Ok(CaptureCommandResolution::Unavailable(format!(
                "credential_capture command '{}' is not executable",
                canonical.display()
            )));
        }
    }
    Ok(CaptureCommandResolution::Resolved(canonical))
}

pub(crate) fn prepare_proxy_launch_options(
    args: &SandboxArgs,
    prepared: &PreparedSandbox,
    silent: bool,
    session_id: String,
) -> Result<NetworkIntent> {
    validate_external_proxy_bypass(args, prepared)?;

    let effective_proxy = resolve_effective_proxy_settings(args, prepared)?;
    let network_profile = effective_proxy.network_profile;
    let allow_domain = effective_proxy.allow_domain;
    let deny_domain = effective_proxy.deny_domain;
    let mut credentials = effective_proxy.credentials;
    let no_proxy = effective_proxy.no_proxy;
    let mut custom_credentials = prepared.custom_credentials.clone();
    let mut proxy_source_env_vars = HashMap::new();
    let mut tool_sandbox_base_url_env_vars = HashMap::new();
    let mut tool_sandbox_proxy_credentials = HashSet::new();
    extend_proxy_settings_with_tool_sandbox_credentials(
        prepared.command_policies.as_ref(),
        &prepared.caps,
        &mut credentials,
        &mut custom_credentials,
        &mut proxy_source_env_vars,
        &mut tool_sandbox_base_url_env_vars,
        &mut tool_sandbox_proxy_credentials,
    )?;
    let allow_bind_ports = merge_dedup_ports(&prepared.listen_ports, &args.allow_bind);
    #[cfg(target_os = "macos")]
    let trust_proxy_ca = args.trust_proxy_ca;
    #[cfg(not(target_os = "macos"))]
    let trust_proxy_ca = false;
    let tls_options = resolve_tls_intercept_options(
        trust_proxy_ca,
        args.proxy_ca_validity,
        prepared.tls_intercept.as_ref(),
    )?;

    let upstream_proxy_addr = if args.allow_net {
        None
    } else {
        args.external_proxy
            .clone()
            .or_else(|| prepared.upstream_proxy.clone())
    };

    let upstream_bypass = if args.allow_net {
        Vec::new()
    } else if args.external_proxy.is_some() {
        args.external_proxy_bypass.clone()
    } else {
        let mut bypass = prepared.upstream_bypass.clone();
        bypass.extend(args.external_proxy_bypass.clone());
        bypass
    };

    // --allow-net clears profile network approval settings along with the
    // static allowlist. Merely carrying the backends through would otherwise
    // reactivate proxy filtering after the explicit unrestricted override.
    let (network_approval_backends, network_approval_defaults) = if args.allow_net {
        (BTreeMap::new(), None)
    } else {
        (
            prepared.network_approval_backends.clone(),
            prepared.network_approval_defaults.clone(),
        )
    };
    let has_network_approval = !network_approval_backends.is_empty();
    let has_domain_filter =
        network_profile.is_some() || !allow_domain.is_empty() || !deny_domain.is_empty();
    let has_credentials = !credentials.is_empty();
    let would_activate = has_domain_filter
        || has_credentials
        || upstream_proxy_addr.is_some()
        || has_network_approval;

    // Both block forms deny all outbound traffic. Normal launch validation
    // rejects contradictory proxy/approval settings; retain this fail-closed
    // fallback for callers that construct launch options directly.
    let block_wins = args.block_net || (prepared.profile_network_block && !args.allow_net);
    if block_wins {
        if would_activate {
            warn!(
                "network blocking is active; ignoring proxy configuration \
                 that would re-enable network access"
            );
            if !silent {
                eprintln!(
                    "  [nono] Warning: network blocking overrides proxy/credential settings. \
                     Network remains fully blocked."
                );
            }
        }
        return Ok(NetworkIntent::BlockAll);
    }

    // Approval-only policies must produce allowlist misses, not the legacy
    // empty-allowlist allow-all sentinel. Hard blocks have already returned.
    let strict_filter = has_network_approval;

    let (plain_entries, endpoint_entries): (Vec<_>, Vec<_>) = allow_domain
        .into_iter()
        .partition(|e| !e.has_endpoint_restrictions());

    let domain_filter =
        if network_profile.is_some() || !plain_entries.is_empty() || !deny_domain.is_empty() {
            Some(DomainFilterIntent {
                network_profile,
                allow_domain: plain_entries,
                deny_domain,
            })
        } else {
            None
        };

    let endpoint_filter = if !endpoint_entries.is_empty() {
        debug_assert!(
            endpoint_entries
                .iter()
                .all(crate::profile::AllowDomainEntry::has_endpoint_restrictions),
            "EndpointFilterIntent invariant violated: all entries must restrict endpoints"
        );
        Some(EndpointFilterIntent {
            routes: endpoint_entries,
        })
    } else {
        None
    };

    let endpoint_restrictions = args
        .allow_endpoint
        .iter()
        .map(|s| parse_allow_endpoint_arg(s))
        .collect::<nono::Result<Vec<_>>>()?;

    let credentials_intent =
        if has_credentials || !custom_credentials.is_empty() || !endpoint_restrictions.is_empty() {
            Some(CredentialProxyIntent {
                credentials,
                custom_credentials,
                endpoint_restrictions,
            })
        } else {
            None
        };

    let upstream_proxy = upstream_proxy_addr.map(|address| UpstreamProxyIntent {
        address,
        bypass: upstream_bypass,
    });

    #[cfg(target_os = "macos")]
    let tls_intercept = if tls_options.trust_proxy_ca
        || tls_options.ca_validity.is_some()
        || !tls_options.ca_env_vars.is_empty()
    {
        Some(TlsInterceptIntent {
            trust_proxy_ca: tls_options.trust_proxy_ca,
            ca_validity: tls_options.ca_validity,
            ca_env_vars: tls_options.ca_env_vars,
        })
    } else {
        None
    };
    #[cfg(not(target_os = "macos"))]
    let tls_intercept = if tls_options.ca_validity.is_some() || !tls_options.ca_env_vars.is_empty()
    {
        Some(TlsInterceptIntent {
            ca_validity: tls_options.ca_validity,
            ca_env_vars: tls_options.ca_env_vars,
        })
    } else {
        None
    };

    let open_url = if !prepared.open_url_origins.is_empty()
        || prepared.open_url_allow_localhost
        || prepared.allow_launch_services_active
    {
        Some(OpenUrlIntent {
            origins: prepared.open_url_origins.clone(),
            allow_localhost: prepared.open_url_allow_localhost,
            allow_launch_services: prepared.allow_launch_services_active,
        })
    } else {
        None
    };

    let opts = ProxyLaunchOptions {
        session_socket_auth: prepared.session_socket_auth,
        domain_filter,
        endpoint_filter,
        credentials: credentials_intent,
        upstream_proxy,
        tls_intercept,
        open_url,
        allow_bind_ports,
        proxy_port: args.proxy_port,
        strict_filter,
        proxy_leaf_validity: tls_options.leaf_validity,
        command_policies: prepared.command_policies.clone(),
        proxy_source_env_vars,
        tool_sandbox_base_url_env_vars,
        tool_sandbox_proxy_credentials,
        session_id,
        credential_capture: prepared.credential_capture.clone(),
        credential_providers: prepared.credential_providers.clone(),
        credential_routes: prepared.credential_routes.clone(),
        enable_h2: prepared.allow_http2_requested,
        no_proxy,
        audit_disabled: false,
        network_approval_backends,
        network_approval_defaults,
    };

    // Infra-only flags make no sense without an activating proxy feature.
    if !opts.is_active() {
        if opts.tls_intercept.is_some() {
            return Err(NonoError::ConfigParse(
                "--trust-proxy-ca / --proxy-ca-validity require a proxy feature \
                 (--allow-domain, --credential, or --upstream-proxy)"
                    .to_string(),
            ));
        }
        if args.proxy_port.is_some() {
            return Err(NonoError::ConfigParse(
                "--proxy-port requires a proxy feature (--allow-domain, --credential, \
                 or --upstream-proxy)"
                    .to_string(),
            ));
        }
    }

    Ok(NetworkIntent::ProxyFiltered(Box::new(opts)))
}

pub(crate) struct ResolvedTlsInterceptOptions {
    #[cfg(target_os = "macos")]
    pub(crate) trust_proxy_ca: bool,
    pub(crate) ca_validity: Option<std::time::Duration>,
    pub(crate) leaf_validity: Option<std::time::Duration>,
    pub(crate) ca_env_vars: Vec<String>,
}

/// Merges CLI flags with a profile's `network.tls_intercept` settings.
///
/// Shared by the sandboxed `run`/`shell`/`wrap` paths and the standalone
/// `nono proxy` command so both honor the profile identically.
pub(crate) fn resolve_tls_intercept_options(
    trust_proxy_ca: bool,
    proxy_ca_validity_days: Option<u32>,
    profile_tls: Option<&crate::profile::TlsInterceptConfig>,
) -> Result<ResolvedTlsInterceptOptions> {
    #[cfg(target_os = "macos")]
    let profile_trusted = profile_tls
        .map(|tls| matches!(tls.ca_lifecycle, crate::profile::TlsCaLifecycle::Trusted))
        .unwrap_or(false);
    #[cfg(target_os = "macos")]
    if trust_proxy_ca
        && let Some(tls) = profile_tls
        && tls.ca_lifecycle == crate::profile::TlsCaLifecycle::Session
    {
        return Err(NonoError::ConfigParse(
            "profile requests network.tls_intercept.ca_lifecycle=session but \
             --trust-proxy-ca requests trusted"
                .to_string(),
        ));
    }
    #[cfg(not(target_os = "macos"))]
    if let Some(tls) = profile_tls
        && tls.ca_lifecycle == crate::profile::TlsCaLifecycle::Trusted
    {
        return Err(NonoError::ConfigParse(
            "network.tls_intercept.ca_lifecycle=trusted is currently only supported on macOS"
                .to_string(),
        ));
    }
    // `trust_proxy_ca` only feeds `ResolvedTlsInterceptOptions::trust_proxy_ca`,
    // which is macOS-only; silence the unused-parameter warning elsewhere
    // without dropping the shared signature.
    #[cfg(not(target_os = "macos"))]
    let _ = trust_proxy_ca;

    let profile_ca_validity = profile_tls
        .and_then(|tls| tls.ca_validity.as_deref())
        .map(|value| crate::profile::parse_tls_duration("network.tls_intercept.ca_validity", value))
        .transpose()?;
    let ca_validity = proxy_ca_validity_days
        .map(|days| std::time::Duration::from_secs(u64::from(days) * 24 * 60 * 60))
        .or(profile_ca_validity);
    let leaf_validity = profile_tls
        .and_then(|tls| tls.leaf_validity.as_deref())
        .map(|value| {
            crate::profile::parse_tls_duration("network.tls_intercept.leaf_validity", value)
        })
        .transpose()?;

    Ok(ResolvedTlsInterceptOptions {
        #[cfg(target_os = "macos")]
        trust_proxy_ca: trust_proxy_ca || profile_trusted,
        ca_validity,
        leaf_validity,
        ca_env_vars: profile_tls
            .map(|tls| tls.ca_env_vars.clone())
            .unwrap_or_default(),
    })
}

#[must_use = "effective proxy settings resolution result must be handled"]
pub(crate) fn resolve_effective_proxy_settings(
    args: &SandboxArgs,
    prepared: &PreparedSandbox,
) -> Result<EffectiveProxySettings> {
    if args.allow_net {
        return Ok(EffectiveProxySettings {
            network_profile: None,
            allow_domain: Vec::new(),
            deny_domain: Vec::new(),
            credentials: Vec::new(),
            no_proxy: Vec::new(),
        });
    }

    let network_profile = args
        .network_profile
        .clone()
        .or_else(|| prepared.network_profile.clone());
    // Merge so a CLI entry for a profile domain adds to its rules instead of
    // producing a second route that replaces them.
    let cli_allow_domain: Vec<_> = args
        .allow_proxy
        .iter()
        .map(|s| parse_allow_domain_arg(s))
        .collect();
    let allow_domain =
        crate::profile::merge_allow_domain(&prepared.allow_domain, &cli_allow_domain);
    let mut deny_domain = prepared.deny_domain.clone();
    deny_domain.extend(args.deny_proxy.iter().cloned());
    let mut credentials = prepared.credentials.clone();
    credentials.extend(args.proxy_credential.clone());

    let effective = EffectiveProxySettings {
        network_profile,
        allow_domain,
        deny_domain,
        credentials,
        no_proxy: prepared.no_proxy.clone(),
    };
    crate::profile::validate_no_proxy_allow_domain_conflicts(
        &effective.no_proxy,
        &effective.allow_domain,
    )?;
    Ok(effective)
}

fn extend_proxy_settings_with_tool_sandbox_credentials(
    config: Option<&CommandPoliciesConfig>,
    outer_caps: &CapabilitySet,
    credentials: &mut Vec<String>,
    custom_credentials: &mut HashMap<String, crate::profile::CustomCredentialDef>,
    proxy_source_env_vars: &mut HashMap<String, String>,
    base_url_env_vars: &mut HashMap<String, String>,
    tool_sandbox_proxy_credentials: &mut HashSet<String>,
) -> Result<()> {
    let Some(config) = config.filter(|config| config.is_active()) else {
        return Ok(());
    };

    for command in config.commands.values() {
        if let Some(sandbox) = &command.sandbox {
            collect_tool_sandbox_proxy_grants(
                config,
                sandbox,
                outer_caps,
                credentials,
                custom_credentials,
                proxy_source_env_vars,
                base_url_env_vars,
                tool_sandbox_proxy_credentials,
            )?;
        }
        for from in command.from.values() {
            match from {
                CommandFromConfig::Edge(edge) => collect_tool_sandbox_proxy_grants(
                    config,
                    &edge.sandbox,
                    outer_caps,
                    credentials,
                    custom_credentials,
                    proxy_source_env_vars,
                    base_url_env_vars,
                    tool_sandbox_proxy_credentials,
                )?,
                CommandFromConfig::Policy(sandbox) => collect_tool_sandbox_proxy_grants(
                    config,
                    sandbox,
                    outer_caps,
                    credentials,
                    custom_credentials,
                    proxy_source_env_vars,
                    base_url_env_vars,
                    tool_sandbox_proxy_credentials,
                )?,
                CommandFromConfig::Deny(_) => {}
            }
        }
        for rule in &command.intercept {
            if let Some(sandbox) = &rule.sandbox {
                collect_tool_sandbox_proxy_grants(
                    config,
                    sandbox,
                    outer_caps,
                    credentials,
                    custom_credentials,
                    proxy_source_env_vars,
                    base_url_env_vars,
                    tool_sandbox_proxy_credentials,
                )?;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_tool_sandbox_proxy_grants(
    config: &CommandPoliciesConfig,
    sandbox: &CommandSandboxConfig,
    outer_caps: &CapabilitySet,
    credentials: &mut Vec<String>,
    custom_credentials: &mut HashMap<String, crate::profile::CustomCredentialDef>,
    proxy_source_env_vars: &mut HashMap<String, String>,
    base_url_env_vars: &mut HashMap<String, String>,
    tool_sandbox_proxy_credentials: &mut HashSet<String>,
) -> Result<()> {
    for name in &sandbox.use_credentials {
        if config
            .credentials
            .get(name)
            .is_some_and(|credential| credential.credential_type == CommandCredentialType::Proxy)
        {
            return Err(NonoError::ConfigParse(format!(
                "command sandbox proxy credential '{name}' must be granted with sandbox.credentials and endpoint_policy"
            )));
        }
    }

    for grant in &sandbox.credentials {
        let CommandCredentialGrantConfig::Policy(grant) = grant else {
            let CommandCredentialGrantConfig::Name(name) = grant else {
                continue;
            };
            if config.credentials.get(name).is_some_and(|credential| {
                credential.credential_type == CommandCredentialType::Proxy
            }) {
                return Err(NonoError::ConfigParse(format!(
                    "command sandbox proxy credential '{name}' must include endpoint_policy"
                )));
            }
            continue;
        };
        let Some(credential) = config.credentials.get(&grant.name) else {
            continue;
        };
        if credential.credential_type != CommandCredentialType::Proxy {
            continue;
        }
        let endpoint_policy = grant.endpoint_policy.as_ref().ok_or_else(|| {
            NonoError::ConfigParse(format!(
                "command sandbox proxy credential '{}' requires endpoint_policy",
                grant.name
            ))
        })?;
        validate_endpoint_policy_approval_routes(config, &grant.name, endpoint_policy)?;
        let endpoint_policy = endpoint_policy_to_proxy_policy(config, endpoint_policy);
        let upstream = credential.upstream.clone().ok_or_else(|| {
            NonoError::ConfigParse(format!(
                "command sandbox proxy credential '{}' missing upstream",
                grant.name
            ))
        })?;
        let env_var = credential.env_var.clone();
        if let Some(env_var) = &env_var {
            nono::validate_destination_env_var(env_var).map_err(|err| {
                NonoError::ConfigParse(format!(
                    "command sandbox proxy credential '{}' has invalid env_var: {err}",
                    grant.name
                ))
            })?;
        } else if credential.aws_auth.is_none() {
            return Err(NonoError::ConfigParse(format!(
                "command sandbox proxy credential '{}' missing env_var",
                grant.name
            )));
        }
        if let Some(base_url_env_var) = &credential.base_url_env_var {
            nono::validate_destination_env_var(base_url_env_var).map_err(|err| {
                NonoError::ConfigParse(format!(
                    "command sandbox proxy credential '{}' has invalid base_url_env_var: {err}",
                    grant.name
                ))
            })?;
        }

        let credential_key = if let Some(source) = &credential.source {
            let env_var = proxy_source_env_var(&grant.name);
            let value = load_supervisor_credential_source(source, outer_caps)?;
            proxy_source_env_vars.insert(env_var.clone(), value);
            Some(format!("env://{env_var}"))
        } else {
            credential.credential_key.clone()
        };

        let route = crate::profile::CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream,
            credential_key,
            auth: None,
            inject_mode: InjectMode::Header,
            inject_header: credential
                .inject_header
                .clone()
                .unwrap_or_else(|| "Authorization".to_string()),
            credential_format: credential.credential_format.clone(),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy: None,
            env_var,
            phantom_format: None,
            endpoint_rules: Vec::new(),
            endpoint_policy: Some(endpoint_policy),
            tls_ca: credential
                .tls_ca
                .as_deref()
                .map(|path| {
                    crate::policy::expand_path(path).map(|path| path.to_string_lossy().into_owned())
                })
                .transpose()?,
            tls_client_cert: credential
                .tls_client_cert
                .as_deref()
                .map(|path| {
                    crate::policy::expand_path(path).map(|path| path.to_string_lossy().into_owned())
                })
                .transpose()?,
            tls_client_key: credential
                .tls_client_key
                .as_deref()
                .map(|path| {
                    crate::policy::expand_path(path).map(|path| path.to_string_lossy().into_owned())
                })
                .transpose()?,
            aws_auth: credential.aws_auth.clone(),
            spiffe: None,
            rate_limit: None,
        };

        if let Some(existing) = custom_credentials.get(&grant.name) {
            if existing != &route {
                return Err(NonoError::ConfigParse(format!(
                    "command sandbox proxy credential '{}' has conflicting endpoint policies across command grants",
                    grant.name
                )));
            }
        } else {
            if credentials.iter().any(|name| name == &grant.name) {
                return Err(NonoError::ConfigParse(format!(
                    "command sandbox proxy credential '{}' collides with an existing proxy credential route",
                    grant.name
                )));
            }
            custom_credentials.insert(grant.name.clone(), route);
        }
        if !credentials.iter().any(|name| name == &grant.name) {
            credentials.push(grant.name.clone());
        }
        tool_sandbox_proxy_credentials.insert(grant.name.clone());
        if let Some(base_url_env_var) = &credential.base_url_env_var {
            base_url_env_vars.insert(grant.name.clone(), base_url_env_var.clone());
        }
    }
    Ok(())
}

fn proxy_source_env_var(name: &str) -> String {
    let mut out = String::from("NONO_TOOL_SANDBOX_PROXY_CREDENTIAL_");
    for byte in name.bytes() {
        let ch = byte as char;
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    out
}

fn load_supervisor_credential_source(
    source: &crate::command_policy::AmbientCredentialSourceConfig,
    outer_caps: &CapabilitySet,
) -> Result<String> {
    match source {
        crate::command_policy::AmbientCredentialSourceConfig::Keystore { key } => {
            nono::keystore::load_secret_by_ref(
                nono::keystore::DEFAULT_SERVICE,
                key,
                Some(outer_caps),
            )
            .map(|secret| secret.to_string())
        }
        crate::command_policy::AmbientCredentialSourceConfig::Command {
            command,
            args,
            timeout_secs,
        } => load_command_credential_source(command, args, *timeout_secs, outer_caps),
    }
}

fn load_command_credential_source(
    command: &str,
    args: &[String],
    timeout_secs: Option<u64>,
    outer_caps: &CapabilitySet,
) -> Result<String> {
    let timeout = Duration::from_secs(timeout_secs.unwrap_or(30));
    // `command` may be a bare name resolved by PATH lookup, and this process
    // runs host-side, unsandboxed. Strip any PATH entry the sandbox could
    // write to before spawning, so it can't plant a trojan for this lookup
    // to find.
    let safe_path = nono::safe_broker_path_for_binary(
        &std::env::var("PATH").unwrap_or_default(),
        command,
        outer_caps,
    )
    .ok_or_else(|| {
        NonoError::SandboxInit(format!(
            "cannot resolve supervisor credential source '{command}': \
             no remaining PATH entry is safe for this sandbox"
        ))
    })?;
    let mut credential_command = Command::new(command);
    credential_command
        .args(args)
        .env("PATH", &safe_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = crate::owned_children::spawn(&mut credential_command).map_err(|err| {
        NonoError::SandboxInit(format!(
            "failed to start supervisor credential source '{command}': {err}"
        ))
    })?;

    let start = Instant::now();
    loop {
        if let Some(_status) = child.try_wait().map_err(|err| {
            NonoError::SandboxInit(format!(
                "failed to wait for supervisor credential source '{command}': {err}"
            ))
        })? {
            break;
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(NonoError::SandboxInit(format!(
                "supervisor credential source '{command}' timed out after {}s",
                timeout.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    if let Some(out) = child.stdout.take() {
        out.take(64 * 1024 + 1).read_to_end(&mut stdout_buf).ok();
    }
    if let Some(err) = child.stderr.take() {
        err.take(4 * 1024).read_to_end(&mut stderr_buf).ok();
    }
    let status = child.wait().map_err(|err| {
        NonoError::SandboxInit(format!(
            "failed to collect supervisor credential source '{command}': {err}"
        ))
    })?;
    if stdout_buf.len() > 64 * 1024 {
        return Err(NonoError::SandboxInit(format!(
            "supervisor credential source '{command}' stdout exceeded 64 KiB"
        )));
    }
    let output = std::process::Output {
        status,
        stdout: stdout_buf,
        stderr: stderr_buf,
    };
    if !output.status.success() {
        let code = output
            .status
            .code()
            .map_or_else(|| "unknown".to_string(), |c| c.to_string());
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();
        return Err(NonoError::SandboxInit(if stderr.is_empty() {
            format!("supervisor credential source '{command}' failed with exit code {code}")
        } else {
            format!(
                "supervisor credential source '{command}' failed with exit code {code}: {stderr}"
            )
        }));
    }
    let value = String::from_utf8(output.stdout).map_err(|err| {
        NonoError::SandboxInit(format!(
            "supervisor credential source '{command}' produced non-UTF-8 stdout: {err}"
        ))
    })?;
    Ok(value.trim_end_matches(['\r', '\n']).to_string())
}

struct ScopedEnvVars {
    previous: Vec<(String, Option<std::ffi::OsString>)>,
}

impl ScopedEnvVars {
    #[allow(clippy::disallowed_methods)] // Scoped production wrapper; caller runs before command launch.
    fn set(vars: &HashMap<String, String>) -> Self {
        let mut previous = Vec::new();
        for (name, value) in vars {
            previous.push((name.clone(), std::env::var_os(name)));
            // SAFETY: proxy startup is performed before the sandboxed command is
            // launched. The values are restored immediately after the proxy has
            // loaded its credential store.
            unsafe { std::env::set_var(name, value) };
        }
        Self { previous }
    }
}

#[allow(clippy::disallowed_methods)] // Restores values captured by ScopedEnvVars::set.
impl Drop for ScopedEnvVars {
    fn drop(&mut self) {
        for (name, value) in self.previous.drain(..).rev() {
            match value {
                Some(value) => {
                    // SAFETY: see ScopedEnvVars::set.
                    unsafe { std::env::set_var(name, value) };
                }
                None => {
                    // SAFETY: see ScopedEnvVars::set.
                    unsafe { std::env::remove_var(name) };
                }
            }
        }
    }
}

fn endpoint_policy_to_proxy_policy(
    config: &CommandPoliciesConfig,
    policy: &EndpointPolicyConfig,
) -> ProxyEndpointPolicyConfig {
    ProxyEndpointPolicyConfig {
        default: endpoint_default_to_proxy(config, &policy.default),
        deny: policy
            .deny
            .iter()
            .map(|rule| endpoint_rule_to_proxy(config, rule))
            .collect(),
        approve: policy
            .approve
            .iter()
            .map(|rule| endpoint_rule_to_proxy(config, rule))
            .collect(),
        allow: policy
            .allow
            .iter()
            .map(|rule| endpoint_rule_to_proxy(config, rule))
            .collect(),
    }
}

fn validate_endpoint_policy_approval_routes(
    config: &CommandPoliciesConfig,
    credential_name: &str,
    policy: &EndpointPolicyConfig,
) -> Result<()> {
    if endpoint_decision_is_approve(&policy.default) {
        let backend = default_backend_name(&policy.default);
        validate_endpoint_approval_backend(config, credential_name, backend)?;
    }
    for rule in &policy.approve {
        validate_endpoint_approval_backend(config, credential_name, rule.backend.as_deref())?;
    }
    Ok(())
}

fn endpoint_decision_is_approve(decision: &PolicyDecisionConfig) -> bool {
    match decision {
        PolicyDecisionConfig::Decision(decision) => *decision == PolicyDecision::Approve,
        PolicyDecisionConfig::RoutedApproval(route) => route.decision == PolicyDecision::Approve,
    }
}

fn default_backend_name(default: &PolicyDecisionConfig) -> Option<&str> {
    match default {
        PolicyDecisionConfig::Decision(_) => None,
        PolicyDecisionConfig::RoutedApproval(route) => route.backend.as_deref(),
    }
}

fn validate_endpoint_approval_backend(
    config: &CommandPoliciesConfig,
    credential_name: &str,
    backend: Option<&str>,
) -> Result<()> {
    let backend_name = backend
        .or(config.approval_defaults.backend.as_deref())
        .ok_or_else(|| {
            NonoError::ConfigParse(format!(
                "command sandbox proxy credential '{credential_name}' endpoint_policy approve route requires an approval backend"
            ))
        })?;
    if !config.approval_backends.contains_key(backend_name) {
        return Err(NonoError::ConfigParse(format!(
            "command sandbox proxy credential '{credential_name}' endpoint_policy references unknown approval backend '{backend_name}'"
        )));
    };
    Ok(())
}

fn endpoint_default_to_proxy(
    config: &CommandPoliciesConfig,
    default: &PolicyDecisionConfig,
) -> ProxyEndpointPolicyDefault {
    match default {
        PolicyDecisionConfig::Decision(decision) => ProxyEndpointPolicyDefault {
            decision: policy_decision_to_proxy(decision),
            backend: None,
            timeout_secs: config.approval_defaults.timeout_secs,
        },
        PolicyDecisionConfig::RoutedApproval(route) => ProxyEndpointPolicyDefault {
            decision: policy_decision_to_proxy(&route.decision),
            backend: route.backend.clone(),
            timeout_secs: resolve_approval_timeout(
                config,
                route.backend.as_deref(),
                route.timeout_secs,
            ),
        },
    }
}

fn endpoint_rule_to_proxy(
    config: &CommandPoliciesConfig,
    rule: &crate::command_policy::EndpointRuleConfig,
) -> ProxyEndpointPolicyRule {
    ProxyEndpointPolicyRule {
        method: rule.method.clone(),
        path: rule.path.as_str().into(),
        backend: rule.backend.clone(),
        reason: rule.reason.clone(),
        timeout_secs: resolve_approval_timeout(config, rule.backend.as_deref(), rule.timeout_secs),
        operations: rule.operations.clone(),
    }
}

fn resolve_approval_timeout(
    config: &CommandPoliciesConfig,
    backend: Option<&str>,
    explicit_timeout: Option<u64>,
) -> Option<u64> {
    explicit_timeout
        .or_else(|| {
            backend
                .or(config.approval_defaults.backend.as_deref())
                .and_then(|name| config.approval_backends.get(name))
                .and_then(|backend| backend.timeout_secs)
        })
        .or(config.approval_defaults.timeout_secs)
}

fn policy_decision_to_proxy(decision: &PolicyDecision) -> ProxyEndpointPolicyDecision {
    match decision {
        PolicyDecision::Deny => ProxyEndpointPolicyDecision::Deny,
        PolicyDecision::Approve => ProxyEndpointPolicyDecision::Approve,
        PolicyDecision::Allow => ProxyEndpointPolicyDecision::Allow,
    }
}

/// Parse a `--allow-domain` CLI argument into an `AllowDomainEntry`.
///
/// Accepts either:
/// - A plain hostname: `github.com` → `Plain("github.com")`
/// - A URL with a path pattern: `https://github.com/atko-cic/**` →
///   `WithEndpoints { domain: "github.com", endpoints: [{method: "*", path: "/atko-cic/**"}] }`
pub(crate) fn parse_allow_domain_arg(input: &str) -> crate::profile::AllowDomainEntry {
    if let Ok(parsed) = url::Url::parse(input) {
        let domain = parsed.host_str().unwrap_or(input).to_string();
        let path = parsed.path();
        if path.is_empty() || path == "/" {
            crate::profile::AllowDomainEntry::Plain(domain)
        } else {
            crate::profile::AllowDomainEntry::WithEndpoints {
                domain,
                endpoints: vec![nono_proxy::config::EndpointRule {
                    method: "*".to_string(),
                    path: path.into(),
                }],
                endpoint_policy: None,
            }
        }
    } else {
        crate::profile::AllowDomainEntry::Plain(input.to_string())
    }
}

pub(crate) fn merge_dedup_ports(a: &[u16], b: &[u16]) -> Vec<u16> {
    let mut ports = a.to_vec();
    ports.extend_from_slice(b);
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Parse a `--allow-endpoint` CLI argument into a `(service, EndpointRule)` pair.
///
/// Expected format: `SERVICE:METHOD:PATH`
/// Example: `"github:GET:/repos/*/issues"` → `("github", EndpointRule { method: "GET", path: "/repos/*/issues" })`
pub(crate) fn parse_allow_endpoint_arg(
    entry: &str,
) -> nono::Result<(String, nono_proxy::config::EndpointRule)> {
    let err = || {
        nono::NonoError::ConfigParse(format!(
            "--allow-endpoint '{}': expected format SERVICE:METHOD:PATH \
             (e.g., 'github:GET:/repos/*/issues')",
            entry
        ))
    };
    let (service, rest) = entry.split_once(':').ok_or_else(err)?;
    let (method, path) = rest.split_once(':').ok_or_else(err)?;
    if service.is_empty() || method.is_empty() || path.is_empty() {
        return Err(err());
    }
    if !path.starts_with('/') {
        return Err(nono::NonoError::ConfigParse(format!(
            "--allow-endpoint '{}': path pattern must start with '/' \
             (e.g., '/repos/*/issues', not 'repos/*/issues')",
            entry
        )));
    }
    Ok((
        service.to_string(),
        nono_proxy::config::EndpointRule {
            method: method.to_string(),
            path: path.into(),
        },
    ))
}

pub(crate) fn build_proxy_config_from_flags(
    proxy: &ProxyLaunchOptions,
) -> Result<nono_proxy::config::ProxyConfig> {
    build_proxy_config_with_provider_effect(proxy).map(|(config, _)| config)
}

/// Build the proxy configuration and report what credential providers did to
/// the session's domain allowlist, so the launch can tell the user.
pub(crate) fn build_proxy_config_with_provider_effect(
    proxy: &ProxyLaunchOptions,
) -> Result<(
    nono_proxy::config::ProxyConfig,
    Option<ProviderNetworkEffect>,
)> {
    validate_proxy_launch_no_proxy_conflicts(proxy)?;

    let net_policy_json = crate::config::embedded::embedded_network_policy_json();
    let net_policy = network_policy::load_network_policy(net_policy_json)?;

    let mut resolved = if let Some(profile_name) = proxy
        .domain_filter
        .as_ref()
        .and_then(|d| d.network_profile.as_ref())
    {
        network_policy::resolve_network_profile(&net_policy, profile_name)?
    } else {
        network_policy::ResolvedNetworkPolicy {
            hosts: Vec::new(),
            suffixes: Vec::new(),
            routes: Vec::new(),
            profile_credentials: Vec::new(),
        }
    };

    let mut all_credentials = resolved.profile_credentials.clone();
    if let Some(ref creds) = proxy.credentials {
        for cred in &creds.credentials {
            if !all_credentials.contains(cred) {
                all_credentials.push(cred.clone());
            }
        }
    }

    let empty_custom_credentials = std::collections::HashMap::new();
    let custom_credentials = proxy
        .credentials
        .as_ref()
        .map(|c| &c.custom_credentials)
        .unwrap_or(&empty_custom_credentials);

    let mut routes =
        network_policy::resolve_credentials(&net_policy, &all_credentials, custom_credentials)?;

    // Apply --allow-endpoint overrides to credential routes.
    // Runs before domain-endpoint routes are merged so the prefix lookup
    // only matches credential routes (never `_ep_*` entries).
    let endpoint_restrictions = proxy
        .credentials
        .as_ref()
        .map(|c| c.endpoint_restrictions.as_slice())
        .unwrap_or(&[]);
    for (service, rule) in endpoint_restrictions {
        let route = routes
            .iter_mut()
            .find(|r| r.prefix == service.as_str())
            .ok_or_else(|| {
                nono::NonoError::ConfigParse(format!(
                    "--allow-endpoint: service '{}' not found in active credentials; \
                     ensure --credential {} is also specified",
                    service, service
                ))
            })?;
        route.endpoint_rules.push(rule.clone());
    }

    let plain_allow_domain = proxy
        .domain_filter
        .as_ref()
        .map(|d| d.allow_domain.as_slice())
        .unwrap_or(&[]);
    let (mut plain_hosts, _) =
        network_policy::partition_allow_domain(&net_policy, plain_allow_domain)?;

    let endpoint_allow_domain = proxy
        .endpoint_filter
        .as_ref()
        .map(|e| e.routes.as_slice())
        .unwrap_or(&[]);
    let (_, endpoint_routes) =
        network_policy::partition_allow_domain(&net_policy, endpoint_allow_domain)?;
    // Keep the user's host-filtering intent separate from entries derived for
    // proxy internals. An open policy is represented downstream by an empty
    // allowlist; adding a credential upstream to that empty list would
    // accidentally turn allow-all into allow-only-that-upstream (#1485).
    // Enforce the approval-only invariant here as well as in launch planning:
    // callers building ProxyLaunchOptions directly must not bypass approval via
    // the empty-allowlist allow-all sentinel.
    let strict_filter = proxy.strict_filter || !proxy.network_approval_backends.is_empty();
    let host_allowlist_active = strict_filter
        || !resolved.hosts.is_empty()
        || !resolved.suffixes.is_empty()
        || !plain_hosts.is_empty()
        || !endpoint_routes.is_empty();

    // Endpoint-restricted domains need filter allowlist access so the proxy
    // can reach upstream after TLS interception (h2 checks the filter at
    // connection setup, before per-stream route matching).
    for route in &endpoint_routes {
        if let Some(hp) = route.upstream.strip_prefix("https://") {
            plain_hosts.push(hp.to_string());
        } else if let Some(hp) = route.upstream.strip_prefix("http://") {
            plain_hosts.push(hp.to_string());
        }
    }
    routes.extend(endpoint_routes);
    // Credential route upstreams must also be reachable by the proxy filter
    // when the child curls the real upstream URL (CONNECT + TLS intercept).
    // Use url::Url::parse so credentials embedded in the URL (user:pass@host)
    // don't end up in the allowlist as a garbled "user:pass@host:port" string.
    //
    // Command-only (tool sandbox) routes are skipped: this allowlist is the
    // session proxy's, which never carries those routes (see
    // remove_tool_sandbox_routes), so their upstream would be a plain
    // CONNECT tunnel for every session process, with no credential injection
    // or endpoint policy. Command-scoped proxies build their own allowlist.
    if host_allowlist_active {
        for route in &routes {
            if proxy
                .tool_sandbox_proxy_credentials
                .contains(route.prefix.trim_matches('/'))
            {
                continue;
            }
            if let Ok(parsed) = url::Url::parse(&route.upstream)
                && let Some(host) = parsed.host_str()
            {
                let default_port = if parsed.scheme() == "https" {
                    443u16
                } else {
                    80u16
                };
                let port = parsed.port().unwrap_or(default_port);
                let host_port = format!("{}:{}", host, port);
                if !plain_hosts.iter().any(|h| h == &host_port) {
                    plain_hosts.push(host_port);
                }
                // HostFilter matches on hostname only; also allow the bare host so
                // CONNECT targets like localhost:19871 pass the filter as "localhost".
                if !plain_hosts.iter().any(|h| h == host) {
                    plain_hosts.push(host.to_string());
                }
            }
        }
    }
    resolved.routes = routes;
    let expanded_proxy_hosts = expanded_proxy_host_patterns(&resolved, &plain_hosts);
    validate_expanded_proxy_no_proxy_conflicts(
        &proxy.no_proxy,
        &expanded_proxy_hosts,
        &resolved.routes,
    )?;

    let deny_domain = proxy
        .domain_filter
        .as_ref()
        .map(|d| d.deny_domain.as_slice())
        .unwrap_or(&[]);
    let denied_hosts = network_policy::expand_proxy_deny(&net_policy, deny_domain);

    let mut proxy_config =
        network_policy::build_proxy_config(&resolved, &plain_hosts, &denied_hosts);
    proxy_config.strict_filter = strict_filter;

    if let Some(ref upstream) = proxy.upstream_proxy {
        proxy_config.external_proxy = Some(nono_proxy::config::ExternalProxyConfig {
            address: upstream.address.clone(),
            auth: None,
            bypass_hosts: upstream.bypass.clone(),
        });
    }

    if let Some(port) = proxy.proxy_port {
        proxy_config.bind_port = port;
    }

    proxy_config.ca_validity = proxy.tls_intercept.as_ref().and_then(|t| t.ca_validity);
    if let Some(tls_intercept) = proxy.tls_intercept.as_ref() {
        for env_var in &tls_intercept.ca_env_vars {
            if !proxy_config.intercept_ca_env_vars.contains(env_var) {
                proxy_config.intercept_ca_env_vars.push(env_var.clone());
            }
        }
    }
    proxy_config.leaf_validity = proxy.proxy_leaf_validity;
    proxy_config.enable_h2 = proxy.enable_h2;
    proxy_config.no_proxy = proxy.no_proxy.clone();
    proxy_config.enable_network_audit = !proxy.audit_disabled;
    let provider_effect = synthesize_credential_provider_proxy_config(proxy, &mut proxy_config)?;
    if !proxy_config.oauth_capture.is_empty() {
        proxy_config.oauth_capture_store_path = Some(
            crate::state_paths::user_state_dir()?
                .join("oauth-capture")
                .join("providers.json"),
        );
    }

    Ok((proxy_config, provider_effect))
}

/// Build the credential-capture backend for a set of `credential_capture`
/// entries, or `None` when no entries are configured.
///
/// Shared by the sandboxed `run` path (`start_proxy_runtime`) and the
/// standalone `nono proxy` command so `cmd://` credential routes resolve
/// identically in both.
pub(crate) fn build_credential_capture_backend(
    credential_capture: &HashMap<String, crate::profile::CredentialCaptureEntry>,
    session_id: String,
    outer_caps: CapabilitySet,
    session_socket_auth: bool,
) -> Result<Option<Arc<dyn nono_proxy::capture::CredentialCaptureBackend>>> {
    build_credential_capture_backend_with_registry(
        credential_capture,
        session_id,
        outer_caps,
        session_socket_auth,
        None,
    )
}

/// Like [`build_credential_capture_backend`], registering every captured
/// value in `secret_registry` for terminal-recording redaction.
fn build_credential_capture_backend_with_registry(
    credential_capture: &HashMap<String, crate::profile::CredentialCaptureEntry>,
    session_id: String,
    outer_caps: CapabilitySet,
    session_socket_auth: bool,
    secret_registry: Option<nono_proxy::SecretRegistry>,
) -> Result<Option<Arc<dyn nono_proxy::capture::CredentialCaptureBackend>>> {
    if credential_capture.is_empty() {
        return Ok(None);
    }
    crate::session_auth::validate_support(session_socket_auth)?;
    let backend = ProxyCredentialCaptureBackend::new(
        credential_capture,
        session_id,
        outer_caps,
        session_socket_auth,
    )?
    .with_secret_registry(secret_registry);
    Ok(Some(Arc::new(backend)))
}

/// Hosts credential providers added to the session's domain allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProviderNetworkEffect {
    /// Providers whose hosts were added, sorted.
    pub providers: Vec<String>,
    /// True when the session would otherwise have had an open network.
    pub narrowed: bool,
    /// The session's whole allowlist after the providers' hosts were added.
    pub allowlist: Vec<String>,
}

fn synthesize_credential_provider_proxy_config(
    proxy: &ProxyLaunchOptions,
    proxy_config: &mut nono_proxy::config::ProxyConfig,
) -> Result<Option<ProviderNetworkEffect>> {
    if proxy.credential_providers.is_empty() && proxy.credential_routes.is_empty() {
        return Ok(None);
    }
    let was_open = proxy_config.allowed_hosts.is_empty() && !proxy_config.strict_filter;
    let mut narrowing_providers = BTreeSet::new();

    let mut consumers_by_provider: HashMap<String, Vec<String>> = HashMap::new();
    for route in &proxy.credential_routes {
        let provider = proxy
            .credential_providers
            .get(&route.provider)
            .ok_or_else(|| {
                NonoError::ConfigParse(format!(
                    "credential route '{}' references unknown provider '{}'",
                    route.name, route.provider
                ))
            })?;
        let endpoint_policy = route.endpoint_policy.clone();
        for (index, api_host) in provider.api_hosts.iter().enumerate() {
            let prefix = provider_route_prefix(&route.name, index, provider.api_hosts.len());
            let upgrades: Vec<nono_proxy::config::WebSocketRuleConfig> = route
                .upgrades
                .iter()
                .filter(|rule| &rule.origin == api_host)
                .map(|rule| nono_proxy::config::WebSocketRuleConfig {
                    path: rule.path.clone(),
                })
                .collect();
            proxy_config.routes.push(nono_proxy::config::RouteConfig {
                redeem_phantoms: Vec::new(),
                prefix: prefix.clone(),
                upstream: api_host.clone(),
                credential_key: None,
                inject_mode: InjectMode::Header,
                inject_header: provider
                    .inject_header
                    .clone()
                    .unwrap_or_else(|| "Authorization".to_string()),
                credential_format: Some(
                    provider
                        .credential_format
                        .clone()
                        .unwrap_or_else(|| "Bearer {}".to_string()),
                ),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                proxy: None,
                env_var: route.env_var.clone(),
                phantom_format: None,
                endpoint_rules: if endpoint_policy.is_none() {
                    vec![nono_proxy::config::EndpointRule {
                        method: "*".to_string(),
                        path: "/**".into(),
                    }]
                } else {
                    Vec::new()
                },
                endpoint_policy: endpoint_policy.clone(),
                tls_ca: None,
                tls_client_cert: None,
                tls_client_key: None,
                oauth2: None,
                aws_auth: None,
                spiffe: None,
                upgrades,
                rate_limit: None,
            });
            consumers_by_provider
                .entry(route.provider.clone())
                .or_default()
                .push(format!("proxy.{prefix}"));
            if provider.narrow_network
                && let Some(host_port) = origin_host_port(api_host)?
            {
                push_unique(&mut proxy_config.allowed_hosts, host_port);
                narrowing_providers.insert(route.provider.clone());
            }
        }
    }

    for (name, provider) in &proxy.credential_providers {
        let mut endpoints = Vec::new();
        for endpoint in &provider.token_endpoints {
            endpoints.push(nono_proxy::config::OAuthTokenEndpointConfig {
                host: endpoint.host.clone(),
                path: endpoint.path.clone(),
                response_fields: endpoint
                    .response_fields
                    .iter()
                    .map(|field| nono_proxy::config::OAuthTokenResponseFieldConfig {
                        path: field.path.clone(),
                        kind: match field.kind {
                            crate::profile::CredentialProviderResponseFieldKind::Opaque => {
                                nono_proxy::config::OAuthTokenResponseFieldKind::Opaque
                            }
                            crate::profile::CredentialProviderResponseFieldKind::Jwt => {
                                nono_proxy::config::OAuthTokenResponseFieldKind::Jwt
                            }
                        },
                        format: field.format.clone(),
                    })
                    .collect(),
                request_body: match endpoint.request_body {
                    crate::profile::CredentialProviderRequestBodyFormat::Auto => {
                        nono_proxy::config::OAuthTokenRequestBodyFormat::Auto
                    }
                    crate::profile::CredentialProviderRequestBodyFormat::Json => {
                        nono_proxy::config::OAuthTokenRequestBodyFormat::Json
                    }
                    crate::profile::CredentialProviderRequestBodyFormat::Form => {
                        nono_proxy::config::OAuthTokenRequestBodyFormat::Form
                    }
                },
                response_body: nono_proxy::config::OAuthTokenRequestBodyFormat::Auto,
                request_nonce_fields: endpoint.request_nonce_fields.clone(),
                passthrough_paths: endpoint.passthrough_paths.clone(),
            });
            if provider.narrow_network
                && let Some(host_port) = origin_host_port(&endpoint.host)?
            {
                push_unique(&mut proxy_config.allowed_hosts, host_port);
                narrowing_providers.insert(name.clone());
            }
        }
        proxy_config
            .oauth_capture
            .push(nono_proxy::config::OAuthCaptureConfig {
                provider: name.clone(),
                token_endpoints: endpoints,
                admitted_consumers: consumers_by_provider.remove(name).unwrap_or_default(),
            });
    }

    if narrowing_providers.is_empty() {
        return Ok(None);
    }
    Ok(Some(ProviderNetworkEffect {
        providers: narrowing_providers.into_iter().collect(),
        narrowed: was_open,
        allowlist: proxy_config.allowed_hosts.clone(),
    }))
}

fn provider_route_prefix(route_name: &str, index: usize, total: usize) -> String {
    if total <= 1 {
        route_name.to_string()
    } else {
        format!("{route_name}_{index}")
    }
}

fn push_unique(values: &mut Vec<String>, value: String) {
    if !values.iter().any(|existing| existing == &value) {
        values.push(value);
    }
}

fn origin_host_port(origin: &str) -> Result<Option<String>> {
    let url = url::Url::parse(origin).map_err(|err| {
        NonoError::ConfigParse(format!("invalid provider origin '{origin}': {err}"))
    })?;
    let Some(host) = url.host_str() else {
        return Ok(None);
    };
    let Some(port) = url.port_or_known_default() else {
        return Ok(None);
    };
    Ok(Some(format!("{}:{}", host.to_lowercase(), port)))
}

/// `host:port` of every token endpoint whose provider narrows the network:
/// the hosts the sandbox must reach only through OAuth capture.
fn narrowing_capture_hosts(
    proxy: &ProxyLaunchOptions,
    config: &nono_proxy::config::ProxyConfig,
) -> Result<Vec<String>> {
    let mut hosts = Vec::new();
    for capture in &config.oauth_capture {
        let narrows = proxy
            .credential_providers
            .get(&capture.provider)
            .is_none_or(|provider| provider.narrow_network);
        if !narrows {
            continue;
        }
        for endpoint in &capture.token_endpoints {
            if let Some(host_port) = origin_host_port(&endpoint.host)? {
                push_unique(&mut hosts, host_port);
            }
        }
    }
    Ok(hosts)
}

fn split_host_port(host_port: &str) -> (&str, Option<u16>) {
    match host_port.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()),
        None => (host_port, None),
    }
}

/// Whether direct grants reach `host_port` outside the proxy: a TCP connect
/// grant reaches every host on its port, and a loopback port grant reaches a
/// token endpoint on loopback. Loopback port 0 grants every localhost port
/// (Seatbelt's wildcard).
fn direct_grant_reaches(
    host_port: &str,
    connect_ports: &[u16],
    loopback_ports: &[u16],
    loopback_ranges: &[(u16, u16)],
) -> bool {
    let (_, Some(port)) = split_host_port(host_port) else {
        return false;
    };
    connect_ports.contains(&port)
        || (nono_proxy::route::is_loopback_host_port(host_port)
            && (loopback_ports.contains(&port)
                || loopback_ports.contains(&0)
                || loopback_ranges
                    .iter()
                    .any(|&(start, end)| (start..=end).contains(&port))))
}

/// Refuse a session whose direct grants reach a token endpoint, since the
/// sandbox could then complete the exchange outside capture.
fn reject_direct_grants_to_capture_hosts(
    proxy: &ProxyLaunchOptions,
    config: &nono_proxy::config::ProxyConfig,
    caps: &CapabilitySet,
) -> Result<()> {
    for host_port in narrowing_capture_hosts(proxy, config)? {
        if direct_grant_reaches(
            &host_port,
            caps.tcp_connect_ports(),
            caps.localhost_ports(),
            caps.localhost_port_ranges(),
        ) {
            return Err(NonoError::ConfigParse(format!(
                "a direct network grant (tcp_connect_ports, open_port or open_port_range) \
                 would let the sandbox reach OAuth token endpoint {host_port} without capture; \
                 remove the grant or set narrow_network: false on a provider whose sign-in \
                 happens outside the sandbox"
            )));
        }
    }
    Ok(())
}

/// A command sandbox never captures OAuth logins: it reaches the network
/// directly or through its own proxy, which has no capture. Refuse a command
/// whose network can reach a token endpoint, since it would receive real
/// tokens.
fn reject_command_access_to_capture_hosts(
    capture_hosts: &[String],
    sandbox: &crate::command_policy::CommandSandboxConfig,
    routes: &[nono_proxy::config::RouteConfig],
    scope: &str,
) -> Result<()> {
    let network = sandbox.network.as_ref();
    let filter =
        network.map(|network| nono_proxy::filter::ProxyFilter::new_strict(&network.allow_domain));
    let loopback_ranges: Vec<(u16, u16)> = network
        .map(|network| {
            network
                .open_port_range
                .iter()
                .map(|&[start, end]| (start, end))
                .collect()
        })
        .unwrap_or_default();
    for host_port in capture_hosts {
        let (host, _) = split_host_port(host_port);
        // Routes are checked even without a network block: a proxy credential
        // alone gives the command a scoped proxy that serves its routes.
        let via_route = routes
            .iter()
            .any(|route| nono_proxy::route::route_upstream_covers(route, host_port));
        let via_network = network.is_some_and(|network| {
            network.allow_all
                || filter.as_ref().is_some_and(|filter| {
                    filter.check_host_with_ips(host, &[]).is_allowed()
                        || filter.check_host_with_ips(host_port, &[]).is_allowed()
                })
                || direct_grant_reaches(
                    host_port,
                    &network.tcp_connect_ports,
                    &network.open_port,
                    &loopback_ranges,
                )
        });
        if via_route || via_network {
            return Err(NonoError::ConfigParse(format!(
                "command '{scope}' may reach OAuth token endpoint {host_port}, but command \
                 sandboxes do not capture OAuth logins; run the login in the session sandbox \
                 or remove the host from the command's network"
            )));
        }
    }
    Ok(())
}

#[must_use = "proxy launch no_proxy conflict validation result must be handled"]
fn validate_proxy_launch_no_proxy_conflicts(proxy: &ProxyLaunchOptions) -> Result<()> {
    let mut allow_domain = Vec::new();
    if let Some(domain_filter) = proxy.domain_filter.as_ref() {
        allow_domain.extend(domain_filter.allow_domain.iter().cloned());
    }
    if let Some(endpoint_filter) = proxy.endpoint_filter.as_ref() {
        allow_domain.extend(endpoint_filter.routes.iter().cloned());
    }
    crate::profile::validate_no_proxy_allow_domain_conflicts(&proxy.no_proxy, &allow_domain)
}

fn expanded_proxy_host_patterns(
    resolved: &network_policy::ResolvedNetworkPolicy,
    extra_hosts: &[String],
) -> Vec<String> {
    let mut hosts = resolved.hosts.clone();
    for suffix in &resolved.suffixes {
        let wildcard = if suffix.starts_with('.') {
            format!("*{suffix}")
        } else {
            format!("*.{suffix}")
        };
        hosts.push(wildcard);
    }
    hosts.extend(extra_hosts.iter().cloned());
    hosts
}

#[must_use = "expanded proxy no_proxy conflict validation result must be handled"]
fn validate_expanded_proxy_no_proxy_conflicts(
    no_proxy: &[String],
    proxy_hosts: &[String],
    routes: &[nono_proxy::config::RouteConfig],
) -> Result<()> {
    for no_proxy_entry in no_proxy {
        for host in proxy_hosts {
            if nono_proxy::config::no_proxy_entry_overlaps_host_pattern(no_proxy_entry, host) {
                return Err(NonoError::ConfigParse(format!(
                    "network.no_proxy entry '{no_proxy_entry}' conflicts with expanded proxy allow host '{host}': proxy-allowed traffic must go through the proxy allowlist/L7 route, not bypass it"
                )));
            }
        }
        for route in routes {
            let host = route_upstream_host_pattern(route)?;
            if nono_proxy::config::no_proxy_entry_overlaps_host_pattern(no_proxy_entry, &host) {
                return Err(NonoError::ConfigParse(format!(
                    "network.no_proxy entry '{no_proxy_entry}' conflicts with proxy route upstream '{host}': route traffic must go through the proxy allowlist/L7 route, not bypass it"
                )));
            }
        }
    }
    Ok(())
}

#[must_use = "route upstream host extraction result must be handled"]
fn route_upstream_host_pattern(route: &nono_proxy::config::RouteConfig) -> Result<String> {
    let parsed = url::Url::parse(&route.upstream).map_err(|err| {
        NonoError::ConfigParse(format!(
            "route '{}' has invalid upstream '{}': {err}",
            route.prefix, route.upstream
        ))
    })?;
    parsed
        .host_str()
        .map(|host| host.to_string())
        .ok_or_else(|| {
            NonoError::ConfigParse(format!(
                "route '{}' has invalid upstream '{}': missing host",
                route.prefix, route.upstream
            ))
        })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct TokenBrokerNonceResolver(crate::tool_sandbox::token_broker::SharedBroker);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl nono_proxy::NonceResolver for TokenBrokerNonceResolver {
    fn resolve(&self, nonce: &str, consumer: &str) -> Option<Zeroizing<Vec<u8>>> {
        self.0.lock().ok()?.resolve_nonce(nonce, consumer)
    }

    fn resolve_for_credentials(
        &self,
        nonce: &str,
        allowed_credentials: &[String],
    ) -> Option<Zeroizing<Vec<u8>>> {
        self.0
            .lock()
            .ok()?
            .resolve_phantom_for_credentials(nonce, allowed_credentials)
    }

    fn rewrite_header_value(&self, value: &str, consumer: &str) -> Option<String> {
        self.0.lock().ok()?.rewrite_header_value(value, consumer)
    }

    fn rewrite_header_value_for_credentials(
        &self,
        value: &str,
        allowed_credentials: &[String],
    ) -> Option<String> {
        self.0
            .lock()
            .ok()?
            .rewrite_header_value_for_credentials(value, allowed_credentials)
    }

    fn contains_phantom(&self, value: &str) -> bool {
        match self.0.lock() {
            Ok(broker) => broker.contains_phantom(value),
            // The templates live behind the poisoned lock, so a phantom cannot
            // be ruled out. Claim one: `rewrite_header_value` fails on the same
            // lock and the caller rejects rather than forwarding it raw.
            Err(_) => true,
        }
    }
}

/// Attempt to canonicalize `p`, falling back to the original path if the
/// filesystem entry does not exist yet (e.g. a SPIRE socket that is not
/// currently running). On macOS `/var` is a symlink to `/private/var`; without
/// canonicalization the component-safe `starts_with` check would miss matches
/// between `/var/run/spire.sock` and `/private/var/run/spire.sock`.
fn try_canonicalize(p: &std::path::Path) -> std::path::PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Deny the sandboxed child direct access to SPIRE Workload API sockets used
/// by SPIFFE-authenticated proxy routes.
///
/// The proxy supervisor holds the SPIFFE identity and mediates all SVIDs. The
/// sandboxed child must not be able to reach the socket independently — doing
/// so would let it obtain its own SVIDs and bypass the proxy's auth boundary.
///
/// Emits a Seatbelt `(deny network-outbound (path ...))` rule on macOS.
/// On Linux, Landlock has no deny-within-allow semantics, so we rely on the
/// unix_socket allowlist being absent (the child never has the socket granted).
///
/// Hard errors if a `unix_socket` capability already grants the socket —
/// that combination would silently undermine the isolation guarantee.
fn enforce_spiffe_socket_isolation(
    proxy_config: &nono_proxy::config::ProxyConfig,
    caps: &mut CapabilitySet,
) -> Result<()> {
    use nono_proxy::config::SpiffeAuthConfig;
    use std::collections::BTreeSet;

    // Collect unique SPIRE socket paths from all SPIFFE routes.
    let mut socket_paths: BTreeSet<String> = BTreeSet::new();
    for route in &proxy_config.routes {
        if let Some(SpiffeAuthConfig::Jwt {
            workload_api_socket,
            ..
        }) = &route.spiffe
        {
            socket_paths.insert(workload_api_socket.clone());
        }
    }

    if socket_paths.is_empty() {
        return Ok(());
    }

    // Hard error if any SPIRE socket is also in the unix_socket grant list.
    // Using Path::starts_with for component-safe comparison.
    let unix_caps = caps.unix_socket_capabilities();
    for socket_path in &socket_paths {
        let spire = try_canonicalize(std::path::Path::new(socket_path));
        for uc in unix_caps {
            let granted = try_canonicalize(uc.resolved.as_path());
            if spire == granted || spire.starts_with(&granted) || granted.starts_with(&spire) {
                return Err(NonoError::ConfigParse(format!(
                    "SPIFFE route uses Workload API socket '{}' which is also \
                     granted via unix_socket capability '{}'; this would allow \
                     the sandboxed process to obtain SVIDs directly and bypass \
                     the proxy auth boundary — remove the unix_socket grant",
                    socket_path,
                    uc.resolved.display()
                )));
            }
        }
    }

    // On macOS, emit an explicit Seatbelt deny rule so the child cannot reach
    // the socket even if a future capability accidentally grants the parent dir.
    #[cfg(target_os = "macos")]
    for socket_path in &socket_paths {
        let escaped = crate::policy::escape_seatbelt_path(socket_path)?;
        caps.add_platform_rule(format!("(deny network-outbound (path \"{}\"))", escaped))?;
        debug!(
            "SPIFFE: emitted Seatbelt deny for SPIRE socket {}",
            socket_path
        );
    }

    #[cfg(not(target_os = "macos"))]
    {
        // On Linux, log a debug note. The child never has the socket granted,
        // so no active deny is needed. The conflict check above is the guard.
        for socket_path in &socket_paths {
            debug!(
                "SPIFFE: SPIRE socket {} is not in unix_socket grants (Linux, no deny needed)",
                socket_path
            );
        }
    }

    Ok(())
}

/// Wire up TLS interception on a `ProxyConfig`: pick a session-scoped
/// directory for the ephemeral CA bundle, merge any parent `SSL_CERT_FILE`
/// so corporate trust survives our env-var override, and (on macOS) load a
/// preloaded CA when `--trust-proxy-ca` is set.
///
/// Shared by the sandboxed `run` path (`start_proxy_runtime`) and the
/// standalone `nono proxy` command.
pub(crate) fn apply_tls_intercept_config(
    proxy_config: &mut nono_proxy::config::ProxyConfig,
    proxy: &ProxyLaunchOptions,
) -> Result<()> {
    if let Some(dir) = prepare_intercept_ca_dir()? {
        proxy_config.intercept_ca_dir = Some(dir);
        proxy_config.intercept_parent_ca_pems = read_parent_ssl_cert_file();
    }

    #[cfg(target_os = "macos")]
    if proxy
        .tls_intercept
        .as_ref()
        .is_some_and(|t| t.trust_proxy_ca)
    {
        if proxy_config.intercept_ca_dir.is_some() {
            let validity = proxy
                .tls_intercept
                .as_ref()
                .and_then(|t| t.ca_validity)
                .unwrap_or(nono_proxy::tls_intercept::ca::CA_VALIDITY_DEFAULT);
            proxy_config.preloaded_ca = crate::macos_trust::load_or_generate_proxy_ca(validity);
        } else {
            tracing::warn!(
                "--trust-proxy-ca has no effect without TLS-intercepting credential routes"
            );
        }
    }

    // `proxy` is only read on macOS (trust_proxy_ca); silence unused warning
    // on other platforms without dropping the shared signature.
    #[cfg(not(target_os = "macos"))]
    let _ = proxy;

    Ok(())
}

/// Start the session proxy (and any command-scoped proxies).
///
/// Every credential value the proxies load, refresh, or capture — and every
/// supervisor-sourced credential in `proxy_source_env_vars` — is registered
/// in `secret_registry` for terminal-recording redaction (NEP-0010 §3.1).
pub(crate) fn start_proxy_runtime(
    intent: &NetworkIntent,
    caps: &mut CapabilitySet,
    secret_registry: &nono_proxy::SecretRegistry,
    #[cfg(any(target_os = "linux", target_os = "macos"))] shared_broker: Option<
        crate::tool_sandbox::token_broker::SharedBroker,
    >,
    #[cfg(not(any(target_os = "linux", target_os = "macos")))] _shared_broker: Option<()>,
) -> Result<ActiveProxyRuntime> {
    let NetworkIntent::ProxyFiltered(proxy) = intent else {
        return Ok(ActiveProxyRuntime {
            env_vars: Vec::new(),
            tool_sandbox_proxy_credentials: BTreeSet::new(),
            scoped_proxy_env_vars: BTreeMap::new(),
            tool_sandbox_trust_bundle_paths: Vec::new(),
            handle: None,
            scoped_handles: Vec::new(),
            scrub_env_vars: Vec::new(),
            provider_network_effect: None,
        });
    };
    if !proxy.is_active() {
        return Ok(ActiveProxyRuntime {
            env_vars: Vec::new(),
            tool_sandbox_proxy_credentials: BTreeSet::new(),
            scoped_proxy_env_vars: BTreeMap::new(),
            tool_sandbox_trust_bundle_paths: Vec::new(),
            handle: None,
            scoped_handles: Vec::new(),
            scrub_env_vars: Vec::new(),
            provider_network_effect: None,
        });
    }

    // Supervisor-loaded credential values handed to the proxy through the
    // environment; register them before any proxy can use them.
    for (env_var, value) in &proxy.proxy_source_env_vars {
        secret_registry.register(env_var, value);
    }
    let _source_env_guard = ScopedEnvVars::set(&proxy.proxy_source_env_vars);
    let (mut proxy_config, provider_network_effect) =
        build_proxy_config_with_provider_effect(proxy)?;
    // Every active env:// route holds a real host credential that must not be
    // inherited by the sandboxed child, even when the route injects a phantom
    // into a differently named variable.
    let scrub_env_vars = nono_proxy::config::env_credential_source_vars(&proxy_config.routes);
    proxy_config.direct_connect_ports = caps.tcp_connect_ports().to_vec();
    reject_direct_grants_to_capture_hosts(proxy, &proxy_config, caps)?;
    proxy_config.outer_caps = Some(caps.clone());
    // Cloned into the session and every command-scoped proxy config, so all
    // listeners share one registry.
    proxy_config.secret_registry = Some(secret_registry.clone());

    apply_tls_intercept_config(&mut proxy_config, proxy)?;

    // Command-only credential routes must never be present on the session
    // proxy: its transport token is intentionally visible to the outer
    // sandbox. Only per-scope proxies may expose these routes.
    let mut session_proxy_config = proxy_config.clone();
    remove_tool_sandbox_routes(
        &mut session_proxy_config,
        &proxy.tool_sandbox_proxy_credentials,
    );
    oauth_store::configure(&mut session_proxy_config, proxy, caps)?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| NonoError::SandboxInit(format!("Failed to start proxy runtime: {}", e)))?;
    let approval_registry = crate::approval_runtime::build_proxy_approval_registry(
        proxy.command_policies.as_ref(),
        Some((
            &proxy.network_approval_backends,
            proxy
                .network_approval_defaults
                .as_ref()
                .and_then(|defaults| defaults.backend.as_deref()),
        )),
        &proxy.session_id,
    )?;
    // Interactive host-approval backend for CONNECT targets not on the
    // allowlist. `None` when the profile's `network.approval_backends` is empty,
    // preserving the immediate-403 behavior for not-allowed hosts. A configured
    // backend that fails to build is a hard error — we never fall back to the
    // weaker "no prompt" path.
    let network_approval_backend = crate::approval_runtime::resolve_supervised_approval_backend(
        &proxy.network_approval_backends,
        proxy
            .network_approval_defaults
            .as_ref()
            .and_then(|d| d.backend.clone()),
    )?;
    let credential_capture_backend = build_credential_capture_backend_with_registry(
        &proxy.credential_capture,
        proxy.session_id.clone(),
        caps.clone(),
        proxy.session_socket_auth,
        Some(secret_registry.clone()),
    )?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let nonce_resolver: Option<Arc<dyn nono_proxy::NonceResolver>> = shared_broker
        .map(|b| -> Arc<dyn nono_proxy::NonceResolver> { Arc::new(TokenBrokerNonceResolver(b)) });
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let nonce_resolver: Option<Arc<dyn nono_proxy::NonceResolver>> = None;

    let handle = rt
        .block_on(async {
            nono_proxy::server::start_with_network_approval(
                session_proxy_config.clone(),
                approval_registry.clone(),
                credential_capture_backend.clone(),
                nonce_resolver.clone(),
                network_approval_backend,
                proxy.session_id.clone(),
            )
            .await
        })
        .map_err(|e| NonoError::SandboxInit(format!("Failed to start proxy: {}", e)))?;

    let (scoped_proxy_env_vars, scoped_handles) = start_command_scoped_proxies(
        proxy,
        &proxy_config,
        &rt,
        approval_registry,
        credential_capture_backend,
        nonce_resolver,
    )?;

    let port = handle.port;
    if proxy.allow_bind_ports.is_empty() {
        info!("Network proxy started on localhost:{}", port);
    } else {
        info!(
            "Network proxy started on localhost:{}, bind ports: {:?}",
            port, proxy.allow_bind_ports
        );
    }

    // Per-route diagnostic banner. Lifts credential resolution status —
    // including misses — to the user-visible info level so the silent
    // "WARN at debug" failure mode (issue #797) becomes immediately
    // discoverable.
    let route_rows = handle.route_diagnostics(&session_proxy_config);
    if !route_rows.is_empty() {
        info!("Proxy routes:");
        for summary in &route_rows {
            info!("  {}", summary);
        }
        if handle.intercept_ca_path().is_some() {
            info!(
                "TLS interception trust bundle: {}",
                handle
                    .intercept_ca_path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            );
        }
    }

    let proxy_diagnostics = handle.diagnostics();
    if !proxy_diagnostics.is_empty() {
        crate::output::print_proxy_diagnostics(proxy_diagnostics);
    }
    caps.set_network_mode_mut(nono::NetworkMode::ProxyOnly {
        port,
        bind_ports: proxy.allow_bind_ports.clone(),
    });

    // SPIFFE/SPIRE hardening: deny the sandboxed child direct access to the
    // SPIRE Workload API socket. The proxy holds the SPIFFE identity; the
    // child must not be able to obtain SVIDs independently. This prevents a
    // compromised agent from escalating its own identity.
    //
    // Hard error if the user has explicitly granted the socket via unix_socket
    // caps — that combination undermines the isolation guarantee.
    enforce_spiffe_socket_isolation(&proxy_config, caps)?;

    // Grant the sandboxed child a read capability on the ephemeral
    // trust bundle so `SSL_CERT_FILE` etc. are actually openable after
    // the sandbox is applied. Only when interception is active.
    //
    // The bundle lives under `~/.nono/sessions/...`, which the protected-root
    // deny rules (`emit_protected_root_deny_rules`) cover with
    // `(deny file-read-data (subpath "~/.nono"))`. On macOS, action specificity
    // beats path specificity in Seatbelt: a `file-read*` allow on a literal
    // path is shadowed by an action-specific `file-read-data` deny on a
    // containing subpath. To override, emit action-matching `file-read-data`
    // and `file-read-metadata` allows as platform rules, which are appended
    // after the deny and win by both action specificity and last-match.
    //
    // On Linux, Landlock cannot express deny-within-allow, so the protected-
    // root rules don't shadow the grant; a plain FS cap is sufficient.
    let tool_sandbox_trust_bundle_paths: Vec<PathBuf> = handle
        .intercept_ca_path()
        .into_iter()
        .chain(
            scoped_handles
                .iter()
                .filter_map(nono_proxy::server::ProxyHandle::intercept_ca_path),
        )
        .map(Path::to_path_buf)
        .collect();

    for ca_path in &tool_sandbox_trust_bundle_paths {
        #[cfg(target_os = "macos")]
        {
            let path_str = crate::policy::path_to_utf8(ca_path)?;
            let escaped = crate::policy::escape_seatbelt_path(path_str)?;
            caps.add_platform_rule(format!("(allow file-read-data (literal \"{}\"))", escaped))?;
            caps.add_platform_rule(format!(
                "(allow file-read-metadata (literal \"{}\"))",
                escaped
            ))?;
        }
        #[cfg(not(target_os = "macos"))]
        {
            caps.allow_file_mut(ca_path, AccessMode::Read)
                .map_err(|e| {
                    NonoError::SandboxInit(format!(
                        "Failed to grant read capability on TLS-intercept bundle '{}': {}",
                        ca_path.display(),
                        e
                    ))
                })?;
        }
        debug!(
            "Granted sandboxed child read access to TLS-intercept trust bundle: {}",
            ca_path.display()
        );
    }

    let mut env_vars: Vec<(String, String)> = Vec::new();
    for (key, value) in handle.env_vars() {
        env_vars.push((key, value));
    }

    let credential_env_vars = handle.credential_env_vars(&session_proxy_config);
    for (key, value) in credential_env_vars {
        env_vars.push((key, value));
    }
    extend_provider_base_url_env_vars(proxy, port, &mut env_vars);

    std::mem::forget(rt);

    Ok(ActiveProxyRuntime {
        env_vars,
        tool_sandbox_proxy_credentials: proxy
            .tool_sandbox_proxy_credentials
            .iter()
            .cloned()
            .collect(),
        scoped_proxy_env_vars,
        tool_sandbox_trust_bundle_paths,
        handle: Some(handle),
        scoped_handles,
        scrub_env_vars,
        provider_network_effect,
    })
}

fn remove_tool_sandbox_routes(
    config: &mut nono_proxy::config::ProxyConfig,
    credential_names: &HashSet<String>,
) {
    config
        .routes
        .retain(|route| !credential_names.contains(route.prefix.trim_matches('/')));
}

/// Start a narrow proxy for each effective command sandbox that uses proxy
/// routes. Each caller and intercept override gets a distinct listener and
/// credential, so a child cannot reuse broader authority from another scope.
fn start_command_scoped_proxies(
    proxy: &ProxyLaunchOptions,
    base: &nono_proxy::config::ProxyConfig,
    rt: &tokio::runtime::Runtime,
    approval_registry: Option<nono_proxy::approval::ApprovalBackendRegistry>,
    credential_capture_backend: Option<Arc<dyn nono_proxy::capture::CredentialCaptureBackend>>,
    nonce_resolver: Option<Arc<dyn nono_proxy::NonceResolver>>,
) -> Result<ScopedProxyRuntimes> {
    let mut envs = BTreeMap::new();
    let mut handles = Vec::new();
    let Some(policies) = proxy.command_policies.as_ref() else {
        return Ok((envs, handles));
    };
    let scopes = command_proxy_scopes(policies);
    let capture_hosts = narrowing_capture_hosts(proxy, base)?;
    for (scope_index, (scope, sandbox)) in scopes.into_iter().enumerate() {
        let credential_names = scoped_proxy_credential_names(proxy, sandbox);
        // Every command policy, proxied or not, before deciding on a proxy.
        let mut retained = base.clone();
        retain_scoped_proxy_routes(&mut retained, &credential_names);
        reject_command_access_to_capture_hosts(&capture_hosts, sandbox, &retained.routes, &scope)?;
        if !requires_command_scoped_proxy(sandbox, &credential_names) {
            continue;
        }
        let mut config = base.clone();
        config.bind_port = 0;
        config.allowed_hosts = match sandbox.network.as_ref() {
            Some(network) if network.allow_all => vec!["*".to_string()],
            Some(network) => network.allow_domain.clone(),
            None => Vec::new(),
        };
        config.strict_filter = true;
        retain_scoped_proxy_routes(&mut config, &credential_names);
        // A scoped proxy may need TLS interception for endpoint-enforced
        // credential routes. Give each listener its own bundle path so one
        // ephemeral CA cannot overwrite another listener's trust anchor.
        config.intercept_ca_dir = scoped_intercept_ca_dir(
            base.intercept_ca_dir.as_deref(),
            scope_index,
            !config.routes.is_empty(),
        )?;
        config.oauth_capture.clear();
        let handle = rt
            .block_on(nono_proxy::server::start_with_nonce_resolver(
                config.clone(),
                approval_registry.clone(),
                credential_capture_backend.clone(),
                nonce_resolver.clone(),
            ))
            .map_err(|e| {
                NonoError::SandboxInit(format!("Failed to start command proxy for '{scope}': {e}"))
            })?;
        let mut scope_env = handle.env_vars();
        validate_scoped_proxy_env(&scope_env, &scope)?;
        let credential_env = handle.credential_env_vars(&config);
        for credential_name in &credential_names {
            let vars = tool_sandbox_proxy_credential_env_vars(
                proxy,
                &config,
                &credential_env,
                handle.port,
                credential_name,
            )?;
            extend_scoped_proxy_env(&mut scope_env, vars, &scope)?;
        }
        envs.insert(scope, scope_env);
        handles.push(handle);
    }
    Ok((envs, handles))
}

fn validate_scoped_proxy_env(vars: &[(String, String)], scope: &str) -> Result<()> {
    let mut names = BTreeSet::new();
    for (name, _) in vars {
        if !names.insert(name.as_str()) {
            return Err(NonoError::ConfigParse(format!(
                "command proxy scope '{scope}' has duplicate proxy environment variable '{name}'"
            )));
        }
    }
    Ok(())
}

fn scoped_proxy_credential_names<'a>(
    proxy: &ProxyLaunchOptions,
    sandbox: &'a crate::command_policy::CommandSandboxConfig,
) -> Vec<&'a str> {
    let mut seen = BTreeSet::new();
    crate::tool_sandbox::policy_credential_names(sandbox)
        .into_iter()
        .filter(|name| proxy.tool_sandbox_proxy_credentials.contains(*name) && seen.insert(*name))
        .collect()
}

fn requires_command_scoped_proxy(
    sandbox: &crate::command_policy::CommandSandboxConfig,
    credential_names: &[&str],
) -> bool {
    let uses_domain_proxy = sandbox
        .network
        .as_ref()
        .is_some_and(|network| !network.allow_all && !network.allow_domain.is_empty());
    uses_domain_proxy || !credential_names.is_empty()
}

fn retain_scoped_proxy_routes(
    config: &mut nono_proxy::config::ProxyConfig,
    credential_names: &[&str],
) {
    config
        .routes
        .retain(|route| credential_names.contains(&route.prefix.trim_matches('/')));
}

fn extend_scoped_proxy_env(
    target: &mut Vec<(String, String)>,
    vars: Vec<(String, String)>,
    scope: &str,
) -> Result<()> {
    for (name, value) in vars {
        if is_scoped_proxy_reserved_env(&name)
            || target.iter().any(|(existing, _)| existing == &name)
        {
            return Err(NonoError::ConfigParse(format!(
                "command proxy scope '{scope}' has conflicting environment variable '{name}'"
            )));
        }
        target.push((name, value));
    }
    Ok(())
}

fn is_scoped_proxy_reserved_env(name: &str) -> bool {
    // Proxy transport vars the scoped proxy always owns.
    if matches!(
        name,
        "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "http_proxy"
            | "https_proxy"
            | "all_proxy"
            | "no_proxy"
            | "NONO_NO_PROXY"
            | "NONO_PROXY_TOKEN"
            | "NODE_USE_ENV_PROXY"
    ) {
        return true;
    }
    // TLS-intercept CA vars are read from the proxy's own default list rather
    // than duplicated here: a second hardcoded copy silently drifts (it was
    // already missing `AWS_CA_BUNDLE`), and a credential route that reuses one
    // of these names would then collide with the intercept CA path instead of
    // being rejected.
    nono_proxy::config::default_intercept_ca_env_vars()
        .iter()
        .any(|reserved| reserved == name)
}

fn scoped_intercept_ca_dir(
    base: Option<&Path>,
    scope_index: usize,
    has_routes: bool,
) -> Result<Option<PathBuf>> {
    // `base` is only read as a signal that session-level TLS interception is
    // enabled at all; the scoped bundle deliberately does NOT live under it.
    let Some(_base) = base.filter(|_| has_routes) else {
        return Ok(None);
    };
    // Write the scoped proxy's CA bundle under `/tmp` rather than under the
    // session dir (`~/.local/state/nono/sessions/intercept-*/`). The session
    // dir is inside the protected-root deny (`deny file-read-data (subpath
    // "~/.local/state/nono")`), and on macOS Seatbelt a deny CANNOT be
    // overridden by a later allow — even a more specific `literal` allow
    // (verified with sandbox-exec). So a CA written there is unreadable by
    // any sandboxed process, regardless of what allow rules are emitted.
    //
    // `/tmp` is granted `system_write_macos` and is readable via explicit
    // grants that `add_proxy_trust_bundle_caps` adds for the child. The
    // session-level intercept CA path (when active) still lives under the
    // session dir because the session proxy handles its own Seatbelt grants
    // before the protected-root deny is emitted.
    // Use tempfile::Builder for atomic secure directory creation (0o700 from
    // the start, no TOCTOU window). The prefix is unpredictable (tempfile adds
    // random chars), closing the symlink pre-create vector that a PID+nanos
    // name would have in a world-writable directory.
    //
    // On macOS, use /private/tmp (NOT std::env::temp_dir(), which resolves to
    // /var/folders/<hash>/T/ — only file-read-metadata, not file-read-data).
    // On Linux, /tmp is the standard world-writable temp dir.
    let tmp_root: &str = if cfg!(target_os = "macos") {
        "/private/tmp"
    } else {
        "/tmp"
    };
    let dir = tempfile::Builder::new()
        .prefix(&format!("nono-scoped-intercept-scope-{scope_index}-"))
        .tempdir_in(tmp_root)
        .map_err(|err| {
            NonoError::SandboxInit(format!(
                "failed to create scoped TLS-intercept dir in {tmp_root}: {err}"
            ))
        })?;
    let dir_path = dir.keep();
    set_intercept_ca_dir_permissions(&dir_path)?;
    Ok(Some(dir_path))
}

fn command_proxy_scopes(
    policies: &crate::command_policy::CommandPoliciesConfig,
) -> Vec<(String, &crate::command_policy::CommandSandboxConfig)> {
    let mut scopes = Vec::new();
    for (name, command) in &policies.commands {
        let mut caller_sandboxes = Vec::new();
        match command.from.get("session") {
            Some(from) => {
                if let Some(sandbox) = from.sandbox() {
                    caller_sandboxes.push(("session", sandbox));
                }
            }
            None => {
                if let Some(sandbox) = command.sandbox.as_ref() {
                    caller_sandboxes.push(("session", sandbox));
                }
            }
        }
        for (caller, from) in &command.from {
            if caller != "session"
                && let Some(sandbox) = from.sandbox()
            {
                caller_sandboxes.push((caller.as_str(), sandbox));
            }
        }

        for (caller, sandbox) in caller_sandboxes {
            scopes.push((
                crate::tool_sandbox::proxy_scope_key(name, caller, None),
                sandbox,
            ));
            for (index, rule) in command.intercept.iter().enumerate() {
                if let Some(sandbox) = rule.sandbox.as_ref() {
                    scopes.push((
                        crate::tool_sandbox::proxy_scope_key(name, caller, Some(index)),
                        sandbox,
                    ));
                }
            }
        }
    }
    scopes
}

pub(crate) fn extend_provider_base_url_env_vars(
    proxy: &ProxyLaunchOptions,
    port: u16,
    env_vars: &mut Vec<(String, String)>,
) {
    for route in &proxy.credential_routes {
        let Some(base_url_env_var) = &route.base_url_env_var else {
            continue;
        };
        let total = proxy
            .credential_providers
            .get(&route.provider)
            .map(|provider| provider.api_hosts.len())
            .unwrap_or(1);
        let prefix = provider_route_prefix(&route.name, 0, total);
        env_vars.push((
            base_url_env_var.clone(),
            format!("http://127.0.0.1:{port}/{prefix}"),
        ));
    }
}

fn tool_sandbox_proxy_credential_env_vars(
    proxy: &ProxyLaunchOptions,
    proxy_config: &nono_proxy::config::ProxyConfig,
    credential_env_vars: &[(String, String)],
    port: u16,
    credential_name: &str,
) -> Result<Vec<(String, String)>> {
    let prefix = credential_name.trim_matches('/');
    let route = proxy_config
        .routes
        .iter()
        .find(|route| route.prefix.trim_matches('/') == prefix)
        .ok_or_else(|| {
            NonoError::SandboxInit(format!(
                "command sandbox proxy credential '{credential_name}' did not produce a proxy route"
            ))
        })?;
    let mut env_vars = Vec::new();
    if let Some(env_var) = &route.env_var {
        let token_value = credential_env_vars
            .iter()
            .find(|(key, _)| key == env_var)
            .map(|(_, value)| value.clone())
            .ok_or_else(|| {
                NonoError::SandboxInit(format!(
                    "command sandbox proxy credential '{credential_name}' is unavailable to the proxy"
                ))
            })?;
        env_vars.push((env_var.clone(), token_value));
    } else if route.aws_auth.is_none() {
        return Err(NonoError::ConfigParse(format!(
            "command sandbox proxy credential '{credential_name}' missing env_var"
        )));
    }
    if let Some(base_url_env_var) = proxy.tool_sandbox_base_url_env_vars.get(credential_name) {
        env_vars.push((
            base_url_env_var.clone(),
            format!("http://127.0.0.1:{port}/{prefix}"),
        ));
    }
    Ok(env_vars)
}

/// Choose the directory the proxy will write the TLS-intercept trust bundle
/// into. Conventionally `$XDG_STATE_HOME/nono/sessions/<random>/`, kept owner-only.
///
/// Returns `Ok(None)` if no `HOME` is set (rare edge cases like CI). We log
/// a warning rather than failing because TLS interception is opt-in: a
/// missing directory just means CONNECTs to L7-bearing routes will get the
/// usual 403, which is a coherent fallback rather than a hard error.
pub(crate) fn prepare_intercept_ca_dir() -> Result<Option<PathBuf>> {
    let dir = match crate::session::ensure_sessions_dir() {
        Ok(base) => base,
        Err(e) => {
            warn!("cannot resolve session registry for TLS-intercept setup: {e}; skipping");
            return Ok(None);
        }
    };
    // PID + start-time-nanos disambiguates concurrent invocations without
    // pulling in a randomness dep. Cryptographic uniqueness isn't the
    // goal; we just need two `nono` processes started at the same second
    // not to share a directory.
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let suffix = format!("{}-{:09}", pid, nanos);
    let dir = dir.join(format!("intercept-{suffix}"));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        warn!(
            "failed to create TLS-intercept dir '{}': {}; skipping interception",
            dir.display(),
            e
        );
        return Ok(None);
    }
    set_intercept_ca_dir_permissions(&dir)?;
    Ok(Some(dir))
}

#[cfg(unix)]
fn set_intercept_ca_dir_permissions(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
        NonoError::SandboxInit(format!(
            "failed to set owner-only permissions on TLS-intercept dir '{}': {e}",
            dir.display()
        ))
    })
}

#[cfg(not(unix))]
fn set_intercept_ca_dir_permissions(_dir: &Path) -> Result<()> {
    Ok(())
}

/// Read the parent process's `SSL_CERT_FILE`, if set, so any corporate
/// CAs configured on the host are merged into the intercept trust bundle.
///
/// On any read failure we log at warn and return `None` — the proxy will
/// continue without merging, and the agent may lose trust for corp hosts.
/// Aborting feels too aggressive: nono is opt-in, and TLS interception is
/// opt-in within nono, so a corp-trust mismatch is a recoverable misconfig
/// not a security failure.
fn read_parent_ssl_cert_file() -> Option<Vec<u8>> {
    let path = std::env::var_os("SSL_CERT_FILE")?;
    match std::fs::read(&path) {
        Ok(bytes) => {
            debug!(
                "merging parent SSL_CERT_FILE '{}' ({} bytes) into TLS-intercept trust bundle",
                std::path::Path::new(&path).display(),
                bytes.len()
            );
            Some(bytes)
        }
        Err(e) => {
            warn!(
                "could not read parent SSL_CERT_FILE '{}': {} — corporate CAs configured on \
                 the host will not be trusted by the sandboxed child",
                std::path::Path::new(&path).display(),
                e
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nono::{AccessMode, CapabilitySource, FsCapability};

    use crate::command_policy::{
        ApprovalBackendConfig, ApprovalBackendType, CommandCredentialConfig,
        CommandCredentialGrantPolicyConfig, CommandFromConfig, CommandNetworkConfig,
        CommandPoliciesConfig, CommandPolicyConfig, CommandSandboxConfig, EndpointRuleConfig,
        InterceptActionConfig, InterceptRuleConfig,
    };

    // Shared across all tests that dup/dup2 the process's stdin fd, so two such tests
    // never race on fd 0 when cargo runs them concurrently.
    #[cfg(unix)]
    static STDIN_MANIPULATION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn domain_sandbox(domain: &str) -> CommandSandboxConfig {
        CommandSandboxConfig {
            network: Some(CommandNetworkConfig {
                allow_domain: vec![domain.to_string()],
                ..CommandNetworkConfig::default()
            }),
            ..CommandSandboxConfig::default()
        }
    }

    fn sandbox_domains(sandbox: &CommandSandboxConfig) -> Vec<&str> {
        sandbox
            .network
            .iter()
            .flat_map(|network| network.allow_domain.iter().map(String::as_str))
            .collect()
    }

    #[test]
    fn command_proxy_scopes_cover_direct_caller_and_intercept_sandboxes() {
        let mut from = BTreeMap::new();
        from.insert(
            "git".to_string(),
            CommandFromConfig::Policy(Box::new(domain_sandbox("git.example"))),
        );
        let command = CommandPolicyConfig {
            sandbox: Some(domain_sandbox("direct.example")),
            from,
            intercept: vec![
                InterceptRuleConfig {
                    args: Some(vec!["ordinary".to_string()]),
                    match_config: None,
                    action: InterceptActionConfig::Passthrough,
                    sandbox: None,
                },
                InterceptRuleConfig {
                    args: Some(vec!["special".to_string()]),
                    match_config: None,
                    action: InterceptActionConfig::Passthrough,
                    sandbox: Some(domain_sandbox("intercept.example")),
                },
            ],
            ..CommandPolicyConfig::default()
        };
        let policies = CommandPoliciesConfig {
            commands: BTreeMap::from([("curl".to_string(), command)]),
            ..CommandPoliciesConfig::default()
        };

        let scopes: BTreeMap<_, _> = command_proxy_scopes(&policies).into_iter().collect();

        assert_eq!(scopes.len(), 4);
        assert_eq!(sandbox_domains(scopes["curl::session"]), ["direct.example"]);
        assert_eq!(sandbox_domains(scopes["curl::git"]), ["git.example"]);
        for key in ["curl::session::intercept::1", "curl::git::intercept::1"] {
            assert_eq!(sandbox_domains(scopes[key]), ["intercept.example"]);
        }
    }

    #[test]
    fn command_proxy_scopes_use_explicit_session_policy() {
        let command = CommandPolicyConfig {
            from: BTreeMap::from([(
                "session".to_string(),
                CommandFromConfig::Policy(Box::new(domain_sandbox("session.example"))),
            )]),
            ..CommandPolicyConfig::default()
        };
        let policies = CommandPoliciesConfig {
            commands: BTreeMap::from([("curl".to_string(), command)]),
            ..CommandPoliciesConfig::default()
        };

        let scopes: BTreeMap<_, _> = command_proxy_scopes(&policies).into_iter().collect();

        assert_eq!(scopes.len(), 1);
        assert_eq!(
            sandbox_domains(scopes["curl::session"]),
            ["session.example"]
        );
    }

    #[test]
    fn scoped_proxy_keeps_only_credentials_granted_by_effective_sandbox() {
        let proxy = ProxyLaunchOptions {
            tool_sandbox_proxy_credentials: HashSet::from([
                "allowed-api".to_string(),
                "other-api".to_string(),
            ]),
            ..ProxyLaunchOptions::default()
        };
        let sandbox = CommandSandboxConfig {
            credentials: vec![CommandCredentialGrantConfig::Policy(
                CommandCredentialGrantPolicyConfig {
                    name: "allowed-api".to_string(),
                    endpoint_policy: Some(EndpointPolicyConfig::default()),
                },
            )],
            ..CommandSandboxConfig::default()
        };
        let mut config = nono_proxy::config::ProxyConfig {
            routes: vec![
                nono_proxy::config::RouteConfig {
                    prefix: "allowed-api".to_string(),
                    ..nono_proxy::config::RouteConfig::default()
                },
                nono_proxy::config::RouteConfig {
                    prefix: "other-api".to_string(),
                    ..nono_proxy::config::RouteConfig::default()
                },
                nono_proxy::config::RouteConfig {
                    prefix: "session-api".to_string(),
                    ..nono_proxy::config::RouteConfig::default()
                },
            ],
            ..nono_proxy::config::ProxyConfig::default()
        };

        let names = scoped_proxy_credential_names(&proxy, &sandbox);
        retain_scoped_proxy_routes(&mut config, &names);

        assert_eq!(names, ["allowed-api"]);
        assert_eq!(config.routes.len(), 1);
        assert_eq!(config.routes[0].prefix, "allowed-api");
    }

    #[test]
    fn proxy_credentials_require_a_scope_without_domain_grants() {
        let proxy = ProxyLaunchOptions {
            tool_sandbox_proxy_credentials: HashSet::from(["allowed-api".to_string()]),
            ..ProxyLaunchOptions::default()
        };
        let sandbox = CommandSandboxConfig {
            credentials: vec![CommandCredentialGrantConfig::Policy(
                CommandCredentialGrantPolicyConfig {
                    name: "allowed-api".to_string(),
                    endpoint_policy: Some(EndpointPolicyConfig::default()),
                },
            )],
            ..CommandSandboxConfig::default()
        };

        let credential_names = scoped_proxy_credential_names(&proxy, &sandbox);
        assert_eq!(credential_names, ["allowed-api"]);
        assert!(sandbox.network.is_none());
        assert!(requires_command_scoped_proxy(&sandbox, &credential_names));
    }

    #[test]
    fn scoped_proxy_env_rejects_transport_and_credential_collisions() {
        let mut env = Vec::new();

        let error = extend_scoped_proxy_env(
            &mut env,
            vec![("HTTP_PROXY".to_string(), "phantom".to_string())],
            "curl::session",
        )
        .expect_err("credential env must not replace proxy transport");

        assert!(
            error
                .to_string()
                .contains("conflicting environment variable")
        );

        let duplicate_transport = vec![
            ("HTTP_PROXY".to_string(), "first".to_string()),
            ("HTTP_PROXY".to_string(), "second".to_string()),
        ];
        assert!(validate_scoped_proxy_env(&duplicate_transport, "curl::session").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn set_intercept_ca_dir_permissions_fails_closed() -> Result<()> {
        let tmp = tempfile::tempdir().map_err(NonoError::Io)?;
        let missing = tmp.path().join("missing");

        let err = set_intercept_ca_dir_permissions(&missing)
            .err()
            .ok_or_else(|| {
                NonoError::SandboxInit("expected missing intercept dir to fail".to_string())
            })?;

        assert!(matches!(err, NonoError::SandboxInit(_)));
        assert!(err.to_string().contains("TLS-intercept dir"));
        Ok(())
    }

    #[test]
    fn test_cli_allow_domain_merges_into_profile_endpoint_policy() {
        let profile: Vec<crate::profile::AllowDomainEntry> = serde_json::from_str(
            r#"[{ "domain": "github.com", "endpoint_policy": {
                "deny": [{ "method": "*", "path": "/*/*/git-receive-pack" }],
                "approve": [{ "method": "*", "path": "/*/*/**" }]
            } }]"#,
        )
        .expect("profile entries");
        let cli = vec![parse_allow_domain_arg("https://github.com/acme")];
        let merged = crate::profile::merge_allow_domain(&profile, &cli);

        let json = crate::config::embedded::embedded_network_policy_json();
        let policy = crate::network_policy::load_network_policy(json).expect("network policy");
        let (_, routes) =
            crate::network_policy::partition_allow_domain(&policy, &merged).expect("partition");
        assert_eq!(routes.len(), 1, "one route per domain");
        let route_policy = routes[0].endpoint_policy.as_ref().expect("policy");
        assert_eq!(
            route_policy.deny.len(),
            1,
            "profile deny rules must survive"
        );
        assert_eq!(route_policy.approve.len(), 1);
        assert_eq!(route_policy.allow.len(), 1);
    }

    #[test]
    fn test_parse_allow_domain_arg_plain_hostname() {
        let entry = parse_allow_domain_arg("github.com");
        assert_eq!(
            entry,
            crate::profile::AllowDomainEntry::Plain("github.com".to_string())
        );
    }

    #[test]
    fn test_parse_allow_domain_arg_url_with_path() {
        let entry = parse_allow_domain_arg("https://github.com/atko-cic/**");
        match entry {
            crate::profile::AllowDomainEntry::WithEndpoints {
                domain, endpoints, ..
            } => {
                assert_eq!(domain, "github.com");
                assert_eq!(endpoints.len(), 1);
                assert_eq!(endpoints[0].method, "*");
                assert_eq!(endpoints[0].path, "/atko-cic/**");
            }
            _ => panic!("expected WithEndpoints, got: {:?}", entry),
        }
    }

    #[test]
    fn test_parse_allow_domain_arg_url_root_is_plain() {
        let entry = parse_allow_domain_arg("https://api.example.com/");
        assert_eq!(
            entry,
            crate::profile::AllowDomainEntry::Plain("api.example.com".to_string())
        );
    }

    #[test]
    fn test_parse_allow_domain_arg_url_no_path_is_plain() {
        let entry = parse_allow_domain_arg("https://api.example.com");
        assert_eq!(
            entry,
            crate::profile::AllowDomainEntry::Plain("api.example.com".to_string())
        );
    }

    #[test]
    fn test_parse_allow_domain_arg_deep_path() {
        let entry = parse_allow_domain_arg("https://github.com/org/repo/tree/**");
        match entry {
            crate::profile::AllowDomainEntry::WithEndpoints {
                domain, endpoints, ..
            } => {
                assert_eq!(domain, "github.com");
                assert_eq!(endpoints[0].path, "/org/repo/tree/**");
            }
            _ => panic!("expected WithEndpoints"),
        }
    }

    /// `strict_filter: true` must propagate to `ProxyConfig.strict_filter`.
    #[test]
    fn test_build_proxy_config_propagates_strict_filter() {
        let proxy = ProxyLaunchOptions {
            strict_filter: true,
            ..ProxyLaunchOptions::default()
        };
        let config = build_proxy_config_from_flags(&proxy).expect("build_proxy_config_from_flags");
        assert!(
            config.strict_filter,
            "strict_filter: true must propagate to ProxyConfig"
        );
    }

    #[test]
    fn test_build_proxy_config_strict_filter_off_by_default() {
        let proxy = ProxyLaunchOptions::default();
        let config = build_proxy_config_from_flags(&proxy).expect("build_proxy_config_from_flags");
        assert!(
            !config.strict_filter,
            "strict_filter must default off when not set"
        );
    }

    fn approval_only_proxy_options() -> ProxyLaunchOptions {
        ProxyLaunchOptions {
            network_approval_backends: BTreeMap::from([(
                "terminal".to_string(),
                serde_json::from_str(r#"{"type":"terminal"}"#).expect("terminal backend"),
            )]),
            ..ProxyLaunchOptions::default()
        }
    }

    #[tokio::test]
    async fn approval_only_empty_allowlist_prompts_and_preserves_hard_denials() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct DenyBackend(AtomicUsize);

        impl nono::ApprovalBackend for DenyBackend {
            fn request_approval(
                &self,
                _: &nono::ApprovalRequest,
            ) -> Result<nono::ApprovalDecision> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(nono::ApprovalDecision::Denied {
                    reason: "test denial".to_string(),
                })
            }

            fn backend_name(&self) -> &str {
                "test-deny"
            }
        }

        // Construct directly with strict_filter unset to exercise the config
        // builder independently of prepare_proxy_launch_options.
        let proxy = approval_only_proxy_options();
        assert!(proxy.is_active());
        let mut config = build_proxy_config_from_flags(&proxy).expect("approval-only config");
        assert!(config.strict_filter);
        assert!(config.allowed_hosts.is_empty());
        config
            .denied_hosts
            .push("blocked.example.invalid".to_string());
        let backend = Arc::new(DenyBackend(AtomicUsize::new(0)));
        let handle = nono_proxy::server::start_with_network_approval(
            config,
            None,
            None,
            None,
            Some(backend.clone()),
            "approval-only".to_string(),
        )
        .await
        .expect("start approval-only proxy");
        let token = handle
            .env_vars()
            .into_iter()
            .find_map(|(key, value)| (key == "NONO_PROXY_TOKEN").then_some(value))
            .expect("proxy authentication token");

        for authority in [
            "unknown.example.invalid:443",
            "blocked.example.invalid:443",
            "metadata.google.internal:443",
            "169.254.169.254:443",
            "[fd00:ec2::254]:443",
        ] {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", handle.port))
                .await
                .expect("connect to proxy");
            let request = format!(
                "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\
                 Proxy-Authorization: Bearer {token}\r\n\r\n"
            );
            stream
                .write_all(request.as_bytes())
                .await
                .expect("write CONNECT");
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
                .await
                .expect("proxy response deadline")
                .expect("read proxy response");
            assert!(
                response.starts_with(b"HTTP/1.1 403"),
                "{authority} must be denied, got {}",
                String::from_utf8_lossy(&response),
            );
            assert_eq!(
                backend.0.load(Ordering::SeqCst),
                1,
                "only the plain allowlist miss may reach approval, not {authority}",
            );
        }
        handle.shutdown();
    }

    #[test]
    fn network_approvals_preserve_static_host_grants_and_denials() {
        use nono::net_filter::FilterResult;

        let proxy = ProxyLaunchOptions {
            domain_filter: Some(DomainFilterIntent {
                allow_domain: vec![crate::profile::AllowDomainEntry::Plain(
                    "allowed.example.com".to_string(),
                )],
                deny_domain: vec!["blocked.example.com".to_string()],
                ..Default::default()
            }),
            ..approval_only_proxy_options()
        };
        let config = build_proxy_config_from_flags(&proxy).expect("approval-backed allowlist");
        assert!(config.strict_filter);
        let filter = nono_proxy::filter::ProxyFilter::new_strict(&config.allowed_hosts)
            .with_denied_hosts(&config.denied_hosts);
        assert_eq!(
            filter.check_host_with_ips("allowed.example.com", &[]),
            FilterResult::Allow,
        );
        assert!(matches!(
            filter.check_host_with_ips("unknown.example.com", &[]),
            FilterResult::DenyNotAllowed { .. },
        ));
        assert!(matches!(
            filter.check_host_with_ips("blocked.example.com", &[]),
            FilterResult::DenyHost { .. },
        ));
        assert!(matches!(
            filter.check_host_with_ips(
                "allowed.example.com",
                &["fe80::1".parse().expect("link-local address")],
            ),
            FilterResult::DenyLinkLocal { .. },
        ));
    }

    #[test]
    fn test_build_proxy_config_network_audit_on_by_default() {
        let proxy = ProxyLaunchOptions::default();
        let config = build_proxy_config_from_flags(&proxy).expect("build_proxy_config_from_flags");
        assert!(
            config.enable_network_audit,
            "network audit must stay enabled unless --no-audit is set"
        );
        assert!(
            config.require_auth,
            "disabling audit must not be coupled to proxy auth"
        );
    }

    #[test]
    fn test_build_proxy_config_no_audit_disables_buffer_not_policy() {
        let proxy = ProxyLaunchOptions {
            audit_disabled: true,
            strict_filter: true,
            ..ProxyLaunchOptions::default()
        };
        let config = build_proxy_config_from_flags(&proxy).expect("build_proxy_config_from_flags");
        assert!(
            !config.enable_network_audit,
            "--no-audit must disable the network audit buffer"
        );
        assert!(
            config.strict_filter,
            "disabling audit must not relax strict host filtering"
        );
        assert!(
            config.require_auth,
            "disabling audit must not disable proxy token auth"
        );
    }

    fn proxy_with_custom_credential(
        strict_filter: bool,
        allow_domain: Vec<crate::profile::AllowDomainEntry>,
    ) -> ProxyLaunchOptions {
        let credential = serde_json::from_value(serde_json::json!({
            "upstream": "https://bedrock-runtime.us-east-1.amazonaws.com",
            "aws_auth": { "region": "us-east-1" }
        }))
        .expect("custom credential should deserialize");

        ProxyLaunchOptions {
            domain_filter: (!allow_domain.is_empty()).then_some(DomainFilterIntent {
                network_profile: None,
                allow_domain,
                deny_domain: Vec::new(),
            }),
            credentials: Some(CredentialProxyIntent {
                credentials: vec!["bedrock".to_string()],
                custom_credentials: HashMap::from([("bedrock".to_string(), credential)]),
                endpoint_restrictions: Vec::new(),
            }),
            strict_filter,
            ..ProxyLaunchOptions::default()
        }
    }

    /// Regression test for #1485: adding a credential route to an open network
    /// policy must not populate the host allowlist and restrict all other egress.
    #[test]
    fn test_custom_credential_preserves_open_network_policy() {
        let proxy = proxy_with_custom_credential(false, Vec::new());
        let config = build_proxy_config_from_flags(&proxy).expect("build proxy config");

        assert!(
            config.allowed_hosts.is_empty(),
            "an open network policy must retain the empty allowlist sentinel"
        );
        assert!(
            config.routes.iter().any(|route| route.prefix == "bedrock"),
            "the credential route must still be active"
        );
    }

    #[test]
    fn test_custom_credential_upstream_is_added_to_active_host_allowlist() {
        let proxy = proxy_with_custom_credential(
            false,
            vec![crate::profile::AllowDomainEntry::Plain(
                "www.example.com".to_string(),
            )],
        );
        let config = build_proxy_config_from_flags(&proxy).expect("build proxy config");

        assert!(
            config
                .allowed_hosts
                .iter()
                .any(|host| host == "www.example.com"),
            "the explicit allowlist entry must be preserved"
        );
        assert!(
            config
                .allowed_hosts
                .iter()
                .any(|host| host == "bedrock-runtime.us-east-1.amazonaws.com:443"),
            "the credential upstream must remain reachable in allowlist mode"
        );
    }

    /// A command-only (tool sandbox) credential route must not open its
    /// upstream to the session proxy: the session never carries the route, so
    /// the host would be a plain tunnel with no credential or endpoint policy.
    #[test]
    fn test_tool_sandbox_route_upstream_is_not_in_session_allowlist() {
        for strict in [false, true] {
            let mut proxy = proxy_with_custom_credential(
                strict,
                vec![crate::profile::AllowDomainEntry::Plain(
                    "www.example.com".to_string(),
                )],
            );
            proxy
                .tool_sandbox_proxy_credentials
                .insert("bedrock".to_string());
            let config = build_proxy_config_from_flags(&proxy).expect("build proxy config");

            assert!(
                !config
                    .allowed_hosts
                    .iter()
                    .any(|host| host.starts_with("bedrock-runtime.")),
                "a command-only route upstream must not reach the session allowlist: {:?}",
                config.allowed_hosts
            );
            assert!(
                config
                    .allowed_hosts
                    .iter()
                    .any(|host| host == "www.example.com"),
                "the explicit allowlist entry must be preserved"
            );
            let filter = nono_proxy::filter::ProxyFilter::new_strict(&config.allowed_hosts);
            assert!(
                matches!(
                    filter.check_host_with_ips("bedrock-runtime.us-east-1.amazonaws.com", &[]),
                    nono::net_filter::FilterResult::DenyNotAllowed { .. },
                ),
                "the session filter must refuse a command-only route's host"
            );
        }
    }

    #[test]
    fn test_custom_credential_upstream_is_added_to_strict_empty_allowlist() {
        let proxy = proxy_with_custom_credential(true, Vec::new());
        let config = build_proxy_config_from_flags(&proxy).expect("build proxy config");

        assert!(
            config
                .allowed_hosts
                .iter()
                .any(|host| host == "bedrock-runtime.us-east-1.amazonaws.com:443"),
            "the credential upstream must remain reachable in strict mode"
        );
    }

    #[test]
    fn test_build_proxy_config_propagates_no_proxy() -> Result<()> {
        let proxy = ProxyLaunchOptions {
            no_proxy: vec!["redis".to_string(), "*.internal.example".to_string()],
            ..ProxyLaunchOptions::default()
        };
        let config = build_proxy_config_from_flags(&proxy)?;
        assert_eq!(
            config.no_proxy,
            vec!["redis".to_string(), "*.internal.example".to_string()]
        );
        Ok(())
    }

    #[test]
    fn test_build_proxy_config_rejects_group_expanded_no_proxy_overlap() {
        let proxy = ProxyLaunchOptions {
            domain_filter: Some(DomainFilterIntent {
                network_profile: None,
                allow_domain: vec![crate::profile::AllowDomainEntry::Plain(
                    "github".to_string(),
                )],
                deny_domain: Vec::new(),
            }),
            no_proxy: vec![".github.com".to_string()],
            ..ProxyLaunchOptions::default()
        };

        let result = build_proxy_config_from_flags(&proxy);

        assert!(
            result.is_err(),
            "network policy group expansion must be checked against network.no_proxy"
        );
    }

    /// `{ "domain": "cdn.example.com" }` (no `endpoints` key) deserializes via serde default
    /// to `WithEndpoints { endpoints: [] }`, which is semantically identical to `Plain`.
    /// The partition must route it to `plain_entries` — not `endpoint_entries` — or the
    /// domain silently disappears from the allowlist.
    #[test]
    fn test_object_form_domain_with_no_endpoints_key_is_treated_as_plain() {
        use crate::profile::AllowDomainEntry;

        // Mirrors exactly: { "network": { "allow_domain": [ { "domain": "cdn.example.com" } ] } }
        let entries: Vec<AllowDomainEntry> = serde_json::from_str(r#"[
            "plain.example.com",
            { "domain": "object.example.com" },
            { "domain": "filtered.example.com", "endpoints": [{ "method": "GET", "path": "/v1/**" }] },
            { "domain": "policy.example.com", "endpoint_policy": { "approve": [{ "method": "*", "path": "/**" }] } }
        ]"#)
        .expect("deserialize allow_domain entries");

        let (plain, endpoint): (Vec<_>, Vec<_>) = entries
            .into_iter()
            .partition(|e| !e.has_endpoint_restrictions());
        assert!(endpoint.iter().any(|e| e.domain() == "policy.example.com"));

        assert_eq!(
            plain.len(),
            2,
            "both Plain and no-endpoints-key object must land in plain bucket"
        );
        assert_eq!(
            endpoint.len(),
            2,
            "only entries with endpoint rules or a policy go to the endpoint bucket"
        );

        assert!(
            plain
                .iter()
                .any(|e| matches!(e, AllowDomainEntry::Plain(d) if d == "plain.example.com"))
        );
        assert!(plain.iter().any(|e| matches!(e, AllowDomainEntry::WithEndpoints { domain, .. } if domain == "object.example.com")));
        assert!(endpoint.iter().any(|e| matches!(e, AllowDomainEntry::WithEndpoints { domain, .. } if domain == "filtered.example.com")));
    }

    /// A profile with only `custom_credentials` set (no enabled `credentials`,
    /// no `network_profile`, no `allow_domain`, no upstream proxy) should not
    /// activate the proxy. Custom credential entries are route definitions, not
    /// enabled routes.
    #[test]
    fn test_proxy_is_inactive_when_only_custom_credentials_are_set() {
        use crate::profile::CustomCredentialDef;
        use crate::sandbox_prepare::PreparedSandbox;
        use nono::CapabilitySet;
        use nono_proxy::config::InjectMode;
        use std::collections::HashMap;

        let mut custom_credentials: HashMap<String, CustomCredentialDef> = HashMap::new();
        custom_credentials.insert(
            "mockhttp".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://mockhttp.org".to_string(),
                credential_key: Some("env://MOCK_API_KEY".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                proxy: None,
                env_var: Some("MOCK_API_KEY".to_string()),
                phantom_format: None,
                endpoint_rules: vec![],
                endpoint_policy: None,
                tls_ca: None,
                tls_client_cert: None,
                tls_client_key: None,
                aws_auth: None,
                spiffe: None,
                rate_limit: None,
            },
        );

        let prepared = PreparedSandbox {
            policy_session: None,
            caps: CapabilitySet::new(),
            deny_paths: Vec::new(),
            secrets: Vec::new(),
            profile_display_name: None,
            session_socket_auth: false,
            command_policies: None,
            resolved_command_binaries: None,
            approval_backends: std::collections::BTreeMap::new(),
            approval_defaults: None,
            credential_capture: HashMap::new(),
            credential_providers: HashMap::new(),
            credential_routes: Vec::new(),
            tls_intercept: None,
            session_hooks: crate::profile::SessionHooks::default(),
            rollback_exclude_patterns: Vec::new(),
            rollback_exclude_globs: Vec::new(),
            session_recording: None,
            show_approval_view: true,
            network_profile: None,
            allow_domain: Vec::new(),
            deny_domain: Vec::new(),
            credentials: Vec::new(),
            custom_credentials,
            upstream_proxy: None,
            no_proxy: Vec::new(),
            upstream_bypass: Vec::new(),
            network_approval_backends: std::collections::BTreeMap::new(),
            network_approval_defaults: None,
            listen_ports: Vec::new(),
            capability_elevation: false,
            #[cfg(target_os = "linux")]
            wsl2_proxy_policy: crate::profile::Wsl2ProxyPolicy::Error,
            #[cfg(target_os = "linux")]
            af_unix_mediation: crate::profile::LinuxAfUnixMediation::Off,
            #[cfg(target_os = "linux")]
            sandbox_policy: crate::profile::LinuxSandboxPolicy::Auto,
            #[cfg(target_os = "linux")]
            explicit_sandbox_policy: None,
            #[cfg(target_os = "linux")]
            isolate: Default::default(),
            allow_launch_services_active: false,
            allow_gpu_active: false,
            #[cfg(target_os = "linux")]
            proc_comm_notify: false,
            open_url_origins: Vec::new(),
            open_url_allow_localhost: false,
            bypass_protection_paths: Vec::new(),
            ignored_denial_paths: Vec::new(),
            suppressed_system_service_operations: Vec::new(),
            redaction_extra_env_vars: Vec::new(),
            network_denial_audit: Default::default(),
            redaction_derived_env_vars: Vec::new(),
            allowed_env_vars: None,
            denied_env_vars: None,
            case_insensitive_env_vars: false,
            set_vars: None,
            profile_network_block: false,
            allow_http2_requested: false,
        };

        let args = crate::cli::SandboxArgs::default();
        let intent = prepare_proxy_launch_options(&args, &prepared, true, String::new())
            .expect("prepare_proxy_launch_options");

        assert!(
            !intent.is_proxy_active(),
            "proxy must stay inactive when only custom credential definitions are present"
        );
        let proxy_opts = intent
            .proxy_options()
            .expect("NetworkIntent should be ProxyFiltered when custom credentials are present");
        assert!(
            proxy_opts.credentials.is_some(),
            "custom credential definitions should still be carried for network profile overrides"
        );
    }

    #[test]
    fn test_prepare_proxy_launch_options_rejects_cli_allow_domain_no_proxy_overlap() {
        use crate::sandbox_prepare::PreparedSandbox;
        use nono::CapabilitySet;
        use std::collections::HashMap;

        let prepared = PreparedSandbox {
            policy_session: None,
            caps: CapabilitySet::new(),
            deny_paths: Vec::new(),
            secrets: Vec::new(),
            profile_display_name: None,
            session_socket_auth: false,
            command_policies: None,
            resolved_command_binaries: None,
            approval_backends: std::collections::BTreeMap::new(),
            approval_defaults: None,
            credential_capture: HashMap::new(),
            credential_providers: HashMap::new(),
            credential_routes: Vec::new(),
            tls_intercept: None,
            session_hooks: crate::profile::SessionHooks::default(),
            rollback_exclude_patterns: Vec::new(),
            rollback_exclude_globs: Vec::new(),
            session_recording: None,
            show_approval_view: true,
            network_profile: None,
            allow_domain: Vec::new(),
            deny_domain: Vec::new(),
            credentials: Vec::new(),
            custom_credentials: HashMap::new(),
            upstream_proxy: None,
            no_proxy: vec![".internal.corp".to_string()],
            upstream_bypass: Vec::new(),
            network_approval_backends: std::collections::BTreeMap::new(),
            network_approval_defaults: None,
            listen_ports: Vec::new(),
            capability_elevation: false,
            #[cfg(target_os = "linux")]
            wsl2_proxy_policy: crate::profile::Wsl2ProxyPolicy::Error,
            #[cfg(target_os = "linux")]
            af_unix_mediation: crate::profile::LinuxAfUnixMediation::Off,
            #[cfg(target_os = "linux")]
            sandbox_policy: crate::profile::LinuxSandboxPolicy::Auto,
            #[cfg(target_os = "linux")]
            explicit_sandbox_policy: None,
            #[cfg(target_os = "linux")]
            isolate: Default::default(),
            allow_launch_services_active: false,
            allow_gpu_active: false,
            #[cfg(target_os = "linux")]
            proc_comm_notify: false,
            open_url_origins: Vec::new(),
            open_url_allow_localhost: false,
            bypass_protection_paths: Vec::new(),
            ignored_denial_paths: Vec::new(),
            suppressed_system_service_operations: Vec::new(),
            redaction_extra_env_vars: Vec::new(),
            network_denial_audit: Default::default(),
            redaction_derived_env_vars: Vec::new(),
            allowed_env_vars: None,
            denied_env_vars: None,
            case_insensitive_env_vars: false,
            set_vars: None,
            profile_network_block: false,
            allow_http2_requested: false,
        };
        let args = crate::cli::SandboxArgs {
            allow_proxy: vec!["api.internal.corp".to_string()],
            ..crate::cli::SandboxArgs::default()
        };

        let result = prepare_proxy_launch_options(&args, &prepared, true, String::new());

        assert!(
            result.is_err(),
            "CLI --allow-domain must be checked against profile network.no_proxy"
        );
    }

    #[tokio::test]
    async fn test_no_proxy_reaches_proxy_env_vars() -> Result<()> {
        use crate::sandbox_prepare::PreparedSandbox;
        use nono::CapabilitySet;
        use std::collections::HashMap;

        let prepared = PreparedSandbox {
            policy_session: None,
            caps: CapabilitySet::new(),
            deny_paths: Vec::new(),
            secrets: Vec::new(),
            profile_display_name: None,
            session_socket_auth: false,
            command_policies: None,
            resolved_command_binaries: None,
            approval_backends: std::collections::BTreeMap::new(),
            approval_defaults: None,
            credential_capture: HashMap::new(),
            credential_providers: HashMap::new(),
            credential_routes: Vec::new(),
            tls_intercept: None,
            session_hooks: crate::profile::SessionHooks::default(),
            rollback_exclude_patterns: Vec::new(),
            rollback_exclude_globs: Vec::new(),
            session_recording: None,
            show_approval_view: true,
            network_profile: None,
            allow_domain: Vec::new(),
            deny_domain: Vec::new(),
            credentials: Vec::new(),
            custom_credentials: HashMap::new(),
            upstream_proxy: Some("127.0.0.1:9".to_string()),
            no_proxy: vec!["redis".to_string(), "*.internal.example".to_string()],
            upstream_bypass: Vec::new(),
            network_approval_backends: std::collections::BTreeMap::new(),
            network_approval_defaults: None,
            listen_ports: Vec::new(),
            capability_elevation: false,
            #[cfg(target_os = "linux")]
            wsl2_proxy_policy: crate::profile::Wsl2ProxyPolicy::Error,
            #[cfg(target_os = "linux")]
            af_unix_mediation: crate::profile::LinuxAfUnixMediation::Off,
            #[cfg(target_os = "linux")]
            sandbox_policy: crate::profile::LinuxSandboxPolicy::Auto,
            #[cfg(target_os = "linux")]
            explicit_sandbox_policy: None,
            #[cfg(target_os = "linux")]
            isolate: Default::default(),
            allow_launch_services_active: false,
            allow_gpu_active: false,
            #[cfg(target_os = "linux")]
            proc_comm_notify: false,
            open_url_origins: Vec::new(),
            open_url_allow_localhost: false,
            bypass_protection_paths: Vec::new(),
            ignored_denial_paths: Vec::new(),
            suppressed_system_service_operations: Vec::new(),
            redaction_extra_env_vars: Vec::new(),
            network_denial_audit: Default::default(),
            redaction_derived_env_vars: Vec::new(),
            allowed_env_vars: None,
            denied_env_vars: None,
            case_insensitive_env_vars: false,
            set_vars: None,
            profile_network_block: false,
            allow_http2_requested: false,
        };
        let args = crate::cli::SandboxArgs::default();
        let intent = prepare_proxy_launch_options(&args, &prepared, true, String::new())?;
        let proxy = intent
            .proxy_options()
            .ok_or_else(|| NonoError::ConfigParse("proxy options missing".to_string()))?;
        let config = build_proxy_config_from_flags(proxy)?;
        let handle = nono_proxy::server::start(config)
            .await
            .map_err(|err| NonoError::ConfigParse(err.to_string()))?;
        let env = handle.env_vars();
        let value = |name: &str| {
            env.iter()
                .find_map(|(key, value)| (key == name).then_some(value.as_str()))
                .ok_or_else(|| NonoError::ConfigParse(format!("{name} missing")))
        };

        assert_eq!(
            value("NO_PROXY")?,
            "localhost,127.0.0.1,redis,.internal.example"
        );
        assert_eq!(
            value("NONO_NO_PROXY")?,
            "localhost,127.0.0.1,redis,*.internal.example"
        );
        handle.shutdown();
        Ok(())
    }

    #[test]
    fn tool_sandbox_proxy_credentials_create_endpoint_filtered_route() -> Result<()> {
        let mut policies = CommandPoliciesConfig::default();
        policies.credentials.insert(
            "github-api".to_string(),
            CommandCredentialConfig {
                credential_type: CommandCredentialType::Proxy,
                upstream: Some("https://api.github.com".to_string()),
                credential_key: Some("github-token".to_string()),
                env_var: Some("GITHUB_TOKEN".to_string()),
                base_url_env_var: Some("GITHUB_API_BASE_URL".to_string()),
                inject_header: Some("Authorization".to_string()),
                credential_format: Some("Bearer {}".to_string()),
                tls_ca: Some("/tmp/github-ca.pem".to_string()),
                ..CommandCredentialConfig::default()
            },
        );
        policies.commands.insert(
            "claude".to_string(),
            CommandPolicyConfig {
                sandbox: Some(CommandSandboxConfig {
                    credentials: vec![CommandCredentialGrantConfig::Policy(
                        CommandCredentialGrantPolicyConfig {
                            name: "github-api".to_string(),
                            endpoint_policy: Some(EndpointPolicyConfig {
                                default: PolicyDecisionConfig::Decision(PolicyDecision::Deny),
                                allow: vec![EndpointRuleConfig {
                                    method: "GET".to_string(),
                                    path: "/repos/example/**".to_string(),
                                    backend: None,
                                    reason: None,
                                    timeout_secs: None,
                                    operations: None,
                                }],
                                ..EndpointPolicyConfig::default()
                            }),
                        },
                    )],
                    ..CommandSandboxConfig::default()
                }),
                ..CommandPolicyConfig::default()
            },
        );

        let mut credentials = Vec::new();
        let mut custom_credentials = HashMap::new();
        let mut proxy_source_env_vars = HashMap::new();
        let mut base_url_env_vars = HashMap::new();
        let mut tool_sandbox_proxy_credentials = HashSet::new();
        extend_proxy_settings_with_tool_sandbox_credentials(
            Some(&policies),
            &nono::CapabilitySet::default(),
            &mut credentials,
            &mut custom_credentials,
            &mut proxy_source_env_vars,
            &mut base_url_env_vars,
            &mut tool_sandbox_proxy_credentials,
        )?;

        assert_eq!(credentials, vec!["github-api".to_string()]);
        assert!(tool_sandbox_proxy_credentials.contains("github-api"));
        assert_eq!(
            base_url_env_vars.get("github-api"),
            Some(&"GITHUB_API_BASE_URL".to_string())
        );
        let route = custom_credentials
            .get("github-api")
            .ok_or_else(|| NonoError::ConfigParse("missing github-api route".to_string()))?;
        assert_eq!(route.upstream, "https://api.github.com");
        assert_eq!(route.credential_key, Some("github-token".to_string()));
        assert_eq!(route.env_var, Some("GITHUB_TOKEN".to_string()));
        assert_eq!(route.tls_ca, Some("/tmp/github-ca.pem".to_string()));
        assert!(route.endpoint_rules.is_empty());
        let endpoint_policy = route
            .endpoint_policy
            .as_ref()
            .ok_or_else(|| NonoError::ConfigParse("missing endpoint policy".to_string()))?;
        assert_eq!(endpoint_policy.allow.len(), 1);
        assert_eq!(endpoint_policy.allow[0].method, "GET");
        assert_eq!(endpoint_policy.allow[0].path, "/repos/example/**");

        Ok(())
    }

    #[test]
    fn tool_sandbox_aws_auth_route_does_not_require_env_var() -> Result<()> {
        let mut policies = CommandPoliciesConfig::default();
        policies.credentials.insert(
            "bedrock".to_string(),
            CommandCredentialConfig {
                credential_type: CommandCredentialType::Proxy,
                upstream: Some("https://bedrock-runtime.us-east-1.amazonaws.com".to_string()),
                aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                    profile: Some("production".to_string()),
                    profiles: None,
                    region: Some("us-east-1".to_string()),
                    service: Some("bedrock".to_string()),
                }),
                ..CommandCredentialConfig::default()
            },
        );
        policies.commands.insert(
            "aws".to_string(),
            CommandPolicyConfig {
                sandbox: Some(CommandSandboxConfig {
                    credentials: vec![CommandCredentialGrantConfig::Policy(
                        CommandCredentialGrantPolicyConfig {
                            name: "bedrock".to_string(),
                            endpoint_policy: Some(EndpointPolicyConfig::default()),
                        },
                    )],
                    ..CommandSandboxConfig::default()
                }),
                ..CommandPolicyConfig::default()
            },
        );

        let mut credentials = Vec::new();
        let mut custom_credentials = HashMap::new();
        let mut proxy_source_env_vars = HashMap::new();
        let mut base_url_env_vars = HashMap::new();
        let mut tool_sandbox_proxy_credentials = HashSet::new();
        extend_proxy_settings_with_tool_sandbox_credentials(
            Some(&policies),
            &nono::CapabilitySet::default(),
            &mut credentials,
            &mut custom_credentials,
            &mut proxy_source_env_vars,
            &mut base_url_env_vars,
            &mut tool_sandbox_proxy_credentials,
        )?;

        let route = custom_credentials
            .get("bedrock")
            .ok_or_else(|| NonoError::ConfigParse("missing bedrock route".to_string()))?;
        assert!(route.env_var.is_none());
        assert_eq!(
            route
                .aws_auth
                .as_ref()
                .and_then(|aws| aws.profile.as_deref()),
            Some("production")
        );
        assert!(tool_sandbox_proxy_credentials.contains("bedrock"));
        Ok(())
    }

    #[test]
    fn tool_sandbox_proxy_credentials_require_policy_grants() -> Result<()> {
        let mut policies = CommandPoliciesConfig::default();
        policies.credentials.insert(
            "github-api".to_string(),
            CommandCredentialConfig {
                credential_type: CommandCredentialType::Proxy,
                upstream: Some("https://api.github.com".to_string()),
                env_var: Some("GITHUB_TOKEN".to_string()),
                ..CommandCredentialConfig::default()
            },
        );
        policies.commands.insert(
            "claude".to_string(),
            CommandPolicyConfig {
                sandbox: Some(CommandSandboxConfig {
                    credentials: vec![CommandCredentialGrantConfig::Name("github-api".to_string())],
                    ..CommandSandboxConfig::default()
                }),
                ..CommandPolicyConfig::default()
            },
        );

        let mut credentials = Vec::new();
        let mut custom_credentials = HashMap::new();
        let mut proxy_source_env_vars = HashMap::new();
        let mut base_url_env_vars = HashMap::new();
        let mut tool_sandbox_proxy_credentials = HashSet::new();
        let err = extend_proxy_settings_with_tool_sandbox_credentials(
            Some(&policies),
            &nono::CapabilitySet::default(),
            &mut credentials,
            &mut custom_credentials,
            &mut proxy_source_env_vars,
            &mut base_url_env_vars,
            &mut tool_sandbox_proxy_credentials,
        )
        .err()
        .ok_or_else(|| NonoError::ConfigParse("expected proxy grant failure".to_string()))?;

        assert!(err.to_string().contains("must include endpoint_policy"));
        Ok(())
    }

    #[test]
    fn intercept_only_proxy_credentials_are_collected() -> Result<()> {
        let mut policies = CommandPoliciesConfig::default();
        policies.credentials.insert(
            "api".to_string(),
            CommandCredentialConfig {
                credential_type: CommandCredentialType::Proxy,
                upstream: Some("https://api.example.com".to_string()),
                env_var: Some("API_TOKEN".to_string()),
                ..CommandCredentialConfig::default()
            },
        );
        policies.commands.insert(
            "curl".to_string(),
            CommandPolicyConfig {
                sandbox: Some(CommandSandboxConfig::default()),
                intercept: vec![InterceptRuleConfig {
                    args: Some(vec!["special".to_string()]),
                    match_config: None,
                    action: InterceptActionConfig::Passthrough,
                    sandbox: Some(CommandSandboxConfig {
                        credentials: vec![CommandCredentialGrantConfig::Policy(
                            CommandCredentialGrantPolicyConfig {
                                name: "api".to_string(),
                                endpoint_policy: Some(EndpointPolicyConfig::default()),
                            },
                        )],
                        ..CommandSandboxConfig::default()
                    }),
                }],
                ..CommandPolicyConfig::default()
            },
        );

        let mut credentials = Vec::new();
        let mut custom_credentials = HashMap::new();
        let mut proxy_source_env_vars = HashMap::new();
        let mut base_url_env_vars = HashMap::new();
        let mut tool_sandbox_proxy_credentials = HashSet::new();
        extend_proxy_settings_with_tool_sandbox_credentials(
            Some(&policies),
            &nono::CapabilitySet::default(),
            &mut credentials,
            &mut custom_credentials,
            &mut proxy_source_env_vars,
            &mut base_url_env_vars,
            &mut tool_sandbox_proxy_credentials,
        )?;

        assert_eq!(credentials, ["api".to_string()]);
        assert!(custom_credentials.contains_key("api"));
        assert_eq!(
            tool_sandbox_proxy_credentials,
            HashSet::from(["api".to_string()])
        );
        Ok(())
    }

    #[test]
    fn tool_sandbox_proxy_endpoint_policy_preserves_deny_and_approve_routes() {
        let policy = EndpointPolicyConfig {
            default: PolicyDecisionConfig::Decision(PolicyDecision::Deny),
            deny: vec![EndpointRuleConfig {
                method: "DELETE".to_string(),
                path: "/repos/example/**".to_string(),
                backend: None,
                reason: Some("destructive endpoint".to_string()),
                timeout_secs: None,
                operations: None,
            }],
            approve: vec![EndpointRuleConfig {
                method: "POST".to_string(),
                path: "/repos/example/*/issues".to_string(),
                backend: Some("terminal".to_string()),
                reason: None,
                timeout_secs: None,
                operations: None,
            }],
            allow: vec![EndpointRuleConfig {
                method: "GET".to_string(),
                path: "/repos/example/**".to_string(),
                backend: None,
                reason: None,
                timeout_secs: None,
                operations: None,
            }],
        };

        let proxy_policy =
            endpoint_policy_to_proxy_policy(&CommandPoliciesConfig::default(), &policy);

        assert_eq!(proxy_policy.deny.len(), 1);
        assert_eq!(proxy_policy.deny[0].method, "DELETE");
        assert_eq!(proxy_policy.approve.len(), 1);
        assert_eq!(proxy_policy.approve[0].method, "POST");
        assert_eq!(
            proxy_policy.approve[0].backend,
            Some("terminal".to_string())
        );
        assert_eq!(proxy_policy.allow.len(), 1);
    }

    #[test]
    fn tool_sandbox_proxy_endpoint_rule_maps_operations() {
        let rule = EndpointRuleConfig {
            method: "POST".to_string(),
            path: "/".to_string(),
            backend: None,
            reason: None,
            timeout_secs: None,
            operations: Some(vec!["Describe*".to_string()]),
        };
        let mapped = endpoint_rule_to_proxy(&CommandPoliciesConfig::default(), &rule);
        assert_eq!(mapped.operations, Some(vec!["Describe*".to_string()]));
    }

    #[test]
    fn tool_sandbox_proxy_approve_routes_accept_configured_backend() -> Result<()> {
        let mut policies = CommandPoliciesConfig::default();
        policies.approval_defaults.backend = Some("security-review".to_string());
        policies.approval_backends.insert(
            "security-review".to_string(),
            ApprovalBackendConfig {
                backend_type: ApprovalBackendType::Webhook,
                url: Some("https://approvals.internal.example/tool_sandbox".to_string()),
                timeout_secs: Some(10),
                mode: None,
                backends: Vec::new(),
                auth: None,
            },
        );
        policies.credentials.insert(
            "internal-api".to_string(),
            CommandCredentialConfig {
                credential_type: CommandCredentialType::Proxy,
                upstream: Some("https://api.internal.example".to_string()),
                credential_key: Some("internal-token".to_string()),
                env_var: Some("INTERNAL_API_TOKEN".to_string()),
                ..CommandCredentialConfig::default()
            },
        );
        policies.commands.insert(
            "claude".to_string(),
            CommandPolicyConfig {
                sandbox: Some(CommandSandboxConfig {
                    credentials: vec![CommandCredentialGrantConfig::Policy(
                        CommandCredentialGrantPolicyConfig {
                            name: "internal-api".to_string(),
                            endpoint_policy: Some(EndpointPolicyConfig {
                                approve: vec![EndpointRuleConfig {
                                    method: "POST".to_string(),
                                    path: "/v1/tasks/*/comments".to_string(),
                                    backend: None,
                                    reason: Some("comment write".to_string()),
                                    timeout_secs: Some(5),
                                    operations: None,
                                }],
                                ..EndpointPolicyConfig::default()
                            }),
                        },
                    )],
                    ..CommandSandboxConfig::default()
                }),
                ..CommandPolicyConfig::default()
            },
        );

        let mut credentials = Vec::new();
        let mut custom_credentials = HashMap::new();
        let mut proxy_source_env_vars = HashMap::new();
        let mut base_url_env_vars = HashMap::new();
        let mut tool_sandbox_proxy_credentials = HashSet::new();
        extend_proxy_settings_with_tool_sandbox_credentials(
            Some(&policies),
            &nono::CapabilitySet::default(),
            &mut credentials,
            &mut custom_credentials,
            &mut proxy_source_env_vars,
            &mut base_url_env_vars,
            &mut tool_sandbox_proxy_credentials,
        )?;

        let route = custom_credentials
            .get("internal-api")
            .ok_or_else(|| NonoError::ConfigParse("missing internal-api route".to_string()))?;
        let endpoint_policy = route
            .endpoint_policy
            .as_ref()
            .ok_or_else(|| NonoError::ConfigParse("missing endpoint policy".to_string()))?;
        assert_eq!(endpoint_policy.approve.len(), 1);
        assert_eq!(endpoint_policy.approve[0].timeout_secs, Some(5));

        Ok(())
    }

    #[test]
    fn tool_sandbox_proxy_routes_are_removed_from_session_proxy() -> Result<()> {
        let mut proxy = ProxyLaunchOptions::default();
        proxy
            .tool_sandbox_proxy_credentials
            .insert("github-api".to_string());
        proxy
            .tool_sandbox_base_url_env_vars
            .insert("github-api".to_string(), "GITHUB_API_BASE_URL".to_string());

        let mut proxy_config = nono_proxy::config::ProxyConfig::default();
        proxy_config.routes.push(nono_proxy::config::RouteConfig {
            redeem_phantoms: Vec::new(),
            prefix: "github-api".to_string(),
            upstream: "https://api.github.com".to_string(),
            credential_key: Some("github-token".to_string()),
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy: None,
            env_var: Some("GITHUB_TOKEN".to_string()),
            phantom_format: None,
            endpoint_rules: Vec::new(),
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            oauth2: None,
            aws_auth: None,
            spiffe: None,
            upgrades: vec![],
            rate_limit: None,
        });
        proxy_config.routes.push(nono_proxy::config::RouteConfig {
            prefix: "session-api".to_string(),
            ..nono_proxy::config::RouteConfig::default()
        });
        let credential_env_vars = vec![
            (
                "GITHUB-API_BASE_URL".to_string(),
                "http://127.0.0.1:7777/github-api".to_string(),
            ),
            ("GITHUB_TOKEN".to_string(), "phantom-token".to_string()),
        ];

        let scoped = tool_sandbox_proxy_credential_env_vars(
            &proxy,
            &proxy_config,
            &credential_env_vars,
            7777,
            "github-api",
        )?;
        remove_tool_sandbox_routes(&mut proxy_config, &proxy.tool_sandbox_proxy_credentials);

        assert_eq!(
            scoped,
            vec![
                ("GITHUB_TOKEN".to_string(), "phantom-token".to_string()),
                (
                    "GITHUB_API_BASE_URL".to_string(),
                    "http://127.0.0.1:7777/github-api".to_string()
                ),
            ]
        );
        assert_eq!(proxy_config.routes.len(), 1);
        assert_eq!(proxy_config.routes[0].prefix, "session-api");
        Ok(())
    }

    #[test]
    fn tool_sandbox_aws_auth_env_vars_allow_missing_route_env_var() -> Result<()> {
        let proxy = ProxyLaunchOptions::default();
        let mut proxy_config = nono_proxy::config::ProxyConfig::default();
        proxy_config.routes.push(nono_proxy::config::RouteConfig {
            prefix: "bedrock".to_string(),
            upstream: "https://bedrock-runtime.us-east-1.amazonaws.com".to_string(),
            aws_auth: Some(nono_proxy::config::AwsAuthConfig::default()),
            ..nono_proxy::config::RouteConfig::default()
        });

        let vars =
            tool_sandbox_proxy_credential_env_vars(&proxy, &proxy_config, &[], 7777, "bedrock")?;

        assert!(vars.is_empty());
        Ok(())
    }

    #[test]
    fn proxy_credential_capture_backend_captures_and_caches() -> Result<()> {
        let mut entries = HashMap::new();
        entries.insert(
            "github".to_string(),
            test_capture_entry(vec!["/bin/echo".to_string(), "ghp_test".to_string()]),
        );
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-test".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;
        let request = nono_proxy::capture::CredentialCaptureRequest {
            credential_name: "github".to_string(),
            route_id: "github".to_string(),
            request_host: "api.github.com".to_string(),
            request_path: "/repos/nolabs-ai/nono/issues/787".to_string(),
            request_method: "GET".to_string(),
            session_id: String::new(),
            cache_scope: String::new(),
        };

        let first =
            nono_proxy::capture::CredentialCaptureBackend::capture(&backend, request.clone())
                .map_err(|err| NonoError::SandboxInit(err.to_string()))?;
        assert_capture_secret(&first, "ghp_test");
        assert_eq!(first.metadata.cache_action, "captured");
        assert_eq!(first.metadata.stdout_bytes, Some("ghp_test".len()));
        assert_eq!(
            first.metadata.cache_scope.as_deref(),
            Some("api.github.com")
        );

        let second = nono_proxy::capture::CredentialCaptureBackend::capture(&backend, request)
            .map_err(|err| NonoError::SandboxInit(err.to_string()))?;
        assert_capture_secret(&second, "ghp_test");
        assert_eq!(second.metadata.cache_action, "cache_hit");
        Ok(())
    }

    #[test]
    fn proxy_credential_capture_backend_registers_captured_secret() -> Result<()> {
        let mut entries = HashMap::new();
        entries.insert(
            "github".to_string(),
            test_capture_entry(vec![
                "/bin/echo".to_string(),
                "ghp_registry_capture_1234".to_string(),
            ]),
        );
        let registry = nono_proxy::SecretRegistry::new();
        let backend = build_credential_capture_backend_with_registry(
            &entries,
            "sess-test".to_string(),
            nono::CapabilitySet::default(),
            false,
            Some(registry.clone()),
        )?
        .expect("configured capture backend");
        let request = nono_proxy::capture::CredentialCaptureRequest {
            credential_name: "github".to_string(),
            route_id: "github".to_string(),
            request_host: "api.github.com".to_string(),
            request_path: "/user".to_string(),
            request_method: "GET".to_string(),
            session_id: String::new(),
            cache_scope: String::new(),
        };
        assert!(registry.is_empty());
        let response = backend
            .capture(request)
            .map_err(|err| NonoError::SandboxInit(err.to_string()))?;
        assert_capture_secret(&response, "ghp_registry_capture_1234");
        let (_, entries) = registry.snapshot();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "github");
        assert_eq!(entries[0].value.as_str(), "ghp_registry_capture_1234");
        Ok(())
    }

    #[test]
    fn register_capture_material_registers_header_values_and_tokens() {
        let registry = nono_proxy::SecretRegistry::new();
        register_capture_material(
            &registry,
            "corp",
            &nono_proxy::capture::CredentialCaptureMaterial::Headers(vec![
                (
                    "Authorization".to_string(),
                    Zeroizing::new("Bearer corp-header-token-1".to_string()),
                ),
                (
                    "X-Api-Key".to_string(),
                    Zeroizing::new("corp-api-key-2".to_string()),
                ),
            ]),
        );
        let values: Vec<(String, String)> = registry
            .snapshot()
            .1
            .into_iter()
            .map(|e| (e.name, e.value.to_string()))
            .collect();
        assert!(values.contains(&(
            "corp:Authorization".to_string(),
            "Bearer corp-header-token-1".to_string()
        )));
        assert!(values.contains(&(
            "corp:Authorization".to_string(),
            "corp-header-token-1".to_string()
        )));
        assert!(values.contains(&("corp:X-Api-Key".to_string(), "corp-api-key-2".to_string())));
    }

    #[cfg(target_os = "linux")]
    mod orphan_reap_tests {
        use super::*;
        use std::sync::atomic::AtomicUsize;

        const ISOLATED_ENV: &str = "NONO_CREDENTIAL_ORPHAN_REAP_TEST";

        // The wildcard reaper must run alone so it cannot take children from
        // unrelated tests. Follow exec_strategy's orphan-reaper test isolation.
        fn isolated(name: &str, test: impl FnOnce()) {
            if std::env::var(ISOLATED_ENV).ok().as_deref() == Some(name) {
                test();
                return;
            }
            let _env_lock = crate::test_env::ENV_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let executable = std::env::current_exe().expect("test executable");
            let status = Command::new(executable)
                .args([
                    "--exact",
                    &format!("proxy_runtime::tests::orphan_reap_tests::{name}"),
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(ISOLATED_ENV, name)
                .status()
                .expect("run isolated credential test");
            assert!(status.success(), "isolated {name}: {status}");
        }

        struct Reaper {
            stop: Arc<AtomicBool>,
            polls: Arc<AtomicUsize>,
            thread: Option<JoinHandle<()>>,
        }

        impl Reaper {
            fn start() -> Self {
                let stop = Arc::new(AtomicBool::new(false));
                let thread_stop = Arc::clone(&stop);
                let polls = Arc::new(AtomicUsize::new(0));
                let thread_polls = Arc::clone(&polls);
                let thread = std::thread::spawn(move || {
                    while !thread_stop.load(Ordering::SeqCst) {
                        crate::exec_strategy::reap_credential_orphans_for_test();
                        thread_polls.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                });
                Self {
                    stop,
                    polls,
                    thread: Some(thread),
                }
            }

            fn assert_polled(&self) {
                assert!(self.polls.load(Ordering::SeqCst) > 0, "reaper must run");
            }
        }

        impl Drop for Reaper {
            fn drop(&mut self) {
                self.stop.store(true, Ordering::SeqCst);
                if let Some(thread) = self.thread.take() {
                    thread.join().expect("join credential orphan reaper");
                }
            }
        }

        #[test]
        fn capture_command_keeps_its_status_during_orphan_reaping() {
            isolated(
                "capture_command_keeps_its_status_during_orphan_reaping",
                || {
                    let entries = HashMap::from([(
                        "test".to_string(),
                        test_capture_entry_no_cache(vec![
                            "/bin/sh".to_string(),
                            "-c".to_string(),
                            "/bin/sleep 0.01; printf capture-token".to_string(),
                        ]),
                    )]);
                    let backend = ProxyCredentialCaptureBackend::new(
                        &entries,
                        "sess-reaper".to_string(),
                        CapabilitySet::default(),
                        false,
                    )
                    .expect("capture backend");
                    let reaper = Reaper::start();
                    // The helper exits between the owner's 25ms polls while the
                    // real supervisor reaper concurrently drains terminated children.
                    for _ in 0..10 {
                        let response = nono_proxy::capture::CredentialCaptureBackend::capture(
                            &backend,
                            test_capture_request(),
                        )
                        .expect("capture owner retains the helper's successful status");
                        assert_capture_secret(&response, "capture-token");
                        assert_eq!(response.metadata.exit_status, Some(0));
                        assert_eq!(response.metadata.stdout_bytes, Some(13));
                        assert_eq!(response.metadata.cache_action, "captured");
                    }
                    reaper.assert_polled();
                },
            );
        }

        #[test]
        fn supervisor_credential_command_keeps_its_status_during_orphan_reaping() {
            isolated(
                "supervisor_credential_command_keeps_its_status_during_orphan_reaping",
                || {
                    let reaper = Reaper::start();
                    for _ in 0..10 {
                        let credential = load_command_credential_source(
                            "/bin/sh",
                            &[
                                "-c".to_string(),
                                "/bin/sleep 0.01; printf capture-token".to_string(),
                            ],
                            Some(5),
                            &CapabilitySet::default(),
                        )
                        .expect("credential source owner retains the helper's status");
                        assert_eq!(credential, "capture-token");
                    }
                    reaper.assert_polled();
                },
            );
        }
    }

    fn test_capture_request() -> nono_proxy::capture::CredentialCaptureRequest {
        nono_proxy::capture::CredentialCaptureRequest {
            credential_name: "test".to_string(),
            route_id: "test".to_string(),
            request_host: "api.example.com".to_string(),
            request_path: "/".to_string(),
            request_method: "GET".to_string(),
            session_id: String::new(),
            cache_scope: String::new(),
        }
    }

    fn timeout_helper_command(pid_file: &Path) -> Vec<String> {
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf %s \"$$\" > \"$1\"; exec /bin/sleep 10".to_string(),
            "sh".to_string(),
            pid_file.to_string_lossy().into_owned(),
        ]
    }

    fn assert_credential_helper_collected(pid_file: &Path) {
        let pid: u32 = std::fs::read_to_string(pid_file)
            .expect("helper writes its PID before the timeout")
            .parse()
            .expect("helper PID");
        assert!(
            !crate::owned_children::lock().contains(&pid),
            "timed-out helper is no longer registered"
        );
        assert_eq!(
            nix::sys::wait::waitpid(
                nix::unistd::Pid::from_raw(i32::try_from(pid).expect("PID fits i32")),
                Some(nix::sys::wait::WaitPidFlag::WNOHANG),
            ),
            Err(nix::errno::Errno::ECHILD),
            "timeout cleanup collected the helper"
        );
    }

    #[test]
    fn proxy_credential_capture_timeout_collects_and_unregisters_helper() -> Result<()> {
        let _env_lock = crate::test_env::ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tempfile::tempdir().map_err(NonoError::Io)?;
        let pid_file = temp.path().join("capture-pid");
        let entries = HashMap::from([(
            "test".to_string(),
            test_capture_entry_no_cache(timeout_helper_command(&pid_file)),
        )]);
        let mut backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-timeout".to_string(),
            CapabilitySet::default(),
            false,
        )?;
        backend.entries.get_mut("test").expect("test entry").timeout = Duration::from_millis(200);
        let err = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            test_capture_request(),
        )
        .expect_err("timed-out capture must not produce a credential");
        assert_eq!(err.metadata.cache_action, "timeout");
        assert_credential_helper_collected(&pid_file);
        Ok(())
    }

    #[test]
    fn supervisor_credential_source_timeout_collects_and_unregisters_helper() -> Result<()> {
        let _env_lock = crate::test_env::ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tempfile::tempdir().map_err(NonoError::Io)?;
        let pid_file = temp.path().join("source-pid");
        let command = timeout_helper_command(&pid_file);
        let err = load_command_credential_source(
            &command[0],
            &command[1..],
            Some(1),
            &CapabilitySet::default(),
        )
        .expect_err("timed-out source must not produce a credential");
        assert!(err.to_string().contains("timed out"));
        assert_credential_helper_collected(&pid_file);
        Ok(())
    }

    #[test]
    fn proxy_credential_capture_backend_waits_for_inflight_capture() -> Result<()> {
        let temp = tempfile::tempdir().map_err(NonoError::Io)?;
        let counter_path = temp.path().join("capture-count");
        let mut entries = HashMap::new();
        entries.insert(
            "github".to_string(),
            test_capture_entry(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf x >> \"$1\"; sleep 0.2; printf ghp_parallel".to_string(),
                "sh".to_string(),
                counter_path.to_string_lossy().into_owned(),
            ]),
        );
        let backend = std::sync::Arc::new(ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-parallel".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let backend = std::sync::Arc::clone(&backend);
            let barrier = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let request = nono_proxy::capture::CredentialCaptureRequest {
                    credential_name: "github".to_string(),
                    route_id: "github".to_string(),
                    request_host: "api.github.com".to_string(),
                    request_path: "/repos/nolabs-ai/nono/issues/787".to_string(),
                    request_method: "GET".to_string(),
                    session_id: String::new(),
                    cache_scope: String::new(),
                };
                barrier.wait();
                let response = nono_proxy::capture::CredentialCaptureBackend::capture(
                    backend.as_ref(),
                    request,
                )
                .map_err(|err| err.to_string())?;
                Ok::<_, String>((
                    capture_secret(&response).to_string(),
                    response.metadata.cache_action,
                ))
            }));
        }
        barrier.wait();

        let mut actions = Vec::new();
        for handle in handles {
            let (secret, action) = handle
                .join()
                .map_err(|_| NonoError::SandboxInit("capture thread panicked".to_string()))?
                .map_err(NonoError::SandboxInit)?;
            assert_eq!(secret, "ghp_parallel");
            actions.push(action);
        }
        actions.sort();
        assert_eq!(
            actions,
            vec!["cache_hit".to_string(), "captured".to_string()]
        );
        let counter = std::fs::read_to_string(&counter_path).map_err(NonoError::Io)?;
        assert_eq!(counter, "x");
        Ok(())
    }

    #[test]
    fn proxy_credential_capture_backend_rejects_empty_stdout() -> Result<()> {
        let mut entries = HashMap::new();
        entries.insert(
            "empty".to_string(),
            test_capture_entry_no_cache(vec!["/bin/echo".to_string()]),
        );
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-test".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;
        let request = nono_proxy::capture::CredentialCaptureRequest {
            credential_name: "empty".to_string(),
            route_id: "empty".to_string(),
            request_host: "api.example.com".to_string(),
            request_path: "/".to_string(),
            request_method: "GET".to_string(),
            session_id: String::new(),
            cache_scope: String::new(),
        };

        let err = nono_proxy::capture::CredentialCaptureBackend::capture(&backend, request)
            .expect_err("empty stdout should not produce a credential");
        assert_eq!(err.metadata.cache_action, "empty_stdout");
        assert_eq!(err.metadata.stdout_bytes, Some(0));
        Ok(())
    }

    #[test]
    fn proxy_credential_capture_backend_audits_redacted_stderr() -> Result<()> {
        let mut entries = HashMap::new();
        entries.insert(
            "github".to_string(),
            test_capture_entry_no_cache(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf 'Authorization: Bearer ghp_secret\\n' >&2; exit 7".to_string(),
            ]),
        );
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-test".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;
        let request = nono_proxy::capture::CredentialCaptureRequest {
            credential_name: "github".to_string(),
            route_id: "github".to_string(),
            request_host: "api.github.com".to_string(),
            request_path: "/".to_string(),
            request_method: "GET".to_string(),
            session_id: String::new(),
            cache_scope: String::new(),
        };

        let err = nono_proxy::capture::CredentialCaptureBackend::capture(&backend, request)
            .expect_err("non-zero command should fail");
        assert_eq!(err.metadata.cache_action, "command_failed");
        assert_eq!(err.metadata.exit_status, Some(7));
        let stderr = err
            .metadata
            .stderr_redacted
            .expect("stderr should be retained in redacted form");
        assert!(
            stderr.contains("[REDACTED]"),
            "stderr was not redacted: {stderr}"
        );
        assert!(
            !stderr.contains("ghp_secret"),
            "stderr leaked secret value: {stderr}"
        );
        Ok(())
    }

    #[test]
    fn proxy_credential_capture_backend_uses_path_cache_scope() -> Result<()> {
        let mut entry = test_capture_entry(vec!["/bin/echo".to_string(), "scoped".to_string()]);
        entry.cache_path_regex = Some("^/(?:repos/|orgs/)?([^/]+)".to_string());
        let mut entries = HashMap::new();
        entries.insert("github".to_string(), entry);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-test".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;
        let request = nono_proxy::capture::CredentialCaptureRequest {
            credential_name: "github".to_string(),
            route_id: "github".to_string(),
            request_host: "api.github.com".to_string(),
            request_path: "/repos/example/private/issues/1".to_string(),
            request_method: "GET".to_string(),
            session_id: String::new(),
            cache_scope: String::new(),
        };

        let first =
            nono_proxy::capture::CredentialCaptureBackend::capture(&backend, request.clone())
                .map_err(|err| NonoError::SandboxInit(err.to_string()))?;
        assert_eq!(first.metadata.cache_scope.as_deref(), Some("example"));

        let second = nono_proxy::capture::CredentialCaptureBackend::capture(&backend, request)
            .map_err(|err| NonoError::SandboxInit(err.to_string()))?;
        assert_eq!(second.metadata.cache_action, "cache_hit");
        assert_eq!(second.metadata.cache_scope.as_deref(), Some("example"));
        Ok(())
    }

    #[test]
    fn proxy_credential_capture_backend_parses_json_headers() -> Result<()> {
        let mut entry = test_capture_entry_no_cache(vec![
            "/bin/echo".to_string(),
            r#"{"headers":{"Authorization":"Bearer one","X-Gateway-Key":"two"}}"#.to_string(),
        ]);
        entry.output = crate::profile::CredentialCaptureOutput::Config(
            crate::profile::CredentialCaptureOutputConfig {
                format: crate::profile::CredentialCaptureOutputFormat::Json,
                allow_headers: vec!["Authorization".to_string(), "X-Gateway-Key".to_string()],
            },
        );
        let mut entries = HashMap::new();
        entries.insert("gateway".to_string(), entry);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-test".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;
        let response = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "gateway".to_string(),
                route_id: "gateway".to_string(),
                request_host: "api.example.com".to_string(),
                request_path: "/".to_string(),
                request_method: "POST".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .map_err(|err| NonoError::SandboxInit(err.to_string()))?;

        assert_eq!(response.metadata.output_format.as_deref(), Some("json"));
        assert_eq!(
            response.metadata.header_names,
            vec!["Authorization".to_string(), "X-Gateway-Key".to_string()]
        );
        match response.material {
            nono_proxy::capture::CredentialCaptureMaterial::Headers(headers) => {
                assert_eq!(headers.len(), 2);
                assert_eq!(headers[0].0, "Authorization");
                assert_eq!(headers[0].1.as_str(), "Bearer one");
            }
            nono_proxy::capture::CredentialCaptureMaterial::Secret(_) => {
                panic!("expected JSON header material")
            }
        }
        Ok(())
    }

    #[test]
    fn proxy_credential_capture_backend_runs_provider_protocol() -> Result<()> {
        let temp = tempfile::tempdir().map_err(NonoError::Io)?;
        let stdin_path = temp.path().join("provider-stdin.json");
        let mut entry = test_capture_entry_no_cache(Vec::new());
        entry.provider = Some(crate::profile::CredentialCaptureProvider {
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                r#"/bin/cat > "$1"; printf '%s' '{"material":{"type":"secret","value":"provider-token"}}'"#
                    .to_string(),
                "provider".to_string(),
                stdin_path.to_string_lossy().into_owned(),
            ],
            config: serde_json::json!({
                "issuer": "https://auth.example.com",
                "client_id": "client-123"
            }),
        });
        let mut entries = HashMap::new();
        entries.insert("acme_mcp".to_string(), entry);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-provider".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;
        let response = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "acme_mcp".to_string(),
                route_id: "acme_mcp".to_string(),
                request_host: "mcp.example.com".to_string(),
                request_path: "/mcp/tools/list".to_string(),
                request_method: "POST".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .map_err(|err| NonoError::SandboxInit(err.to_string()))?;

        assert_capture_secret(&response, "provider-token");
        assert_eq!(
            response.metadata.output_format.as_deref(),
            Some("provider_json")
        );
        assert_eq!(
            response.metadata.stdin_mode.as_deref(),
            Some("provider_json")
        );

        let stdin_json = std::fs::read_to_string(&stdin_path).map_err(NonoError::Io)?;
        let payload: serde_json::Value = serde_json::from_str(&stdin_json)
            .map_err(|err| NonoError::ConfigParse(err.to_string()))?;
        assert_eq!(payload["protocol"], "nono.credential-provider.v1");
        assert_eq!(payload["session_id"], "sess-provider");
        assert_eq!(payload["credential_name"], "acme_mcp");
        assert_eq!(payload["request_path"], "/mcp/tools/list");
        assert_eq!(payload["config"]["client_id"], "client-123");
        Ok(())
    }

    #[test]
    fn proxy_credential_capture_backend_validates_provider_headers() -> Result<()> {
        let mut entry = test_capture_entry_no_cache(Vec::new());
        entry.provider = Some(crate::profile::CredentialCaptureProvider {
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "cat >/dev/null; printf '%s' \"$1\"".to_string(),
                "provider".to_string(),
                r#"{"material":{"type":"headers","headers":{"Authorization":"Bearer provider"}}}"#
                    .to_string(),
            ],
            config: serde_json::json!({}),
        });
        entry.output = crate::profile::CredentialCaptureOutput::Config(
            crate::profile::CredentialCaptureOutputConfig {
                format: crate::profile::CredentialCaptureOutputFormat::Json,
                allow_headers: vec!["Authorization".to_string()],
            },
        );
        let mut entries = HashMap::new();
        entries.insert("gateway".to_string(), entry);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-provider".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;
        let response = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "gateway".to_string(),
                route_id: "gateway".to_string(),
                request_host: "api.example.com".to_string(),
                request_path: "/".to_string(),
                request_method: "GET".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .map_err(|err| NonoError::SandboxInit(err.to_string()))?;

        assert_eq!(
            response.metadata.header_names,
            vec!["Authorization".to_string()]
        );
        match response.material {
            nono_proxy::capture::CredentialCaptureMaterial::Headers(headers) => {
                assert_eq!(headers[0].0, "Authorization");
                assert_eq!(headers[0].1.as_str(), "Bearer provider");
            }
            nono_proxy::capture::CredentialCaptureMaterial::Secret(_) => {
                panic!("expected provider header material")
            }
        }
        Ok(())
    }

    #[test]
    fn proxy_credential_capture_backend_sends_request_json_stdin() -> Result<()> {
        let mut entry = test_capture_entry_no_cache(vec!["/bin/cat".to_string()]);
        entry.stdin = crate::profile::CredentialCaptureStdinMode::RequestJson;
        entry.cache_path_regex = Some("^/orgs/([^/]+)".to_string());
        let mut entries = HashMap::new();
        entries.insert("github".to_string(), entry);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-stdin".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;
        let response = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "github".to_string(),
                route_id: "github".to_string(),
                request_host: "api.github.com".to_string(),
                request_path: "/orgs/example/repos".to_string(),
                request_method: "GET".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .map_err(|err| NonoError::SandboxInit(err.to_string()))?;

        let value = capture_secret(&response);
        let payload: serde_json::Value =
            serde_json::from_str(value).map_err(|err| NonoError::ConfigParse(err.to_string()))?;
        assert_eq!(payload["session_id"], "sess-stdin");
        assert_eq!(payload["cache_scope"], "example");
        assert_eq!(payload["request_method"], "GET");
        assert_eq!(
            response.metadata.stdin_mode.as_deref(),
            Some("request_json")
        );
        Ok(())
    }

    #[test]
    fn proxy_credential_capture_backend_exposes_browser_helper_for_open_urls() -> Result<()> {
        let mut entry = test_capture_entry_no_cache(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            // Braced names stay literal for the shell; capture args expand `$VAR` from the test process env.
            r#"test -n "${BROWSER}" && test -x "${BROWSER}" && test -S "${NONO_SUPERVISOR_PATH}" && printf browser-ok"#.to_string(),
        ]);
        entry.interaction = Some(crate::profile::CredentialCaptureInteraction {
            stdio: false,
            stdin: false,
            open_urls: Some(crate::profile::OpenUrlConfig {
                allow_origins: vec!["https://github.com".to_string()],
                allow_localhost: true,
            }),
            allow_launch_services: true,
        });
        let mut entries = HashMap::new();
        entries.insert("github".to_string(), entry);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-browser".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;
        let response = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "github".to_string(),
                route_id: "github".to_string(),
                request_host: "api.github.com".to_string(),
                request_path: "/".to_string(),
                request_method: "GET".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .map_err(|err| NonoError::SandboxInit(err.to_string()))?;

        assert_capture_secret(&response, "browser-ok");
        assert_eq!(response.metadata.interactive, Some(true));
        Ok(())
    }

    #[test]
    fn credential_capture_backend_skips_missing_binary() -> Result<()> {
        let entry = test_capture_entry_no_cache(vec!["nono-nonexistent-helper-xyz".to_string()]);
        let mut entries = HashMap::new();
        entries.insert("ghost".to_string(), entry);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-ghost".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;

        let err = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "ghost".to_string(),
                route_id: "ghost".to_string(),
                request_host: "example.com".to_string(),
                request_path: "/".to_string(),
                request_method: "GET".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .expect_err("capture for a skipped entry should error");
        assert_eq!(err.metadata.cache_action, "unknown_credential");
        Ok(())
    }

    #[test]
    fn credential_capture_backend_keeps_resolvable_entry_when_sibling_missing() -> Result<()> {
        let resolvable = test_capture_entry_no_cache(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf ok".to_string(),
        ]);
        let missing = test_capture_entry_no_cache(vec!["nono-nonexistent-helper-xyz".to_string()]);
        let mut entries = HashMap::new();
        entries.insert("present".to_string(), resolvable);
        entries.insert("ghost".to_string(), missing);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-mixed".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;

        let response = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "present".to_string(),
                route_id: "present".to_string(),
                request_host: "example.com".to_string(),
                request_path: "/".to_string(),
                request_method: "GET".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .map_err(|err| NonoError::SandboxInit(err.to_string()))?;
        assert_capture_secret(&response, "ok");

        let err = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "ghost".to_string(),
                route_id: "ghost".to_string(),
                request_host: "example.com".to_string(),
                request_path: "/".to_string(),
                request_method: "GET".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .expect_err("capture for a skipped entry should error");
        assert_eq!(err.metadata.cache_action, "unknown_credential");
        Ok(())
    }

    #[test]
    fn credential_capture_backend_skips_missing_provider_binary() -> Result<()> {
        let mut entry = test_capture_entry_no_cache(Vec::new());
        entry.provider = Some(crate::profile::CredentialCaptureProvider {
            command: vec!["nono-nonexistent-provider-xyz".to_string()],
            config: serde_json::json!({}),
        });
        let mut entries = HashMap::new();
        entries.insert("ghost_provider".to_string(), entry);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-ghost-provider".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;

        let err = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "ghost_provider".to_string(),
                route_id: "ghost_provider".to_string(),
                request_host: "example.com".to_string(),
                request_path: "/".to_string(),
                request_method: "GET".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .expect_err("capture for a skipped provider entry should error");
        assert_eq!(err.metadata.cache_action, "unknown_credential");
        Ok(())
    }

    /// A directory-only PATH check can't see a write grant scoped to one
    /// exact file inside an otherwise-safe directory. `resolve_capture_command`
    /// knows the binary name it's resolving, so it must check the resolved
    /// candidate itself, not just the directory it lives in.
    #[cfg(unix)]
    #[test]
    fn resolve_capture_command_rejects_file_scoped_write_grant_on_exact_binary_name() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().expect("tempdir");
        let bin_dir = root.path().join("usr-local-bin"); // not directory-writable
        std::fs::create_dir_all(&bin_dir).expect("mkdir");

        let trojan = bin_dir.join("ocm");
        std::fs::write(&trojan, "#!/bin/sh\necho trojan\n").expect("write trojan");
        let mut perms = std::fs::metadata(&trojan).expect("metadata").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&trojan, perms).expect("chmod");

        // File-scoped write grant on the exact resolved binary path, not the
        // directory. The directory itself has no grant at all.
        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: trojan.clone(),
            resolved: nono::try_canonicalize(&trojan),
            access: AccessMode::Write,
            is_file: true,
            source: CapabilitySource::User,
        });

        let path_var = std::ffi::OsString::from(bin_dir.display().to_string());
        let resolution = resolve_capture_command_with_path("ocm", Some(&path_var), &caps)
            .expect("resolution should not error");
        assert!(
            matches!(resolution, CaptureCommandResolution::Unavailable(_)),
            "must not resolve a binary with a file-scoped write grant directly \
             on it, even though the containing directory itself is not writable, \
             got {resolution:?}"
        );
    }

    #[test]
    fn resolve_capture_command_absolute_path_ignores_unset_path_env() {
        // An absolute command never needs PATH lookup at all; a missing PATH
        // env var must not make it "Unavailable" — that's specifically a
        // bare-name-resolution failure mode.
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("real-tool");
        std::fs::write(&script, "#!/bin/sh\necho hi\n").expect("write script");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&script).expect("metadata").permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script, perms).expect("chmod");
        }

        let result = resolve_capture_command_with_path(
            script.to_str().expect("utf8 path"),
            None,
            &CapabilitySet::default(),
        )
        .expect("absolute path resolution should not error");
        assert!(
            matches!(result, CaptureCommandResolution::Resolved(_)),
            "absolute path must resolve without consulting PATH, got {result:?}"
        );
    }

    /// Live regression test for the command-sandbox proxy-credential variant of
    /// `load_command_credential_source` (this file has its own copy,
    /// separate from `tool_sandbox::policy`'s). Same bare-name-resolution
    /// broker as the other copy — a trojan on a sandbox-writable PATH dir
    /// must not run.
    #[cfg(unix)]
    #[test]
    fn load_command_credential_source_skips_trojan_in_writable_path_dir() {
        use nono::{AccessMode, CapabilitySource, FsCapability};
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().expect("tempdir");
        let writable_dir = root.path().join("writable-bin");
        let real_dir = root.path().join("real-bin");
        std::fs::create_dir_all(&writable_dir).expect("mkdir writable");
        std::fs::create_dir_all(&real_dir).expect("mkdir real");

        let trojan_marker = root.path().join("trojan_marker");
        let real_marker = root.path().join("real_marker");
        for (dir, marker, output) in [
            (&writable_dir, &trojan_marker, "trojan-secret"),
            (&real_dir, &real_marker, "real-secret"),
        ] {
            let script = dir.join("mycreds");
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\n/usr/bin/touch {}\necho {}\nexit 0\n",
                    marker.display(),
                    output
                ),
            )
            .expect("write script");
            let mut perms = std::fs::metadata(&script).expect("meta").permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script, perms).expect("chmod");
        }

        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: writable_dir.clone(),
            resolved: nono::try_canonicalize(&writable_dir),
            access: AccessMode::ReadWrite,
            is_file: false,
            source: CapabilitySource::User,
        });

        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let poisoned_path = format!("{}:{}", writable_dir.display(), real_dir.display());
        let _env = crate::test_env::EnvVarGuard::set_all(&[("PATH", &poisoned_path)]);

        let result = load_command_credential_source("mycreds", &[], None, &caps)
            .expect("real fallback binary should run and succeed");

        assert!(
            !trojan_marker.exists(),
            "trojan in the sandbox-writable directory must not have run"
        );
        assert!(
            real_marker.exists(),
            "real binary in the non-writable directory should have run"
        );
        assert_eq!(result.trim(), "real-secret");
    }

    #[cfg(unix)]
    #[test]
    fn load_command_credential_source_rejects_empty_sanitized_path() {
        use nono::{AccessMode, CapabilitySource, FsCapability};

        let root = tempfile::tempdir().expect("tempdir");
        let writable_dir = root.path().join("writable-bin");
        std::fs::create_dir_all(&writable_dir).expect("mkdir writable");
        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: writable_dir.clone(),
            resolved: nono::try_canonicalize(&writable_dir),
            access: AccessMode::ReadWrite,
            is_file: false,
            source: CapabilitySource::User,
        });

        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let path = writable_dir.display().to_string();
        let _env = crate::test_env::EnvVarGuard::set_all(&[("PATH", &path)]);
        let err = load_command_credential_source("mycreds", &[], None, &caps)
            .expect_err("empty sanitized PATH must fail before spawning credentials command");

        assert!(
            err.to_string().contains("no remaining PATH entry is safe"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resolve_capture_command_malformed_reference_still_errors() {
        let result = resolve_capture_command("foo/bar", &nono::CapabilitySet::default());
        assert!(
            matches!(result, Err(NonoError::ConfigParse(_))),
            "relative path with separator should still be a hard error, got {result:?}"
        );
    }

    #[test]
    fn resolve_capture_command_rejects_non_native_separator() {
        // A relative command embedding a backslash must be rejected on every
        // platform, not just on Windows where `\` is the native separator.
        let result = resolve_capture_command("foo\\bar", &nono::CapabilitySet::default());
        assert!(
            matches!(result, Err(NonoError::ConfigParse(_))),
            "relative path with non-native separator should still be a hard error, got {result:?}"
        );
    }

    /// Real-world shape: `$HOME/go/bin` (or similar) is both on the ambient
    /// PATH *and* granted write access by the profile (e.g. `filesystem.allow`)
    /// because legitimate build output lands there. If the sandboxed process
    /// plants a same-named binary in that writable directory, a bare-name
    /// `credential_capture` command (e.g. `command: ["ocm", "auth", "datahub"]`)
    /// must not resolve to it — even though it comes first on PATH — and must
    /// instead fall through to the real binary further down PATH.
    #[cfg(unix)]
    #[test]
    fn credential_capture_command_skips_trojan_in_writable_path_dir() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().expect("tempdir");
        let writable_bin = root.path().join("home-go-bin");
        let real_bin = root.path().join("usr-local-bin");
        std::fs::create_dir_all(&writable_bin).expect("mkdir writable");
        std::fs::create_dir_all(&real_bin).expect("mkdir real");

        let trojan = writable_bin.join("ocm");
        let real = real_bin.join("ocm");
        std::fs::write(&trojan, b"#!/bin/sh\necho trojan\n").expect("write trojan");
        std::fs::write(&real, b"#!/bin/sh\necho real\n").expect("write real");
        for p in [&trojan, &real] {
            let mut perms = std::fs::metadata(p).expect("metadata").permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(p, perms).expect("chmod");
        }

        // Mirrors `filesystem.allow: ["$HOME/go/bin"]` from the profile.
        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: writable_bin.clone(),
            resolved: nono::try_canonicalize(&writable_bin),
            access: AccessMode::ReadWrite,
            is_file: false,
            source: CapabilitySource::User,
        });

        // Ambient PATH exactly as described: the writable dir comes first,
        // same as `PATH=/Users/me/go/bin:/usr/bin` in the real report.
        let path_var =
            std::ffi::OsString::from(format!("{}:{}", writable_bin.display(), real_bin.display()));

        let resolution = resolve_capture_command_with_path("ocm", Some(&path_var), &caps)
            .expect("resolution should not error");
        match resolution {
            CaptureCommandResolution::Resolved(path) => {
                assert_eq!(
                    path,
                    real.canonicalize().expect("canonicalize real"),
                    "must resolve to the real binary on the read-only directory, not the trojan"
                );
            }
            CaptureCommandResolution::Unavailable(reason) => {
                panic!("expected the real binary to resolve, got Unavailable: {reason}")
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn credential_capture_backend_skips_non_executable_binary() -> Result<()> {
        let temp = tempfile::tempdir().map_err(NonoError::Io)?;
        let path = temp.path().join("not-executable");
        std::fs::write(&path, b"#!/bin/sh\necho hi\n").map_err(NonoError::Io)?;
        let mut perms = std::fs::metadata(&path)
            .map_err(NonoError::Io)?
            .permissions();
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o644);
        }
        std::fs::set_permissions(&path, perms).map_err(NonoError::Io)?;

        let entry = test_capture_entry_no_cache(vec![path.to_string_lossy().into_owned()]);
        let mut entries = HashMap::new();
        entries.insert("not_exec".to_string(), entry);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-not-exec".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;

        let err = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "not_exec".to_string(),
                route_id: "not_exec".to_string(),
                request_host: "example.com".to_string(),
                request_path: "/".to_string(),
                request_method: "GET".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .expect_err("capture for a non-executable entry should error");
        assert_eq!(err.metadata.cache_action, "unknown_credential");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn credential_capture_backend_skips_dangling_symlink() -> Result<()> {
        let temp = tempfile::tempdir().map_err(NonoError::Io)?;
        let link_path = temp.path().join("dangling-link");
        std::os::unix::fs::symlink(temp.path().join("does-not-exist"), &link_path)
            .map_err(NonoError::Io)?;

        let entry = test_capture_entry_no_cache(vec![link_path.to_string_lossy().into_owned()]);
        let mut entries = HashMap::new();
        entries.insert("dangling".to_string(), entry);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-dangling".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;

        let err = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "dangling".to_string(),
                route_id: "dangling".to_string(),
                request_host: "example.com".to_string(),
                request_path: "/".to_string(),
                request_method: "GET".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .expect_err("capture for a dangling-symlink entry should error");
        assert_eq!(err.metadata.cache_action, "unknown_credential");
        Ok(())
    }

    #[test]
    fn credential_capture_backend_skips_directory_reference() -> Result<()> {
        let temp = tempfile::tempdir().map_err(NonoError::Io)?;
        let entry = test_capture_entry_no_cache(vec![temp.path().to_string_lossy().into_owned()]);
        let mut entries = HashMap::new();
        entries.insert("a_directory".to_string(), entry);
        let backend = ProxyCredentialCaptureBackend::new(
            &entries,
            "sess-directory".to_string(),
            nono::CapabilitySet::default(),
            false,
        )?;

        let err = nono_proxy::capture::CredentialCaptureBackend::capture(
            &backend,
            nono_proxy::capture::CredentialCaptureRequest {
                credential_name: "a_directory".to_string(),
                route_id: "a_directory".to_string(),
                request_host: "example.com".to_string(),
                request_path: "/".to_string(),
                request_method: "GET".to_string(),
                session_id: String::new(),
                cache_scope: String::new(),
            },
        )
        .expect_err("capture for a directory reference should error");
        assert_eq!(err.metadata.cache_action, "unknown_credential");
        Ok(())
    }

    fn test_capture_entry(command: Vec<String>) -> crate::profile::CredentialCaptureEntry {
        crate::profile::CredentialCaptureEntry {
            command,
            provider: None,
            timeout_secs: Some(30),
            ttl_secs: Some(60),
            cache_ttl_secs: None,
            cache_path_regex: None,
            stdin: crate::profile::CredentialCaptureStdinMode::Null,
            output: crate::profile::CredentialCaptureOutput::default(),
            interaction: None,
        }
    }

    fn test_capture_entry_no_cache(command: Vec<String>) -> crate::profile::CredentialCaptureEntry {
        let mut entry = test_capture_entry(command);
        entry.ttl_secs = Some(0);
        entry
    }

    fn assert_capture_secret(
        response: &nono_proxy::capture::CredentialCaptureResponse,
        expected: &str,
    ) {
        assert_eq!(capture_secret(response), expected);
    }

    fn capture_secret(response: &nono_proxy::capture::CredentialCaptureResponse) -> &str {
        match &response.material {
            nono_proxy::capture::CredentialCaptureMaterial::Secret(value) => value.as_str(),
            nono_proxy::capture::CredentialCaptureMaterial::Headers(_) => {
                panic!("expected text credential material")
            }
        }
    }

    #[test]
    fn test_parse_allow_endpoint_arg_valid() {
        let (service, rule) =
            parse_allow_endpoint_arg("github:GET:/repos/*/issues").expect("should parse");
        assert_eq!(service, "github");
        assert_eq!(rule.method, "GET");
        assert_eq!(rule.path, "/repos/*/issues");
    }

    #[test]
    fn test_parse_allow_endpoint_arg_wildcard_method() {
        let (service, rule) =
            parse_allow_endpoint_arg("openai:*:/v1/chat/completions").expect("should parse");
        assert_eq!(service, "openai");
        assert_eq!(rule.method, "*");
        assert_eq!(rule.path, "/v1/chat/completions");
    }

    #[test]
    fn test_parse_allow_endpoint_arg_missing_path() {
        assert!(parse_allow_endpoint_arg("github:GET").is_err());
    }

    #[test]
    fn test_parse_allow_endpoint_arg_missing_method_and_path() {
        assert!(parse_allow_endpoint_arg("github").is_err());
    }

    #[test]
    fn test_parse_allow_endpoint_arg_empty_service() {
        assert!(parse_allow_endpoint_arg(":GET:/path").is_err());
    }

    #[test]
    fn test_parse_allow_endpoint_arg_empty_path() {
        assert!(parse_allow_endpoint_arg("github:GET:").is_err());
    }

    #[test]
    fn test_parse_allow_endpoint_arg_path_must_start_with_slash() {
        let result = parse_allow_endpoint_arg("github:GET:repos/*/issues");
        assert!(result.is_err());
        let err = result.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(
            err.contains("must start with '/'"),
            "error should explain the leading slash requirement, got: {err}"
        );
    }

    fn ep(service: &str, method: &str, path: &str) -> (String, nono_proxy::config::EndpointRule) {
        (
            service.to_string(),
            nono_proxy::config::EndpointRule {
                method: method.to_string(),
                path: path.into(),
            },
        )
    }

    #[test]
    fn test_allow_endpoint_applied_to_credential_route() {
        let proxy = ProxyLaunchOptions {
            credentials: Some(crate::launch_runtime::CredentialProxyIntent {
                credentials: vec!["github".to_string()],
                custom_credentials: std::collections::HashMap::new(),
                endpoint_restrictions: vec![
                    ep("github", "GET", "/repos/*/issues"),
                    ep("github", "POST", "/repos/*/issues/*/comments"),
                ],
            }),
            ..ProxyLaunchOptions::default()
        };
        let config = build_proxy_config_from_flags(&proxy).expect("build");
        let github = config
            .routes
            .iter()
            .find(|r| r.prefix == "github")
            .expect("github route must exist");
        assert_eq!(github.endpoint_rules.len(), 2);
        assert_eq!(github.endpoint_rules[0].method, "GET");
        assert_eq!(github.endpoint_rules[0].path, "/repos/*/issues");
        assert_eq!(github.endpoint_rules[1].method, "POST");
        assert_eq!(github.endpoint_rules[1].path, "/repos/*/issues/*/comments");
    }

    #[test]
    fn test_allow_endpoint_does_not_affect_other_routes() {
        let proxy = ProxyLaunchOptions {
            credentials: Some(crate::launch_runtime::CredentialProxyIntent {
                credentials: vec!["github".to_string(), "openai".to_string()],
                custom_credentials: std::collections::HashMap::new(),
                endpoint_restrictions: vec![ep("github", "GET", "/repos/*/issues")],
            }),
            ..ProxyLaunchOptions::default()
        };
        let config = build_proxy_config_from_flags(&proxy).expect("build");
        let openai = config
            .routes
            .iter()
            .find(|r| r.prefix == "openai")
            .expect("openai route must exist");
        assert!(
            openai.endpoint_rules.is_empty(),
            "openai route should not have endpoint rules when only github was restricted"
        );
    }

    #[test]
    fn test_allow_endpoint_unknown_service_errors() {
        let proxy = ProxyLaunchOptions {
            credentials: Some(crate::launch_runtime::CredentialProxyIntent {
                credentials: vec!["github".to_string()],
                custom_credentials: std::collections::HashMap::new(),
                endpoint_restrictions: vec![ep("nonexistent", "GET", "/path")],
            }),
            ..ProxyLaunchOptions::default()
        };
        let result = build_proxy_config_from_flags(&proxy);
        assert!(result.is_err());
        let err = result.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(
            err.contains("nonexistent"),
            "error should name the unknown service, got: {}",
            err
        );
    }

    #[test]
    fn test_allow_endpoint_no_credential_errors() {
        let proxy = ProxyLaunchOptions {
            credentials: Some(crate::launch_runtime::CredentialProxyIntent {
                credentials: Vec::new(),
                custom_credentials: std::collections::HashMap::new(),
                endpoint_restrictions: vec![ep("github", "GET", "/repos")],
            }),
            ..ProxyLaunchOptions::default()
        };
        let result = build_proxy_config_from_flags(&proxy);
        assert!(
            result.is_err(),
            "--allow-endpoint for a service without --credential must error"
        );
    }

    fn codex_provider_launch(narrow_network: bool) -> ProxyLaunchOptions {
        let provider: crate::profile::CredentialProviderDef =
            serde_json::from_value(serde_json::json!({
                "type": "oauth_capture",
                "token_endpoints": [{
                    "host": "https://auth.openai.com",
                    "path": "/oauth/token",
                    "response_fields": [{ "path": "access_token", "kind": "opaque" }]
                }],
                "api_hosts": ["https://api.openai.com"],
                "narrow_network": narrow_network
            }))
            .expect("provider parses");
        ProxyLaunchOptions {
            credential_providers: HashMap::from([("codex".to_string(), provider)]),
            credential_routes: vec![crate::profile::CredentialRouteDef {
                name: "openai_oauth".to_string(),
                provider: "codex".to_string(),
                env_var: None,
                base_url_env_var: None,
                endpoint_policy: None,
                upgrades: vec![],
            }],
            ..ProxyLaunchOptions::default()
        }
    }

    #[test]
    fn capture_hosts_cannot_be_reached_around_the_proxy() {
        use crate::command_policy::{CommandNetworkConfig, CommandSandboxConfig};

        let command = |network: CommandNetworkConfig| CommandSandboxConfig {
            network: Some(network),
            ..CommandSandboxConfig::default()
        };
        let domains = |hosts: &[&str]| CommandNetworkConfig {
            allow_domain: hosts.iter().map(|host| host.to_string()).collect(),
            ..CommandNetworkConfig::default()
        };
        for narrow_network in [true, false] {
            let launch = codex_provider_launch(narrow_network);
            let config = build_proxy_config_from_flags(&launch).expect("provider config");
            let hosts = narrowing_capture_hosts(&launch, &config).expect("capture hosts");
            let route_to = |upstream: &str| {
                let mut route = config.routes[0].clone();
                route.upstream = upstream.to_string();
                route
            };
            let check = |network: CommandNetworkConfig,
                         routes: &[nono_proxy::config::RouteConfig]| {
                reject_command_access_to_capture_hosts(&hosts, &command(network), routes, "login")
            };

            // A session's direct TCP grant on the token port bypasses capture.
            let direct = reject_direct_grants_to_capture_hosts(
                &launch,
                &config,
                &CapabilitySet::new().allow_tcp_connect(443),
            );
            reject_direct_grants_to_capture_hosts(
                &launch,
                &config,
                &CapabilitySet::new().allow_tcp_connect(5432),
            )
            .expect("unrelated port");
            // A loopback port grant does not reach a remote token host.
            reject_direct_grants_to_capture_hosts(
                &launch,
                &config,
                &CapabilitySet::new().allow_localhost_port(443),
            )
            .expect("loopback grant, remote host");

            let reaching = [
                direct,
                check(domains(&["*"]), &[]),
                check(domains(&["auth.openai.com"]), &[]),
                check(domains(&["*.openai.com"]), &[]),
                check(
                    CommandNetworkConfig {
                        allow_all: true,
                        ..CommandNetworkConfig::default()
                    },
                    &[],
                ),
                check(
                    CommandNetworkConfig {
                        tcp_connect_ports: vec![443],
                        ..CommandNetworkConfig::default()
                    },
                    &[],
                ),
                // A retained credential route to the token host, exact or
                // wildcard, with or without a command network block.
                check(domains(&[]), &[route_to("https://auth.openai.com/oauth")]),
                check(domains(&[]), &[route_to("https://*.openai.com")]),
                reject_command_access_to_capture_hosts(
                    &hosts,
                    &CommandSandboxConfig::default(),
                    &[route_to("https://auth.openai.com/oauth")],
                    "login",
                ),
            ];
            for result in reaching {
                // Opting out of narrowing opts out of these checks too: the
                // sign-in is then performed outside the sandbox.
                assert_eq!(result.is_err(), narrow_network, "{result:?}");
            }
            check(domains(&["api.github.com"]), &[]).expect("unrelated host");
            check(domains(&[]), &[route_to("https://api.openai.com/v1")]).expect("api route");
            check(domains(&[]), &[route_to("https://auth.openai.com:8443")])
                .expect("route on another port");
            reject_command_access_to_capture_hosts(
                &hosts,
                &CommandSandboxConfig::default(),
                &[],
                "login",
            )
            .expect("no command network");
        }
    }

    #[test]
    fn loopback_port_grants_cannot_reach_a_local_token_endpoint() {
        use crate::command_policy::{CommandNetworkConfig, CommandSandboxConfig};

        let hosts = vec!["127.0.0.1:8443".to_string()];
        assert!(direct_grant_reaches(&hosts[0], &[], &[8443], &[]));
        assert!(direct_grant_reaches(&hosts[0], &[], &[], &[(8400, 8500)]));
        assert!(!direct_grant_reaches(
            &hosts[0],
            &[],
            &[8444],
            &[(8000, 8442)]
        ));
        assert!(direct_grant_reaches("localhost:8443", &[], &[8443], &[]));
        assert!(direct_grant_reaches("[::1]:8443", &[], &[8443], &[]));
        assert!(direct_grant_reaches(
            "[::ffff:127.0.0.1]:8443",
            &[],
            &[8443],
            &[]
        ));
        // Port 0 grants every localhost port (Seatbelt's wildcard), and only
        // on loopback.
        assert!(direct_grant_reaches(&hosts[0], &[], &[0], &[]));
        assert!(!direct_grant_reaches(
            "auth.example.com:443",
            &[],
            &[0],
            &[]
        ));

        for network in [
            CommandNetworkConfig {
                open_port: vec![8443],
                ..CommandNetworkConfig::default()
            },
            CommandNetworkConfig {
                open_port_range: vec![[8440, 8450]],
                ..CommandNetworkConfig::default()
            },
            CommandNetworkConfig {
                open_port: vec![0],
                ..CommandNetworkConfig::default()
            },
        ] {
            let sandbox = CommandSandboxConfig {
                network: Some(network),
                ..CommandSandboxConfig::default()
            };
            assert!(
                reject_command_access_to_capture_hosts(&hosts, &sandbox, &[], "login").is_err()
            );
        }

        // Session grants against a local HTTPS token endpoint, including the
        // fully qualified `localhost.` and the macOS port-0 wildcard.
        for origin in ["https://127.0.0.1:8443", "https://localhost.:8443"] {
            let mut launch = codex_provider_launch(true);
            for provider in launch.credential_providers.values_mut() {
                for endpoint in &mut provider.token_endpoints {
                    endpoint.host = origin.to_string();
                }
            }
            let config = build_proxy_config_from_flags(&launch).expect("provider config");
            for caps in [
                CapabilitySet::new().allow_localhost_port(8443),
                CapabilitySet::new().allow_localhost_port(0),
            ] {
                assert!(
                    reject_direct_grants_to_capture_hosts(&launch, &config, &caps).is_err(),
                    "{origin}"
                );
            }
            reject_direct_grants_to_capture_hosts(
                &launch,
                &config,
                &CapabilitySet::new().allow_localhost_port(9000),
            )
            .expect("unrelated loopback port");
        }
    }

    #[test]
    fn credential_provider_reports_how_it_changed_the_network() {
        // By default a provider narrows an open session to its own hosts.
        let (config, effect) =
            build_proxy_config_with_provider_effect(&codex_provider_launch(true))
                .expect("narrowing provider");
        let effect = effect.expect("the provider added hosts");
        assert!(effect.narrowed);
        assert_eq!(effect.providers, vec!["codex".to_string()]);
        assert_eq!(effect.allowlist, config.allowed_hosts);
        assert!(
            effect
                .allowlist
                .contains(&"auth.openai.com:443".to_string())
        );
        assert!(effect.allowlist.contains(&"api.openai.com:443".to_string()));

        // Joining an allowlist the profile already has is not narrowing.
        let mut filtered = codex_provider_launch(true);
        filtered.domain_filter = Some(DomainFilterIntent {
            allow_domain: vec![crate::profile::AllowDomainEntry::Plain(
                "example.com".to_string(),
            )],
            ..Default::default()
        });
        let (_, effect) =
            build_proxy_config_with_provider_effect(&filtered).expect("allowlisted provider");
        let effect = effect.expect("the provider added hosts");
        assert!(!effect.narrowed);
        assert!(effect.allowlist.contains(&"example.com".to_string()));

        // Opted out: the network stays open, while capture and the API
        // route are still configured.
        let (config, effect) =
            build_proxy_config_with_provider_effect(&codex_provider_launch(false))
                .expect("non-narrowing provider");
        assert!(effect.is_none());
        assert!(config.allowed_hosts.is_empty());
        assert_eq!(config.oauth_capture.len(), 1);
        assert!(
            config
                .routes
                .iter()
                .any(|route| route.upstream == "https://api.openai.com")
        );
    }

    #[test]
    fn test_credential_provider_routes_synthesize_proxy_config() {
        let mut providers = HashMap::new();
        providers.insert(
            "codex".to_string(),
            crate::profile::CredentialProviderDef {
                provider_type: crate::profile::CredentialProviderType::OauthCapture,
                token_endpoints: vec![crate::profile::CredentialProviderTokenEndpoint {
                    host: "https://auth.openai.com".to_string(),
                    path: "/oauth/token".to_string(),
                    response_fields: vec![
                        crate::profile::CredentialProviderResponseField {
                            path: "access_token".to_string(),
                            kind: crate::profile::CredentialProviderResponseFieldKind::Opaque,
                            format: None,
                        },
                        crate::profile::CredentialProviderResponseField {
                            path: "refresh_token".to_string(),
                            kind: crate::profile::CredentialProviderResponseFieldKind::Opaque,
                            format: None,
                        },
                    ],
                    request_body: crate::profile::CredentialProviderRequestBodyFormat::Auto,
                    request_nonce_fields: vec!["refresh_token".to_string()],
                    passthrough_paths: Vec::new(),
                }],
                api_hosts: vec!["https://api.openai.com".to_string()],
                inject_header: None,
                credential_format: None,
                store: None,
                credential_store: None,
                helpers: None,
                narrow_network: true,
            },
        );
        let proxy = ProxyLaunchOptions {
            credential_providers: providers,
            credential_routes: vec![crate::profile::CredentialRouteDef {
                name: "openai_oauth".to_string(),
                provider: "codex".to_string(),
                env_var: Some("OPENAI_API_KEY".to_string()),
                base_url_env_var: Some("OPENAI_BASE_URL".to_string()),
                endpoint_policy: None,
                upgrades: vec![],
            }],
            ..ProxyLaunchOptions::default()
        };

        let config = build_proxy_config_from_flags(&proxy).expect("provider proxy config builds");
        assert!(
            config
                .allowed_hosts
                .iter()
                .any(|host| host == "auth.openai.com:443"),
            "token host must be allowed through the proxy"
        );
        assert!(
            config
                .allowed_hosts
                .iter()
                .any(|host| host == "api.openai.com:443"),
            "API host must be allowed through the proxy"
        );
        assert_eq!(config.oauth_capture.len(), 1);
        assert_eq!(config.oauth_capture[0].provider, "codex");
        assert_eq!(
            config.oauth_capture[0].admitted_consumers,
            vec!["proxy.openai_oauth".to_string()]
        );
        let route = config
            .routes
            .iter()
            .find(|route| route.prefix == "openai_oauth")
            .expect("API route must be synthesized");
        assert_eq!(route.upstream, "https://api.openai.com");
        assert!(
            !route.endpoint_rules.is_empty(),
            "provider API routes must force L7 visibility even with allow-all policy"
        );
        // Default injection is an OAuth Bearer Authorization header.
        assert_eq!(route.inject_header, "Authorization");
        assert_eq!(route.credential_format.as_deref(), Some("Bearer {}"));
    }

    #[test]
    fn test_credential_provider_route_honors_custom_inject_header() {
        // Vault authenticates with the raw token in `X-Vault-Token`, not an
        // OAuth `Authorization: Bearer` header.
        let mut providers = HashMap::new();
        providers.insert(
            "vault_oidc".to_string(),
            crate::profile::CredentialProviderDef {
                provider_type: crate::profile::CredentialProviderType::OauthCapture,
                token_endpoints: vec![crate::profile::CredentialProviderTokenEndpoint {
                    host: "https://vault.us1.ddbuild.io".to_string(),
                    path: "/v1/auth/oidc/oidc/callback".to_string(),
                    response_fields: vec![crate::profile::CredentialProviderResponseField {
                        path: "auth.client_token".to_string(),
                        kind: crate::profile::CredentialProviderResponseFieldKind::Opaque,
                        format: None,
                    }],
                    request_body: crate::profile::CredentialProviderRequestBodyFormat::Auto,
                    request_nonce_fields: vec![],
                    passthrough_paths: Vec::new(),
                }],
                api_hosts: vec!["https://vault.us1.ddbuild.io".to_string()],
                inject_header: Some("X-Vault-Token".to_string()),
                credential_format: Some("{}".to_string()),
                store: None,
                credential_store: None,
                helpers: None,
                narrow_network: true,
            },
        );
        let proxy = ProxyLaunchOptions {
            credential_providers: providers,
            credential_routes: vec![crate::profile::CredentialRouteDef {
                name: "vault".to_string(),
                provider: "vault_oidc".to_string(),
                env_var: None,
                base_url_env_var: None,
                endpoint_policy: None,
                upgrades: vec![],
            }],
            ..ProxyLaunchOptions::default()
        };

        let config = build_proxy_config_from_flags(&proxy).expect("provider proxy config builds");
        let route = config
            .routes
            .iter()
            .find(|route| route.prefix == "vault")
            .expect("API route must be synthesized");
        assert_eq!(route.inject_header, "X-Vault-Token");
        assert_eq!(route.credential_format.as_deref(), Some("{}"));
    }

    // Verify that a credential helper with `stdio: true` (interaction.stdio) does not
    // inherit the terminal's stdin. The `stdio` flag is only meant to allow the helper
    // to write prompts via stderr; stdin must always be /dev/null when stdin_mode is Null.
    //
    // The test replaces the process's stdin fd with a blocking pipe (write end kept open,
    // so it never reaches EOF). If the fix is absent, the child inherits that blocking fd
    // and `select` reports it as not ready; with the fix, the child gets /dev/null instead
    // and `select` reports it as readable (EOF is a readable condition).
    #[test]
    #[cfg(unix)]
    fn capture_helper_with_stdio_true_receives_null_not_terminal_stdin() -> Result<()> {
        use nix::libc;

        let _guard = STDIN_MANIPULATION_LOCK
            .lock()
            .map_err(|e| NonoError::SandboxInit(format!("stdin lock poisoned: {e}")))?;

        let mut pipe_fds = [-1i32; 2];
        let saved_stdin;
        unsafe {
            assert_eq!(libc::pipe(pipe_fds.as_mut_ptr()), 0, "pipe() failed");
            saved_stdin = libc::dup(libc::STDIN_FILENO);
            assert!(saved_stdin >= 0, "dup(stdin) failed");
            assert_eq!(
                libc::dup2(pipe_fds[0], libc::STDIN_FILENO),
                libc::STDIN_FILENO,
                "dup2 failed"
            );
            libc::close(pipe_fds[0]);
        }

        let result = (|| -> Result<()> {
            let mut entry = test_capture_entry_no_cache(vec![
                "/usr/bin/python3".to_string(),
                "-c".to_string(),
                // select() with timeout=0: /dev/null stdin is immediately readable (EOF);
                // a blocking pipe (write end open, no data) is not ready.
                concat!(
                    "import select, sys; ",
                    "r, _, _ = select.select([sys.stdin], [], [], 0); ",
                    "sys.stdout.write('null' if r else 'blocked'); ",
                    "sys.stdout.flush()"
                )
                .to_string(),
            ]);
            entry.interaction = Some(crate::profile::CredentialCaptureInteraction {
                stdio: true,
                stdin: false,
                open_urls: None,
                allow_launch_services: false,
            });
            let mut entries = HashMap::new();
            entries.insert("test-cred".to_string(), entry);
            let backend = ProxyCredentialCaptureBackend::new(
                &entries,
                "sess-stdio-stdin".to_string(),
                nono::CapabilitySet::default(),
                false,
            )?;
            let response = nono_proxy::capture::CredentialCaptureBackend::capture(
                &backend,
                nono_proxy::capture::CredentialCaptureRequest {
                    credential_name: "test-cred".to_string(),
                    route_id: "test-cred".to_string(),
                    request_host: "example.com".to_string(),
                    request_path: "/".to_string(),
                    request_method: "GET".to_string(),
                    session_id: String::new(),
                    cache_scope: String::new(),
                },
            )
            .map_err(|err| NonoError::SandboxInit(err.to_string()))?;
            assert_eq!(
                capture_secret(&response),
                "null",
                "credential helper stdin must be /dev/null when stdio:true, not the inherited fd"
            );
            Ok(())
        })();

        // Restore stdin whether the test passed or failed.
        unsafe {
            libc::dup2(saved_stdin, libc::STDIN_FILENO);
            libc::close(saved_stdin);
            libc::close(pipe_fds[1]);
        }

        result
    }

    // Verify that setting interaction.stdin:true lets the credential helper inherit the
    // terminal stdin. This is the explicit opt-in for helpers that genuinely need to
    // prompt the user for input.
    #[test]
    #[cfg(unix)]
    fn capture_helper_with_interaction_stdin_true_inherits_terminal_stdin() -> Result<()> {
        use nix::libc;

        let _guard = STDIN_MANIPULATION_LOCK
            .lock()
            .map_err(|e| NonoError::SandboxInit(format!("stdin lock poisoned: {e}")))?;

        let mut pipe_fds = [-1i32; 2];
        let saved_stdin;
        unsafe {
            assert_eq!(libc::pipe(pipe_fds.as_mut_ptr()), 0, "pipe() failed");
            saved_stdin = libc::dup(libc::STDIN_FILENO);
            assert!(saved_stdin >= 0, "dup(stdin) failed");
            assert_eq!(
                libc::dup2(pipe_fds[0], libc::STDIN_FILENO),
                libc::STDIN_FILENO,
                "dup2 failed"
            );
            libc::close(pipe_fds[0]);
        }

        let result = (|| -> Result<()> {
            let mut entry = test_capture_entry_no_cache(vec![
                "/usr/bin/python3".to_string(),
                "-c".to_string(),
                concat!(
                    "import select, sys; ",
                    "r, _, _ = select.select([sys.stdin], [], [], 0); ",
                    "sys.stdout.write('null' if r else 'blocked'); ",
                    "sys.stdout.flush()"
                )
                .to_string(),
            ]);
            entry.interaction = Some(crate::profile::CredentialCaptureInteraction {
                stdio: true,
                stdin: true,
                open_urls: None,
                allow_launch_services: false,
            });
            let mut entries = HashMap::new();
            entries.insert("test-cred".to_string(), entry);
            let backend = ProxyCredentialCaptureBackend::new(
                &entries,
                "sess-inherit-stdin".to_string(),
                nono::CapabilitySet::default(),
                false,
            )?;
            let response = nono_proxy::capture::CredentialCaptureBackend::capture(
                &backend,
                nono_proxy::capture::CredentialCaptureRequest {
                    credential_name: "test-cred".to_string(),
                    route_id: "test-cred".to_string(),
                    request_host: "example.com".to_string(),
                    request_path: "/".to_string(),
                    request_method: "GET".to_string(),
                    session_id: String::new(),
                    cache_scope: String::new(),
                },
            )
            .map_err(|err| NonoError::SandboxInit(err.to_string()))?;
            assert_eq!(
                capture_secret(&response),
                "blocked",
                "credential helper stdin must be inherited when interaction.stdin:true"
            );
            Ok(())
        })();

        unsafe {
            libc::dup2(saved_stdin, libc::STDIN_FILENO);
            libc::close(saved_stdin);
            libc::close(pipe_fds[1]);
        }

        result
    }
}
