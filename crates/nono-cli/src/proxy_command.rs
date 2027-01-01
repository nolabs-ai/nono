//! Standalone `nono proxy` command.
//!
//! Runs the network-filtering / credential-injection proxy as a foreground
//! server, with no sandboxed child. Unlike the `run`/`shell`/`wrap` paths —
//! which start the proxy as a side effect and wire its env vars into the
//! sandboxed process — this command prints the connection details (proxy URL,
//! token, env vars) for the user to point their own tools at, then blocks
//! until Ctrl-C.
//!
//! Proxy settings are loaded from a profile (`--profile`) and extended /
//! overridden by explicit flags, reusing the same config-building machinery as
//! the sandboxed path (`proxy_runtime::build_proxy_config_from_flags`).

use crate::cli::ProxyArgs;
use crate::launch_runtime::{
    CredentialProxyIntent, DomainFilterIntent, EndpointFilterIntent, ProxyLaunchOptions,
    TlsInterceptIntent, UpstreamProxyIntent,
};
use crate::profile;
use crate::proxy_runtime::{
    apply_tls_intercept_config, build_proxy_config_from_flags, resolve_tls_intercept_options,
};
use colored::Colorize;
use nono::{NonoError, Result};
use tracing::info;

/// A standalone proxy that is listening.
pub(crate) struct StartedProxy {
    /// Drives the proxy; dropping it stops the proxy.
    pub(crate) runtime: tokio::runtime::Runtime,
    pub(crate) handle: nono_proxy::server::ProxyHandle,
    pub(crate) config: nono_proxy::config::ProxyConfig,
    pub(crate) launch: ProxyLaunchOptions,
    network_approval_name: Option<String>,
}

/// Run the standalone proxy server until Ctrl-C.
pub(crate) fn run_proxy(args: ProxyArgs, silent: bool) -> Result<()> {
    let started = start_proxy(&args)?;
    if let Some(path) = &args.connection_info {
        write_connection_info(path, &connection_info(&started)?)?;
    }

    print_connection_info(
        &started.handle,
        &started.config,
        args.no_auth,
        started.network_approval_name.as_deref(),
        silent,
    );

    // Block the foreground until the user interrupts, then shut down cleanly.
    started.runtime.block_on(async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!("failed to listen for Ctrl-C: {}; shutting down", e);
        }
    });

    if !silent {
        eprintln!("\n  [nono] Shutting down proxy...");
    }
    started.handle.shutdown();
    info!("Proxy server stopped");
    Ok(())
}

/// Build and start the standalone proxy `args` describe.
pub(crate) fn start_proxy(args: &ProxyArgs) -> Result<StartedProxy> {
    start_proxy_for(args, false)
}

/// Start the proxy for a client on another machine, such as a microVM guest
/// whose host runs it. It refuses loopback destinations, which are this
/// machine's and not the client's, and keeps its network audit events for the
/// caller to record through an audit sink.
#[cfg(target_os = "linux")]
pub(crate) fn start_remote_client_proxy(args: &ProxyArgs) -> Result<StartedProxy> {
    start_proxy_for(args, true)
}

fn start_proxy_for(args: &ProxyArgs, remote_client: bool) -> Result<StartedProxy> {
    // Fail secure: an open proxy (`--no-auth`) must stay on loopback so other
    // hosts can't reach it. Refuse a non-loopback bind without auth.
    if args.no_auth && !args.listen.is_loopback() {
        return Err(NonoError::ConfigParse(format!(
            "--no-auth requires a loopback --listen address (got {}); refusing to start an \
             open proxy reachable from other hosts",
            args.listen
        )));
    }

    let proxy = build_launch_options(args)?;
    let mut proxy_config = build_proxy_config_from_flags(&proxy)?;
    crate::proxy_runtime::oauth_store::configure(
        &mut proxy_config,
        &proxy,
        &nono::CapabilitySet::default(),
    )?;

    // Bind + auth settings come from the standalone flags, not the profile.
    proxy_config.bind_addr = args.listen;
    proxy_config.bind_port = args.port;
    proxy_config.require_auth = !args.no_auth;

    // Standalone mode: the session token is the auth boundary (no OS sandbox
    // behind it), so an unauthenticated CONNECT must be rejected with 407
    // rather than tunnelled. Off under `--no-auth`, where there is no token.
    proxy_config.strict_connect_auth = !args.no_auth;

    // Connection ceiling is configurable only on the standalone proxy, where
    // the caller points their own (possibly highly parallel) tooling at it.
    // The sandboxed paths keep the built-in default.
    proxy_config.max_connections = args.max_connections;

    // Standalone mode has no rollback consumer for audit events, so the audit
    // buffer stays off unless a caller records them. Without a consumer the
    // 4096-event buffer fills up and logs "audit buffer full" on every request.
    proxy_config.enable_network_audit = remote_client;
    proxy_config.deny_loopback_destinations = remote_client;

    // An explicit `--pass` pins the proxy credential to a caller-chosen value
    // instead of a random per-session token. Reject a blank password so it
    // can't collapse to an effectively-absent secret. `--no-auth` and `--pass`
    // are mutually exclusive at the clap layer.
    if let Some(ref pass) = args.pass {
        if pass.is_empty() {
            return Err(NonoError::ConfigParse(
                "--pass requires a non-empty password".to_string(),
            ));
        }
        proxy_config.session_token = Some(zeroize::Zeroizing::new(pass.clone()));
    }

    // Share the same TLS-intercept wiring as the sandboxed path (sets the
    // intercept CA output directory and merges the parent SSL_CERT_FILE).
    apply_tls_intercept_config(&mut proxy_config, &proxy)?;

    // An explicit `--proxy-ca-cert`/`--proxy-ca-key` pair reuses a caller-owned
    // CA across runs instead of the per-session ephemeral one. Load and
    // validate it eagerly so a bad key/cert fails the command with a clear
    // error, rather than silently downgrading to no interception at server
    // start.
    if let (Some(cert_path), Some(key_path)) = (&args.proxy_ca_cert, &args.proxy_ca_key) {
        #[cfg(target_os = "macos")]
        if args.trust_proxy_ca {
            return Err(NonoError::ConfigParse(
                "--proxy-ca-cert cannot be combined with --trust-proxy-ca; the former supplies \
                 its own CA while the latter manages one in the macOS Keychain"
                    .to_string(),
            ));
        }
        proxy_config.preloaded_ca = Some(load_preloaded_ca(cert_path, key_path)?);
    }

    // Build the credential-capture backend (for `cmd://` credential routes) and
    // approval registry from the profile, mirroring `start_proxy_runtime`. Without
    // these, `cmd://` routes fail with "managed credential unavailable" because the
    // proxy has no backend to invoke the capture command.
    // Standalone mode has no sandboxed child (see module doc comment above),
    // so there is nothing untrusted that could have written to PATH; pass an
    // empty capability set so the credential-capture browser helper's PATH
    // is left untouched beyond dropping empty/relative entries.
    let credential_capture_backend = crate::proxy_runtime::build_credential_capture_backend(
        &proxy.credential_capture,
        proxy.session_id.clone(),
        nono::CapabilitySet::default(),
        proxy.session_socket_auth,
    )?;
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
    // Host approvals for allowlist misses, resolved exactly as on `run`. A
    // configured backend that can't be built is an error, never a silent
    // fallback to the static allowlist.
    let network_approval_backend = crate::approval_runtime::resolve_supervised_approval_backend(
        &proxy.network_approval_backends,
        proxy
            .network_approval_defaults
            .as_ref()
            .and_then(|defaults| defaults.backend.clone()),
    )?;
    if let Some(backend) = network_approval_backend.as_ref()
        && crate::approval_runtime::backend_reaches_terminal(
            &proxy.network_approval_backends,
            backend.backend_name(),
        )
        && !crate::terminal_prompt::consent_prompt_available()
    {
        tracing::warn!(
            "network approval backend '{}' prompts on the terminal, but no terminal is \
             available; every host outside the allowlist will be denied",
            backend.backend_name()
        );
    }
    let network_approval_name = network_approval_backend
        .as_ref()
        .map(|backend| backend.backend_name().to_string());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| NonoError::SandboxInit(format!("Failed to start proxy runtime: {}", e)))?;

    let handle = rt
        .block_on(async {
            nono_proxy::server::start_with_network_approval(
                proxy_config.clone(),
                approval_registry,
                credential_capture_backend,
                None,
                network_approval_backend,
                proxy.session_id.clone(),
            )
            .await
        })
        .map_err(|e| NonoError::SandboxInit(format!("Failed to start proxy: {}", e)))?;

    Ok(StartedProxy {
        runtime: rt,
        handle,
        config: proxy_config,
        launch: proxy,
        network_approval_name,
    })
}

/// What a client of a standalone proxy needs: `--connection-info` writes it.
#[derive(serde::Serialize)]
pub(crate) struct ConnectionInfo {
    pub(crate) port: u16,
    /// Proxy URLs, base URLs and placeholder credentials for a client.
    pub(crate) env: std::collections::BTreeMap<String, String>,
    /// The CA certificate intercepted TLS is signed with, as PEM.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ca_pem: Option<String>,
    /// Variables the proxy points at its trust bundle file, left out of `env`
    /// so a client elsewhere can point them at its own copy of `ca_pem`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) ca_env: Vec<String>,
}

/// The connection details of a started proxy.
pub(crate) fn connection_info(started: &StartedProxy) -> Result<ConnectionInfo> {
    let (handle, config, proxy) = (&started.handle, &started.config, &started.launch);
    let mut env: Vec<(String, String)> = handle.env_vars();
    env.extend(handle.credential_env_vars(config));
    crate::proxy_runtime::extend_provider_base_url_env_vars(proxy, handle.port, &mut env);
    let ca_pem = handle
        .intercept_ca_path()
        .map(|bundle| {
            std::fs::read_to_string(bundle)
                .map_err(|e| {
                    NonoError::SandboxInit(format!(
                        "cannot read the proxy's trust bundle {}: {e}",
                        bundle.display()
                    ))
                })
                .and_then(|pem| session_ca(&pem))
        })
        .transpose()?;
    let bundle = handle
        .intercept_ca_path()
        .map(|path| path.display().to_string());
    let (ca_env, env): (Vec<_>, Vec<_>) = env
        .into_iter()
        .partition(|(_, value)| bundle.as_deref() == Some(value.as_str()));
    Ok(ConnectionInfo {
        port: handle.port,
        env: env.into_iter().collect(),
        ca_pem,
        ca_env: ca_env.into_iter().map(|(name, _)| name).collect(),
    })
}

/// Write the proxy's connection details for the process that started it.
fn write_connection_info(path: &std::path::Path, info: &ConnectionInfo) -> Result<()> {
    use std::io::Write;

    let json = serde_json::to_vec(info)
        .map_err(|e| NonoError::SandboxInit(format!("cannot encode connection info: {e}")))?;
    let write_error =
        |e: std::io::Error| NonoError::SandboxInit(format!("cannot write {}: {e}", path.display()));
    // Write a fresh, randomly named owner-only file beside the target and
    // rename it over the target, so a reader never sees a partial file and a
    // planted file or symlink in a shared directory is never opened.
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    };
    let mut file = tempfile::NamedTempFile::new_in(dir).map_err(write_error)?;
    file.write_all(&json)
        .and_then(|()| file.as_file().sync_all())
        .map_err(write_error)?;
    file.persist(path).map_err(|e| write_error(e.error))?;
    Ok(())
}

/// The session CA from a trust bundle, which the proxy writes last, after
/// any inherited and system roots.
fn session_ca(bundle: &str) -> Result<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    let start = bundle
        .rfind(BEGIN)
        .ok_or_else(|| NonoError::SandboxInit("the proxy's trust bundle has no CA".to_string()))?;
    Ok(bundle[start..].trim_end().to_string() + "\n")
}

/// Load a caller-supplied CA from a cert PEM file and a PKCS#8 key PEM file
/// into a [`PreloadedCa`] for cross-run TLS interception.
///
/// Both files are read, recombined into the single key+cert bundle that
/// `split_key_cert_pem` expects, and then round-tripped through
/// [`EphemeralCa::from_existing`] so a mismatched key/cert pair is rejected
/// here with a clear error instead of failing later during TLS handshakes.
/// The parsed CA is discarded; only the validated material is kept.
fn load_preloaded_ca(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<nono_proxy::config::PreloadedCa> {
    let cert_pem = std::fs::read_to_string(cert_path).map_err(|e| {
        NonoError::ConfigParse(format!(
            "failed to read --proxy-ca-cert {}: {e}",
            cert_path.display()
        ))
    })?;
    let key_pem = zeroize::Zeroizing::new(std::fs::read_to_string(key_path).map_err(|e| {
        NonoError::ConfigParse(format!(
            "failed to read --proxy-ca-key {}: {e}",
            key_path.display()
        ))
    })?);

    // `split_key_cert_pem` extracts the PKCS#8 key as DER and returns the cert
    // PEM; the key must come first in the combined bundle.
    let combined = zeroize::Zeroizing::new(format!("{}{}", *key_pem, cert_pem));
    let (key_der, cert_pem) = nono_proxy::tls_intercept::ca::split_key_cert_pem(&combined)
        .map_err(|e| NonoError::ConfigParse(format!("invalid proxy CA material: {e}")))?;

    // Validate key/cert binding up front (also rejects a non-CA certificate).
    nono_proxy::tls_intercept::ca::EphemeralCa::from_existing(&key_der, &cert_pem)
        .map_err(|e| NonoError::ConfigParse(format!("invalid proxy CA material: {e}")))?;

    Ok(nono_proxy::config::PreloadedCa { key_der, cert_pem })
}

/// Merge profile-derived settings (if `--profile` was given) with explicit
/// CLI flags into a `ProxyLaunchOptions`. Profile values come first; CLI flags
/// extend (allow-domains, credentials) or override (network profile, upstream
/// proxy) — matching `proxy_runtime::resolve_effective_proxy_settings`.
fn build_launch_options(args: &ProxyArgs) -> Result<ProxyLaunchOptions> {
    let loaded = match args.profile {
        Some(ref name) => Some(profile::load_profile_with_extends(name, &args.extends)?),
        None => None,
    };
    let network = loaded.as_ref().map(|p| &p.network);

    let network_approval_backends = network
        .map(|n| n.approval_backends.clone())
        .unwrap_or_default();
    // Same rule as `run`: approvals cannot lift a hard block, so a profile
    // that asks for both is ambiguous and refused.
    if network.is_some_and(|n| n.block) && !network_approval_backends.is_empty() {
        return Err(NonoError::ConfigParse(
            "network.block: true cannot be combined with network.approval_backends: a hard \
             network block cannot be approved. For approval-only networking, set \
             network.block to false (or omit it); otherwise remove the approval backends."
                .to_string(),
        ));
    }

    let network_profile = args
        .network_profile
        .clone()
        .or_else(|| network.and_then(|n| n.resolved_network_profile().map(String::from)));

    let profile_allow_domain: Vec<profile::AllowDomainEntry> =
        network.map(|n| n.allow_domain.clone()).unwrap_or_default();
    let cli_allow_domain: Vec<profile::AllowDomainEntry> = args
        .allow_proxy
        .iter()
        .map(|s| crate::proxy_runtime::parse_allow_domain_arg(s))
        .collect();
    // Merge so a CLI entry for a profile domain adds to its rules instead of
    // producing a second route that replaces them.
    let allow_domain = profile::merge_allow_domain(&profile_allow_domain, &cli_allow_domain);

    let mut deny_domain: Vec<String> = network.map(|n| n.deny_domain.clone()).unwrap_or_default();
    deny_domain.extend(args.deny_proxy.iter().cloned());

    let mut credentials: Vec<String> = network
        .map(|n| n.resolved_credentials().to_vec())
        .unwrap_or_default();
    for cred in &args.proxy_credential {
        if !credentials.contains(cred) {
            credentials.push(cred.clone());
        }
    }

    let custom_credentials = network
        .map(|n| n.custom_credentials.clone())
        .unwrap_or_default();

    // `cmd://` credential routes resolve through the credential-capture
    // backend, which is built from the profile's top-level `credential_capture`
    // map (and gated by `command_policies` for approvals). Carry both through
    // so the standalone proxy injects captured credentials the same way the
    // sandboxed `run`/`shell`/`wrap` paths do.
    let credential_capture = loaded
        .as_ref()
        .map(|p| p.credential_capture.clone())
        .unwrap_or_default();
    let command_policies = loaded.as_ref().and_then(|p| p.command_policies.clone());
    let credential_providers = loaded
        .as_ref()
        .map(|p| p.credential_providers.clone())
        .unwrap_or_default();
    let credential_routes = loaded
        .as_ref()
        .map(|p| p.credential_routes.clone())
        .unwrap_or_default();

    let upstream_proxy_addr = args
        .external_proxy
        .clone()
        .or_else(|| network.and_then(|n| n.upstream_proxy.clone()));

    let mut upstream_bypass: Vec<String> = network
        .map(|n| n.upstream_bypass.clone())
        .unwrap_or_default();
    upstream_bypass.extend(args.external_proxy_bypass.clone());

    // Bypass entries only make sense with an upstream proxy ("route these
    // direct instead of through the upstream proxy"). Without one they would
    // be silently dropped by the `upstream_proxy_addr.map(...)` below, so
    // reject the combination up front — mirroring `validate_external_proxy_bypass`
    // on the sandboxed path.
    if !upstream_bypass.is_empty() && upstream_proxy_addr.is_none() {
        return Err(NonoError::ConfigParse(
            "--upstream-bypass requires --upstream-proxy \
             (or upstream_proxy in profile network config)"
                .to_string(),
        ));
    }

    // Split allow-domain entries into plain CONNECT-tunnel hosts and
    // endpoint-restricted routes (which require TLS interception), mirroring
    // `prepare_proxy_launch_options` on the sandboxed path.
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

    let endpoint_filter = if endpoint_entries.is_empty() {
        None
    } else {
        Some(EndpointFilterIntent {
            routes: endpoint_entries,
        })
    };

    // Per-credential endpoint restrictions from `--allow-endpoint`. The
    // referenced service must also be an active credential; that check happens
    // downstream in `build_proxy_config_from_flags`, shared with the sandboxed
    // path, so an unknown service surfaces the same error.
    let endpoint_restrictions = args
        .allow_endpoint
        .iter()
        .map(|s| crate::proxy_runtime::parse_allow_endpoint_arg(s))
        .collect::<Result<Vec<_>>>()?;

    let credentials_intent = if credentials.is_empty()
        && custom_credentials.is_empty()
        && endpoint_restrictions.is_empty()
    {
        None
    } else {
        Some(CredentialProxyIntent {
            credentials,
            custom_credentials,
            endpoint_restrictions,
        })
    };

    let upstream_proxy = upstream_proxy_addr.map(|address| UpstreamProxyIntent {
        address,
        bypass: upstream_bypass,
    });

    // Merge the profile's `network.tls_intercept` with the CLI flags, mirroring
    // the sandboxed `run`/`shell`/`wrap` path (`resolve_tls_intercept_options`)
    // so `nono proxy` honors the same settings.
    #[cfg(target_os = "macos")]
    let trust_proxy_ca = args.trust_proxy_ca;
    #[cfg(not(target_os = "macos"))]
    let trust_proxy_ca = false;
    let tls_options = resolve_tls_intercept_options(
        trust_proxy_ca,
        args.proxy_ca_validity,
        network.and_then(|n| n.tls_intercept.as_ref()),
    )?;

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

    // Enable HTTP/2 to upstreams when requested via the CLI flag or the
    // profile's `network.allow_http2`, mirroring the sandboxed `run` path.
    let enable_h2 = args.allow_http2 || network.map(|n| n.allow_http2).unwrap_or(false);

    Ok(ProxyLaunchOptions {
        session_socket_auth: loaded
            .as_ref()
            .and_then(|profile| profile.security.session_socket_auth)
            .unwrap_or(false),
        domain_filter,
        endpoint_filter,
        credentials: credentials_intent,
        upstream_proxy,
        tls_intercept,
        proxy_leaf_validity: tls_options.leaf_validity,
        command_policies,
        credential_capture,
        credential_providers,
        credential_routes,
        session_id: crate::session::generate_session_id(),
        enable_h2,
        // A non-empty map makes the filter strict: an empty allowlist then
        // prompts for every host instead of allowing all of them.
        network_approval_backends,
        network_approval_defaults: network.and_then(|n| n.approval_defaults.clone()),
        // Validated with the routes and capture hosts like `nono run`.
        no_proxy: network.map(|n| n.no_proxy.clone()).unwrap_or_default(),
        ..ProxyLaunchOptions::default()
    })
}

/// Print the proxy URL, env vars, and per-route diagnostics to stdout.
fn print_connection_info(
    handle: &nono_proxy::server::ProxyHandle,
    config: &nono_proxy::config::ProxyConfig,
    no_auth: bool,
    network_approval: Option<&str>,
    silent: bool,
) {
    let addr = config.bind_addr;
    let port = handle.port;

    if silent {
        return;
    }

    println!();
    println!("  {} {}:{}", "nono proxy listening on".bold(), addr, port);

    if no_auth {
        println!(
            "  {}",
            "auth disabled (--no-auth): any local process can use this proxy".yellow()
        );
        println!("  proxy URL: http://{}:{}", addr, port);
    } else {
        // The token-bearing URL works with standard clients (Basic auth via
        // userinfo). Surface it directly plus the raw token for Bearer clients.
        println!(
            "  proxy URL: {}",
            format!("http://nono:{}@{}:{}", *handle.token, addr, port).cyan()
        );
        println!("  token:     {}", (*handle.token).dimmed());
        println!();
        println!(
            "  export HTTPS_PROXY=http://nono:{}@{}:{}",
            *handle.token, addr, port
        );
        println!(
            "  export HTTP_PROXY=http://nono:{}@{}:{}",
            *handle.token, addr, port
        );
    }

    if let Some(backend) = network_approval {
        println!();
        println!(
            "  network approvals: hosts outside the allowlist are sent to backend '{}'",
            backend
        );
        println!(
            "  {}",
            "\"always allow/deny\" answers apply to every client until the proxy stops".dimmed()
        );
    }

    let route_rows = handle.route_diagnostics(config);
    if !route_rows.is_empty() {
        println!();
        println!("  {}", "routes:".bold());
        for summary in &route_rows {
            println!("    {}", summary);
        }
    }

    if let Some(ca_path) = handle.intercept_ca_path() {
        println!();
        println!("  TLS interception trust bundle: {}", ca_path.display());
    }

    println!();
    println!("  {}", "Press Ctrl-C to stop.".dimmed());
}

#[cfg(test)]
mod tests {
    #[test]
    fn session_ca_is_the_last_certificate_in_the_bundle() {
        let bundle = "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----\n\
                      -----BEGIN CERTIFICATE-----\nSESSION\n-----END CERTIFICATE-----\n";
        assert_eq!(
            super::session_ca(bundle).expect("ca"),
            "-----BEGIN CERTIFICATE-----\nSESSION\n-----END CERTIFICATE-----\n"
        );
    }

    use super::*;
    use crate::test_env::{ENV_LOCK, EnvVarGuard};

    #[test]
    fn connection_info_never_follows_a_planted_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep").expect("victim");
        let path = dir.path().join("proxy.json");
        std::os::unix::fs::symlink(&victim, path.with_extension("partial")).expect("symlink");

        let info = ConnectionInfo {
            port: 3128,
            env: std::collections::BTreeMap::new(),
            ca_pem: None,
            ca_env: Vec::new(),
        };
        write_connection_info(&path, &info).expect("written");

        assert_eq!(std::fs::read_to_string(&victim).expect("victim"), "keep");
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("info")).expect("json");
        assert_eq!(written["port"], 3128);
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    use clap::Parser;

    /// `ProxyArgs` fields bind to `NONO_*` env vars (e.g. `NONO_PROFILE`),
    /// which would otherwise leak from the surrounding environment and make
    /// these tests non-hermetic. Clear them for the duration of the test.
    const PROXY_ENV_VARS: &[&str] = &[
        "NONO_PROFILE",
        "NONO_NETWORK_PROFILE",
        "NONO_ALLOW_DOMAIN",
        "NONO_UPSTREAM_PROXY",
        "NONO_UPSTREAM_BYPASS",
        "NONO_PROXY_CA_VALIDITY",
        "NONO_PROXY_CA_CERT",
        "NONO_PROXY_CA_KEY",
        "NONO_TRUST_PROXY_CA",
        "NONO_CREDENTIAL",
        "NONO_PROXY_MAX_CONNECTIONS",
    ];

    fn cleared_env() -> EnvVarGuard {
        let pairs: Vec<(&'static str, &str)> = PROXY_ENV_VARS.iter().map(|k| (*k, "")).collect();
        let guard = EnvVarGuard::set_all(&pairs);
        for key in PROXY_ENV_VARS {
            guard.remove(key);
        }
        guard
    }

    fn parse_args(extra: &[&str]) -> ProxyArgs {
        let mut argv = vec!["proxy"];
        argv.extend_from_slice(extra);
        ProxyArgs::try_parse_from(argv).expect("parse proxy args")
    }

    #[test]
    fn max_connections_defaults_to_256() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&[]);
        assert_eq!(args.max_connections, 256);
    }

    #[test]
    fn max_connections_override_parses() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&["--max-connections", "4096"]);
        assert_eq!(args.max_connections, 4096);
    }

    #[test]
    fn upstream_bypass_without_upstream_proxy_is_rejected() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&["--upstream-bypass", "example.com"]);
        let err = build_launch_options(&args).expect_err("bypass without upstream must fail");
        assert!(matches!(err, NonoError::ConfigParse(_)), "got {err:?}");
    }

    #[test]
    fn upstream_bypass_with_upstream_proxy_is_accepted() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&[
            "--upstream-proxy",
            "127.0.0.1:8080",
            "--upstream-bypass",
            "example.com",
        ]);
        let opts = build_launch_options(&args).expect("bypass with upstream is valid");
        let upstream = opts.upstream_proxy.expect("upstream proxy carried through");
        assert_eq!(upstream.address, "127.0.0.1:8080");
        assert_eq!(upstream.bypass, vec!["example.com".to_string()]);
    }

    #[test]
    fn upstream_proxy_alone_carries_through() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&["--upstream-proxy", "127.0.0.1:8080"]);
        let opts = build_launch_options(&args).expect("upstream alone is valid");
        let upstream = opts.upstream_proxy.expect("upstream proxy carried through");
        assert_eq!(upstream.address, "127.0.0.1:8080");
        assert!(upstream.bypass.is_empty());
    }

    #[test]
    fn no_upstream_flags_yields_no_upstream_proxy() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&[]);
        let opts = build_launch_options(&args).expect("empty args are valid");
        assert!(opts.upstream_proxy.is_none());
    }

    #[test]
    fn no_profile_yields_empty_credential_capture() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&[]);
        let opts = build_launch_options(&args).expect("empty args are valid");
        assert!(opts.credential_capture.is_empty());
        assert!(opts.credential_providers.is_empty());
        assert!(opts.credential_routes.is_empty());
        assert!(opts.command_policies.is_none());
        // A session id is always minted so the capture backend can scope caches.
        assert!(!opts.session_id.is_empty());
    }

    #[test]
    fn enable_h2_defaults_off() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&[]);
        let opts = build_launch_options(&args).expect("empty args are valid");
        assert!(!opts.enable_h2);
    }

    #[test]
    fn allow_http2_flag_enables_h2() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&["--allow-http2"]);
        let opts = build_launch_options(&args).expect("flag-only args are valid");
        assert!(opts.enable_h2);
    }

    #[test]
    fn profile_allow_http2_enables_h2() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("h2.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "h2-test" },
                "network": { "allow_http2": true }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&["--profile", profile_path.to_str().expect("valid utf8")]);
        let opts = build_launch_options(&args).expect("profile with allow_http2 is valid");
        assert!(opts.enable_h2);
    }

    #[test]
    fn profile_extends_merges_allow_domain() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        std::fs::write(
            dir.path().join("extra-domains.json"),
            r#"{
                "meta": { "name": "extra-domains" },
                "network": { "allow_domain": ["extra.example.com"] }
            }"#,
        )
        .expect("write extra profile");
        let child_path = dir.path().join("child.json");
        std::fs::write(
            &child_path,
            r#"{
                "meta": { "name": "child" },
                "network": { "allow_domain": ["child.example.com"] }
            }"#,
        )
        .expect("write child profile");

        let args = parse_args(&[
            "--profile",
            child_path.to_str().expect("valid utf8"),
            "--extends",
            "extra-domains",
        ]);
        let opts = build_launch_options(&args).expect("profile with --extends is valid");
        let filter = opts
            .domain_filter
            .expect("merged allow_domain produces domain filter");
        let domains: Vec<&str> = filter
            .allow_domain
            .iter()
            .map(crate::profile::AllowDomainEntry::domain)
            .collect();
        assert_eq!(
            domains,
            vec!["extra.example.com", "child.example.com"],
            "CLI --extends base must merge before selected profile overrides"
        );
    }

    #[test]
    fn profile_without_extends_is_unchanged() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("solo.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "solo" },
                "network": { "allow_domain": ["solo.example.com"] }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&["--profile", profile_path.to_str().expect("valid utf8")]);
        let opts = build_launch_options(&args).expect("profile without --extends is valid");
        let filter = opts
            .domain_filter
            .expect("allow_domain produces domain filter");
        let domains: Vec<&str> = filter
            .allow_domain
            .iter()
            .map(crate::profile::AllowDomainEntry::domain)
            .collect();
        assert_eq!(domains, vec!["solo.example.com"]);
    }

    #[test]
    fn profile_network_approval_backends_carry_through_and_make_filter_strict() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("approvals.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "approval-test" },
                "network": {
                    "approval_backends": {
                        "dialog": { "type": "webhook", "url": "unix:///run/helper/approval.sock" }
                    },
                    "approval_defaults": { "backend": "dialog" }
                }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&["--profile", profile_path.to_str().expect("valid utf8")]);
        let opts = build_launch_options(&args).expect("approval-only profile is valid");
        assert!(opts.network_approval_backends.contains_key("dialog"));
        assert_eq!(
            opts.network_approval_defaults
                .as_ref()
                .and_then(|defaults| defaults.backend.as_deref()),
            Some("dialog")
        );
        // An empty allowlist must ask for every host, not allow all of them.
        let config = build_proxy_config_from_flags(&opts).expect("proxy config");
        assert!(config.strict_filter);
    }

    #[test]
    fn profile_network_block_with_approval_backends_is_rejected() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("block.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "block-test" },
                "network": {
                    "block": true,
                    "approval_backends": { "prompt": { "type": "terminal" } },
                    "approval_defaults": { "backend": "prompt" }
                }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&["--profile", profile_path.to_str().expect("valid utf8")]);
        match build_launch_options(&args) {
            Ok(_) => panic!("network.block with approval backends must be rejected"),
            Err(err) => assert!(err.to_string().contains("cannot be approved"), "{err}"),
        }
    }

    #[test]
    fn profile_credential_capture_carries_through() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("capture.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "capture-test" },
                "credential_capture": {
                    "github": {
                        "command": ["true", "auth", "github"],
                        "cache_path_regex": "^/(?:repos/|orgs/|raw/)?([^/]+)",
                        "timeout_secs": 60
                    }
                }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&["--profile", profile_path.to_str().expect("valid utf8")]);
        let opts = build_launch_options(&args).expect("profile with capture is valid");
        let entry = opts
            .credential_capture
            .get("github")
            .expect("github capture entry carried through");
        assert_eq!(entry.command, vec!["true", "auth", "github"]);
    }

    #[test]
    #[cfg(unix)]
    fn profile_credential_provider_and_route_carry_through()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let _lock = ENV_LOCK
            .lock()
            .map_err(|_| std::io::Error::other("env lock poisoned"))?;
        let _env = cleared_env();
        let dir = tempfile::tempdir()?;
        let profile_path = dir.path().join("provider.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "provider-test" },
                "credential_capture": {
                    "oauth_vault": { "provider": { "command": ["/usr/bin/true"] } }
                },
                "credential_providers": {
                    "example": {
                        "type": "oauth_capture",
                        "token_endpoints": [{
                            "host": "https://auth.example.com",
                            "path": "/oauth/token",
                            "response_fields": [{ "path": "access_token" }]
                        }],
                        "api_hosts": ["https://api.example.com"],
                        "store": "cmd://oauth_vault"
                    }
                },
                "credential_routes": [{
                    "name": "example",
                    "provider": "example",
                    "env_var": "EXAMPLE_TOKEN",
                    "base_url_env_var": "EXAMPLE_BASE_URL"
                }]
            }"#,
        )?;

        let profile_path_arg = profile_path.to_string_lossy();
        let args = parse_args(&["--profile", profile_path_arg.as_ref()]);
        let opts = build_launch_options(&args)?;

        assert!(opts.credential_providers.contains_key("example"));
        assert_eq!(opts.credential_routes.len(), 1);
        assert_eq!(opts.credential_routes[0].name, "example");
        assert_eq!(opts.credential_routes[0].provider, "example");

        let mut config = build_proxy_config_from_flags(&opts)?;
        crate::proxy_runtime::oauth_store::configure(
            &mut config,
            &opts,
            &nono::CapabilitySet::default(),
        )?;
        assert!(config.oauth_capture_command_stores.contains_key("example"));
        assert_eq!(config.oauth_capture.len(), 1);
        assert_eq!(config.oauth_capture[0].provider, "example");
        assert_eq!(config.routes.len(), 1);
        assert_eq!(config.routes[0].prefix, "example");
        assert_eq!(config.routes[0].upstream, "https://api.example.com");
        Ok(())
    }

    #[test]
    fn profile_no_proxy_cannot_bypass_a_capture_only_provider()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let _lock = ENV_LOCK
            .lock()
            .map_err(|_| std::io::Error::other("env lock poisoned"))?;
        let _env = cleared_env();
        let dir = tempfile::tempdir()?;
        let profile_path = dir.path().join("capture-only.json");
        // A provider with token endpoints and no credential route, on an
        // otherwise open network.
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "capture-only" },
                "network": { "no_proxy": [".example.com"] },
                "credential_providers": {
                    "example": {
                        "type": "oauth_capture",
                        "token_endpoints": [{
                            "host": "https://auth.example.com",
                            "path": "/oauth/token",
                            "response_fields": [{ "path": "access_token" }]
                        }],
                        "api_hosts": ["https://api.example.com"]
                    }
                }
            }"#,
        )?;

        let profile_path_arg = profile_path.to_string_lossy();
        let args = parse_args(&["--profile", profile_path_arg.as_ref()]);
        let opts = build_launch_options(&args)?;
        assert!(opts.is_active(), "capture alone must start the proxy");
        assert_eq!(opts.no_proxy, vec![".example.com".to_string()]);

        let config = build_proxy_config_from_flags(&opts)?;
        assert_eq!(config.oauth_capture.len(), 1);
        let started = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(nono_proxy::server::start(config));
        let error = match started {
            Ok(_) => {
                return Err("a NO_PROXY entry covering the token host must refuse startup".into());
            }
            Err(error) => error.to_string(),
        };
        assert!(error.contains("auth.example.com"), "{error}");
        Ok(())
    }

    #[test]
    fn profile_extends_carries_credential_provider_and_route_through()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let _lock = ENV_LOCK
            .lock()
            .map_err(|_| std::io::Error::other("env lock poisoned"))?;
        let _env = cleared_env();
        let dir = tempfile::tempdir()?;
        std::fs::write(
            dir.path().join("oauth-base.json"),
            r#"{
                "meta": { "name": "oauth-base" },
                "credential_providers": {
                    "example": {
                        "type": "oauth_capture",
                        "token_endpoints": [{
                            "host": "https://auth.example.com",
                            "path": "/oauth/token",
                            "response_fields": [{ "path": "access_token" }]
                        }],
                        "api_hosts": ["https://api.example.com"]
                    }
                },
                "credential_routes": [{
                    "name": "example",
                    "provider": "example"
                }]
            }"#,
        )?;
        let child_path = dir.path().join("oauth-child.json");
        std::fs::write(
            &child_path,
            r#"{
                "meta": { "name": "oauth-child" }
            }"#,
        )?;

        let child_path_arg = child_path.to_string_lossy();
        let args = parse_args(&[
            "--profile",
            child_path_arg.as_ref(),
            "--extends",
            "oauth-base",
        ]);
        let opts = build_launch_options(&args)?;

        assert!(opts.credential_providers.contains_key("example"));
        assert_eq!(opts.credential_routes.len(), 1);
        assert_eq!(opts.credential_routes[0].provider, "example");
        Ok(())
    }

    #[test]
    fn allow_endpoint_populates_credential_restrictions() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&[
            "--credential",
            "github",
            "--allow-endpoint",
            "github:GET:/repos/*/issues",
        ]);
        let opts = build_launch_options(&args).expect("allow-endpoint with credential is valid");
        let creds = opts.credentials.expect("credential intent present");
        assert_eq!(creds.endpoint_restrictions.len(), 1);
        let (service, rule) = &creds.endpoint_restrictions[0];
        assert_eq!(service, "github");
        assert_eq!(rule.method, "GET");
        assert_eq!(rule.path, "/repos/*/issues");
    }

    #[test]
    fn allow_endpoint_alone_yields_credential_intent() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        // Even without --credential, an endpoint restriction produces a
        // credential intent so the downstream "service not found" check fires.
        let args = parse_args(&["--allow-endpoint", "github:GET:/repos/*/issues"]);
        let opts = build_launch_options(&args).expect("allow-endpoint alone parses");
        assert!(opts.credentials.is_some());
    }

    #[test]
    fn malformed_allow_endpoint_is_rejected() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&["--allow-endpoint", "github:GET"]);
        let err = build_launch_options(&args).expect_err("missing path must fail");
        assert!(matches!(err, NonoError::ConfigParse(_)), "got {err:?}");
    }

    /// A profile requesting `ca_lifecycle: "trusted"` must set `trust_proxy_ca`
    /// on the standalone `nono proxy` path exactly as it does for `nono run`.
    #[test]
    #[cfg(target_os = "macos")]
    fn profile_tls_intercept_trusted_sets_trust_proxy_ca() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("trusted.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "trusted-test" },
                "network": { "tls_intercept": { "ca_lifecycle": "trusted" } }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&["--profile", profile_path.to_str().expect("valid utf8")]);
        let opts = build_launch_options(&args).expect("trusted profile is valid");
        let tls = opts
            .tls_intercept
            .expect("trusted lifecycle must produce a tls_intercept intent");
        assert!(
            tls.trust_proxy_ca,
            "profile's trusted lifecycle was ignored"
        );
    }

    #[test]
    fn profile_tls_intercept_session_default_leaves_trust_off() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("session.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "session-test" },
                "network": { "tls_intercept": { "ca_lifecycle": "session" } }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&["--profile", profile_path.to_str().expect("valid utf8")]);
        let opts = build_launch_options(&args).expect("session profile is valid");
        assert!(opts.tls_intercept.is_none());
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn profile_tls_intercept_omitted_ca_lifecycle_allows_trust_proxy_ca_flag() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("omitted.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "omitted-test" },
                "network": { "tls_intercept": { "ca_env_vars": ["EXTRA_CA_BUNDLE"] } }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&[
            "--profile",
            profile_path.to_str().expect("valid utf8"),
            "--trust-proxy-ca",
        ]);
        let opts = build_launch_options(&args)
            .expect("omitted ca_lifecycle should allow --trust-proxy-ca");
        let tls = opts
            .tls_intercept
            .expect("flag should produce tls_intercept intent");
        assert!(tls.trust_proxy_ca);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn profile_tls_intercept_explicit_session_rejects_trust_proxy_ca_flag() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("explicit-session.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "explicit-session-test" },
                "network": { "tls_intercept": { "ca_lifecycle": "session" } }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&[
            "--profile",
            profile_path.to_str().expect("valid utf8"),
            "--trust-proxy-ca",
        ]);
        let err = build_launch_options(&args)
            .expect_err("explicit ca_lifecycle=session must reject --trust-proxy-ca");
        assert!(matches!(err, NonoError::ConfigParse(_)), "got {err:?}");
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn profile_tls_intercept_trusted_rejected_off_macos() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("trusted.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "trusted-test" },
                "network": { "tls_intercept": { "ca_lifecycle": "trusted" } }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&["--profile", profile_path.to_str().expect("valid utf8")]);
        let err = build_launch_options(&args).expect_err("trusted is macOS-only");
        assert!(matches!(err, NonoError::ConfigParse(_)), "got {err:?}");
    }

    #[test]
    fn profile_ca_validity_carries_through() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("validity.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "validity-test" },
                "network": { "tls_intercept": { "ca_validity": "365d" } }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&["--profile", profile_path.to_str().expect("valid utf8")]);
        let opts = build_launch_options(&args).expect("ca_validity profile is valid");
        let tls = opts
            .tls_intercept
            .expect("ca_validity must produce a tls_intercept intent");
        assert_eq!(
            tls.ca_validity,
            Some(std::time::Duration::from_secs(365 * 24 * 60 * 60))
        );
    }

    #[test]
    fn cli_ca_validity_flag_overrides_profile() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("validity.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "validity-test" },
                "network": { "tls_intercept": { "ca_validity": "365d" } }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&[
            "--profile",
            profile_path.to_str().expect("valid utf8"),
            "--proxy-ca-validity",
            "10",
        ]);
        let opts = build_launch_options(&args).expect("flag + profile is valid");
        let tls = opts.tls_intercept.expect("tls_intercept intent present");
        assert_eq!(
            tls.ca_validity,
            Some(std::time::Duration::from_secs(10 * 24 * 60 * 60)),
            "explicit --proxy-ca-validity must win over the profile value"
        );
    }

    #[test]
    fn profile_leaf_validity_carries_through() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("leaf.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "leaf-test" },
                "network": { "tls_intercept": { "leaf_validity": "15m" } }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&["--profile", profile_path.to_str().expect("valid utf8")]);
        let opts = build_launch_options(&args).expect("leaf_validity profile is valid");
        assert_eq!(
            opts.proxy_leaf_validity,
            Some(std::time::Duration::from_secs(15 * 60))
        );
    }

    #[test]
    fn profile_ca_env_vars_carries_through() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("env.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "env-test" },
                "network": { "tls_intercept": { "ca_env_vars": ["NODE_EXTRA_CA_CERTS"] } }
            }"#,
        )
        .expect("write profile");

        let args = parse_args(&["--profile", profile_path.to_str().expect("valid utf8")]);
        let opts = build_launch_options(&args).expect("ca_env_vars profile is valid");
        let tls = opts
            .tls_intercept
            .expect("ca_env_vars must produce a tls_intercept intent");
        assert_eq!(tls.ca_env_vars, vec!["NODE_EXTRA_CA_CERTS".to_string()]);
    }

    #[test]
    fn no_profile_yields_no_tls_intercept() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let args = parse_args(&[]);
        let opts = build_launch_options(&args).expect("empty args are valid");
        assert!(opts.tls_intercept.is_none());
        assert!(opts.proxy_leaf_validity.is_none());
    }

    /// Write a fresh, self-consistent CA key+cert pair to two temp files and
    /// return their paths (plus the tempdir, which must outlive them).
    fn write_ca_pair() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let ca = nono_proxy::tls_intercept::ca::EphemeralCa::generate().expect("generate CA");
        let dir = tempfile::tempdir().expect("tmpdir");
        let cert_path = dir.path().join("ca.crt");
        let key_path = dir.path().join("ca.key");
        std::fs::write(&cert_path, ca.cert_pem()).expect("write cert");
        std::fs::write(&key_path, &*ca.key_pem()).expect("write key");
        (dir, cert_path, key_path)
    }

    #[test]
    fn load_preloaded_ca_accepts_matching_pair() {
        let (_dir, cert_path, key_path) = write_ca_pair();
        let preloaded =
            load_preloaded_ca(&cert_path, &key_path).expect("matching CA pair must load");
        assert!(!preloaded.key_der.is_empty());
        assert!(preloaded.cert_pem.contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn load_preloaded_ca_rejects_mismatched_key() {
        // Cert from one CA, key from another: from_existing must reject the
        // binding rather than silently accept it.
        let (_dir_a, cert_path, _key_a) = write_ca_pair();
        let (_dir_b, _cert_b, key_path) = write_ca_pair();
        let err = load_preloaded_ca(&cert_path, &key_path)
            .expect_err("mismatched key/cert must be rejected");
        assert!(matches!(err, NonoError::ConfigParse(_)), "got {err:?}");
    }

    #[test]
    fn load_preloaded_ca_rejects_missing_file() {
        let (_dir, cert_path, key_path) = write_ca_pair();
        std::fs::remove_file(&key_path).expect("remove key");
        let err =
            load_preloaded_ca(&cert_path, &key_path).expect_err("missing key file must error");
        assert!(matches!(err, NonoError::ConfigParse(_)), "got {err:?}");
    }

    #[test]
    fn proxy_ca_cert_requires_key() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        // clap enforces the mutual `requires`: cert without key is a parse error.
        let res = ProxyArgs::try_parse_from(["proxy", "--proxy-ca-cert", "/tmp/ca.crt"]);
        assert!(res.is_err(), "cert without key must fail to parse");
    }

    #[test]
    fn proxy_ca_cert_conflicts_with_validity() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _env = cleared_env();
        let res = ProxyArgs::try_parse_from([
            "proxy",
            "--proxy-ca-cert",
            "/tmp/ca.crt",
            "--proxy-ca-key",
            "/tmp/ca.key",
            "--proxy-ca-validity",
            "30",
        ]);
        assert!(res.is_err(), "supplying a CA and a validity must conflict");
    }
}
