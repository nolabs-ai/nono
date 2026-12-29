//! Reverse proxy handler (Mode 2 — Credential Injection).
//!
//! Routes requests by path prefix to upstream APIs, injecting credentials
//! from the keystore. The agent uses `http://localhost:PORT/openai/v1/chat`
//! and the proxy rewrites to `https://api.openai.com/v1/chat` with the
//! real credential injected.
//!
//! Supports multiple injection modes:
//! - `header`: Inject into HTTP header (e.g., `Authorization: Bearer ...`)
//! - `url_path`: Replace pattern in URL path (e.g., Telegram `/bot{}/`)
//! - `query_param`: Add/replace query parameter (e.g., `?api_key=...`)
//! - `basic_auth`: HTTP Basic Authentication
//!
//! Streaming responses (SSE, MCP Streamable HTTP, A2A JSON-RPC) are
//! forwarded without buffering.

use crate::audit;
use crate::capture::{CredentialCaptureBackend, CredentialCaptureRequest};
use crate::config::{EndpointPolicyOutcome, InjectMode};
use crate::credential::{CmdCredentialRoute, CredentialStore, LoadedCredential};
use crate::error::{ProxyError, Result};
use crate::filter::ProxyFilter;
use crate::forward;
use crate::forward::{AuditCtx, UpstreamScheme, UpstreamSpec, UpstreamStrategy};
use crate::route::RouteStore;
use crate::token;
use base64::Engine as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use zeroize::Zeroizing;

/// Maximum request body size (16 MiB). Prevents DoS from malicious Content-Length.
pub(crate) const MAX_REQUEST_BODY: usize = 16 * 1024 * 1024;

pub(crate) fn auth_mechanism_for_inject_mode(
    mode: &InjectMode,
) -> nono::undo::NetworkAuditAuthMechanism {
    match mode {
        InjectMode::Header | InjectMode::BasicAuth => {
            nono::undo::NetworkAuditAuthMechanism::PhantomHeader
        }
        InjectMode::UrlPath => nono::undo::NetworkAuditAuthMechanism::PhantomPath,
        InjectMode::QueryParam => nono::undo::NetworkAuditAuthMechanism::PhantomQuery,
    }
}

pub(crate) fn audit_injection_mode_for_inject_mode(
    mode: &InjectMode,
) -> nono::undo::NetworkAuditInjectionMode {
    match mode {
        InjectMode::Header => nono::undo::NetworkAuditInjectionMode::Header,
        InjectMode::UrlPath => nono::undo::NetworkAuditInjectionMode::UrlPath,
        InjectMode::QueryParam => nono::undo::NetworkAuditInjectionMode::QueryParam,
        InjectMode::BasicAuth => nono::undo::NetworkAuditInjectionMode::BasicAuth,
    }
}

fn proxy_auth_event_ctx<'a>(route_id: &'a str) -> audit::EventContext<'a> {
    audit::EventContext {
        route_id: Some(route_id),
        auth_mechanism: Some(nono::undo::NetworkAuditAuthMechanism::ProxyAuthorization),
        ..audit::EventContext::default()
    }
}

fn managed_credential_event_ctx<'a>(
    route_id: &'a str,
    proxy_mode: &InjectMode,
    inject_mode: nono::undo::NetworkAuditInjectionMode,
) -> audit::EventContext<'a> {
    audit::EventContext {
        route_id: Some(route_id),
        auth_mechanism: Some(auth_mechanism_for_inject_mode(proxy_mode)),
        managed_credential_active: Some(true),
        injection_mode: Some(inject_mode),
        ..audit::EventContext::default()
    }
}

/// Handle a non-CONNECT HTTP request (reverse proxy mode).
///
/// Reads the full HTTP request from the client, matches path prefix to
/// a configured route, injects credentials, and forwards to the upstream.
/// Shared context passed from the server to the reverse proxy handler.
pub struct ReverseProxyCtx<'a> {
    /// Route store for upstream URL, L7 filtering, and per-route TLS
    pub route_store: &'a RouteStore,
    /// Credential store for service lookups (optional injection)
    pub credential_store: &'a CredentialStore,
    /// Session token for authentication
    pub session_token: &'a Zeroizing<String>,
    /// When `false`, skip session-token enforcement entirely (open proxy).
    pub require_auth: bool,
    /// Host filter for upstream validation
    pub filter: &'a ProxyFilter,
    /// Shared TLS connector
    pub tls_connector: &'a TlsConnector,
    /// Default TLS client config (for routes without custom CA)
    pub default_tls_config: &'a std::sync::Arc<rustls::ClientConfig>,
    /// Upstream connection pool (HTTP/1.1 keep-alive + HTTP/2 multiplexing)
    pub upstream_pool: &'a crate::pool::UpstreamPool,
    /// Shared network audit sink for session metadata capture
    pub audit_log: Option<&'a audit::SharedAuditLog>,
    /// Optional approval backend registry for endpoint-policy approve decisions.
    pub approval_backends: Option<crate::approval::ApprovalBackendRegistry>,
    /// Optional supervisor capture backend for command-backed credentials.
    pub credential_capture_backend: Option<Arc<dyn CredentialCaptureBackend>>,
}

/// Handle a non-CONNECT HTTP request (reverse proxy mode).
///
/// `buffered_body` contains any bytes the BufReader read ahead beyond the
/// headers. These are prepended to the body read from the stream to prevent
/// data loss.
///
/// ## Phantom Token Pattern
///
/// The client (SDK) sends the session token as its "API key". The proxy:
/// 1. Extracts the service from the path (e.g., `/openai/v1/chat` → `openai`)
/// 2. Looks up which header that service uses (e.g., `Authorization` or `x-api-key`)
/// 3. Validates the phantom token from that header
/// 4. Replaces it with the real credential from keyring
pub async fn handle_reverse_proxy(
    first_line: &str,
    stream: &mut TcpStream,
    remaining_header: &[u8],
    ctx: &ReverseProxyCtx<'_>,
    buffered_body: &[u8],
) -> Result<()> {
    let (method, path, version) = parse_request_line(first_line)?;
    debug!("Reverse proxy: {} {}", method, path);

    // Detect and close out WebSocket (and other) upgrade attempts before
    // any route lookup, credential resolution, or upstream connection.
    // Without this, an upgrade request is forwarded as if it were a plain
    // HTTP request and the client hangs waiting for a response that never
    // arrives, since we don't (yet) support tunneling the upgraded protocol.
    match classify_upgrade_attempt(&method, &version, remaining_header) {
        UpgradeAttempt::None => {}
        UpgradeAttempt::Malformed(reason) => {
            log_upgrade_rejection(ctx, &method, &path, remaining_header, "malformed", reason);
            send_error_with_close(stream, 400, "Bad Request").await?;
            return Ok(());
        }
        UpgradeAttempt::Valid => {
            log_upgrade_rejection(
                ctx,
                &method,
                &path,
                remaining_header,
                "unsupported",
                "websocket",
            );
            send_error_with_close(stream, 501, "Not Implemented").await?;
            return Ok(());
        }
    }

    // HTTP proxy clients send absolute URLs; strip scheme+authority so
    // parse_service_prefix sees a relative path.
    let path = if path.starts_with("http://") || path.starts_with("https://") {
        path.strip_prefix("http://")
            .or_else(|| path.strip_prefix("https://"))
            .and_then(|s| s.find('/').map(|i| s[i..].to_string()))
            .unwrap_or_else(|| "/".to_string())
    } else {
        path
    };

    let (service, upstream_path) = parse_service_prefix(&path)?;
    let route = ctx
        .route_store
        .get(&service)
        .ok_or_else(|| ProxyError::UnknownService {
            prefix: service.clone(),
        })?;
    let static_cred = ctx.credential_store.get(&service);
    let cmd_route = ctx.credential_store.get_cmd(&service);
    let oauth2_route = ctx.credential_store.get_oauth2(&service);
    let spiffe_assertion_route = ctx.credential_store.get_spiffe_assertion(&service);
    let aws_route = ctx.credential_store.get_aws(&service);
    let managed_ctx = static_cred
        .map(|cred| {
            managed_credential_event_ctx(
                &service,
                &cred.proxy_inject_mode,
                audit_injection_mode_for_inject_mode(&cred.inject_mode),
            )
        })
        .or_else(|| {
            cmd_route.map(|cmd| {
                managed_credential_event_ctx(
                    &service,
                    &cmd.proxy_inject_mode,
                    audit_injection_mode_for_inject_mode(&cmd.inject_mode),
                )
            })
        });
    let oauth2_ctx = oauth2_route.map(|_| audit::EventContext {
        route_id: Some(&service),
        auth_mechanism: Some(nono::undo::NetworkAuditAuthMechanism::PhantomHeader),
        managed_credential_active: Some(true),
        injection_mode: Some(nono::undo::NetworkAuditInjectionMode::OAuth2),
        ..audit::EventContext::default()
    });
    let has_spiffe = route.has_spiffe_source();
    let route_ctx = managed_ctx
        .clone()
        .or_else(|| oauth2_ctx.clone())
        .unwrap_or_else(|| audit::EventContext {
            route_id: Some(&service),
            managed_credential_active: Some(false),
            ..audit::EventContext::default()
        });

    let cmd_available = cmd_route.is_some() && ctx.credential_capture_backend.is_some();
    if route.missing_managed_credential(
        static_cred.is_some() || cmd_available,
        oauth2_route.is_some() || spiffe_assertion_route.is_some(),
        aws_route.is_some(),
        has_spiffe,
    ) {
        let reason = format!(
            "managed credential unavailable for service '{}': route is configured for proxy-supplied auth",
            service
        );
        warn!("{}", reason);
        let deny_ctx = audit::EventContext {
            route_id: Some(&service),
            auth_mechanism: route.managed_auth_mechanism.clone(),
            auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
            managed_credential_active: Some(false),
            injection_mode: route.managed_injection_mode.clone(),
            denial_category: Some(
                nono::undo::NetworkAuditDenialCategory::ManagedCredentialUnavailable,
            ),
            ..audit::EventContext::default()
        };
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::Reverse,
            &deny_ctx,
            &service,
            0,
            &reason,
        );
        send_credential_unavailable_error(stream, method == "HEAD").await?;
        return Ok(());
    }

    // The reverse proxy does not resolve AWS operations, so `operations`
    // rules cannot be enforced here. Refuse before policy evaluation (and any
    // approval prompt), as `aws_auth` routes are refused below.
    if operation_rules_apply(route, ctx.route_store) {
        warn!(
            "reverse proxy: refusing {} {} on route '{}': AWS operation rules are only enforced on CONNECT",
            method, upstream_path, service
        );
        send_error(stream, 501, "Not Implemented").await?;
        return Ok(());
    }

    if oauth2_route.is_some()
        || spiffe_assertion_route.is_some()
        || aws_route.is_some()
        || has_spiffe
    {
        if !enforce_endpoint_policy(
            route,
            &service,
            &method,
            &upstream_path,
            &route_ctx,
            ctx,
            stream,
        )
        .await?
        {
            return Ok(());
        }

        if let Some(oauth2_route) = oauth2_route {
            return handle_oauth2_credential(
                oauth2_route,
                route,
                &service,
                &upstream_path,
                &method,
                &version,
                stream,
                remaining_header,
                buffered_body,
                ctx,
            )
            .await;
        }

        if let Some(assertion_route) = spiffe_assertion_route {
            return handle_spiffe_assertion_credential(
                assertion_route,
                route,
                &service,
                &upstream_path,
                &method,
                &version,
                stream,
                remaining_header,
                buffered_body,
                ctx,
            )
            .await;
        }

        // AWS SigV4 signing is not yet implemented. Return 501 so the caller
        // knows the route exists but is not functional. This branch will be
        // replaced with real SigV4 signing in a follow-up.
        if aws_route.is_some() {
            send_error(stream, 501, "Not Implemented").await?;
            return Ok(());
        }

        if has_spiffe {
            return handle_spiffe_route(
                route,
                &service,
                &method,
                &upstream_path,
                &version,
                remaining_header,
                buffered_body,
                stream,
                ctx,
                &route_ctx,
            )
            .await;
        }
    }

    let cred = static_cred;

    // Authenticate the request before stripping proxy-side URL token artifacts
    // and evaluating endpoint policy. Every reverse proxy request must prove
    // possession of the session token, regardless of whether a credential is
    // configured — this is the localhost auth boundary. Skipped only when
    // `require_auth` is disabled (standalone `nono proxy --no-auth`).
    if ctx.require_auth {
        if let Some(cred) = cred {
            if let Err(e) = validate_phantom_token_for_mode(
                &cred.proxy_inject_mode,
                remaining_header,
                &upstream_path,
                &cred.proxy_header_name,
                cred.proxy_path_pattern.as_deref(),
                cred.proxy_query_param_name.as_deref(),
                &route.expected_phantom(ctx.session_token),
            ) {
                let deny_ctx = audit::EventContext {
                    auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                    denial_category: Some(
                        nono::undo::NetworkAuditDenialCategory::AuthenticationFailed,
                    ),
                    ..managed_ctx.clone().unwrap_or_else(|| route_ctx.clone())
                };
                audit::log_denied(
                    ctx.audit_log,
                    audit::ProxyMode::Reverse,
                    &deny_ctx,
                    &service,
                    0,
                    &e.to_string(),
                );
                send_error(stream, 401, "Unauthorized").await?;
                return Ok(());
            }
        } else if let Some(cmd) = cmd_route {
            if let Err(e) = validate_phantom_token_for_mode(
                &cmd.proxy_inject_mode,
                remaining_header,
                &upstream_path,
                &cmd.proxy_header_name,
                cmd.proxy_path_pattern.as_deref(),
                cmd.proxy_query_param_name.as_deref(),
                &route.expected_phantom(ctx.session_token),
            ) {
                let deny_ctx = audit::EventContext {
                    auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                    denial_category: Some(
                        nono::undo::NetworkAuditDenialCategory::AuthenticationFailed,
                    ),
                    ..managed_ctx.clone().unwrap_or_else(|| route_ctx.clone())
                };
                audit::log_denied(
                    ctx.audit_log,
                    audit::ProxyMode::Reverse,
                    &deny_ctx,
                    &service,
                    0,
                    &e.to_string(),
                );
                send_error(stream, 401, "Unauthorized").await?;
                return Ok(());
            }
        } else if let Err(e) = token::validate_proxy_auth(remaining_header, ctx.session_token) {
            let deny_ctx = audit::EventContext {
                auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                denial_category: Some(nono::undo::NetworkAuditDenialCategory::AuthenticationFailed),
                ..proxy_auth_event_ctx(&service)
            };
            audit::log_denied(
                ctx.audit_log,
                audit::ProxyMode::Reverse,
                &deny_ctx,
                &service,
                0,
                &e.to_string(),
            );
            send_error(stream, 407, "Proxy Authentication Required").await?;
            return Ok(());
        }
    }

    // Strip proxy-side session-token artifacts (e.g., `proxy.inject_mode:
    // "url_path"` or `"query_param"` when upstream `inject_mode` differs)
    // once the session token is authenticated, so endpoint policy, credential
    // capture, upstream forwarding, and L7 audit all see the same
    // upstream-relative path without the local token wrapper.
    let cleaned_path = if let Some(cred) = cred {
        strip_proxy_artifacts(
            &upstream_path,
            &cred.proxy_inject_mode,
            &cred.inject_mode,
            cred.proxy_path_pattern.as_deref(),
            cred.proxy_query_param_name.as_deref(),
        )
    } else if let Some(cmd) = cmd_route {
        strip_proxy_artifacts(
            &upstream_path,
            &cmd.proxy_inject_mode,
            &cmd.inject_mode,
            cmd.proxy_path_pattern.as_deref(),
            cmd.proxy_query_param_name.as_deref(),
        )
    } else {
        upstream_path.clone()
    };

    if !enforce_endpoint_policy(
        route,
        &service,
        &method,
        &cleaned_path,
        &route_ctx,
        ctx,
        stream,
    )
    .await?
    {
        return Ok(());
    }

    // Route request rate limit (RouteRateLimiter). Gate the authorized request
    // before credential injection and upstream forwarding: bounded delay, then
    // HTTP 429 — never a human approval, never an unbounded wait. Opaque CONNECT
    // tunnels never reach this reverse-proxy path, so they are unaffected.
    if ctx.require_auth
        && let Some(limiter) = route.rate_limiter.as_ref()
    {
        match limiter.acquire() {
            crate::rate_limit::RateLimitDecision::Proceed { delay } => {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
            crate::rate_limit::RateLimitDecision::Reject => {
                let reason = "route request rate limit exceeded";
                warn!("reverse proxy: {} for service '{}'", reason, service);
                audit::log_denied(
                    ctx.audit_log,
                    audit::ProxyMode::Reverse,
                    &route_ctx,
                    &service,
                    0,
                    reason,
                );
                send_error(stream, 429, "Too Many Requests").await?;
                return Ok(());
            }
        }
    }

    let captured_credential = if let Some(cmd) = cmd_route
        && cred.is_none()
    {
        match capture_cmd_credential(
            cmd,
            &service,
            &route.upstream,
            &cleaned_path,
            &method,
            &service,
            0,
            audit::ProxyMode::Reverse,
            ctx.audit_log,
            ctx.credential_capture_backend.clone(),
        )
        .await
        {
            Ok(credential) => Some(credential),
            Err(err) => {
                warn!("{}", err);
                let deny_ctx = audit::EventContext {
                    route_id: Some(&service),
                    auth_mechanism: route.managed_auth_mechanism.clone(),
                    auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                    managed_credential_active: Some(false),
                    injection_mode: route.managed_injection_mode.clone(),
                    denial_category: Some(
                        nono::undo::NetworkAuditDenialCategory::ManagedCredentialUnavailable,
                    ),
                    ..audit::EventContext::default()
                };
                audit::log_denied(
                    ctx.audit_log,
                    audit::ProxyMode::Reverse,
                    &deny_ctx,
                    &service,
                    0,
                    &err.to_string(),
                );
                send_credential_capture_error(stream, method == "HEAD").await?;
                return Ok(());
            }
        }
    } else {
        None
    };
    let cred = cred.or(captured_credential.as_ref());

    let transformed_path = if let Some(cred) = cred {
        transform_path_for_mode(
            &cred.inject_mode,
            &cleaned_path,
            cred.path_pattern.as_deref(),
            cred.path_replacement.as_deref(),
            cred.query_param_name.as_deref(),
            &cred.raw_credential,
        )?
    } else {
        cleaned_path.clone()
    };

    let upstream_url = format!(
        "{}{}",
        route.upstream.trim_end_matches('/'),
        transformed_path
    );
    debug!("Forwarding to upstream: {} {}", method, upstream_url);

    let (upstream_scheme, upstream_host, upstream_port, upstream_path_full) =
        parse_upstream_url(&upstream_url)?;
    let check = ctx.filter.check_host(&upstream_host, upstream_port).await?;
    if !check.result.is_allowed() {
        let reason = check.result.reason();
        warn!("Upstream host denied by filter: {}", reason);
        send_error(stream, 403, "Forbidden").await?;
        let deny_ctx = audit::EventContext {
            denial_category: Some(nono::undo::NetworkAuditDenialCategory::HostDenied),
            ..route_ctx.clone()
        };
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::Reverse,
            &deny_ctx,
            &service,
            0,
            &reason,
        );
        return Ok(());
    }
    if let Err(reason) =
        validate_http_upstream_target(upstream_scheme, &upstream_host, &check.resolved_addrs)
    {
        warn!("{}", reason);
        send_error(stream, 502, "Bad Gateway").await?;
        let deny_ctx = audit::EventContext {
            denial_category: Some(nono::undo::NetworkAuditDenialCategory::UpstreamConnectFailed),
            ..route_ctx.clone()
        };
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::Reverse,
            &deny_ctx,
            &service,
            0,
            &reason,
        );
        return Ok(());
    }

    let success_ctx = if let Some(ctx) = managed_ctx.clone() {
        audit::EventContext {
            auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Succeeded),
            ..ctx
        }
    } else if oauth2_ctx.is_some() {
        audit::EventContext {
            auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Succeeded),
            ..oauth2_ctx.clone().unwrap_or_default()
        }
    } else {
        audit::EventContext {
            auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Succeeded),
            managed_credential_active: Some(false),
            ..proxy_auth_event_ctx(&service)
        }
    };

    let strip_header = cred.map(|c| c.proxy_header_name.as_str()).unwrap_or("");
    let filtered_headers = filter_headers(remaining_header, strip_header);
    let body = match read_request_body(stream, remaining_header, buffered_body).await? {
        Some(body) => body,
        None => return Ok(()),
    };

    let upstream_authority = format_host_header(upstream_scheme, &upstream_host, upstream_port);
    let scheme_str = match upstream_scheme {
        UpstreamScheme::Https => "https",
        UpstreamScheme::Http => "http",
    };
    let uri = format!(
        "{}://{}{}",
        scheme_str, upstream_authority, upstream_path_full
    );

    let mut req_builder = http::Request::builder()
        .method(method.as_str())
        .uri(&uri)
        .header("Host", &upstream_authority);

    // Inject credential header
    if let Some(cred) = cred {
        req_builder = inject_credential_structured(cred, req_builder);
    }

    let injected_header_names = injected_credential_header_names(cred);
    for (name, value) in &filtered_headers {
        if injected_header_names
            .iter()
            .any(|header| name.eq_ignore_ascii_case(header))
        {
            continue;
        }
        req_builder = req_builder.header(name.as_str(), value.as_str());
    }

    let req = req_builder
        .body(http_body_util::Full::new(bytes::Bytes::from(body)))
        .map_err(|e| ProxyError::HttpParse(format!("request build error: {}", e)))?;

    let tls_config = route
        .tls_client_config
        .as_ref()
        .unwrap_or(ctx.default_tls_config);

    ctx.upstream_pool
        .pin_host(&upstream_host, &check.resolved_addrs);

    match pool_forward(ctx.upstream_pool, tls_config, req, stream).await {
        Ok(status) => {
            audit::log_l7_request(
                ctx.audit_log,
                audit::ProxyMode::Reverse,
                &success_ctx,
                &service,
                &method,
                &cleaned_path,
                status,
            );
        }
        Err(e) => {
            warn!("Upstream connection failed: {}", e);
            send_error(stream, 502, "Bad Gateway").await?;
            let deny_ctx = audit::EventContext {
                denial_category: Some(
                    nono::undo::NetworkAuditDenialCategory::UpstreamConnectFailed,
                ),
                ..success_ctx.clone()
            };
            audit::log_denied(
                ctx.audit_log,
                audit::ProxyMode::Reverse,
                &deny_ctx,
                &service,
                0,
                &e.to_string(),
            );
        }
    }
    Ok(())
}

/// Handle a reverse-proxy request for a SPIFFE-authenticated route.
///
/// Validate the localhost auth boundary for SPIFFE reverse-proxy requests.
///
/// Accepts `Proxy-Authorization` (forward-proxy style via `HTTP_PROXY`) or
/// `Authorization: Bearer <session-token>` (SDK / `*_BASE_URL` style).
fn validate_reverse_local_auth(
    remaining_header: &[u8],
    upstream_path: &str,
    session_token: &Zeroizing<String>,
) -> Result<()> {
    if token::validate_proxy_auth(remaining_header, session_token).is_ok() {
        return Ok(());
    }
    // Try Authorization: Bearer <token> first (standard pattern).
    if validate_phantom_token_for_mode(
        &crate::config::InjectMode::Header,
        remaining_header,
        upstream_path,
        "Authorization",
        None,
        None,
        session_token,
    )
    .is_ok()
    {
        return Ok(());
    }
    // Also accept x-api-key: <token> for clients (e.g. claude CLI) that send
    // the API key directly without a Bearer prefix.
    validate_phantom_token_for_mode(
        &crate::config::InjectMode::Header,
        remaining_header,
        upstream_path,
        "x-api-key",
        None,
        None,
        session_token,
    )
}

#[allow(clippy::too_many_arguments)]
async fn handle_spiffe_route(
    route: &crate::route::LoadedRoute,
    service: &str,
    method: &str,
    upstream_path: &str,
    version: &str,
    remaining_header: &[u8],
    buffered_body: &[u8],
    stream: &mut TcpStream,
    ctx: &ReverseProxyCtx<'_>,
    route_ctx: &audit::EventContext<'_>,
) -> Result<()> {
    // Validate the local session token before doing anything with the SPIFFE source.
    if let Err(e) = validate_reverse_local_auth(remaining_header, upstream_path, ctx.session_token)
    {
        let deny_ctx = audit::EventContext {
            auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
            denial_category: Some(nono::undo::NetworkAuditDenialCategory::AuthenticationFailed),
            ..route_ctx.clone()
        };
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::Reverse,
            &deny_ctx,
            service,
            0,
            &e.to_string(),
        );
        send_error(stream, 407, "Proxy Authentication Required").await?;
        return Ok(());
    }

    let auth = route
        .managed_auth
        .as_ref()
        .ok_or_else(|| ProxyError::Credential("no managed auth on SPIFFE route".into()));
    let material = match auth {
        Ok(auth) => match auth.acquire().await {
            Ok(m) => m,
            Err(e) => {
                warn!("SPIFFE credential unavailable: {}", e);
                let deny_ctx = audit::EventContext {
                    auth_mechanism: route.managed_auth_mechanism.clone(),
                    auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                    denial_category: Some(
                        nono::undo::NetworkAuditDenialCategory::ManagedCredentialUnavailable,
                    ),
                    ..route_ctx.clone()
                };
                audit::log_denied(
                    ctx.audit_log,
                    audit::ProxyMode::Reverse,
                    &deny_ctx,
                    service,
                    0,
                    &e.to_string(),
                );
                send_error(stream, 503, "Service Unavailable").await?;
                return Ok(());
            }
        },
        Err(e) => {
            warn!("SPIFFE credential unavailable: {}", e);
            let deny_ctx = audit::EventContext {
                auth_mechanism: route.managed_auth_mechanism.clone(),
                auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                denial_category: Some(
                    nono::undo::NetworkAuditDenialCategory::ManagedCredentialUnavailable,
                ),
                ..route_ctx.clone()
            };
            audit::log_denied(
                ctx.audit_log,
                audit::ProxyMode::Reverse,
                &deny_ctx,
                service,
                0,
                &e.to_string(),
            );
            send_error(stream, 503, "Service Unavailable").await?;
            return Ok(());
        }
    };

    let crate::auth::UpstreamAuthMaterial::BearerToken {
        ref header,
        ref token,
        ref credential_format,
        ..
    } = material;
    let inject_header = Some(header.clone());
    let inject_value = Some(Zeroizing::new(
        credential_format.replace("{}", token.as_str()),
    ));
    let spiffe_ctx = material.spiffe_audit_context();
    let success_ctx = audit::EventContext {
        route_id: Some(service),
        auth_mechanism: route.managed_auth_mechanism.clone(),
        auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Succeeded),
        managed_credential_active: Some(true),
        injection_mode: route.managed_injection_mode.clone(),
        spiffe_context: Some(spiffe_ctx),
        ..audit::EventContext::default()
    };

    let upstream_url = format!("{}{}", route.upstream.trim_end_matches('/'), upstream_path);
    debug!("SPIFFE forward to upstream: {} {}", method, upstream_url);
    let (upstream_scheme, upstream_host, upstream_port, upstream_path_full) =
        parse_upstream_url(&upstream_url)?;
    let check = ctx.filter.check_host(&upstream_host, upstream_port).await?;
    if !check.result.is_allowed() {
        let reason = check.result.reason();
        warn!("Upstream host denied by filter: {}", reason);
        send_error(stream, 403, "Forbidden").await?;
        let deny_ctx = audit::EventContext {
            denial_category: Some(nono::undo::NetworkAuditDenialCategory::HostDenied),
            ..route_ctx.clone()
        };
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::Reverse,
            &deny_ctx,
            service,
            0,
            &reason,
        );
        return Ok(());
    }
    if let Err(reason) =
        validate_http_upstream_target(upstream_scheme, &upstream_host, &check.resolved_addrs)
    {
        warn!("{}", reason);
        send_error(stream, 502, "Bad Gateway").await?;
        let deny_ctx = audit::EventContext {
            denial_category: Some(nono::undo::NetworkAuditDenialCategory::UpstreamConnectFailed),
            ..route_ctx.clone()
        };
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::Reverse,
            &deny_ctx,
            service,
            0,
            &reason,
        );
        return Ok(());
    }

    let inject_header_str = inject_header.as_deref().unwrap_or("");
    let filtered_headers = filter_headers_multi(
        remaining_header,
        &[inject_header_str, "Authorization", "x-api-key"],
    );
    let body = match read_request_body(stream, remaining_header, buffered_body).await? {
        Some(body) => body,
        None => return Ok(()),
    };

    let upstream_authority = format_host_header(upstream_scheme, &upstream_host, upstream_port);
    let mut request = Zeroizing::new(format!(
        "{} {} {}\r\nHost: {}\r\n",
        method, upstream_path_full, version, upstream_authority
    ));

    // Inject the managed credential (SPIFFE JWT, etc.).
    if let (Some(value), Some(header)) = (&inject_value, &inject_header) {
        request.push_str(header);
        request.push_str(": ");
        request.push_str(value.as_str());
        request.push_str("\r\n");
    }

    for (name, value) in &filtered_headers {
        // Reject headers with CRLF in name or value — prevents a sandboxed
        // process from injecting extra headers into the upstream request.
        if name.contains(['\r', '\n']) || value.contains(['\r', '\n']) {
            warn!("dropping header with CRLF in name or value: {:?}", name);
            continue;
        }
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }

    request.push_str("Connection: close\r\n");
    // Always re-frame when the client declared a body (CL or chunked TE),
    // including empty bodies — otherwise upstreams may answer 411 or hang.
    if should_reframe_with_content_length(remaining_header) {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");

    let default_connector = route
        .tls_connector
        .as_ref()
        .unwrap_or(ctx.tls_connector)
        .clone();
    let connector = &default_connector;
    let upstream_spec = UpstreamSpec {
        scheme: upstream_scheme,
        host: &upstream_host,
        port: upstream_port,
        strategy: UpstreamStrategy::Direct {
            resolved_addrs: &check.resolved_addrs,
        },
        tls_connector: connector,
    };
    let audit_ctx = AuditCtx {
        log: ctx.audit_log,
        mode: audit::ProxyMode::Reverse,
        event_ctx: success_ctx.clone(),
        target: service,
        method,
        path: upstream_path,
    };
    if let Err(e) = forward::forward_request_closing_inbound(
        stream,
        request.as_bytes(),
        &body,
        upstream_spec,
        audit_ctx,
    )
    .await
    {
        warn!("SPIFFE upstream connection failed: {}", e);
        send_error(stream, 502, "Bad Gateway").await?;
        let deny_ctx = audit::EventContext {
            denial_category: Some(nono::undo::NetworkAuditDenialCategory::UpstreamConnectFailed),
            ..success_ctx
        };
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::Reverse,
            &deny_ctx,
            service,
            0,
            &e.to_string(),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn capture_cmd_credential(
    cmd: &CmdCredentialRoute,
    route_id: &str,
    upstream: &str,
    request_path: &str,
    request_method: &str,
    request_host: &str,
    request_port: u16,
    proxy_mode: audit::ProxyMode,
    audit_log: Option<&audit::SharedAuditLog>,
    backend: Option<Arc<dyn CredentialCaptureBackend>>,
) -> Result<LoadedCredential> {
    let Some(backend) = backend else {
        let reason = format!(
            "credential '{}' requires supervisor capture but no capture backend is configured",
            cmd.credential_name
        );
        audit::log_credential_capture(
            audit_log,
            proxy_mode,
            audit::CredentialCaptureAudit {
                route_id,
                credential_name: &cmd.credential_name,
                action: "denied",
                decision: nono::undo::NetworkAuditDecision::Deny,
                command: None,
                argv: None,
                exit_status: None,
                duration_ms: Some(0),
                stdout_bytes: None,
                stderr_redacted: None,
                cache_scope: None,
                output_format: None,
                header_names: None,
                stdin_mode: None,
                interactive: None,
                upstream: Some(upstream),
                request_host,
                request_port: Some(request_port),
                request_method,
                request_path,
                reason: Some(&reason),
            },
        );
        return Err(ProxyError::Credential(reason));
    };

    let request = CredentialCaptureRequest {
        credential_name: cmd.credential_name.clone(),
        route_id: route_id.to_string(),
        request_host: request_host.to_string(),
        request_path: request_path.to_string(),
        request_method: request_method.to_string(),
        session_id: String::new(),
        cache_scope: String::new(),
    };
    let result = tokio::task::spawn_blocking(move || backend.capture(request))
        .await
        .map_err(|err| ProxyError::Credential(format!("credential capture task failed: {err}")))?;

    match result {
        Ok(response) => {
            audit::log_credential_capture(
                audit_log,
                proxy_mode,
                audit::CredentialCaptureAudit {
                    route_id,
                    credential_name: &cmd.credential_name,
                    action: &response.metadata.cache_action,
                    decision: nono::undo::NetworkAuditDecision::Allow,
                    command: response.metadata.command.as_deref(),
                    argv: Some(&response.metadata.argv),
                    exit_status: response.metadata.exit_status,
                    duration_ms: Some(response.metadata.duration_ms),
                    stdout_bytes: response.metadata.stdout_bytes,
                    stderr_redacted: response.metadata.stderr_redacted.as_deref(),
                    cache_scope: response.metadata.cache_scope.as_deref(),
                    output_format: response.metadata.output_format.as_deref(),
                    header_names: Some(&response.metadata.header_names),
                    stdin_mode: response.metadata.stdin_mode.as_deref(),
                    interactive: response.metadata.interactive,
                    upstream: Some(upstream),
                    request_host,
                    request_port: Some(request_port),
                    request_method,
                    request_path,
                    reason: None,
                },
            );
            Ok(cmd.materialize(response.material))
        }
        Err(err) => {
            audit::log_credential_capture(
                audit_log,
                proxy_mode,
                audit::CredentialCaptureAudit {
                    route_id,
                    credential_name: &cmd.credential_name,
                    action: &err.metadata.cache_action,
                    decision: nono::undo::NetworkAuditDecision::Deny,
                    command: err.metadata.command.as_deref(),
                    argv: Some(&err.metadata.argv),
                    exit_status: err.metadata.exit_status,
                    duration_ms: Some(err.metadata.duration_ms),
                    stdout_bytes: err.metadata.stdout_bytes,
                    stderr_redacted: err.metadata.stderr_redacted.as_deref(),
                    cache_scope: err.metadata.cache_scope.as_deref(),
                    output_format: err.metadata.output_format.as_deref(),
                    header_names: Some(&err.metadata.header_names),
                    stdin_mode: err.metadata.stdin_mode.as_deref(),
                    interactive: err.metadata.interactive,
                    upstream: Some(upstream),
                    request_host,
                    request_port: Some(request_port),
                    request_method,
                    request_path,
                    reason: Some(&err.reason),
                },
            );
            Err(ProxyError::Credential(err.reason))
        }
    }
}

/// `true` when `route`'s policy, or any policy of another route on its
/// upstream (such as an `allow_domain` `_ep_<domain>` route), has AWS
/// `operations` rules.
fn operation_rules_apply(route: &crate::route::LoadedRoute, route_store: &RouteStore) -> bool {
    route.endpoint_policy.has_operation_rules()
        || route
            .upstream_host_port
            .as_deref()
            .is_some_and(|host_port| {
                route_store
                    .lookup_all_by_upstream(host_port)
                    .iter()
                    .any(|(_, r)| r.endpoint_policy.has_operation_rules())
            })
}

/// Evaluate the endpoint policies of the credential-less routes on the
/// credential route's upstream (the `_ep_<domain>` routes built from
/// `allow_domain`), as the CONNECT-intercept path does, so a credential route
/// cannot allow what those policies deny. An explicit `deny` refuses; `approve`
/// outcomes are returned for [`enforce_endpoint_policy`] to ask. An
/// `endpoints` allow-list gates the request: when one exists, some such route
/// must allow or ask for it, or it is refused.
fn host_endpoint_policies<'a>(
    route: &crate::route::LoadedRoute,
    service: &str,
    method: &str,
    upstream_path: &str,
    route_ctx: &audit::EventContext<'_>,
    route_store: &'a RouteStore,
    audit_log: Option<&audit::SharedAuditLog>,
) -> std::result::Result<Vec<crate::endpoint_approval::PendingApproval<'a>>, String> {
    let mut pending = Vec::new();
    let Some(host_port) = route.upstream_host_port.as_deref() else {
        return Ok(pending);
    };
    // Mirrors `has_endpoint_only_route`/`endpoint_authorized` in
    // `tls_intercept::handle::select_intercept_route`.
    let mut gated = false;
    let mut authorized = false;
    for (prefix, host_route) in route_store.lookup_all_by_upstream(host_port) {
        if prefix == service
            || host_route.requires_managed_credential
            || host_route.endpoint_policy.allows_all_without_l7()
        {
            continue;
        }
        let outcome = host_route.endpoint_policy.evaluate(method, upstream_path);
        if let EndpointPolicyOutcome::Deny { .. } = outcome
            && !host_route.endpoint_policy.is_explicit()
        {
            // An `endpoints` allow-list miss: this route does not apply, but
            // the request needs another endpoint route to authorize it.
            gated = true;
            continue;
        }
        if !matches!(outcome, EndpointPolicyOutcome::Deny { .. }) {
            authorized = true;
        }
        let (action, decision, rule_label, reason) = match outcome {
            EndpointPolicyOutcome::Allow { rule_label } => (
                "allow",
                nono::undo::NetworkAuditDecision::Allow,
                rule_label,
                None,
            ),
            EndpointPolicyOutcome::Deny { reason, rule_label } => {
                let reason = reason.map(str::to_string).unwrap_or_else(|| {
                    format!(
                        "endpoint denied by {} on route '{}': {} {} for service '{}'",
                        rule_label, prefix, method, upstream_path, service
                    )
                });
                (
                    "deny",
                    nono::undo::NetworkAuditDecision::Deny,
                    rule_label,
                    Some(reason),
                )
            }
            EndpointPolicyOutcome::Approve {
                backend,
                reason,
                timeout_secs,
                rule_label,
            } => {
                pending.push(crate::endpoint_approval::PendingApproval {
                    route_id: prefix,
                    upstream: &host_route.upstream,
                    backend,
                    reason,
                    timeout_secs,
                    rule_label,
                    session_scope: true,
                    aws_region: None,
                    operation: None,
                    operation_protocol: None,
                });
                continue;
            }
        };
        let policy_ctx = audit::EventContext {
            route_id: Some(prefix),
            denial_category: reason
                .is_some()
                .then_some(nono::undo::NetworkAuditDenialCategory::EndpointPolicy),
            endpoint_policy_action: Some(action),
            endpoint_policy_rule: Some(&rule_label),
            upstream: Some(&host_route.upstream),
            ..route_ctx.clone()
        };
        audit::log_l7_policy_decision(
            audit_log,
            audit::ProxyMode::Reverse,
            &policy_ctx,
            service,
            None,
            method,
            upstream_path,
            decision,
            action,
            &rule_label,
            reason.as_deref(),
        );
        if let Some(reason) = reason {
            return Err(reason);
        }
    }
    if gated && !authorized {
        let reason = format!(
            "endpoint rules denied {} {} for service '{}': no allow_domain endpoint rule matched on {}",
            method, upstream_path, service, host_port
        );
        audit::log_l7_policy_decision(
            audit_log,
            audit::ProxyMode::Reverse,
            &audit::EventContext {
                denial_category: Some(nono::undo::NetworkAuditDenialCategory::EndpointPolicy),
                endpoint_policy_action: Some("deny"),
                endpoint_policy_rule: Some("endpoint_rules"),
                ..route_ctx.clone()
            },
            service,
            None,
            method,
            upstream_path,
            nono::undo::NetworkAuditDecision::Deny,
            "deny",
            "endpoint_rules",
            Some(&reason),
        );
        return Err(reason);
    }
    Ok(pending)
}

async fn enforce_endpoint_policy(
    route: &crate::route::LoadedRoute,
    service: &str,
    method: &str,
    upstream_path: &str,
    route_ctx: &audit::EventContext<'_>,
    ctx: &ReverseProxyCtx<'_>,
    stream: &mut TcpStream,
) -> Result<bool> {
    let mut pending = match host_endpoint_policies(
        route,
        service,
        method,
        upstream_path,
        route_ctx,
        ctx.route_store,
        ctx.audit_log,
    ) {
        Ok(pending) => pending,
        Err(reason) => {
            warn!("{}", reason);
            send_error(stream, 403, "Forbidden").await?;
            return Ok(false);
        }
    };
    match route.endpoint_policy.evaluate(method, upstream_path) {
        EndpointPolicyOutcome::Allow { rule_label } => {
            let policy_ctx = audit::EventContext {
                endpoint_policy_action: Some("allow"),
                endpoint_policy_rule: Some(&rule_label),
                upstream: Some(&route.upstream),
                ..route_ctx.clone()
            };
            audit::log_l7_policy_decision(
                ctx.audit_log,
                audit::ProxyMode::Reverse,
                &policy_ctx,
                service,
                None,
                method,
                upstream_path,
                nono::undo::NetworkAuditDecision::Allow,
                "allow",
                &rule_label,
                None,
            );
        }
        EndpointPolicyOutcome::Deny { reason, rule_label } => {
            let reason = reason.map(str::to_string).unwrap_or_else(|| {
                format!(
                    "endpoint denied by {}: {} {} on service '{}'",
                    rule_label, method, upstream_path, service
                )
            });
            warn!("{}", reason);
            let deny_ctx = audit::EventContext {
                denial_category: Some(nono::undo::NetworkAuditDenialCategory::EndpointPolicy),
                endpoint_policy_action: Some("deny"),
                endpoint_policy_rule: Some(&rule_label),
                upstream: Some(&route.upstream),
                ..route_ctx.clone()
            };
            audit::log_l7_policy_decision(
                ctx.audit_log,
                audit::ProxyMode::Reverse,
                &deny_ctx,
                service,
                None,
                method,
                upstream_path,
                nono::undo::NetworkAuditDecision::Deny,
                "deny",
                &rule_label,
                Some(&reason),
            );
            send_error(stream, 403, "Forbidden").await?;
            return Ok(false);
        }
        EndpointPolicyOutcome::Approve {
            backend,
            reason,
            timeout_secs,
            rule_label,
        } => {
            // Credential-route approvals stay one-shot: the answer covers
            // this request only.
            pending.push(crate::endpoint_approval::PendingApproval {
                route_id: service,
                upstream: &route.upstream,
                backend,
                reason,
                timeout_secs,
                rule_label,
                session_scope: false,
                aws_region: None,
                // Reverse proxy cannot resolve AWS operations (it returns 501
                // for `aws_auth` routes), so those evaluate as `Unknown`.
                operation: route.aws_auth.then_some(crate::config::UNKNOWN_OPERATION),
                operation_protocol: None,
            });
        }
    }
    if pending.is_empty() {
        return Ok(true);
    }
    let target = crate::endpoint_approval::ApprovalTarget {
        method,
        path: upstream_path,
        upstream: &route.upstream,
        credential_route: route.requires_managed_credential.then_some(service),
        audit_log: ctx.audit_log,
        mode: audit::ProxyMode::Reverse,
        audit_ctx: route_ctx,
        audit_target: service,
        audit_port: None,
        request_id_scope: service,
    };
    if crate::endpoint_approval::authorize(ctx.approval_backends.as_ref(), &pending, &target).await
    {
        Ok(true)
    } else {
        send_error(stream, 403, "Forbidden").await?;
        Ok(false)
    }
}

/// Build a unique request id for an endpoint approval.
///
/// Approval backends (the platform in particular) key requests by id and
/// reject a reused id, so every approval needs its own. The sequence number
/// keeps concurrent requests from the same client distinct even when they
/// share a timestamp.
pub(crate) fn endpoint_approval_request_id(service: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("proxy-endpoint-approval-{service}-{nanos}-{seq}")
}

/// Handle a reverse proxy request using an OAuth2 token cache.
///
/// Retrieves a (possibly refreshed) access token from the cache and injects
/// it as `Authorization: Bearer <token>`. The agent authenticates with the
/// session token via the `Authorization: Bearer <phantom>` header, which is
/// validated and then replaced with the real OAuth2 access token.
#[allow(clippy::too_many_arguments)]
async fn handle_spiffe_assertion_credential(
    assertion_route: &crate::credential::SpiffeAssertionRoute,
    route: &crate::route::LoadedRoute,
    service: &str,
    upstream_path: &str,
    method: &str,
    _version: &str,
    stream: &mut TcpStream,
    remaining_header: &[u8],
    buffered_body: &[u8],
    ctx: &ReverseProxyCtx<'_>,
) -> Result<()> {
    let access_token = assertion_route.cache.get_or_refresh().await?;
    let id = &assertion_route.cache.workload_spiffe_id;
    let spiffe_ctx = nono::undo::SpiffeAuditContext {
        trust_domain: crate::auth::extract_trust_domain(id),
        workload_spiffe_id: id.clone(),
        svid_type: "jwt".to_string(),
        source: "spire-workload-api".to_string(),
        upstream_spiffe_id: None,
        delegation: None,
    };
    handle_oauth2_like(
        access_token,
        Some(spiffe_ctx),
        &assertion_route.upstream,
        &assertion_route.inject_header,
        route,
        service,
        upstream_path,
        method,
        stream,
        remaining_header,
        buffered_body,
        ctx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_oauth2_like(
    access_token: zeroize::Zeroizing<String>,
    spiffe_context: Option<nono::undo::SpiffeAuditContext>,
    upstream: &str,
    inject_header: &str,
    route: &crate::route::LoadedRoute,
    service: &str,
    upstream_path: &str,
    method: &str,
    stream: &mut TcpStream,
    remaining_header: &[u8],
    buffered_body: &[u8],
    ctx: &ReverseProxyCtx<'_>,
) -> Result<()> {
    if let Err(e) = validate_phantom_token(
        remaining_header,
        inject_header,
        &route.expected_phantom(ctx.session_token),
    ) {
        let (auth_mechanism, injection_mode) = if spiffe_context.is_some() {
            (
                nono::undo::NetworkAuditAuthMechanism::SpiffeOAuthAssertion,
                nono::undo::NetworkAuditInjectionMode::OAuth2,
            )
        } else {
            (
                nono::undo::NetworkAuditAuthMechanism::PhantomHeader,
                nono::undo::NetworkAuditInjectionMode::OAuth2,
            )
        };
        let deny_ctx = audit::EventContext {
            route_id: Some(service),
            auth_mechanism: Some(auth_mechanism),
            auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
            managed_credential_active: Some(true),
            injection_mode: Some(injection_mode),
            spiffe_context: spiffe_context.clone(),
            denial_category: Some(nono::undo::NetworkAuditDenialCategory::AuthenticationFailed),
            ..audit::EventContext::default()
        };
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::Reverse,
            &deny_ctx,
            service,
            0,
            &e.to_string(),
        );
        send_error(stream, 401, "Unauthorized").await?;
        return Ok(());
    }

    let upstream_url = format!("{}{}", upstream.trim_end_matches('/'), upstream_path);
    let (upstream_scheme, upstream_host, upstream_port, upstream_path_full) =
        parse_upstream_url(&upstream_url)?;
    let check = ctx.filter.check_host(&upstream_host, upstream_port).await?;
    if !check.result.is_allowed() {
        send_error(stream, 403, "Forbidden").await?;
        return Ok(());
    }
    if let Err(reason) =
        validate_http_upstream_target(upstream_scheme, &upstream_host, &check.resolved_addrs)
    {
        warn!("{}", reason);
        send_error(stream, 502, "Bad Gateway").await?;
        return Ok(());
    }

    // Strip the phantom header (whatever the client used) and any auth headers
    // the client may have sent — we inject the real OAuth Bearer token below.
    let filtered_headers = filter_headers_multi(
        remaining_header,
        &[inject_header, "Authorization", "x-api-key"],
    );
    let body = match read_request_body(stream, remaining_header, buffered_body).await? {
        Some(b) => b,
        None => return Ok(()),
    };

    let upstream_authority = format_host_header(upstream_scheme, &upstream_host, upstream_port);
    let scheme_str = match upstream_scheme {
        UpstreamScheme::Https => "https",
        UpstreamScheme::Http => "http",
    };
    let uri = format!(
        "{}://{}{}",
        scheme_str, upstream_authority, upstream_path_full
    );
    let bearer_value = zeroize::Zeroizing::new(format!("Bearer {}", access_token.as_str()));

    let mut req_builder = http::Request::builder()
        .method(method)
        .uri(&uri)
        .header("Host", &upstream_authority)
        .header("Authorization", bearer_value.as_str());
    for (name, value) in &filtered_headers {
        req_builder = req_builder.header(name.as_str(), value.as_str());
    }
    let req = req_builder
        .body(http_body_util::Full::new(bytes::Bytes::from(body)))
        .map_err(|e| ProxyError::HttpParse(format!("request build error: {e}")))?;

    let tls_config = route
        .tls_client_config
        .as_ref()
        .unwrap_or(ctx.default_tls_config);
    ctx.upstream_pool
        .pin_host(&upstream_host, &check.resolved_addrs);

    let (auth_mechanism, injection_mode) = if spiffe_context.is_some() {
        (
            nono::undo::NetworkAuditAuthMechanism::SpiffeOAuthAssertion,
            nono::undo::NetworkAuditInjectionMode::OAuth2,
        )
    } else {
        (
            nono::undo::NetworkAuditAuthMechanism::PhantomHeader,
            nono::undo::NetworkAuditInjectionMode::OAuth2,
        )
    };
    let success_event = audit::EventContext {
        route_id: Some(service),
        auth_mechanism: Some(auth_mechanism),
        auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Succeeded),
        managed_credential_active: Some(true),
        injection_mode: Some(injection_mode),
        spiffe_context,
        ..audit::EventContext::default()
    };

    match pool_forward(ctx.upstream_pool, tls_config, req, stream).await {
        Ok(status) => {
            audit::log_l7_request(
                ctx.audit_log,
                audit::ProxyMode::Reverse,
                &success_event,
                service,
                method,
                upstream_path,
                status,
            );
        }
        Err(e) => {
            warn!("Upstream connection failed: {}", e);
            send_error(stream, 502, "Bad Gateway").await?;
            audit::log_denied(
                ctx.audit_log,
                audit::ProxyMode::Reverse,
                &audit::EventContext {
                    denial_category: Some(
                        nono::undo::NetworkAuditDenialCategory::UpstreamConnectFailed,
                    ),
                    ..success_event
                },
                service,
                0,
                &e.to_string(),
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_oauth2_credential(
    oauth2_route: &crate::credential::OAuth2Route,
    route: &crate::route::LoadedRoute,
    service: &str,
    upstream_path: &str,
    method: &str,
    _version: &str,
    stream: &mut TcpStream,
    remaining_header: &[u8],
    buffered_body: &[u8],
    ctx: &ReverseProxyCtx<'_>,
) -> Result<()> {
    let access_token = oauth2_route.cache.get_or_refresh().await;
    handle_oauth2_like(
        access_token,
        None,
        &oauth2_route.upstream,
        &oauth2_route.inject_header,
        route,
        service,
        upstream_path,
        method,
        stream,
        remaining_header,
        buffered_body,
        ctx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
/// Read request body from the client stream with size limit.
///
/// `buffered_body` contains bytes the BufReader read ahead beyond headers.
/// Generic over the inbound stream so the TLS-intercept handler can reuse
/// it on a `TlsStream<…>` without duplication.
///
/// When `Transfer-Encoding: chunked` is present, the body is decoded from
/// the stream and returned as a plain buffer (re-framed upstream with
/// `Content-Length`). Malformed chunk framing yields 400 Bad Request.
pub(crate) async fn read_request_body<S>(
    stream: &mut S,
    header_bytes: &[u8],
    buffered_body: &[u8],
) -> Result<Option<Vec<u8>>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if has_chunked_transfer_encoding(header_bytes) {
        return match read_chunked_request_body(stream, buffered_body).await {
            Ok(body) => Ok(Some(body)),
            Err(ProxyError::HttpParse(ref msg)) if msg.contains("exceeds size limit") => {
                send_error_generic(stream, 413, "Payload Too Large").await?;
                Ok(None)
            }
            Err(_) => {
                send_error_generic(stream, 400, "Bad Request").await?;
                Ok(None)
            }
        };
    }
    if let Some(len) = extract_content_length(header_bytes) {
        if len > MAX_REQUEST_BODY {
            send_error_generic(stream, 413, "Payload Too Large").await?;
            return Ok(None);
        }
        let mut buf = Vec::with_capacity(len);
        let pre = buffered_body.len().min(len);
        buf.extend_from_slice(&buffered_body[..pre]);
        let remaining = len - pre;
        if remaining > 0 {
            let mut rest = vec![0u8; remaining];
            stream.read_exact(&mut rest).await.map_err(|e| {
                ProxyError::HttpParse(format!("truncated Content-Length request body: {e}"))
            })?;
            buf.extend_from_slice(&rest);
        }
        Ok(Some(buf))
    } else {
        Ok(Some(Vec::new()))
    }
}

/// Split one header line into a trimmed field name and the raw value.
/// Missing `:` or an empty name fail closed (`None`).
fn split_header_name_value(line: &str) -> Option<(&str, &str)> {
    let (name, value) = line.split_once(':')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    Some((name, value))
}

/// Returns true when headers declare `Transfer-Encoding: chunked`.
///
/// Names are split on `:` and trimmed so detection matches hop-header stripping.
pub(crate) fn has_chunked_transfer_encoding(header_bytes: &[u8]) -> bool {
    let header_str = match std::str::from_utf8(header_bytes) {
        Ok(s) => s,
        Err(_) => return false,
    };
    for line in header_str.lines() {
        let Some((name, value)) = split_header_name_value(line) else {
            continue;
        };
        if !name.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        if value
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        {
            return true;
        }
    }
    false
}

/// True when the inbound request declared a body framing header that we strip
/// and must re-add as `Content-Length` after decode (including length 0).
pub(crate) fn should_reframe_with_content_length(header_bytes: &[u8]) -> bool {
    has_chunked_transfer_encoding(header_bytes) || extract_content_length(header_bytes).is_some()
}

/// Cap on trailer header lines after the final `0` chunk (DoS bound).
const MAX_CHUNK_TRAILER_LINES: usize = 64;

async fn read_chunked_request_body<S>(stream: &mut S, buffered_body: &[u8]) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let prefix = std::io::Cursor::new(buffered_body.to_vec());
    let chained = prefix.chain(stream);
    let mut reader = BufReader::new(chained);
    let mut out = Vec::new();
    let mut total = 0usize;
    loop {
        let mut size_line = String::new();
        if crate::line_reader::read_line_limited_string(
            &mut reader,
            &mut size_line,
            crate::line_reader::MAX_LINE_SIZE,
        )
        .await?
            == 0
        {
            return Err(ProxyError::HttpParse(
                "truncated chunked request".to_string(),
            ));
        }
        let size_text = size_line.trim_end().split(';').next().unwrap_or("");
        let size = usize::from_str_radix(size_text.trim(), 16)
            .map_err(|_| ProxyError::HttpParse("invalid chunk size".to_string()))?;
        total = total
            .checked_add(size)
            .ok_or_else(|| ProxyError::HttpParse("chunked request size overflow".to_string()))?;
        if total > MAX_REQUEST_BODY {
            return Err(ProxyError::HttpParse(
                "chunked request exceeds size limit".to_string(),
            ));
        }
        if size > 0 {
            let mut chunk = vec![0u8; size];
            reader.read_exact(&mut chunk).await.map_err(|e| {
                ProxyError::HttpParse(format!("truncated chunked request body: {e}"))
            })?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await.map_err(|e| {
                ProxyError::HttpParse(format!("truncated chunked request body: {e}"))
            })?;
            if crlf != *b"\r\n" {
                return Err(ProxyError::HttpParse(
                    "malformed chunk data terminator".to_string(),
                ));
            }
            out.extend_from_slice(&chunk);
            continue;
        }
        let mut trailer_lines = 0usize;
        loop {
            let mut trailer = String::new();
            if crate::line_reader::read_line_limited_string(
                &mut reader,
                &mut trailer,
                crate::line_reader::MAX_LINE_SIZE,
            )
            .await?
                == 0
            {
                return Err(ProxyError::HttpParse(
                    "truncated chunked request trailers".to_string(),
                ));
            }
            if trailer == "\r\n" || trailer == "\n" {
                return Ok(out);
            }
            trailer_lines = trailer_lines.checked_add(1).ok_or_else(|| {
                ProxyError::HttpParse("chunked request trailer count overflow".to_string())
            })?;
            if trailer_lines > MAX_CHUNK_TRAILER_LINES {
                return Err(ProxyError::HttpParse(
                    "too many chunked request trailers".to_string(),
                ));
            }
        }
    }
}

/// Generic equivalent of `send_error` used by [`read_request_body`].
pub(crate) async fn send_error_generic<S>(stream: &mut S, status: u16, reason: &str) -> Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let body = format!("{{\"error\":\"{}\"}}", reason);
    send_json_error(stream, status, reason, &body, false).await
}

/// Reject a host credential-capture failure without exposing helper diagnostics.
/// Keep 503: this is not a challenge for the client's upstream credentials.
pub(crate) async fn send_credential_capture_error<S>(stream: &mut S, is_head: bool) -> Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    send_json_error(
        stream,
        503,
        "Service Unavailable",
        crate::capture::CAPTURE_FAILED_BODY,
        is_head,
    )
    .await
}

/// Reject a missing managed credential without exposing credential diagnostics.
pub(crate) async fn send_credential_unavailable_error<S>(
    stream: &mut S,
    is_head: bool,
) -> Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    send_json_error(
        stream,
        503,
        "Service Unavailable",
        crate::credential::CREDENTIAL_UNAVAILABLE_BODY,
        is_head,
    )
    .await
}

async fn send_json_error<S>(
    stream: &mut S,
    status: u16,
    reason: &str,
    body: &str,
    is_head: bool,
) -> Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        status,
        reason,
        body.len(),
        if is_head { "" } else { body }
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Forward a request through the upstream pool and stream the response back
/// to the inbound client as HTTP/1.1.
///
/// Handles both the pool send and writing the full HTTP/1.1 response (status
/// line, headers, body) back to the raw TCP stream. Returns the response
/// status code on success.
async fn pool_forward(
    pool: &crate::pool::UpstreamPool,
    tls_config: &std::sync::Arc<rustls::ClientConfig>,
    req: http::Request<http_body_util::Full<bytes::Bytes>>,
    inbound: &mut TcpStream,
) -> Result<u16> {
    use http_body_util::BodyExt;

    let response = pool.send(tls_config, req).await?;

    let status = response.status().as_u16();
    let version = response.version();

    debug!("pool: upstream responded {} via {:?}", status, version);

    // Write HTTP/1.1 status line
    let reason = response.status().canonical_reason().unwrap_or("OK");
    let status_line = format!("HTTP/1.1 {} {}\r\n", status, reason);
    inbound.write_all(status_line.as_bytes()).await?;

    // Write response headers
    for (name, value) in response.headers() {
        // Skip h2-specific pseudo-headers and connection-level headers
        let name_str = name.as_str();
        if name_str == "transfer-encoding" || name_str == "connection" || name_str == "keep-alive" {
            continue;
        }
        inbound
            .write_all(format!("{}: {}\r\n", name, value.to_str().unwrap_or("")).as_bytes())
            .await?;
    }
    // The inbound connection carries one request and is closed after this
    // response (which, with transfer-encoding stripped, may be close-delimited).
    // Say so, or keep-alive clients reuse a socket the proxy is dropping.
    inbound.write_all(b"connection: close\r\n\r\n").await?;

    // Stream body frames without buffering
    let mut body = response.into_body();
    loop {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    inbound.write_all(data).await?;
                }
            }
            Some(Err(e)) => {
                debug!("pool: response body read error: {}", e);
                break;
            }
            None => break,
        }
    }
    inbound.flush().await?;

    Ok(status)
}

/// Parse an HTTP request line into (method, path, version).
fn parse_request_line(line: &str) -> Result<(String, String, String)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(ProxyError::HttpParse(format!(
            "malformed request line: {}",
            line
        )));
    }
    Ok((
        parts[0].to_string(),
        parts[1].to_string(),
        parts[2].to_string(),
    ))
}

/// Extract service prefix from path.
///
/// "/openai/v1/chat/completions" -> ("openai", "/v1/chat/completions")
/// "/anthropic/v1/messages" -> ("anthropic", "/v1/messages")
fn parse_service_prefix(path: &str) -> Result<(String, String)> {
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    if let Some((prefix, rest)) = trimmed.split_once('/') {
        Ok((prefix.to_string(), format!("/{}", rest)))
    } else {
        // No sub-path, just the prefix
        Ok((trimmed.to_string(), "/".to_string()))
    }
}

/// Validate the phantom token from the service's auth header.
///
/// The SDK sends the session token as its "API key" in the standard auth header
/// for that service (e.g., `Authorization: Bearer <token>` for OpenAI,
/// `x-api-key: <token>` for Anthropic). We validate the token matches the
/// session token before swapping in the real credential.
fn validate_phantom_token(
    header_bytes: &[u8],
    header_name: &str,
    session_token: &Zeroizing<String>,
) -> Result<()> {
    let header_str = std::str::from_utf8(header_bytes).map_err(|_| ProxyError::InvalidToken)?;
    let header_name_lower = header_name.to_lowercase();

    for line in header_str.lines() {
        // RFC 7230: folded headers are obsolete; reject to prevent parser divergence.
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ProxyError::InvalidToken);
        }
        let lower = line.to_lowercase();
        if lower.starts_with(&format!("{}:", header_name_lower)) {
            let value = line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");

            // Handle "Bearer <token>" format (strip "Bearer " prefix if present)
            // Use case-insensitive check, then slice original value by length
            let value_lower = value.to_lowercase();
            let token_value = if value_lower.starts_with("bearer ") {
                // "bearer ".len() == 7
                value[7..].trim()
            } else {
                value
            };

            if token::constant_time_eq(token_value.as_bytes(), session_token.as_bytes()) {
                return Ok(());
            }
            warn!("Invalid phantom token in {} header", header_name);
            return Err(ProxyError::InvalidToken);
        }
    }

    warn!(
        "Missing {} header for phantom token validation",
        header_name
    );
    Err(ProxyError::InvalidToken)
}

/// Validate the phantom token from a Basic auth header (`Basic base64(user:token)`).
///
/// Used for credential routes with `inject_mode: "basic_auth"`. The username is
/// ignored; only the password field is compared against the session token.
fn validate_phantom_token_basic(
    header_bytes: &[u8],
    header_name: &str,
    session_token: &Zeroizing<String>,
) -> Result<()> {
    let header_str = std::str::from_utf8(header_bytes).map_err(|_| ProxyError::InvalidToken)?;
    let header_name_lower = header_name.to_lowercase();
    const BASIC_PREFIX: &str = "basic ";

    for line in header_str.lines() {
        // RFC 7230: folded headers are obsolete; reject to prevent parser divergence.
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ProxyError::InvalidToken);
        }
        let lower = line.to_lowercase();
        if lower.starts_with(&format!("{}:", header_name_lower)) {
            let value = line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");

            let value_lower = value.to_lowercase();
            if !value_lower.starts_with(BASIC_PREFIX) {
                warn!(
                    "Expected Basic auth in {} header for basic_auth route",
                    header_name
                );
                return Err(ProxyError::InvalidToken);
            }

            let encoded = value[BASIC_PREFIX.len()..].trim();
            return token::validate_basic_auth(encoded, session_token);
        }
    }

    warn!(
        "Missing {} header for phantom token validation",
        header_name
    );
    Err(ProxyError::InvalidToken)
}

/// Filter headers, removing hop-by-hop and proxy-internal headers.
///
/// Names are split on `:` and trimmed, the same match used by
/// [`has_chunked_transfer_encoding`] and [`extract_content_length`].
/// A space or tab before the colon is still that header.
///
/// Always strips:
/// - `Host` (rewritten to upstream)
/// - `Content-Length` (re-added after body is read)
/// - `Transfer-Encoding` (body is decoded and re-framed upstream)
/// - `Connection` and `Proxy-Connection`
/// - `Proxy-Authorization` (hop-by-hop, contains session token)
///
/// `strip` names are removed the same way. A line with no colon, or an
/// empty name, is not forwarded.
pub(crate) fn filter_headers_multi(header_bytes: &[u8], strip: &[&str]) -> Vec<(String, String)> {
    collect_forwarded_headers(header_bytes, strip)
}

/// Same stripping as [`filter_headers_multi`] for one credential header.
///
/// When `cred_header` is non-empty, that header is removed. It carries the
/// phantom token and must not be forwarded next to the real credential.
/// When `cred_header` is empty, other headers, including `Authorization`,
/// are passed through.
pub(crate) fn filter_headers(header_bytes: &[u8], cred_header: &str) -> Vec<(String, String)> {
    if cred_header.is_empty() {
        collect_forwarded_headers(header_bytes, &[])
    } else {
        collect_forwarded_headers(header_bytes, &[cred_header])
    }
}

fn collect_forwarded_headers(header_bytes: &[u8], extra: &[&str]) -> Vec<(String, String)> {
    let header_str = std::str::from_utf8(header_bytes).unwrap_or("");
    let mut headers = Vec::new();
    for line in header_str.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((name, value)) = split_header_name_value(line) else {
            continue;
        };
        if is_stripped_request_header(name, extra) {
            continue;
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    headers
}

fn is_stripped_request_header(name: &str, extra: &[&str]) -> bool {
    const HOP: &[&str] = &[
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "proxy-connection",
        "proxy-authorization",
    ];
    HOP.iter().any(|hop| name.eq_ignore_ascii_case(hop))
        || extra
            .iter()
            .any(|item| !item.is_empty() && name.eq_ignore_ascii_case(item))
}

/// Filter headers for an outbound WebSocket upgrade request.
///
/// Like [`filter_headers`], but does **not** strip `Connection` or
/// `Upgrade` — the handshake requires `Connection: Upgrade` and
/// `Upgrade: websocket` to reach the real upstream verbatim, along with
/// `Origin` and every `Sec-WebSocket-*` header. Only `Host`,
/// `Content-Length`, `Proxy-Connection`, `Proxy-Authorization`, and the
/// given credential header (if any) are stripped.
pub(crate) fn filter_headers_for_upgrade(
    header_bytes: &[u8],
    credential_headers: &[String],
) -> Result<Vec<crate::tls_intercept::http1::HeaderField>> {
    let fields = crate::tls_intercept::http1::parse_header_fields(header_bytes)?;
    Ok(crate::tls_intercept::http1::filter_websocket_request(
        &fields,
        credential_headers,
    ))
}

/// Extract Content-Length value from raw headers.
///
/// Header names are matched after `split(':')` and trim, matching hop-header
/// stripping. Missing `:` or a non-integer value fail closed (`None`).
pub(crate) fn extract_content_length(header_bytes: &[u8]) -> Option<usize> {
    let header_str = std::str::from_utf8(header_bytes).ok()?;
    for line in header_str.lines() {
        let Some((name, value)) = split_header_name_value(line) else {
            continue;
        };
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        return value.trim().parse().ok();
    }
    None
}

/// Outcome of scanning a request for an HTTP `Upgrade` attempt.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UpgradeAttempt {
    /// No `Upgrade` header and no `upgrade` token in `Connection` — ordinary request.
    None,
    /// Recognized upgrade attempt that fails handshake validation.
    Malformed(&'static str),
    /// Structurally valid WebSocket handshake (RFC 6455); protocol still unsupported.
    Valid,
}

/// Check whether a `Connection` header value's comma-separated tokens
/// include `upgrade` (case-insensitive).
pub(crate) fn connection_has_upgrade_token(value: &str) -> bool {
    value
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

/// Detect and validate an HTTP `Upgrade` attempt before any route lookup,
/// credential resolution, or upstream connection.
///
/// Per RFC 6455, a valid classic WebSocket handshake requires `GET`,
/// `HTTP/1.1`, single well-formed `Connection`/`Upgrade`/`Host`/
/// `Sec-WebSocket-Key`/`Sec-WebSocket-Version` headers, no request body,
/// and no `Transfer-Encoding`. Anything recognized as an upgrade attempt
/// that doesn't meet this bar is rejected as malformed rather than
/// forwarded upstream.
pub(crate) fn classify_upgrade_attempt(
    method: &str,
    version: &str,
    header_bytes: &[u8],
) -> UpgradeAttempt {
    let pairs = match crate::tls_intercept::http1::parse_header_fields(header_bytes) {
        Ok(fields) => fields,
        Err(_) => {
            let text = String::from_utf8_lossy(header_bytes).to_ascii_lowercase();
            return if text.contains("upgrade") {
                UpgradeAttempt::Malformed("malformed HTTP headers in upgrade request")
            } else {
                UpgradeAttempt::None
            };
        }
    };

    let connection_values = crate::tls_intercept::http1::values(&pairs, "connection");
    let upgrade_values = crate::tls_intercept::http1::values(&pairs, "upgrade");

    let is_attempt = !upgrade_values.is_empty()
        || connection_values
            .iter()
            .any(|v| connection_has_upgrade_token(v));
    if !is_attempt {
        return UpgradeAttempt::None;
    }

    if method != "GET" || version != "HTTP/1.1" {
        return UpgradeAttempt::Malformed("upgrade requires GET over HTTP/1.1");
    }

    if connection_values.len() != 1 || !connection_has_upgrade_token(connection_values[0]) {
        return UpgradeAttempt::Malformed("missing or duplicate Connection: upgrade");
    }

    if upgrade_values.len() != 1 {
        return UpgradeAttempt::Malformed("missing or duplicate Upgrade header");
    }
    if !upgrade_values[0].eq_ignore_ascii_case("websocket") {
        return UpgradeAttempt::Malformed("unsupported upgrade protocol");
    }

    let host_values = crate::tls_intercept::http1::values(&pairs, "host");
    if host_values.len() != 1 || host_values[0].is_empty() {
        return UpgradeAttempt::Malformed("missing or duplicate Host header");
    }

    let key_values = crate::tls_intercept::http1::values(&pairs, "sec-websocket-key");
    if key_values.len() != 1 {
        return UpgradeAttempt::Malformed("missing or duplicate Sec-WebSocket-Key");
    }
    let Ok(decoded_key) =
        base64::engine::general_purpose::STANDARD.decode(key_values[0].as_bytes())
    else {
        return UpgradeAttempt::Malformed("invalid Sec-WebSocket-Key encoding");
    };
    if decoded_key.len() != 16 {
        return UpgradeAttempt::Malformed("invalid Sec-WebSocket-Key length");
    }

    let version_values = crate::tls_intercept::http1::values(&pairs, "sec-websocket-version");
    if version_values.len() != 1 {
        return UpgradeAttempt::Malformed("missing or duplicate Sec-WebSocket-Version");
    }
    if version_values[0].trim() != "13" {
        return UpgradeAttempt::Malformed("unsupported Sec-WebSocket-Version");
    }

    if !crate::tls_intercept::http1::values(&pairs, "transfer-encoding").is_empty() {
        return UpgradeAttempt::Malformed("transfer encoding not permitted for upgrade");
    }

    let content_length_values = crate::tls_intercept::http1::values(&pairs, "content-length");
    match content_length_values.len() {
        0 => {}
        1 => {
            let Ok(len) = content_length_values[0].parse::<usize>() else {
                return UpgradeAttempt::Malformed("invalid Content-Length");
            };
            if len != 0 {
                return UpgradeAttempt::Malformed("request body not permitted for upgrade");
            }
        }
        _ => return UpgradeAttempt::Malformed("duplicate Content-Length header"),
    }

    UpgradeAttempt::Valid
}

fn validate_http_upstream_target(
    scheme: UpstreamScheme,
    host: &str,
    resolved_addrs: &[SocketAddr],
) -> std::result::Result<(), String> {
    if matches!(scheme, UpstreamScheme::Https) {
        return Ok(());
    }

    if is_local_only_target(host, resolved_addrs) {
        Ok(())
    } else {
        Err(format!(
            "refusing insecure http upstream for non-local host '{}'; http is only allowed for loopback addresses",
            host
        ))
    }
}

fn is_local_only_target(host: &str, resolved_addrs: &[SocketAddr]) -> bool {
    if !resolved_addrs.is_empty() {
        return resolved_addrs.iter().all(|addr| addr.ip().is_loopback());
    }

    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip.is_loopback(),
        Ok(std::net::IpAddr::V6(ip)) => ip.is_loopback(),
        Err(_) => false,
    }
}

pub(crate) fn format_host_header(scheme: UpstreamScheme, host: &str, port: u16) -> String {
    let default_port = match scheme {
        UpstreamScheme::Http => 80,
        UpstreamScheme::Https => 443,
    };
    let bracketed_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{}]", host)
    } else {
        host.to_string()
    };

    if port == default_port {
        bracketed_host
    } else {
        format!("{}:{}", bracketed_host, port)
    }
}

fn parse_upstream_url(url_str: &str) -> Result<(UpstreamScheme, String, u16, String)> {
    let parsed = url::Url::parse(url_str)
        .map_err(|e| ProxyError::HttpParse(format!("invalid upstream URL '{}': {}", url_str, e)))?;

    let scheme = match parsed.scheme() {
        "https" => UpstreamScheme::Https,
        "http" => UpstreamScheme::Http,
        _ => {
            return Err(ProxyError::HttpParse(format!(
                "unsupported URL scheme: {}",
                url_str
            )));
        }
    };

    let host = parsed
        .host_str()
        .ok_or_else(|| ProxyError::HttpParse(format!("missing host in URL: {}", url_str)))?
        .to_string();

    let default_port = if matches!(scheme, UpstreamScheme::Https) {
        443
    } else {
        80
    };
    let port = parsed.port().unwrap_or(default_port);

    let path = parsed.path().to_string();
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };

    // Include query string if present
    let path_with_query = if let Some(query) = parsed.query() {
        format!("{}?{}", path, query)
    } else {
        path
    };

    Ok((scheme, host, port, path_with_query))
}

/// Send an HTTP error response.
async fn send_error(stream: &mut TcpStream, status: u16, reason: &str) -> Result<()> {
    let body = format!("{{\"error\":\"{}\"}}", reason);
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Send an HTTP error response with an explicit `Connection: close`.
///
/// Used for upgrade rejection: the client must not assume it can retry the
/// handshake or send further data on this connection.
async fn send_error_with_close(stream: &mut TcpStream, status: u16, reason: &str) -> Result<()> {
    let body = format!("{{\"error\":\"{}\"}}", reason);
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Emit a secret-free audit event for a rejected upgrade attempt.
///
/// No route has been resolved yet, so `target` falls back to the `Host`
/// header (or `-` if absent/malformed) rather than a route id.
fn log_upgrade_rejection(
    ctx: &ReverseProxyCtx<'_>,
    method: &str,
    path: &str,
    header_bytes: &[u8],
    action: &str,
    reason: &str,
) {
    let target = crate::tls_intercept::http1::parse_header_fields(header_bytes)
        .ok()
        .and_then(|fields| {
            let hosts = crate::tls_intercept::http1::values(&fields, "host");
            match hosts.as_slice() {
                [host] => Some((*host).to_string()),
                _ => None,
            }
        })
        .unwrap_or_else(|| "-".to_string());

    audit::log_l7_policy_decision(
        ctx.audit_log,
        audit::ProxyMode::Reverse,
        &audit::EventContext {
            denial_category: Some(nono::undo::NetworkAuditDenialCategory::UnsupportedUpgrade),
            ..audit::EventContext::default()
        },
        &target,
        None,
        method,
        path,
        nono::undo::NetworkAuditDecision::Deny,
        action,
        "upgrade",
        Some(reason),
    );
}

// ============================================================================
// Injection mode helpers
// ============================================================================

/// Validate phantom token based on injection mode.
///
/// Different modes extract the phantom token from different locations:
/// - `Header`: From the auth header (Bearer or bare token)
/// - `BasicAuth`: From the auth header (`Basic base64(user:token)`)
/// - `UrlPath`: From the URL path pattern (e.g., `/bot<token>/getMe`)
/// - `QueryParam`: From the query parameter (e.g., `?api_key=<token>`)
pub(crate) fn validate_phantom_token_for_mode(
    mode: &InjectMode,
    header_bytes: &[u8],
    path: &str,
    header_name: &str,
    path_pattern: Option<&str>,
    query_param_name: Option<&str>,
    session_token: &Zeroizing<String>,
) -> Result<()> {
    match mode {
        InjectMode::Header => validate_phantom_token(header_bytes, header_name, session_token),
        InjectMode::BasicAuth => {
            validate_phantom_token_basic(header_bytes, header_name, session_token)
        }
        InjectMode::UrlPath => {
            // Validate from URL path
            let pattern = path_pattern.ok_or_else(|| {
                ProxyError::HttpParse("url_path mode requires path_pattern".to_string())
            })?;
            validate_phantom_token_in_path(path, pattern, session_token)
        }
        InjectMode::QueryParam => {
            // Validate from query parameter
            let param_name = query_param_name.ok_or_else(|| {
                ProxyError::HttpParse("query_param mode requires query_param_name".to_string())
            })?;
            validate_phantom_token_in_query(path, param_name, session_token)
        }
    }
}

/// Validate phantom token embedded in URL path.
///
/// Extracts the token from the path using the pattern (e.g., `/bot{}/` matches
/// `/bot<token>/getMe` and extracts `<token>`).
fn validate_phantom_token_in_path(
    path: &str,
    pattern: &str,
    session_token: &Zeroizing<String>,
) -> Result<()> {
    // Split pattern on {} to get prefix and suffix
    let parts: Vec<&str> = pattern.split("{}").collect();
    if parts.len() != 2 {
        return Err(ProxyError::HttpParse(format!(
            "invalid path_pattern '{}': must contain exactly one {{}}",
            pattern
        )));
    }
    let (prefix, suffix) = (parts[0], parts[1]);

    // Find the token in the path
    if let Some(start) = path.find(prefix) {
        let after_prefix = start + prefix.len();

        // Handle empty suffix case (token extends to end of path or next '/' or '?')
        let end_offset = if suffix.is_empty() {
            path[after_prefix..]
                .find(['/', '?'])
                .unwrap_or(path[after_prefix..].len())
        } else {
            match path[after_prefix..].find(suffix) {
                Some(offset) => offset,
                None => {
                    warn!("Missing phantom token in URL path (pattern: {})", pattern);
                    return Err(ProxyError::InvalidToken);
                }
            }
        };

        let token = &path[after_prefix..after_prefix + end_offset];
        if token::constant_time_eq(token.as_bytes(), session_token.as_bytes()) {
            return Ok(());
        }
        warn!("Invalid phantom token in URL path");
        return Err(ProxyError::InvalidToken);
    }

    warn!("Missing phantom token in URL path (pattern: {})", pattern);
    Err(ProxyError::InvalidToken)
}

/// Validate phantom token in query parameter.
fn validate_phantom_token_in_query(
    path: &str,
    param_name: &str,
    session_token: &Zeroizing<String>,
) -> Result<()> {
    // Parse query string from path
    if let Some(query_start) = path.find('?') {
        let query = &path[query_start + 1..];
        for pair in query.split('&') {
            if let Some((name, value)) = pair.split_once('=')
                && name == param_name
            {
                let decoded = urlencoding::decode(value).unwrap_or_else(|_| value.into());
                if token::constant_time_eq(decoded.as_bytes(), session_token.as_bytes()) {
                    return Ok(());
                }
                warn!("Invalid phantom token in query parameter '{}'", param_name);
                return Err(ProxyError::InvalidToken);
            }
        }
    }

    warn!("Missing phantom token in query parameter '{}'", param_name);
    Err(ProxyError::InvalidToken)
}

/// Transform URL path based on injection mode.
///
/// - `UrlPath`: Replace phantom token with real credential in path
/// - `QueryParam`: Add/replace query parameter with real credential
/// - `Header`/`BasicAuth`: No path transformation needed
pub(crate) fn transform_path_for_mode(
    mode: &InjectMode,
    path: &str,
    path_pattern: Option<&str>,
    path_replacement: Option<&str>,
    query_param_name: Option<&str>,
    credential: &Zeroizing<String>,
) -> Result<String> {
    match mode {
        InjectMode::Header | InjectMode::BasicAuth => {
            // No path transformation needed
            Ok(path.to_string())
        }
        InjectMode::UrlPath => {
            let pattern = path_pattern.ok_or_else(|| {
                ProxyError::HttpParse("url_path mode requires path_pattern".to_string())
            })?;
            let replacement = path_replacement.unwrap_or(pattern);
            transform_url_path(path, pattern, replacement, credential)
        }
        InjectMode::QueryParam => {
            let param_name = query_param_name.ok_or_else(|| {
                ProxyError::HttpParse("query_param mode requires query_param_name".to_string())
            })?;
            transform_query_param(path, param_name, credential)
        }
    }
}

/// Transform URL path by replacing phantom token pattern with real credential.
///
/// Example: `/bot<phantom>/getMe` with pattern `/bot{}/` becomes `/bot<real>/getMe`
fn transform_url_path(
    path: &str,
    pattern: &str,
    replacement: &str,
    credential: &Zeroizing<String>,
) -> Result<String> {
    // Split pattern on {} to get prefix and suffix
    let parts: Vec<&str> = pattern.split("{}").collect();
    if parts.len() != 2 {
        return Err(ProxyError::HttpParse(format!(
            "invalid path_pattern '{}': must contain exactly one {{}}",
            pattern
        )));
    }
    let (pattern_prefix, pattern_suffix) = (parts[0], parts[1]);

    // Split replacement on {}
    let repl_parts: Vec<&str> = replacement.split("{}").collect();
    if repl_parts.len() != 2 {
        return Err(ProxyError::HttpParse(format!(
            "invalid path_replacement '{}': must contain exactly one {{}}",
            replacement
        )));
    }
    let (repl_prefix, repl_suffix) = (repl_parts[0], repl_parts[1]);

    // Find and replace the token in the path
    if let Some(start) = path.find(pattern_prefix) {
        let after_prefix = start + pattern_prefix.len();

        // Handle empty suffix case (token extends to end of path or next '/' or '?')
        let end_offset = if pattern_suffix.is_empty() {
            // Find the next path segment delimiter or end of path
            path[after_prefix..]
                .find(['/', '?'])
                .unwrap_or(path[after_prefix..].len())
        } else {
            // Find the suffix in the remaining path
            match path[after_prefix..].find(pattern_suffix) {
                Some(offset) => offset,
                None => {
                    return Err(ProxyError::HttpParse(format!(
                        "path '{}' does not match pattern '{}'",
                        path, pattern
                    )));
                }
            }
        };

        let before = &path[..start];
        let after = &path[after_prefix + end_offset + pattern_suffix.len()..];
        return Ok(format!(
            "{}{}{}{}{}",
            before,
            repl_prefix,
            credential.as_str(),
            repl_suffix,
            after
        ));
    }

    Err(ProxyError::HttpParse(format!(
        "path '{}' does not match pattern '{}'",
        path, pattern
    )))
}

/// Transform query string by adding or replacing a parameter with the credential.
fn transform_query_param(
    path: &str,
    param_name: &str,
    credential: &Zeroizing<String>,
) -> Result<String> {
    let encoded_value = urlencoding::encode(credential.as_str());

    if let Some(query_start) = path.find('?') {
        let base_path = &path[..query_start];
        let query = &path[query_start + 1..];

        // Check if parameter already exists
        let mut found = false;
        let new_query: Vec<String> = query
            .split('&')
            .map(|pair| {
                if let Some((name, _)) = pair.split_once('=')
                    && name == param_name
                {
                    found = true;
                    return format!("{}={}", param_name, encoded_value);
                }
                pair.to_string()
            })
            .collect();

        if found {
            Ok(format!("{}?{}", base_path, new_query.join("&")))
        } else {
            // Append the parameter
            Ok(format!(
                "{}?{}&{}={}",
                base_path, query, param_name, encoded_value
            ))
        }
    } else {
        // No query string, add one
        Ok(format!("{}?{}={}", path, param_name, encoded_value))
    }
}

/// Strip proxy-side artifacts from the path when proxy and upstream modes differ.
///
/// When the proxy validates the phantom token using a different injection mode
/// than the upstream (e.g., proxy uses `url_path` or `query_param` while upstream
/// uses `header`), the proxy-side token is embedded in the URL. This function
/// removes it before the path is forwarded to the upstream, preventing phantom
/// token leakage.
///
/// When both modes are the same, the upstream transform handles replacement
/// (phantom → real credential), so no stripping is needed.
pub(crate) fn strip_proxy_artifacts(
    path: &str,
    proxy_mode: &InjectMode,
    upstream_mode: &InjectMode,
    proxy_path_pattern: Option<&str>,
    proxy_query_param_name: Option<&str>,
) -> String {
    // Only strip when modes differ — same-mode cases are handled by the
    // upstream transform which replaces the phantom token with the real one.
    if proxy_mode == upstream_mode {
        return path.to_string();
    }

    match proxy_mode {
        InjectMode::UrlPath => {
            if let Some(pattern) = proxy_path_pattern {
                strip_proxy_path_token(path, pattern)
            } else {
                path.to_string()
            }
        }
        InjectMode::QueryParam => {
            if let Some(param_name) = proxy_query_param_name {
                strip_proxy_query_param(path, param_name)
            } else {
                path.to_string()
            }
        }
        // Header and BasicAuth modes don't embed artifacts in the URL path.
        InjectMode::Header | InjectMode::BasicAuth => path.to_string(),
    }
}

/// Remove a phantom token path segment matched by the given pattern.
///
/// Example: path `/TOKEN123/api/v1/pods` with pattern `/{}/` → `/api/v1/pods`
fn strip_proxy_path_token(path: &str, pattern: &str) -> String {
    let parts: Vec<&str> = pattern.split("{}").collect();
    if parts.len() != 2 {
        return path.to_string();
    }
    let (prefix, suffix) = (parts[0], parts[1]);

    // Prefer matching at the start of the path to avoid false hits on
    // common prefixes like "/" that would otherwise match at position 0
    // even if the intended token is in a later segment.
    let start = if path.starts_with(prefix) {
        Some(0)
    } else {
        path.find(prefix)
    };

    if let Some(start) = start {
        let after_prefix = start + prefix.len();
        let end_offset = if suffix.is_empty() {
            path[after_prefix..]
                .find(['/', '?'])
                .unwrap_or(path[after_prefix..].len())
        } else {
            match path[after_prefix..].find(suffix) {
                Some(offset) => offset,
                None => return path.to_string(),
            }
        };

        let before = &path[..start];
        let after = &path[after_prefix + end_offset + suffix.len()..];

        // Join before and after with exactly one separator to avoid
        // malformed paths: "/prefixapi" (missing slash) or "/api//v1"
        // (double slash) when the stripped segment was mid-path.
        let joined = match (before.ends_with('/'), after.starts_with('/')) {
            (true, true) => format!("{}{}", before, &after[1..]),
            (false, false) if !before.is_empty() && !after.is_empty() => {
                format!("{}/{}", before, after)
            }
            _ => format!("{}{}", before, after),
        };

        if joined.is_empty() || !joined.starts_with('/') {
            format!("/{}", joined)
        } else {
            joined
        }
    } else {
        path.to_string()
    }
}

/// Remove a phantom token query parameter from the URL.
///
/// Example: path `/api/v1/pods?token=XXX&limit=10` → `/api/v1/pods?limit=10`
fn strip_proxy_query_param(path: &str, param_name: &str) -> String {
    if let Some(query_start) = path.find('?') {
        let base_path = &path[..query_start];
        let query = &path[query_start + 1..];

        let remaining: Vec<&str> = query
            .split('&')
            .filter(|pair| {
                pair.split_once('=')
                    .map(|(name, _)| name != param_name)
                    .unwrap_or(true)
            })
            .collect();

        if remaining.is_empty() {
            base_path.to_string()
        } else {
            format!("{}?{}", base_path, remaining.join("&"))
        }
    } else {
        path.to_string()
    }
}

/// Inject credential into request based on mode.
///
/// For header/basic_auth modes, adds the credential header.
/// For url_path/query_param modes, the credential is already in the path.
/// Inject credential into a structured `http::Request` builder.
fn inject_credential_structured(
    cred: &LoadedCredential,
    builder: http::request::Builder,
) -> http::request::Builder {
    match cred.inject_mode {
        InjectMode::Header | InjectMode::BasicAuth => {
            // Mirror `inject_credential_for_mode` (the HTTP/1.1 raw-string path):
            // inject the primary header plus every materialized extra header.
            // `injected_credential_header_names` strips client-supplied copies of
            // all these names, so they must be re-added here or be lost entirely.
            let mut builder = builder;
            if !cred.header_value.is_empty() {
                builder = builder.header(cred.header_name.as_str(), cred.header_value.as_str());
            }
            for (name, value) in &cred.extra_headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            builder
        }
        InjectMode::UrlPath | InjectMode::QueryParam => builder,
    }
}

/// Apply proxy-artifact stripping and upstream credential injection to a
/// request path for the given credential.
///
/// Combines [`strip_proxy_artifacts`] and [`transform_path_for_mode`] into the
/// single transformation both the HTTP/1.1 and HTTP/2 CONNECT-intercept paths
/// need, so they cannot diverge. When `cred` is `None` the path is returned
/// unchanged (passthrough).
pub(crate) fn transform_path_for_credential(
    cred: Option<&LoadedCredential>,
    path: &str,
) -> Result<String> {
    let Some(cred) = cred else {
        return Ok(path.to_string());
    };
    let cleaned = strip_proxy_artifacts(
        path,
        &cred.proxy_inject_mode,
        &cred.inject_mode,
        cred.proxy_path_pattern.as_deref(),
        cred.proxy_query_param_name.as_deref(),
    );
    transform_path_for_mode(
        &cred.inject_mode,
        &cleaned,
        cred.path_pattern.as_deref(),
        cred.path_replacement.as_deref(),
        cred.query_param_name.as_deref(),
        &cred.raw_credential,
    )
}

pub(crate) fn inject_credential_for_mode(cred: &LoadedCredential, request: &mut Zeroizing<String>) {
    match cred.inject_mode {
        InjectMode::Header | InjectMode::BasicAuth => {
            // Inject credential header
            if !cred.header_value.is_empty() {
                request.push_str(&format!(
                    "{}: {}\r\n",
                    cred.header_name,
                    cred.header_value.as_str()
                ));
            }
            for (name, value) in &cred.extra_headers {
                request.push_str(&format!("{}: {}\r\n", name, value.as_str()));
            }
        }
        InjectMode::UrlPath | InjectMode::QueryParam => {
            // Credential is already injected into the URL path/query
            // No header injection needed
        }
    }
}

pub(crate) fn injected_credential_header_names(cred: Option<&LoadedCredential>) -> Vec<String> {
    cred.filter(|c| matches!(c.inject_mode, InjectMode::Header | InjectMode::BasicAuth))
        .map(|c| {
            let mut names = vec![c.header_name.to_lowercase()];
            names.extend(c.extra_headers.iter().map(|(name, _)| name.to_lowercase()));
            names
        })
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::capture::tests::FailureKind;

    #[tokio::test]
    async fn reverse_proxy_reports_credential_capture_failure() {
        assert_reverse_credential_failure("POST", FailureKind::Capture).await;
    }

    #[tokio::test]
    async fn reverse_proxy_head_reports_credential_capture_failure_without_body() {
        assert_reverse_credential_failure("HEAD", FailureKind::Capture).await;
    }

    #[tokio::test]
    async fn reverse_proxy_reports_credential_unavailable() {
        assert_reverse_credential_failure("POST", FailureKind::Unavailable).await;
    }

    #[tokio::test]
    async fn reverse_proxy_head_reports_credential_unavailable_without_body() {
        assert_reverse_credential_failure("HEAD", FailureKind::Unavailable).await;
    }

    async fn assert_reverse_credential_failure(method: &str, failure: FailureKind) {
        use crate::capture::tests::{FailingCaptureBackend, FailureFixture, assert_http1_failure};

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let fixture = FailureFixture::new(failure).await;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, server) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept(),
            );
            let mut client = client.unwrap();
            let (mut server, _) = server.unwrap();
            let session_token = Zeroizing::new("session-token".to_string());
            let filter = ProxyFilter::allow_all();
            let pool = crate::pool::UpstreamPool::new(
                Arc::clone(&fixture.tls_config), false,
            );
            let ctx = ReverseProxyCtx {
                route_store: &fixture.route_store,
                credential_store: &fixture.credential_store,
                session_token: &session_token,
                require_auth: true,
                filter: &filter,
                tls_connector: &fixture.connector,
                default_tls_config: &fixture.tls_config,
                upstream_pool: &pool,
                audit_log: None,
                approval_backends: None,
                credential_capture_backend: Some(Arc::new(FailingCaptureBackend)),
            };
            handle_reverse_proxy(
                &format!("{method} /capture/mcp HTTP/1.1"),
                &mut server,
                b"Host: localhost\r\nAuthorization: Bearer session-token\r\nContent-Length: 0\r\n\r\n",
                &ctx,
                &[],
            ).await.unwrap();
            drop(server);
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert_http1_failure(&response, method == "HEAD", failure);
            fixture.assert_no_upstream_connection();
        }).await.unwrap();
    }

    #[test]
    fn test_endpoint_approval_request_id_is_unique() {
        let ids: std::collections::HashSet<String> = (0..1000)
            .map(|_| endpoint_approval_request_id("172.19.0.2-6443"))
            .collect();
        assert_eq!(ids.len(), 1000);
        assert!(
            ids.iter()
                .all(|id| id.starts_with("proxy-endpoint-approval-172.19.0.2-6443-"))
        );
    }

    #[test]
    fn test_parse_request_line() {
        let (method, path, version) = parse_request_line("POST /openai/v1/chat HTTP/1.1").unwrap();
        assert_eq!(method, "POST");
        assert_eq!(path, "/openai/v1/chat");
        assert_eq!(version, "HTTP/1.1");
    }

    #[test]
    fn test_parse_request_line_malformed() {
        assert!(parse_request_line("GET").is_err());
    }

    #[test]
    fn test_parse_service_prefix() {
        let (service, path) = parse_service_prefix("/openai/v1/chat/completions").unwrap();
        assert_eq!(service, "openai");
        assert_eq!(path, "/v1/chat/completions");
    }

    #[test]
    fn test_parse_service_prefix_no_subpath() {
        let (service, path) = parse_service_prefix("/anthropic").unwrap();
        assert_eq!(service, "anthropic");
        assert_eq!(path, "/");
    }

    /// RFC 6455 section 1.2 example handshake headers (16-byte nonce key).
    const VALID_WS_HEADERS: &[u8] = b"Host: chatgpt.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    #[test]
    fn test_classify_upgrade_not_an_attempt() {
        let headers = b"Host: chatgpt.com\r\nContent-Type: application/json\r\n\r\n";
        assert_eq!(
            classify_upgrade_attempt("POST", "HTTP/1.1", headers),
            UpgradeAttempt::None
        );
    }

    #[test]
    fn test_classify_upgrade_valid_handshake() {
        assert_eq!(
            classify_upgrade_attempt("GET", "HTTP/1.1", VALID_WS_HEADERS),
            UpgradeAttempt::Valid
        );
    }

    #[test]
    fn test_classify_upgrade_case_insensitive_headers_and_tokens() {
        let headers = b"host: chatgpt.com\r\nUPGRADE: WebSocket\r\nconnection: keep-alive, Upgrade\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nSEC-WEBSOCKET-VERSION: 13\r\n\r\n";
        assert_eq!(
            classify_upgrade_attempt("GET", "HTTP/1.1", headers),
            UpgradeAttempt::Valid
        );
    }

    #[test]
    fn test_classify_upgrade_content_length_zero_still_valid() {
        let mut headers = VALID_WS_HEADERS[..VALID_WS_HEADERS.len() - 2].to_vec();
        headers.extend_from_slice(b"Content-Length: 0\r\n\r\n");
        assert_eq!(
            classify_upgrade_attempt("GET", "HTTP/1.1", &headers),
            UpgradeAttempt::Valid
        );
    }

    #[test]
    fn test_classify_upgrade_rejects_request_body() {
        let mut headers = VALID_WS_HEADERS[..VALID_WS_HEADERS.len() - 2].to_vec();
        headers.extend_from_slice(b"Content-Length: 5\r\n\r\n");
        assert!(matches!(
            classify_upgrade_attempt("GET", "HTTP/1.1", &headers),
            UpgradeAttempt::Malformed(_)
        ));
    }

    #[test]
    fn test_classify_upgrade_rejects_transfer_encoding() {
        let mut headers = VALID_WS_HEADERS[..VALID_WS_HEADERS.len() - 2].to_vec();
        headers.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
        assert!(matches!(
            classify_upgrade_attempt("GET", "HTTP/1.1", &headers),
            UpgradeAttempt::Malformed(_)
        ));
    }

    #[test]
    fn test_classify_upgrade_rejects_duplicate_sec_websocket_key() {
        let mut headers = VALID_WS_HEADERS[..VALID_WS_HEADERS.len() - 2].to_vec();
        headers.extend_from_slice(b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
        assert!(matches!(
            classify_upgrade_attempt("GET", "HTTP/1.1", &headers),
            UpgradeAttempt::Malformed(_)
        ));
    }

    #[test]
    fn test_classify_upgrade_rejects_duplicate_connection() {
        let mut headers = VALID_WS_HEADERS[..VALID_WS_HEADERS.len() - 2].to_vec();
        headers.extend_from_slice(b"Connection: Upgrade\r\n\r\n");
        assert!(matches!(
            classify_upgrade_attempt("GET", "HTTP/1.1", &headers),
            UpgradeAttempt::Malformed(_)
        ));
    }

    #[test]
    fn test_classify_upgrade_rejects_missing_host() {
        let headers = b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        assert!(matches!(
            classify_upgrade_attempt("GET", "HTTP/1.1", headers),
            UpgradeAttempt::Malformed(_)
        ));
    }

    #[test]
    fn test_classify_upgrade_rejects_unsupported_version() {
        let headers = b"Host: chatgpt.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n";
        assert!(matches!(
            classify_upgrade_attempt("GET", "HTTP/1.1", headers),
            UpgradeAttempt::Malformed(_)
        ));
    }

    #[test]
    fn test_classify_upgrade_rejects_non_websocket_protocol() {
        let headers = b"Host: chatgpt.com\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        assert!(matches!(
            classify_upgrade_attempt("GET", "HTTP/1.1", headers),
            UpgradeAttempt::Malformed(_)
        ));
    }

    #[test]
    fn test_classify_upgrade_rejects_bad_key_length() {
        // "short" base64-encodes to fewer than 16 bytes.
        let headers = b"Host: chatgpt.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: c2hvcnQ=\r\nSec-WebSocket-Version: 13\r\n\r\n";
        assert!(matches!(
            classify_upgrade_attempt("GET", "HTTP/1.1", headers),
            UpgradeAttempt::Malformed(_)
        ));
    }

    #[test]
    fn test_classify_upgrade_rejects_non_get_method() {
        assert!(matches!(
            classify_upgrade_attempt("POST", "HTTP/1.1", VALID_WS_HEADERS),
            UpgradeAttempt::Malformed(_)
        ));
    }

    #[test]
    fn test_classify_upgrade_rejects_http_1_0() {
        assert!(matches!(
            classify_upgrade_attempt("GET", "HTTP/1.0", VALID_WS_HEADERS),
            UpgradeAttempt::Malformed(_)
        ));
    }

    #[test]
    fn test_classify_upgrade_rejects_whitespace_before_header_colon() {
        let headers = b"Host : chatgpt.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        assert!(matches!(
            classify_upgrade_attempt("GET", "HTTP/1.1", headers),
            UpgradeAttempt::Malformed(_)
        ));
    }

    fn formatted_phantom(template: &str, token: &str) -> Zeroizing<String> {
        let t = token::PhantomTemplate::parse_route(template).unwrap();
        Zeroizing::new(t.render(token))
    }

    #[test]
    fn test_phantom_format_header_mode() {
        let tok = "a".repeat(64);
        let expected = formatted_phantom("ghp_{}", &tok);
        let ok = |v: &str| {
            validate_phantom_token(
                format!("Authorization: {v}\r\n\r\n").as_bytes(),
                "Authorization",
                &expected,
            )
            .is_ok()
        };
        assert!(ok(&format!("Bearer ghp_{tok}")));
        assert!(ok(&format!("ghp_{tok}")));
        // Strict: the bare token, a different body, trailing bytes, other case
        // and an unsupported scheme are all rejected.
        assert!(!ok(&tok));
        assert!(!ok(&format!("ghp_{}", "b".repeat(64))));
        assert!(!ok(&format!("ghp_{tok}x")));
        assert!(!ok(&format!("GHP_{tok}")));
        assert!(!ok(&format!("token ghp_{tok}")));
    }

    #[test]
    fn test_phantom_format_basic_mode() {
        use base64::engine::general_purpose::STANDARD;
        let tok = "a".repeat(64);
        let expected = formatted_phantom("ghp_{}", &tok);
        let check = |pw: &str| {
            let header = format!(
                "Authorization: Basic {}\r\n\r\n",
                STANDARD.encode(format!("user:{pw}"))
            );
            validate_phantom_token_basic(header.as_bytes(), "Authorization", &expected).is_ok()
        };
        assert!(check(&format!("ghp_{tok}")));
        assert!(!check(&tok));
    }

    #[test]
    fn test_phantom_format_path_and_query_modes() {
        let tok = "a".repeat(64);
        let expected = formatted_phantom("ghp_{}", &tok);
        assert!(
            validate_phantom_token_in_path(&format!("/bot/ghp_{tok}/getMe"), "/bot/{}/", &expected)
                .is_ok()
        );
        assert!(
            validate_phantom_token_in_path(&format!("/bot/{tok}/getMe"), "/bot/{}/", &expected)
                .is_err()
        );
        assert!(
            validate_phantom_token_in_query(&format!("/x?key=ghp_{tok}"), "key", &expected).is_ok()
        );
        assert!(
            validate_phantom_token_in_query(&format!("/x?key=ghp%5F{tok}"), "key", &expected)
                .is_ok()
        );
        assert!(
            validate_phantom_token_in_query(&format!("/x?key={tok}"), "key", &expected).is_err()
        );
    }

    #[test]
    fn test_validate_phantom_token_bearer_valid() {
        let token = Zeroizing::new("secret123".to_string());
        let header = b"Authorization: Bearer secret123\r\nContent-Type: application/json\r\n\r\n";
        assert!(validate_phantom_token(header, "Authorization", &token).is_ok());
    }

    #[test]
    fn test_validate_phantom_token_bearer_invalid() {
        let token = Zeroizing::new("secret123".to_string());
        let header = b"Authorization: Bearer wrong\r\n\r\n";
        assert!(validate_phantom_token(header, "Authorization", &token).is_err());
    }

    #[test]
    fn test_validate_phantom_token_x_api_key_valid() {
        let token = Zeroizing::new("secret123".to_string());
        let header = b"x-api-key: secret123\r\nContent-Type: application/json\r\n\r\n";
        assert!(validate_phantom_token(header, "x-api-key", &token).is_ok());
    }

    #[test]
    fn test_validate_phantom_token_x_goog_api_key_valid() {
        let token = Zeroizing::new("secret123".to_string());
        let header = b"x-goog-api-key: secret123\r\nContent-Type: application/json\r\n\r\n";
        assert!(validate_phantom_token(header, "x-goog-api-key", &token).is_ok());
    }

    #[test]
    fn test_validate_phantom_token_missing() {
        let token = Zeroizing::new("secret123".to_string());
        let header = b"Content-Type: application/json\r\n\r\n";
        assert!(validate_phantom_token(header, "Authorization", &token).is_err());
    }

    #[test]
    fn test_validate_phantom_token_case_insensitive_header() {
        let token = Zeroizing::new("secret123".to_string());
        let header = b"AUTHORIZATION: Bearer secret123\r\n\r\n";
        assert!(validate_phantom_token(header, "Authorization", &token).is_ok());
    }

    #[test]
    fn test_validate_phantom_token_basic_valid() {
        use base64::engine::general_purpose::STANDARD;
        let token = Zeroizing::new("secret123".to_string());
        let encoded = STANDARD.encode("user:secret123");
        let header = format!("Authorization: Basic {encoded}\r\n\r\n");
        assert!(validate_phantom_token_basic(header.as_bytes(), "Authorization", &token).is_ok());
    }

    #[test]
    fn test_validate_phantom_token_basic_invalid_password() {
        use base64::engine::general_purpose::STANDARD;
        let token = Zeroizing::new("secret123".to_string());
        let encoded = STANDARD.encode("user:wrong");
        let header = format!("Authorization: Basic {encoded}\r\n\r\n");
        assert!(validate_phantom_token_basic(header.as_bytes(), "Authorization", &token).is_err());
    }

    #[test]
    fn test_validate_phantom_token_basic_malformed_base64() {
        let token = Zeroizing::new("secret123".to_string());
        let header = b"Authorization: Basic not-valid-base64!!!\r\n\r\n";
        assert!(validate_phantom_token_basic(header, "Authorization", &token).is_err());
    }

    #[test]
    fn test_validate_phantom_token_basic_no_colon() {
        use base64::engine::general_purpose::STANDARD;
        let token = Zeroizing::new("secret123".to_string());
        let encoded = STANDARD.encode("nocolon");
        let header = format!("Authorization: Basic {encoded}\r\n\r\n");
        assert!(validate_phantom_token_basic(header.as_bytes(), "Authorization", &token).is_err());
    }

    #[test]
    fn test_validate_phantom_token_for_mode_basic_auth_valid() {
        use base64::engine::general_purpose::STANDARD;
        let token = Zeroizing::new("secret123".to_string());
        let encoded = STANDARD.encode("u@x:secret123");
        let header = format!("Authorization: Basic {encoded}\r\n\r\n");
        assert!(
            validate_phantom_token_for_mode(
                &InjectMode::BasicAuth,
                header.as_bytes(),
                "/user",
                "Authorization",
                None,
                None,
                &token,
            )
            .is_ok()
        );
    }

    #[test]
    fn test_validate_phantom_token_for_mode_header_bearer_regression() {
        let token = Zeroizing::new("secret123".to_string());
        let header = b"Authorization: Bearer secret123\r\n\r\n";
        assert!(
            validate_phantom_token_for_mode(
                &InjectMode::Header,
                header,
                "/user",
                "Authorization",
                None,
                None,
                &token,
            )
            .is_ok()
        );
    }

    #[test]
    fn test_validate_phantom_token_basic_rejects_bearer() {
        let token = Zeroizing::new("secret123".to_string());
        let header = b"Authorization: Bearer secret123\r\n\r\n";
        assert!(validate_phantom_token_basic(header, "Authorization", &token).is_err());
    }

    #[test]
    fn test_filter_headers_removes_host_auth() {
        let header = b"Host: localhost:8080\r\nAuthorization: Bearer old\r\nContent-Type: application/json\r\nAccept: */*\r\n\r\n";
        let filtered = filter_headers(header, "Authorization");
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].0, "Content-Type");
        assert_eq!(filtered[1].0, "Accept");
    }

    #[test]
    fn test_filter_headers_removes_x_api_key() {
        let header = b"x-api-key: sk-old\r\nContent-Type: application/json\r\n\r\n";
        let filtered = filter_headers(header, "x-api-key");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].0, "Content-Type");
    }

    #[test]
    fn test_filter_headers_removes_custom_header() {
        let header = b"PRIVATE-TOKEN: phantom123\r\nContent-Type: application/json\r\n\r\n";
        let filtered = filter_headers(header, "PRIVATE-TOKEN");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].0, "Content-Type");
    }

    #[test]
    fn test_injected_credential_header_names_include_extra_headers() {
        let cred = LoadedCredential {
            inject_mode: InjectMode::Header,
            proxy_inject_mode: InjectMode::Header,
            raw_credential: Zeroizing::new(String::new()),
            header_name: "Authorization".to_string(),
            proxy_header_name: "Authorization".to_string(),
            header_value: Zeroizing::new("Bearer real".to_string()),
            extra_headers: vec![(
                "X-Gateway-Key".to_string(),
                Zeroizing::new("gateway-real".to_string()),
            )],
            path_pattern: None,
            proxy_path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy_query_param_name: None,
        };

        let names = injected_credential_header_names(Some(&cred));
        assert_eq!(
            names,
            vec!["authorization".to_string(), "x-gateway-key".to_string()]
        );
    }

    #[test]
    fn test_inject_credential_structured_includes_extra_headers() {
        // Regression: `inject_credential_structured` must re-add `extra_headers`
        // on the reverse-proxy path. `injected_credential_header_names` strips
        // client-supplied copies of these names, so if they are not re-injected
        // here the managed extra header is lost entirely.
        let cred = LoadedCredential {
            inject_mode: InjectMode::Header,
            proxy_inject_mode: InjectMode::Header,
            raw_credential: Zeroizing::new(String::new()),
            header_name: "Authorization".to_string(),
            proxy_header_name: "Authorization".to_string(),
            header_value: Zeroizing::new("Bearer real".to_string()),
            extra_headers: vec![(
                "X-Gateway-Key".to_string(),
                Zeroizing::new("gateway-real".to_string()),
            )],
            path_pattern: None,
            proxy_path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy_query_param_name: None,
        };

        let builder = http::Request::builder().method("POST").uri("https://x/y");
        let req = inject_credential_structured(&cred, builder)
            .body(())
            .unwrap();

        assert_eq!(
            req.headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer real")
        );
        assert_eq!(
            req.headers()
                .get("x-gateway-key")
                .and_then(|v| v.to_str().ok()),
            Some("gateway-real"),
            "extra managed header must be injected on the reverse-proxy path"
        );
    }

    #[test]
    fn test_inject_credential_structured_skips_empty_primary_value() {
        // A credential with only extra headers (empty primary value) must not
        // emit an empty `Authorization` header, matching `inject_credential_for_mode`.
        let cred = LoadedCredential {
            inject_mode: InjectMode::Header,
            proxy_inject_mode: InjectMode::Header,
            raw_credential: Zeroizing::new(String::new()),
            header_name: "Authorization".to_string(),
            proxy_header_name: "Authorization".to_string(),
            header_value: Zeroizing::new(String::new()),
            extra_headers: vec![(
                "X-Gateway-Key".to_string(),
                Zeroizing::new("gateway-real".to_string()),
            )],
            path_pattern: None,
            proxy_path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy_query_param_name: None,
        };

        let builder = http::Request::builder().method("POST").uri("https://x/y");
        let req = inject_credential_structured(&cred, builder)
            .body(())
            .unwrap();

        assert!(
            req.headers().get("authorization").is_none(),
            "empty primary credential value must not be injected"
        );
        assert_eq!(
            req.headers()
                .get("x-gateway-key")
                .and_then(|v| v.to_str().ok()),
            Some("gateway-real")
        );
    }

    #[test]
    fn test_extract_content_length() {
        let header = b"Content-Type: application/json\r\nContent-Length: 42\r\n\r\n";
        assert_eq!(extract_content_length(header), Some(42));
    }

    #[test]
    fn test_extract_content_length_missing() {
        let header = b"Content-Type: application/json\r\n\r\n";
        assert_eq!(extract_content_length(header), None);
    }

    #[test]
    fn test_extract_content_length_accepts_space_before_colon() {
        let header = b"Content-Type: application/json\r\nContent-Length : 42\r\n\r\n";
        assert_eq!(extract_content_length(header), Some(42));
    }

    #[test]
    fn test_extract_content_length_malformed_header_fails_closed() {
        assert_eq!(
            extract_content_length(b"Content-Length 42\r\n\r\n"),
            None,
            "missing colon must not parse a length"
        );
        assert_eq!(
            extract_content_length(b" : 42\r\n\r\n"),
            None,
            "empty name must not parse a length"
        );
        assert_eq!(
            extract_content_length(b"Content-Length:\r\n\r\n"),
            None,
            "empty value must not parse a length"
        );
        assert_eq!(
            extract_content_length(b"Content-Length: not-a-number\r\n\r\n"),
            None
        );
    }

    #[test]
    fn test_has_chunked_transfer_encoding() {
        let header = b"Transfer-Encoding: chunked\r\nHost: example.com\r\n\r\n";
        assert!(has_chunked_transfer_encoding(header));
        let header = b"Transfer-Encoding: gzip, chunked\r\n\r\n";
        assert!(has_chunked_transfer_encoding(header));
        let header = b"Content-Type: application/json\r\n\r\n";
        assert!(!has_chunked_transfer_encoding(header));
    }

    #[test]
    fn test_has_chunked_transfer_encoding_accepts_space_before_colon() {
        let header = b"Transfer-Encoding : chunked\r\nHost: example.com\r\n\r\n";
        assert!(has_chunked_transfer_encoding(header));
        let header = b"Transfer-Encoding : gzip, chunked\r\n\r\n";
        assert!(has_chunked_transfer_encoding(header));
    }

    #[test]
    fn test_has_chunked_transfer_encoding_malformed_header_fails_closed() {
        assert!(
            !has_chunked_transfer_encoding(b"Transfer-Encoding chunked\r\n\r\n"),
            "missing colon must not be treated as chunked"
        );
        assert!(
            !has_chunked_transfer_encoding(b" : chunked\r\n\r\n"),
            "empty name must not be treated as chunked"
        );
        assert!(!has_chunked_transfer_encoding(
            b"Transfer-Encoding:\r\n\r\n"
        ));
        assert!(!has_chunked_transfer_encoding(
            b"Transfer-Encoding: gzip\r\n\r\n"
        ));
    }

    #[test]
    fn test_should_reframe_with_content_length() {
        assert!(should_reframe_with_content_length(
            b"Transfer-Encoding: chunked\r\n\r\n"
        ));
        assert!(should_reframe_with_content_length(
            b"Content-Length: 0\r\n\r\n"
        ));
        assert!(should_reframe_with_content_length(
            b"Content-Length: 5\r\n\r\n"
        ));
        assert!(!should_reframe_with_content_length(
            b"Content-Type: text/plain\r\n\r\n"
        ));
        assert!(should_reframe_with_content_length(
            b"Transfer-Encoding : chunked\r\n\r\n"
        ));
        assert!(should_reframe_with_content_length(
            b"Content-Length : 0\r\n\r\n"
        ));
    }

    #[test]
    fn test_filter_headers_strips_transfer_encoding() {
        let header = b"Transfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n";
        let filtered = filter_headers(header, "");
        assert!(
            !filtered
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
        );
        assert!(
            filtered
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        );
    }

    #[test]
    fn test_filter_headers_strips_spaced_framing_headers() {
        let header = b"Transfer-Encoding : chunked\r\nContent-Length : 5\r\nContent-Type : text/plain\r\n\r\n";
        let filtered = filter_headers(header, "");
        assert!(
            !filtered
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding")),
            "spaced transfer-encoding must be stripped, got {filtered:?}"
        );
        assert!(
            !filtered
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-length")),
            "spaced content-length must be stripped, got {filtered:?}"
        );
        assert_eq!(
            filtered,
            vec![("Content-Type".to_string(), "text/plain".to_string())]
        );
    }

    #[test]
    fn test_filter_headers_strips_tab_before_colon_on_transfer_encoding() {
        let header = b"Transfer-Encoding\t: chunked\r\nAccept: */*\r\n\r\n";
        let filtered = filter_headers(header, "");
        assert!(
            !filtered
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding")),
            "tab before colon must be stripped, got {filtered:?}"
        );
        assert_eq!(filtered, vec![("Accept".to_string(), "*/*".to_string())]);
    }

    #[test]
    fn test_filter_headers_strips_spaced_credential_header() {
        let header = b"Authorization : Bearer phantom\r\nContent-Type: application/json\r\n\r\n";
        let filtered = filter_headers(header, "Authorization");
        assert!(
            !filtered
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("authorization")),
            "spaced credential header must be stripped, got {filtered:?}"
        );
        assert_eq!(
            filtered,
            vec![("Content-Type".to_string(), "application/json".to_string())]
        );
    }

    #[test]
    fn test_filter_headers_multi_strips_spaced_hop_headers() {
        let header = b"Host : example.test\r\nConnection : keep-alive\r\nProxy-Authorization : Basic abc\r\nX-Api-Key : phantom\r\nAccept : */*\r\n\r\n";
        let filtered = filter_headers_multi(header, &["X-Api-Key"]);
        assert_eq!(filtered, vec![("Accept".to_string(), "*/*".to_string())]);
    }

    #[test]
    fn test_filter_headers_drops_empty_header_name() {
        let header = b" : nope\r\nAccept: */*\r\n\r\n";
        let filtered = filter_headers(header, "");
        assert_eq!(filtered, vec![("Accept".to_string(), "*/*".to_string())]);
    }

    fn host_policy_routes() -> Vec<crate::config::RouteConfig> {
        let rule = |method: &str, path: &str| crate::config::EndpointPolicyRule {
            method: method.to_string(),
            path: path.into(),
            backend: None,
            reason: None,
            timeout_secs: None,
            operations: None,
        };
        let base = |prefix: &str| crate::config::RouteConfig {
            prefix: prefix.to_string(),
            upstream: "https://api.example.com".to_string(),
            credential_key: None,
            redeem_phantoms: Vec::new(),
            inject_mode: InjectMode::default(),
            inject_header: "Authorization".to_string(),
            credential_format: None,
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy: None,
            env_var: None,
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
        };
        vec![
            crate::config::RouteConfig {
                endpoint_policy: Some(crate::config::EndpointPolicyConfig {
                    deny: vec![rule("*", "/*/*/git-receive-pack")],
                    approve: vec![rule("*", "/*/*/**")],
                    allow: vec![rule("GET", "/login")],
                    ..crate::config::EndpointPolicyConfig::default()
                }),
                ..base("_ep_api.example.com")
            },
            base("github"),
        ]
    }

    fn legacy_routes() -> Vec<crate::config::RouteConfig> {
        let mut routes = host_policy_routes();
        routes.remove(0);
        routes.push(crate::config::RouteConfig {
            prefix: "_ep_api.example.com".to_string(),
            endpoint_rules: vec![crate::config::EndpointRule {
                method: "GET".to_string(),
                path: "/acme/**".into(),
            }],
            ..routes[0].clone()
        });
        routes
    }

    #[tokio::test]
    async fn reverse_proxy_applies_host_endpoint_policies() {
        let store = RouteStore::load(&host_policy_routes()).await.unwrap();
        let route = store.get("github").unwrap();
        let ctx = audit::EventContext::default();
        let eval = |method: &'static str, path: &'static str| {
            host_endpoint_policies(route, "github", method, path, &ctx, &store, None)
        };

        assert!(
            eval("POST", "/acme/repo/git-receive-pack").is_err(),
            "an _ep_ deny must refuse a credential route request"
        );
        assert!(eval("DELETE", "/admin").is_err(), "the _ep_ default denies");
        assert!(eval("GET", "/login").unwrap().is_empty());
        let pending = eval("GET", "/acme/repo/info/refs").unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].route_id, "_ep_api.example.com");
        assert!(pending[0].session_scope);
    }

    #[tokio::test]
    async fn reverse_proxy_applies_host_endpoints_allow_list() {
        let store = RouteStore::load(&legacy_routes()).await.unwrap();
        let route = store.get("github").unwrap();
        let ctx = audit::EventContext::default();
        let eval = |method: &'static str, path: &'static str| {
            host_endpoint_policies(route, "github", method, path, &ctx, &store, None)
        };

        assert!(eval("GET", "/acme/repo").unwrap().is_empty());
        assert!(
            eval("GET", "/other/repo").is_err(),
            "a path outside the allow-list must be refused"
        );
        assert!(
            eval("POST", "/acme/repo").is_err(),
            "the method must match too"
        );
    }

    #[tokio::test]
    async fn read_request_body_decodes_chunked_body() {
        let headers = b"Transfer-Encoding: chunked\r\n\r\n";
        let payload = b"hello";
        let chunked = format!("5\r\n{}\r\n0\r\n\r\n", String::from_utf8_lossy(payload));
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(chunked.as_bytes()).await.unwrap();
        drop(client);
        let mut stream = server;
        let body = read_request_body(&mut stream, headers, &[])
            .await
            .unwrap()
            .expect("body");
        assert_eq!(body, payload);
    }

    #[tokio::test]
    async fn read_request_body_decodes_empty_chunked_body() {
        let headers = b"Transfer-Encoding: chunked\r\n\r\n";
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(b"0\r\n\r\n").await.unwrap();
        drop(client);
        let mut stream = server;
        let body = read_request_body(&mut stream, headers, &[])
            .await
            .unwrap()
            .expect("body");
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn read_request_body_malformed_chunk_returns_none_after_400() {
        let headers = b"Transfer-Encoding: chunked\r\n\r\n";
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(b"not-hex\r\n").await.unwrap();
        let read_task =
            tokio::spawn(async move { read_request_body(&mut server, headers, &[]).await });
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let result = read_task.await.unwrap().unwrap();
        assert!(result.is_none());
        let text = String::from_utf8_lossy(&response);
        assert!(text.contains("400 Bad Request"));
    }

    #[tokio::test]
    async fn read_request_body_content_length_regression() {
        let headers = b"Content-Length: 5\r\n\r\n";
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(b"hello").await.unwrap();
        drop(client);
        let mut stream = server;
        let body = read_request_body(&mut stream, headers, &[])
            .await
            .unwrap()
            .expect("body");
        assert_eq!(body, b"hello");
    }

    #[tokio::test]
    async fn read_request_body_chunked_uses_buffered_prefix() {
        let headers = b"Transfer-Encoding: chunked\r\n\r\n";
        let buffered = b"5\r\nhel";
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(b"lo\r\n0\r\n\r\n").await.unwrap();
        drop(client);
        let mut stream = server;
        let body = read_request_body(&mut stream, headers, buffered)
            .await
            .unwrap()
            .expect("body");
        assert_eq!(body, b"hello");
    }

    #[tokio::test]
    async fn read_request_body_rejects_excessive_trailers() {
        let headers = b"Transfer-Encoding: chunked\r\n\r\n";
        let mut payload = String::from("0\r\n");
        for i in 0..=MAX_CHUNK_TRAILER_LINES {
            payload.push_str(&format!("X-Trailer-{i}: 1\r\n"));
        }
        payload.push_str("\r\n");
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        client.write_all(payload.as_bytes()).await.unwrap();
        let read_task =
            tokio::spawn(async move { read_request_body(&mut server, headers, &[]).await });
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let result = read_task.await.unwrap().unwrap();
        assert!(result.is_none());
        let text = String::from_utf8_lossy(&response);
        assert!(text.contains("400 Bad Request"));
    }

    #[test]
    fn test_parse_upstream_url_https() {
        let (scheme, host, port, path) =
            parse_upstream_url("https://api.openai.com/v1/chat/completions").unwrap();
        assert_eq!(scheme, UpstreamScheme::Https);
        assert_eq!(host, "api.openai.com");
        assert_eq!(port, 443);
        assert_eq!(path, "/v1/chat/completions");
    }

    #[test]
    fn test_parse_upstream_url_http_with_port() {
        let (scheme, host, port, path) = parse_upstream_url("http://localhost:8080/api").unwrap();
        assert_eq!(scheme, UpstreamScheme::Http);
        assert_eq!(host, "localhost");
        assert_eq!(port, 8080);
        assert_eq!(path, "/api");
    }

    #[test]
    fn test_parse_upstream_url_no_path() {
        let (scheme, host, port, path) = parse_upstream_url("https://api.anthropic.com").unwrap();
        assert_eq!(scheme, UpstreamScheme::Https);
        assert_eq!(host, "api.anthropic.com");
        assert_eq!(port, 443);
        assert_eq!(path, "/");
    }

    #[test]
    fn test_parse_upstream_url_invalid_scheme() {
        assert!(parse_upstream_url("ftp://example.com").is_err());
    }

    #[test]
    fn test_validate_http_upstream_target_rejects_non_local_host() {
        let err = validate_http_upstream_target(UpstreamScheme::Http, "api.example.com", &[])
            .expect_err("non-local http upstream should be rejected");
        assert!(err.contains("refusing insecure http upstream"));
    }

    #[test]
    fn test_validate_http_upstream_target_allows_loopback() {
        let loopback = [SocketAddr::from(([127, 0, 0, 1], 8080))];
        assert!(validate_http_upstream_target(UpstreamScheme::Http, "127.0.0.1", &[]).is_ok());
        assert!(validate_http_upstream_target(UpstreamScheme::Http, "::1", &[]).is_ok());
        assert!(
            validate_http_upstream_target(UpstreamScheme::Http, "localhost", &loopback).is_ok()
        );
    }

    #[test]
    fn test_validate_http_upstream_target_rejects_unspecified_addresses() {
        let unspecified = [SocketAddr::from(([0, 0, 0, 0], 8080))];
        let err = validate_http_upstream_target(UpstreamScheme::Http, "0.0.0.0", &[])
            .expect_err("unspecified http upstream should be rejected");
        assert!(err.contains("loopback addresses"));

        let err = validate_http_upstream_target(UpstreamScheme::Http, "localhost", &unspecified)
            .expect_err("localhost resolving to unspecified should be rejected");
        assert!(err.contains("loopback addresses"));
    }

    #[test]
    fn test_validate_http_upstream_target_rejects_localhost_resolving_non_loopback() {
        let poisoned = [SocketAddr::from(([203, 0, 113, 10], 8080))];
        let err = validate_http_upstream_target(UpstreamScheme::Http, "localhost", &poisoned)
            .expect_err("localhost resolving off-host should be rejected");
        assert!(err.contains("refusing insecure http upstream"));
    }

    #[test]
    fn test_format_host_header_uses_port_for_non_default_http() {
        assert_eq!(
            format_host_header(UpstreamScheme::Http, "localhost", 8080),
            "localhost:8080"
        );
    }

    #[test]
    fn test_format_host_header_omits_default_https_port() {
        assert_eq!(
            format_host_header(UpstreamScheme::Https, "api.openai.com", 443),
            "api.openai.com"
        );
    }

    #[test]
    fn test_format_host_header_brackets_ipv6() {
        assert_eq!(
            format_host_header(UpstreamScheme::Http, "::1", 8080),
            "[::1]:8080"
        );
    }

    // Status-line parsing moved to `crate::forward` along with the upstream
    // response-streaming pipeline; coverage continues there.

    // ============================================================================
    // URL Path Injection Mode Tests
    // ============================================================================

    #[test]
    fn test_validate_phantom_token_in_path_valid() {
        let token = Zeroizing::new("session123".to_string());
        let path = "/bot/session123/getMe";
        let pattern = "/bot/{}/";
        assert!(validate_phantom_token_in_path(path, pattern, &token).is_ok());
    }

    #[test]
    fn test_validate_phantom_token_in_path_invalid() {
        let token = Zeroizing::new("session123".to_string());
        let path = "/bot/wrong_token/getMe";
        let pattern = "/bot/{}/";
        assert!(validate_phantom_token_in_path(path, pattern, &token).is_err());
    }

    #[test]
    fn test_validate_phantom_token_in_path_missing() {
        let token = Zeroizing::new("session123".to_string());
        let path = "/api/getMe";
        let pattern = "/bot/{}/";
        assert!(validate_phantom_token_in_path(path, pattern, &token).is_err());
    }

    #[test]
    fn test_transform_url_path_basic() {
        let credential = Zeroizing::new("real_token".to_string());
        let path = "/bot/phantom_token/getMe";
        let pattern = "/bot/{}/";
        let replacement = "/bot/{}/";
        let result = transform_url_path(path, pattern, replacement, &credential).unwrap();
        assert_eq!(result, "/bot/real_token/getMe");
    }

    #[test]
    fn test_transform_url_path_different_replacement() {
        let credential = Zeroizing::new("real_token".to_string());
        let path = "/api/v1/phantom_token/chat";
        let pattern = "/api/v1/{}/";
        let replacement = "/v2/bot/{}/";
        let result = transform_url_path(path, pattern, replacement, &credential).unwrap();
        assert_eq!(result, "/v2/bot/real_token/chat");
    }

    #[test]
    fn test_transform_url_path_no_trailing_slash() {
        let credential = Zeroizing::new("real_token".to_string());
        let path = "/bot/phantom_token";
        let pattern = "/bot/{}";
        let replacement = "/bot/{}";
        let result = transform_url_path(path, pattern, replacement, &credential).unwrap();
        assert_eq!(result, "/bot/real_token");
    }

    // ============================================================================
    // Query Param Injection Mode Tests
    // ============================================================================

    #[test]
    fn test_validate_phantom_token_in_query_valid() {
        let token = Zeroizing::new("session123".to_string());
        let path = "/api/data?api_key=session123&other=value";
        assert!(validate_phantom_token_in_query(path, "api_key", &token).is_ok());
    }

    #[test]
    fn test_validate_phantom_token_in_query_invalid() {
        let token = Zeroizing::new("session123".to_string());
        let path = "/api/data?api_key=wrong_token";
        assert!(validate_phantom_token_in_query(path, "api_key", &token).is_err());
    }

    #[test]
    fn test_validate_phantom_token_in_query_missing_param() {
        let token = Zeroizing::new("session123".to_string());
        let path = "/api/data?other=value";
        assert!(validate_phantom_token_in_query(path, "api_key", &token).is_err());
    }

    #[test]
    fn test_validate_phantom_token_in_query_no_query_string() {
        let token = Zeroizing::new("session123".to_string());
        let path = "/api/data";
        assert!(validate_phantom_token_in_query(path, "api_key", &token).is_err());
    }

    #[test]
    fn test_validate_phantom_token_in_query_url_encoded() {
        let token = Zeroizing::new("token with spaces".to_string());
        let path = "/api/data?api_key=token%20with%20spaces";
        assert!(validate_phantom_token_in_query(path, "api_key", &token).is_ok());
    }

    #[test]
    fn test_transform_query_param_add_to_no_query() {
        let credential = Zeroizing::new("real_key".to_string());
        let path = "/api/data";
        let result = transform_query_param(path, "api_key", &credential).unwrap();
        assert_eq!(result, "/api/data?api_key=real_key");
    }

    #[test]
    fn test_transform_query_param_add_to_existing_query() {
        let credential = Zeroizing::new("real_key".to_string());
        let path = "/api/data?other=value";
        let result = transform_query_param(path, "api_key", &credential).unwrap();
        assert_eq!(result, "/api/data?other=value&api_key=real_key");
    }

    #[test]
    fn test_transform_query_param_replace_existing() {
        let credential = Zeroizing::new("real_key".to_string());
        let path = "/api/data?api_key=phantom&other=value";
        let result = transform_query_param(path, "api_key", &credential).unwrap();
        assert_eq!(result, "/api/data?api_key=real_key&other=value");
    }

    #[test]
    fn test_transform_query_param_url_encodes_special_chars() {
        let credential = Zeroizing::new("key with spaces".to_string());
        let path = "/api/data";
        let result = transform_query_param(path, "api_key", &credential).unwrap();
        assert_eq!(result, "/api/data?api_key=key%20with%20spaces");
    }

    #[test]
    fn test_validate_phantom_token_uses_proxy_mode_over_upstream_mode() {
        let token = Zeroizing::new("session123".to_string());
        let header = b"Authorization: Bearer session123\r\n\r\n";
        let path = "/api/data?api_key=wrong";

        // Simulate split config where proxy-side mode is header while upstream
        // mode might be query_param.
        let result = validate_phantom_token_for_mode(
            &InjectMode::Header,
            header,
            path,
            "Authorization",
            None,
            Some("api_key"),
            &token,
        );

        assert!(result.is_ok());
    }

    #[test]
    fn test_transform_path_uses_upstream_mode_independently() {
        let credential = Zeroizing::new("real_key".to_string());
        let path = "/api/data?api_key=phantom";

        // Simulate split config where upstream mode is query_param.
        let transformed = transform_path_for_mode(
            &InjectMode::QueryParam,
            path,
            None,
            None,
            Some("api_key"),
            &credential,
        )
        .expect("query-param transform should succeed");

        assert_eq!(transformed, "/api/data?api_key=real_key");
    }

    // ========================================================================
    // Proxy artifact stripping tests
    // ========================================================================

    #[test]
    fn test_strip_proxy_path_token_basic() {
        // Pattern: /{}/  — token is the first path segment
        let result = strip_proxy_path_token("/PHANTOM123/api/v1/pods", "/{}/");
        assert_eq!(result, "/api/v1/pods");
    }

    #[test]
    fn test_strip_proxy_path_token_nested_pattern() {
        // Pattern: /auth/{}/  — token is in a nested segment
        let result = strip_proxy_path_token("/auth/PHANTOM123/api/v1/pods", "/auth/{}/");
        assert_eq!(result, "/api/v1/pods");
    }

    #[test]
    fn test_strip_proxy_path_token_no_trailing_slash() {
        // Pattern: /{}  — token at end of path with no trailing content
        let result = strip_proxy_path_token("/PHANTOM123", "/{}");
        assert_eq!(result, "/");
    }

    #[test]
    fn test_strip_proxy_path_token_preserves_query() {
        // Pattern: /{}/  — should preserve query string after stripping
        let result = strip_proxy_path_token("/PHANTOM123/api?limit=10", "/{}/");
        assert_eq!(result, "/api?limit=10");
    }

    #[test]
    fn test_strip_proxy_path_token_no_match() {
        // Pattern doesn't match — return path unchanged
        let result = strip_proxy_path_token("/api/v1/pods", "/auth/{}/");
        assert_eq!(result, "/api/v1/pods");
    }

    #[test]
    fn test_strip_proxy_path_token_mid_path_slash_join() {
        // Token in the middle: before="/api" after="data" must join with "/"
        let result = strip_proxy_path_token("/api/k8s/PHANTOM/data", "/k8s/{}/");
        assert_eq!(result, "/api/data");
    }

    #[test]
    fn test_strip_proxy_path_token_no_double_slash() {
        // Before ends with "/" and after starts with "/" — collapse to one
        let result = strip_proxy_path_token("/prefix/PHANTOM//suffix", "/prefix/{}/");
        assert_eq!(result, "/suffix");
    }

    #[test]
    fn test_strip_proxy_query_param_only_param() {
        let result = strip_proxy_query_param("/api/v1/pods?token=PHANTOM123", "token");
        assert_eq!(result, "/api/v1/pods");
    }

    #[test]
    fn test_strip_proxy_query_param_with_other_params() {
        let result = strip_proxy_query_param("/api/v1/pods?token=PHANTOM123&limit=10", "token");
        assert_eq!(result, "/api/v1/pods?limit=10");
    }

    #[test]
    fn test_strip_proxy_query_param_middle() {
        let result =
            strip_proxy_query_param("/api/v1/pods?limit=10&token=PHANTOM123&watch=true", "token");
        assert_eq!(result, "/api/v1/pods?limit=10&watch=true");
    }

    #[test]
    fn test_strip_proxy_query_param_no_match() {
        let result = strip_proxy_query_param("/api/v1/pods?limit=10", "token");
        assert_eq!(result, "/api/v1/pods?limit=10");
    }

    #[test]
    fn test_strip_proxy_query_param_no_query_string() {
        let result = strip_proxy_query_param("/api/v1/pods", "token");
        assert_eq!(result, "/api/v1/pods");
    }

    #[test]
    fn test_strip_proxy_artifacts_same_mode_noop() {
        // When proxy and upstream use the same mode, no stripping (upstream transform handles it)
        let path = "/PHANTOM123/api/v1/pods";
        let result = strip_proxy_artifacts(
            path,
            &InjectMode::UrlPath,
            &InjectMode::UrlPath,
            Some("/{}/"),
            None,
        );
        assert_eq!(result, path);
    }

    #[test]
    fn test_strip_proxy_artifacts_url_path_to_header() {
        // Proxy uses url_path, upstream uses header — must strip path token
        let result = strip_proxy_artifacts(
            "/PHANTOM123/api/v1/pods",
            &InjectMode::UrlPath,
            &InjectMode::Header,
            Some("/{}/"),
            None,
        );
        assert_eq!(result, "/api/v1/pods");
    }

    #[test]
    fn test_strip_proxy_artifacts_query_param_to_header() {
        // Proxy uses query_param, upstream uses header — must strip query param
        let result = strip_proxy_artifacts(
            "/api/v1/pods?token=PHANTOM123",
            &InjectMode::QueryParam,
            &InjectMode::Header,
            None,
            Some("token"),
        );
        assert_eq!(result, "/api/v1/pods");
    }

    #[test]
    fn test_strip_proxy_artifacts_header_to_query_param() {
        // Proxy uses header, upstream uses query_param — no URL artifacts to strip
        let path = "/api/v1/pods";
        let result = strip_proxy_artifacts(
            path,
            &InjectMode::Header,
            &InjectMode::QueryParam,
            None,
            None,
        );
        assert_eq!(result, path);
    }

    #[test]
    fn test_end_to_end_url_path_proxy_header_upstream() {
        // Full flow: proxy validates via url_path, upstream injects via header.
        // The path token must be stripped before forwarding.
        let token = Zeroizing::new("session456".to_string());
        let credential = Zeroizing::new("real_bearer_token".to_string());
        let path = "/session456/api/v1/namespaces";

        // 1. Proxy-side validation succeeds
        assert!(
            validate_phantom_token_for_mode(
                &InjectMode::UrlPath,
                b"\r\n\r\n", // no auth header needed for url_path mode
                path,
                "Authorization",
                Some("/{}/"),
                None,
                &token,
            )
            .is_ok()
        );

        // 2. Strip proxy artifacts
        let cleaned = strip_proxy_artifacts(
            path,
            &InjectMode::UrlPath,
            &InjectMode::Header,
            Some("/{}/"),
            None,
        );
        assert_eq!(cleaned, "/api/v1/namespaces");

        // 3. Upstream transform (header mode = no path change)
        let transformed =
            transform_path_for_mode(&InjectMode::Header, &cleaned, None, None, None, &credential)
                .unwrap();
        assert_eq!(transformed, "/api/v1/namespaces");
    }

    #[test]
    fn test_end_to_end_query_param_proxy_header_upstream() {
        // Full flow: proxy validates via query_param, upstream injects via header.
        let token = Zeroizing::new("session789".to_string());
        let credential = Zeroizing::new("real_bearer_token".to_string());
        let path = "/api/v1/pods?token=session789&limit=100";

        // 1. Proxy-side validation succeeds
        assert!(
            validate_phantom_token_for_mode(
                &InjectMode::QueryParam,
                b"\r\n\r\n",
                path,
                "Authorization",
                None,
                Some("token"),
                &token,
            )
            .is_ok()
        );

        // 2. Strip proxy artifacts
        let cleaned = strip_proxy_artifacts(
            path,
            &InjectMode::QueryParam,
            &InjectMode::Header,
            None,
            Some("token"),
        );
        assert_eq!(cleaned, "/api/v1/pods?limit=100");

        // 3. Upstream transform (header mode = no path change)
        let transformed =
            transform_path_for_mode(&InjectMode::Header, &cleaned, None, None, None, &credential)
                .unwrap();
        assert_eq!(transformed, "/api/v1/pods?limit=100");
    }

    #[derive(Debug)]
    struct RecordingCaptureBackend {
        secret: String,
        captured_paths: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl crate::capture::CredentialCaptureBackend for RecordingCaptureBackend {
        fn capture(
            &self,
            request: crate::capture::CredentialCaptureRequest,
        ) -> std::result::Result<
            crate::capture::CredentialCaptureResponse,
            crate::capture::CredentialCaptureError,
        > {
            self.captured_paths
                .lock()
                .unwrap()
                .push(request.request_path);
            Ok(crate::capture::CredentialCaptureResponse {
                material: crate::capture::CredentialCaptureMaterial::Secret(Zeroizing::new(
                    self.secret.clone(),
                )),
                metadata: crate::capture::CredentialCaptureMetadata::default(),
            })
        }
    }

    async fn spawn_recording_http_upstream(
        status_line: &'static str,
    ) -> (u16, Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let recorded = Arc::clone(&recorded);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or("").to_string();
                    let auth = lines.find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("authorization")
                            .then(|| value.trim().to_string())
                    });
                    recorded.lock().unwrap().push((req_line, auth));
                    let response = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(response.as_bytes()).await;
                });
            }
        });
        (port, requests)
    }

    fn test_tls_configs() -> (tokio_rustls::TlsConnector, Arc<rustls::ClientConfig>) {
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let tls_config = Arc::new(config);
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&tls_config));
        (connector, tls_config)
    }

    async fn run_reverse_request(
        request_line: &str,
        headers: &[u8],
        ctx: &ReverseProxyCtx<'_>,
    ) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let mut client = client.unwrap();
        let (mut server, _) = server.unwrap();
        handle_reverse_proxy(request_line, &mut server, headers, ctx, &[])
            .await
            .unwrap();
        drop(server);
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn reverse_proxy_url_path_token_allows_matching_endpoint_and_enforces_auth() {
        let (upstream_port, upstream_requests) =
            spawn_recording_http_upstream("204 No Content").await;
        let (connector, tls_config) = test_tls_configs();
        let route: crate::config::RouteConfig = serde_json::from_value(serde_json::json!({
            "prefix": "fixture",
            "upstream": format!("http://127.0.0.1:{upstream_port}"),
            "credential_key": "cmd://fixture",
            "inject_mode": "header",
            "inject_header": "Authorization",
            "credential_format": "Bearer {}",
            "proxy": {
                "inject_mode": "url_path",
                "path_pattern": "/{}/"
            },
            "endpoint_rules": [
                {"method": "GET", "path": "/api/system/status"}
            ]
        }))
        .unwrap();
        let routes = [route];
        let route_store = RouteStore::load(&routes).await.unwrap();
        let credential_store = CredentialStore::load_with_diagnostics(&routes, &connector, None)
            .await
            .unwrap()
            .store;
        let captured_paths = Arc::new(std::sync::Mutex::new(Vec::new()));
        let capture_backend: Arc<dyn CredentialCaptureBackend> =
            Arc::new(RecordingCaptureBackend {
                secret: "fixture-upstream-value".to_string(),
                captured_paths: Arc::clone(&captured_paths),
            });
        let session_token = Zeroizing::new("fixture-session-value".to_string());
        let filter = ProxyFilter::allow_all();
        let pool = crate::pool::UpstreamPool::new(Arc::clone(&tls_config), false);
        let audit_log = audit::new_audit_log();
        let ctx = ReverseProxyCtx {
            route_store: &route_store,
            credential_store: &credential_store,
            session_token: &session_token,
            require_auth: true,
            filter: &filter,
            tls_connector: &connector,
            default_tls_config: &tls_config,
            upstream_pool: &pool,
            audit_log: Some(&audit_log),
            approval_backends: None,
            credential_capture_backend: Some(capture_backend),
        };
        let headers = b"Host: 127.0.0.1\r\nConnection: close\r\n\r\n";

        // 1. Valid session token + allowed endpoint succeeds and forwards stripped path.
        let resp = run_reverse_request(
            "GET /fixture/fixture-session-value/api/system/status HTTP/1.1",
            headers,
            &ctx,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 204"),
            "allowed endpoint with valid URL session token must succeed, got: {resp:?}"
        );
        {
            let seen = upstream_requests.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, "GET /api/system/status HTTP/1.1");
            assert_eq!(seen[0].1.as_deref(), Some("Bearer fixture-upstream-value"));
        }
        assert_eq!(
            *captured_paths.lock().unwrap(),
            vec!["/api/system/status".to_string()],
            "capture backend must receive stripped upstream path without session token"
        );

        // 2. Valid session token + disallowed endpoint is denied without calling capture or upstream.
        let resp = run_reverse_request(
            "GET /fixture/fixture-session-value/api/admin HTTP/1.1",
            headers,
            &ctx,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "disallowed endpoint must return 403, got: {resp:?}"
        );

        // 3. Missing session token returns 401 (not 403).
        let resp =
            run_reverse_request("GET /fixture/api/system/status HTTP/1.1", headers, &ctx).await;
        assert!(
            resp.starts_with("HTTP/1.1 401"),
            "missing session token must return 401, got: {resp:?}"
        );

        // 4. Invalid session token returns 401 (not 403).
        let resp = run_reverse_request(
            "GET /fixture/wrong-session-value/api/system/status HTTP/1.1",
            headers,
            &ctx,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 401"),
            "wrong session token must return 401, got: {resp:?}"
        );

        // Neither rejected request reached upstream or invoked capture again.
        assert_eq!(upstream_requests.lock().unwrap().len(), 1);
        assert_eq!(captured_paths.lock().unwrap().len(), 1);

        // Audit events must never record the session token.
        let events = audit::drain_audit_events(&audit_log);
        for event in &events {
            if let Some(ref p) = event.path {
                assert!(
                    !p.contains("fixture-session-value"),
                    "audit path leaked session token: {p}"
                );
            }
            if let Some(ref r) = event.reason {
                assert!(
                    !r.contains("fixture-session-value"),
                    "audit reason leaked session token: {r}"
                );
            }
        }
    }

    #[tokio::test]
    async fn reverse_proxy_url_path_token_enforces_deny_and_host_endpoint_policies() {
        let (upstream_port, upstream_requests) = spawn_recording_http_upstream("200 OK").await;
        let (connector, tls_config) = test_tls_configs();
        let upstream = format!("http://127.0.0.1:{upstream_port}");
        let cred_route: crate::config::RouteConfig = serde_json::from_value(serde_json::json!({
            "prefix": "svc",
            "upstream": upstream,
            "inject_mode": "header",
            "inject_header": "Authorization",
            "proxy": {
                "inject_mode": "url_path",
                "path_pattern": "/{}/"
            },
            "endpoint_policy": {
                "deny": [{"method": "DELETE", "path": "/api/admin/**"}],
                "allow": [{"method": "*", "path": "/**"}]
            }
        }))
        .unwrap();
        let host_ep_route: crate::config::RouteConfig = serde_json::from_value(serde_json::json!({
            "prefix": "_ep_127.0.0.1",
            "upstream": upstream,
            "endpoint_policy": {
                "deny": [{"method": "POST", "path": "/api/restricted/**"}],
                "default": {"decision": "allow"}
            }
        }))
        .unwrap();
        let route_store = RouteStore::load(&[cred_route, host_ep_route])
            .await
            .unwrap();
        let mut credential_store = CredentialStore::empty();
        credential_store.insert_for_test(
            "svc".to_string(),
            LoadedCredential {
                inject_mode: InjectMode::Header,
                proxy_inject_mode: InjectMode::UrlPath,
                raw_credential: Zeroizing::new("real-secret".to_string()),
                header_name: "Authorization".to_string(),
                proxy_header_name: "Authorization".to_string(),
                header_value: Zeroizing::new("Bearer real-secret".to_string()),
                extra_headers: Vec::new(),
                path_pattern: None,
                proxy_path_pattern: Some("/{}/".to_string()),
                path_replacement: None,
                query_param_name: None,
                proxy_query_param_name: None,
            },
        );
        let session_token = Zeroizing::new("session-tok".to_string());
        let filter = ProxyFilter::allow_all();
        let pool = crate::pool::UpstreamPool::new(Arc::clone(&tls_config), false);
        let audit_log = audit::new_audit_log();
        let ctx = ReverseProxyCtx {
            route_store: &route_store,
            credential_store: &credential_store,
            session_token: &session_token,
            require_auth: true,
            filter: &filter,
            tls_connector: &connector,
            default_tls_config: &tls_config,
            upstream_pool: &pool,
            audit_log: Some(&audit_log),
            approval_backends: None,
            credential_capture_backend: None,
        };
        let headers = b"Host: 127.0.0.1\r\nConnection: close\r\n\r\n";

        // Route deny rule must match the stripped path (not be bypassed by the token prefix).
        let resp = run_reverse_request(
            "DELETE /svc/session-tok/api/admin/users HTTP/1.1",
            headers,
            &ctx,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "route deny rule must block stripped path, got: {resp:?}"
        );

        // Host-level _ep_ deny rule must also match the stripped path.
        let resp = run_reverse_request(
            "POST /svc/session-tok/api/restricted/op HTTP/1.1",
            headers,
            &ctx,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "host _ep_ deny rule must block stripped path, got: {resp:?}"
        );

        // Ambiguous path after the session token segment must still be refused
        // when the method has a path-dependent policy rule.
        let resp = run_reverse_request(
            "DELETE /svc/session-tok/api/..%2fadmin/users HTTP/1.1",
            headers,
            &ctx,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "ambiguous path after token must be refused, got: {resp:?}"
        );

        // Allowed path succeeds and reaches upstream with real credential.
        let resp =
            run_reverse_request("GET /svc/session-tok/api/status HTTP/1.1", headers, &ctx).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "allowed path must succeed, got: {resp:?}"
        );

        {
            let seen = upstream_requests.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, "GET /api/status HTTP/1.1");
            assert_eq!(seen[0].1.as_deref(), Some("Bearer real-secret"));
        }

        let events = audit::drain_audit_events(&audit_log);
        for event in &events {
            if let Some(ref p) = event.path {
                assert!(
                    !p.contains("session-tok"),
                    "audit path leaked session token: {p}"
                );
            }
            if let Some(ref r) = event.reason {
                assert!(
                    !r.contains("session-tok"),
                    "audit reason leaked session token: {r}"
                );
            }
        }
    }

    #[tokio::test]
    async fn reverse_proxy_query_param_token_stripped_before_policy_and_audit() {
        let (upstream_port, upstream_requests) = spawn_recording_http_upstream("200 OK").await;
        let (connector, tls_config) = test_tls_configs();
        let route: crate::config::RouteConfig = serde_json::from_value(serde_json::json!({
            "prefix": "qsvc",
            "upstream": format!("http://127.0.0.1:{upstream_port}"),
            "inject_mode": "header",
            "inject_header": "Authorization",
            "proxy": {
                "inject_mode": "query_param",
                "query_param_name": "token"
            },
            "endpoint_rules": [
                {"method": "GET", "path": "/api/system/status"}
            ]
        }))
        .unwrap();
        let route_store = RouteStore::load(&[route]).await.unwrap();
        let mut credential_store = CredentialStore::empty();
        credential_store.insert_for_test(
            "qsvc".to_string(),
            LoadedCredential {
                inject_mode: InjectMode::Header,
                proxy_inject_mode: InjectMode::QueryParam,
                raw_credential: Zeroizing::new("real-secret".to_string()),
                header_name: "Authorization".to_string(),
                proxy_header_name: "Authorization".to_string(),
                header_value: Zeroizing::new("Bearer real-secret".to_string()),
                extra_headers: Vec::new(),
                path_pattern: None,
                proxy_path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                proxy_query_param_name: Some("token".to_string()),
            },
        );
        let session_token = Zeroizing::new("query-session-tok".to_string());
        let filter = ProxyFilter::allow_all();
        let pool = crate::pool::UpstreamPool::new(Arc::clone(&tls_config), false);
        let audit_log = audit::new_audit_log();
        let ctx = ReverseProxyCtx {
            route_store: &route_store,
            credential_store: &credential_store,
            session_token: &session_token,
            require_auth: true,
            filter: &filter,
            tls_connector: &connector,
            default_tls_config: &tls_config,
            upstream_pool: &pool,
            audit_log: Some(&audit_log),
            approval_backends: None,
            credential_capture_backend: None,
        };
        let headers = b"Host: 127.0.0.1\r\nConnection: close\r\n\r\n";

        let resp = run_reverse_request(
            "GET /qsvc/api/system/status?token=query-session-tok&limit=5 HTTP/1.1",
            headers,
            &ctx,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "allowed query-param token request must succeed, got: {resp:?}"
        );

        let resp = run_reverse_request(
            "GET /qsvc/api/system/status?limit=5 HTTP/1.1",
            headers,
            &ctx,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 401"),
            "missing query-param token must return 401, got: {resp:?}"
        );

        let resp = run_reverse_request("GET /qsvc/api/other?limit=5 HTTP/1.1", headers, &ctx).await;
        assert!(
            resp.starts_with("HTTP/1.1 401"),
            "missing query-param token on disallowed path must return 401, got: {resp:?}"
        );

        let resp = run_reverse_request(
            "GET /qsvc/api/other?token=query-session-tok HTTP/1.1",
            headers,
            &ctx,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "disallowed endpoint with valid query-param token must return 403, got: {resp:?}"
        );

        {
            let seen = upstream_requests.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, "GET /api/system/status?limit=5 HTTP/1.1");
            assert_eq!(seen[0].1.as_deref(), Some("Bearer real-secret"));
        }

        let events = audit::drain_audit_events(&audit_log);
        for event in &events {
            if let Some(ref p) = event.path {
                assert!(
                    !p.contains("query-session-tok"),
                    "audit path leaked query session token: {p}"
                );
            }
            if let Some(ref r) = event.reason {
                assert!(
                    !r.contains("query-session-tok"),
                    "audit reason leaked query session token: {r}"
                );
            }
        }
    }

    #[tokio::test]
    async fn reverse_proxy_same_mode_url_path_preserves_pattern_for_endpoint_rules() {
        let (upstream_port, upstream_requests) = spawn_recording_http_upstream("200 OK").await;
        let (connector, tls_config) = test_tls_configs();
        let route: crate::config::RouteConfig = serde_json::from_value(serde_json::json!({
            "prefix": "telegram",
            "upstream": format!("http://127.0.0.1:{upstream_port}"),
            "inject_mode": "url_path",
            "path_pattern": "/bot{}/",
            "endpoint_rules": [
                {"method": "GET", "path": "/bot*/getMe"}
            ]
        }))
        .unwrap();
        let route_store = RouteStore::load(&[route]).await.unwrap();
        let mut credential_store = CredentialStore::empty();
        credential_store.insert_for_test(
            "telegram".to_string(),
            LoadedCredential {
                inject_mode: InjectMode::UrlPath,
                proxy_inject_mode: InjectMode::UrlPath,
                raw_credential: Zeroizing::new("real-bot-token".to_string()),
                header_name: "Authorization".to_string(),
                proxy_header_name: "Authorization".to_string(),
                header_value: Zeroizing::new(String::new()),
                extra_headers: Vec::new(),
                path_pattern: Some("/bot{}/".to_string()),
                proxy_path_pattern: Some("/bot{}/".to_string()),
                path_replacement: None,
                query_param_name: None,
                proxy_query_param_name: None,
            },
        );
        let session_token = Zeroizing::new("session-bot-tok".to_string());
        let filter = ProxyFilter::allow_all();
        let pool = crate::pool::UpstreamPool::new(Arc::clone(&tls_config), false);
        let ctx = ReverseProxyCtx {
            route_store: &route_store,
            credential_store: &credential_store,
            session_token: &session_token,
            require_auth: true,
            filter: &filter,
            tls_connector: &connector,
            default_tls_config: &tls_config,
            upstream_pool: &pool,
            audit_log: None,
            approval_backends: None,
            credential_capture_backend: None,
        };
        let headers = b"Host: 127.0.0.1\r\nConnection: close\r\n\r\n";

        let resp = run_reverse_request(
            "GET /telegram/botsession-bot-tok/getMe HTTP/1.1",
            headers,
            &ctx,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "same-mode url_path allowed request must succeed, got: {resp:?}"
        );

        let resp = run_reverse_request(
            "GET /telegram/botsession-bot-tok/sendMessage HTTP/1.1",
            headers,
            &ctx,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "same-mode url_path disallowed request must return 403, got: {resp:?}"
        );

        let resp =
            run_reverse_request("GET /telegram/botwrong/getMe HTTP/1.1", headers, &ctx).await;
        assert!(
            resp.starts_with("HTTP/1.1 401"),
            "same-mode url_path wrong token must return 401, got: {resp:?}"
        );

        let seen = upstream_requests.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "GET /botreal-bot-token/getMe HTTP/1.1");
    }

    #[tokio::test]
    async fn reverse_proxy_url_path_token_with_phantom_format_and_no_auth_mode() {
        let (upstream_port, upstream_requests) =
            spawn_recording_http_upstream("204 No Content").await;
        let (connector, tls_config) = test_tls_configs();
        let route: crate::config::RouteConfig = serde_json::from_value(serde_json::json!({
            "prefix": "fixture",
            "upstream": format!("http://127.0.0.1:{upstream_port}"),
            "credential_key": "fixture_key",
            "inject_mode": "header",
            "inject_header": "Authorization",
            "phantom_format": "ph_{}",
            "proxy": {
                "inject_mode": "url_path",
                "path_pattern": "/{}/"
            },
            "endpoint_rules": [
                {"method": "GET", "path": "/api/system/status"}
            ]
        }))
        .unwrap();
        let route_store = RouteStore::load(&[route]).await.unwrap();
        let mut credential_store = CredentialStore::empty();
        credential_store.insert_for_test(
            "fixture".to_string(),
            LoadedCredential {
                inject_mode: InjectMode::Header,
                proxy_inject_mode: InjectMode::UrlPath,
                raw_credential: Zeroizing::new("real-secret".to_string()),
                header_name: "Authorization".to_string(),
                proxy_header_name: "Authorization".to_string(),
                header_value: Zeroizing::new("Bearer real-secret".to_string()),
                extra_headers: Vec::new(),
                path_pattern: None,
                proxy_path_pattern: Some("/{}/".to_string()),
                path_replacement: None,
                query_param_name: None,
                proxy_query_param_name: None,
            },
        );
        let session_token = Zeroizing::new("raw-tok".to_string());
        let filter = ProxyFilter::allow_all();
        let pool = crate::pool::UpstreamPool::new(Arc::clone(&tls_config), false);
        let headers = b"Host: 127.0.0.1\r\nConnection: close\r\n\r\n";

        // Auth enabled: requires rendered phantom_format token ("ph_raw-tok").
        let ctx_auth = ReverseProxyCtx {
            route_store: &route_store,
            credential_store: &credential_store,
            session_token: &session_token,
            require_auth: true,
            filter: &filter,
            tls_connector: &connector,
            default_tls_config: &tls_config,
            upstream_pool: &pool,
            audit_log: None,
            approval_backends: None,
            credential_capture_backend: None,
        };
        let resp = run_reverse_request(
            "GET /fixture/ph_raw-tok/api/system/status HTTP/1.1",
            headers,
            &ctx_auth,
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 204"), "got: {resp:?}");

        let resp = run_reverse_request(
            "GET /fixture/raw-tok/api/system/status HTTP/1.1",
            headers,
            &ctx_auth,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 401"),
            "bare token without phantom_format wrapper must fail auth, got: {resp:?}"
        );

        // Auth disabled (--no-auth): still strips token segment before evaluating policy.
        let ctx_no_auth = ReverseProxyCtx {
            require_auth: false,
            ..ctx_auth
        };
        let resp = run_reverse_request(
            "GET /fixture/placeholder/api/system/status HTTP/1.1",
            headers,
            &ctx_no_auth,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 204"),
            "no-auth mode must still strip URL token before endpoint policy, got: {resp:?}"
        );
        let resp = run_reverse_request(
            "GET /fixture/placeholder/api/forbidden HTTP/1.1",
            headers,
            &ctx_no_auth,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "no-auth mode must still deny non-matching endpoints, got: {resp:?}"
        );

        let seen = upstream_requests.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].0, "GET /api/system/status HTTP/1.1");
        assert_eq!(seen[1].0, "GET /api/system/status HTTP/1.1");
    }
}
