//! CONNECT-intercept entry point.
//!
//! Terminates TLS from the agent, reads the inner HTTP/1.1 request, and
//! dispatches it via [`crate::forward::forward_request`].
//!
//! Route selection for each inner request:
//!   - **1 match** — inject that route's managed credential.
//!   - **0 matches** — forward without credentials (passthrough).
//!   - **2+ matches** — reject as ambiguous (403).
//!
//! Auth is validated on the outer CONNECT `Proxy-Authorization` only;
//! inner requests are not required to carry a token.

use crate::audit;
use crate::aws::endpoints::SigningRegion;
use crate::capture::CredentialCaptureBackend;
use crate::config::{DEFAULT_MAX_REQUEST_BODY_BYTES, EndpointPolicyOutcome};
use crate::credential::CredentialStore;
use crate::error::{ProxyError, Result};
use crate::filter::ProxyFilter;
use crate::forward::{self, AuditCtx, UpstreamScheme, UpstreamSpec, UpstreamStrategy};
use crate::line_reader;
use crate::oauth_capture::OAuthCaptureStore;
use crate::reverse;
use crate::route::RouteStore;
use crate::tls_intercept::cert_cache::CertCache;
use crate::tls_intercept::{acceptor, h2_forward, websocket};
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

/// Header byte cap matching the outer proxy's `MAX_HEADER_SIZE` to keep the
/// memory ceiling consistent.
const MAX_HEADER_SIZE: usize = 64 * 1024;

/// Resolved upstream proxy for the intercept path.
///
/// When `Some`, the upstream leg of the intercepted request must chain
/// through the corporate proxy via CONNECT instead of connecting directly.
/// The caller ([`crate::server::handle_connection`]) is responsible for
/// deciding whether the target host should use the upstream proxy or route
/// direct (based on the bypass list).
#[derive(Clone, Copy)]
pub struct InterceptUpstreamProxy<'a> {
    /// `host:port` of the corporate proxy (e.g. `"proxy.corporate.com:80"`).
    pub proxy_addr: &'a str,
    /// Literal value for `Proxy-Authorization` sent to the corporate proxy,
    /// or `None` for unauthenticated proxies.
    pub proxy_auth_header: Option<&'a str>,
}

/// Select the upstream strategy based on whether an upstream proxy is
/// configured for this intercepted request.
///
/// When `upstream_proxy` is `Some`, returns [`UpstreamStrategy::ExternalProxy`]
/// to chain through the corporate proxy. Otherwise returns
/// [`UpstreamStrategy::Direct`] with the caller-provided resolved addresses.
pub fn select_upstream_strategy<'a>(
    upstream_proxy: &'a Option<InterceptUpstreamProxy<'a>>,
    resolved_addrs: &'a [std::net::SocketAddr],
) -> UpstreamStrategy<'a> {
    if let Some(proxy) = upstream_proxy {
        UpstreamStrategy::ExternalProxy {
            proxy_addr: proxy.proxy_addr,
            proxy_auth_header: proxy.proxy_auth_header,
        }
    } else {
        UpstreamStrategy::Direct { resolved_addrs }
    }
}

/// Select the h2 upstream TLS connector for an intercepted target.
///
/// HTTP/2 opens one upstream connection before individual request streams are
/// selected. To keep per-route TLS behavior aligned with the HTTP/1.1 path
/// without leaking an mTLS/client-cert config across unrelated routes, all
/// intercepted routes for the same upstream must agree on the TLS config.
pub(crate) fn select_h2_tls_connector_for_target(
    route_store: &RouteStore,
    host: &str,
    port: u16,
    default_connector: &tokio_rustls::TlsConnector,
) -> Result<(tokio_rustls::TlsConnector, String)> {
    let host_port = crate::route::format_host_port(host, port);
    let candidates = route_store.lookup_all_by_upstream(&host_port);
    let mut selected: Option<(Option<String>, Option<std::sync::Arc<rustls::ClientConfig>>)> = None;

    for (_, route) in candidates
        .iter()
        .copied()
        .filter(|(_, route)| route.requires_intercept)
    {
        let key = route.tls_config_key.clone();
        let config = route.tls_client_config.clone();
        match &selected {
            None => selected = Some((key, config)),
            Some((existing_key, _)) if existing_key == &key => {}
            Some(_) => {
                return Err(ProxyError::Config(format!(
                    "intercepted h2 routes for {} require different TLS configs; \
                     split the upstreams or disable h2 for this session",
                    host_port
                )));
            }
        }
    }

    match selected.and_then(|(key, config)| key.zip(config)) {
        Some((key, config)) => {
            let cache_key = format!("route:{}", key);
            Ok((h2_connector_from_config(&config), cache_key))
        }
        None => Ok((default_connector.clone(), "default".to_string())),
    }
}

fn h2_connector_from_config(
    config: &std::sync::Arc<rustls::ClientConfig>,
) -> tokio_rustls::TlsConnector {
    let mut config = (**config).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
}

/// Per-connection context passed to [`handle_intercept_connect`].
pub struct InterceptCtx<'a> {
    pub route_id: Option<&'a str>,
    pub host: &'a str,
    pub port: u16,
    pub route_store: Arc<RouteStore>,
    pub credential_store: Arc<CredentialStore>,
    pub oauth_capture_store: Arc<OAuthCaptureStore>,
    pub session_token: &'a Zeroizing<String>,
    pub cert_cache: Arc<CertCache>,
    pub tls_connector: &'a tokio_rustls::TlsConnector,
    pub tls_connector_h2: &'a tokio_rustls::TlsConnector,
    pub filter: &'a ProxyFilter,
    pub audit_log: Option<&'a audit::SharedAuditLog>,
    /// When `Some`, the upstream leg chains through an enterprise proxy
    /// instead of connecting directly to the target.
    pub upstream_proxy: Option<InterceptUpstreamProxy<'a>>,
    pub approval_backends: Option<crate::approval::ApprovalBackendRegistry>,
    pub credential_capture_backend: Option<Arc<dyn CredentialCaptureBackend>>,
    /// Optional nonce resolver for substituting command-mediation broker nonces
    /// (`nono_<hex>`) found in request header values before forwarding upstream.
    pub nonce_resolver: Option<Arc<dyn crate::token::NonceResolver>>,
    pub enable_h2: bool,
}

/// Handle a CONNECT request that matched a route requiring L7 visibility.
///
/// Caller responsibilities (already enforced in `server.rs`):
/// * Validate strict OUTER `Proxy-Authorization` against the session token.
/// * Confirm `route_store.has_intercept_route(host, port)`.
pub async fn handle_intercept_connect(stream: &mut TcpStream, ctx: InterceptCtx<'_>) -> Result<()> {
    debug!(
        "tls_intercept: accepting CONNECT to {}:{} for L7 inspection",
        ctx.host, ctx.port
    );

    // 200 to the agent before the inner TLS handshake.
    let response = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    stream.write_all(response).await?;
    stream.flush().await?;

    let server_config = acceptor::build_server_config(Arc::clone(&ctx.cert_cache), ctx.enable_h2)?;
    let tls_acceptor = TlsAcceptor::from(server_config);

    let mut tls_stream = match tls_acceptor.accept(&mut *stream).await {
        Ok(s) => s,
        Err(e) => {
            // Hard fail: never silently degrade. Agent sees a TLS error,
            // we record the failure with a sanitized rustls Display string.
            let reason = format!("tls handshake failed: {}", e);
            warn!(
                "tls_intercept: handshake failed for {}:{} — {}. \
                 {}",
                ctx.host,
                ctx.port,
                e,
                handshake_failure_hint(&e)
            );
            audit::log_denied(
                ctx.audit_log,
                audit::ProxyMode::ConnectIntercept,
                &audit::EventContext {
                    route_id: ctx.route_id,
                    auth_mechanism: Some(nono::undo::NetworkAuditAuthMechanism::ProxyAuthorization),
                    auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Succeeded),
                    denial_category: Some(
                        nono::undo::NetworkAuditDenialCategory::InterceptHandshakeFailed,
                    ),
                    ..audit::EventContext::default()
                },
                ctx.host,
                ctx.port,
                &reason,
            );
            return Ok(());
        }
    };

    // Acceptance event: the inner TLS handshake completed. Per-request L7
    // events are emitted by `forward_request` once we hand off below.
    audit::log_allowed(
        ctx.audit_log,
        audit::ProxyMode::ConnectIntercept,
        &audit::EventContext {
            route_id: ctx.route_id,
            auth_mechanism: Some(nono::undo::NetworkAuditAuthMechanism::ProxyAuthorization),
            auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Succeeded),
            ..audit::EventContext::default()
        },
        ctx.host,
        ctx.port,
        "CONNECT",
    );

    let alpn = tls_stream.get_ref().1.alpn_protocol();
    match alpn {
        Some(b"h2") => {
            debug!(
                "tls_intercept: h2 negotiated for {}:{}, using h2 forward path",
                ctx.host, ctx.port
            );
            if let Err(e) = h2_forward::forward_h2_connection(tls_stream, &ctx).await {
                debug!(
                    "tls_intercept: h2 forwarding failed for {}:{}: {}",
                    ctx.host, ctx.port, e
                );
            }
        }
        _ => {
            if let Err(e) = handle_inner_request(&mut tls_stream, &ctx).await {
                debug!(
                    "tls_intercept: inner-request handling failed for {}:{}: {}",
                    ctx.host, ctx.port, e
                );
            }
        }
    }
    Ok(())
}

/// TLS alerts do not always identify the client's precise verification error.
/// In particular, an EOF alone provides no evidence of certificate pinning.
fn handshake_failure_hint(error: &std::io::Error) -> &'static str {
    match error
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::AlertReceived(rustls::AlertDescription::CertificateExpired))
        | Some(rustls::Error::InvalidCertificate(rustls::CertificateError::Expired))
        | Some(rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYet))
        | Some(rustls::Error::InvalidCertificate(rustls::CertificateError::ExpiredContext {
            ..
        }))
        | Some(rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYetContext {
            ..
        })) => "Check client and proxy clocks and certificate validity/expiry.",
        _ => {
            "Check client TLS diagnostics, client/proxy clocks, certificate validity, and trust configuration."
        }
    }
}

/// The parts of an inner HTTP/1.1 request that have been read off the wire
/// but not yet acted on. Produced by [`parse_inner_request`] and consumed by
/// [`handle_inner_request`].
struct ParsedRequest {
    method: String,
    path: String,
    version: String,
    /// Raw header lines (excluding the request line and the blank terminator).
    header_bytes: Vec<u8>,
    /// Bytes already pulled into the `BufReader` buffer beyond the headers.
    buffered: Vec<u8>,
    /// Request body, pre-read when the upstream has an `aws_auth` route so
    /// the AWS operation can be resolved before policy evaluation.
    body: Option<Vec<u8>>,
}

/// Return the pre-read body if present, otherwise read it from the stream.
/// `selected_route_limit` includes the default cap when a route was selected.
async fn take_or_read_body<S>(
    stream: &mut S,
    req: &mut ParsedRequest,
    selected_route_limit: Option<usize>,
) -> Result<Option<Vec<u8>>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if let Some(body) = req.body.take() {
        return Ok(Some(body));
    }
    let limit = selected_route_limit.unwrap_or(DEFAULT_MAX_REQUEST_BODY_BYTES);
    if selected_route_limit.is_some() && !handle_expect_continue(stream, req, limit).await? {
        return Ok(None);
    }
    reverse::read_request_body(stream, &req.header_bytes, &req.buffered, limit).await
}

/// Append the re-framed `Content-Length` line for a serialized intercept
/// request.
///
/// `filter_headers` strips the client's framing headers (`Content-Length`,
/// chunked `Transfer-Encoding`) because the body is buffered and re-framed
/// upstream, so the length must be re-emitted here, after filtering. A
/// nonempty body always carries its actual byte count; an explicitly framed
/// empty body (a `Content-Length: 0` request or an empty chunked stream)
/// keeps its zero-length declaration — upstreams like BigQuery answer 411
/// when it is dropped. An unframed request (no length header at all) stays
/// unframed.
///
/// Shared by [`handle_inner_request`], [`handle_spiffe_intercept_request`],
/// and [`handle_inner_request_aws`] so the three serializers cannot diverge.
fn push_content_length(request: &mut String, original_headers: &[u8], body: &[u8]) {
    if !body.is_empty() || reverse::should_reframe_with_content_length(original_headers) {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
}

/// Apply the shared buffered-request expectation handling to the parsed request.
async fn handle_expect_continue<S>(
    stream: &mut S,
    req: &mut ParsedRequest,
    max_request_body_bytes: usize,
) -> Result<bool>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    match reverse::handle_expect_continue(
        stream,
        &req.version,
        &req.header_bytes,
        &req.buffered,
        max_request_body_bytes,
    )
    .await?
    {
        Some(std::borrow::Cow::Borrowed(_)) => Ok(true),
        Some(std::borrow::Cow::Owned(headers)) => {
            req.header_bytes = headers;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Denial reason for a wildcard-region AWS route whose host yields no valid
/// region. Names the route and host label only; never credentials.
fn aws_region_denial_reason(route: &str, host: &str) -> String {
    format!(
        "AWS route '{route}': host '{host}' is not a canonical \
         {{service}}.{{region}} AWS endpoint host on port 443 in the route partition"
    )
}

/// Calls [`ProxyFilter::check_host`] and handles the denial path.
///
/// On success returns the resolved addresses for use in [`select_upstream_strategy`].
/// On denial writes the 403, emits the audit event, and returns `Ok(None)` so
/// the caller can `return Ok(())` without duplicating the send/log boilerplate.
async fn resolve_upstream_or_deny<S>(
    stream: &mut S,
    ctx: &InterceptCtx<'_>,
    deny_event_ctx: audit::EventContext<'_>,
) -> Result<Option<Vec<std::net::SocketAddr>>>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let check = ctx.filter.check_host(ctx.host, ctx.port).await?;
    if !check.result.is_allowed() {
        let reason = check.result.reason();
        warn!("tls_intercept: upstream host denied by filter: {}", reason);
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::ConnectIntercept,
            &audit::EventContext {
                denial_category: Some(nono::undo::NetworkAuditDenialCategory::HostDenied),
                ..deny_event_ctx
            },
            ctx.host,
            ctx.port,
            &reason,
        );
        reverse::send_error_generic(stream, 403, "Forbidden").await?;
        return Ok(None);
    }
    Ok(Some(check.resolved_addrs))
}

/// Read and parse one inner HTTP/1.1 request from `stream`, returning the
/// request line components and raw header bytes as a [`ParsedRequest`].
///
/// Returns `Ok(None)` in two terminal-but-non-error cases that the caller
/// should treat as "nothing to do":
/// - The connection closed before a request line arrived (clean EOF).
/// - The headers exceeded [`MAX_HEADER_SIZE`]; a 431 has been sent and the
///   connection should be dropped.
async fn parse_inner_request<S>(stream: &mut S) -> Result<Option<ParsedRequest>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf_reader = BufReader::new(&mut *stream);
    let mut first_line = String::new();
    line_reader::read_line_limited_string(
        &mut buf_reader,
        &mut first_line,
        line_reader::MAX_HEADER_LINE_SIZE,
    )
    .await?;
    if first_line.is_empty() {
        return Ok(None);
    }

    let mut header_bytes = Vec::new();
    loop {
        let mut line = String::new();
        let n = line_reader::read_line_limited_string(
            &mut buf_reader,
            &mut line,
            line_reader::MAX_HEADER_LINE_SIZE,
        )
        .await?;
        if n == 0 || line.trim().is_empty() {
            break;
        }
        header_bytes.extend_from_slice(line.as_bytes());
        if header_bytes.len() > MAX_HEADER_SIZE {
            // Mirror the outer proxy's behaviour. We have to write into the
            // BufReader's inner stream — release it first.
            drop(buf_reader);
            stream
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                .await?;
            return Ok(None);
        }
    }
    let buffered = buf_reader.buffer().to_vec();
    drop(buf_reader);

    let first_line = first_line.trim_end();
    let (method, path, version) = parse_request_line(first_line)?;
    Ok(Some(ParsedRequest {
        method,
        path,
        version,
        header_bytes,
        buffered,
        body: None,
    }))
}

/// Outcome of endpoint-policy evaluation + route selection on the
/// CONNECT-intercept path. Shared by the HTTP/1.1 and HTTP/2 forwarders so the
/// two protocols cannot diverge in L7 authorization behavior.
pub(crate) enum RouteSelection<'a> {
    /// The request was rejected. The denial has already been audited; the
    /// caller must return the given HTTP status to the client and stop.
    Rejected(u16),
    /// Endpoint policy authorized the request. The selected route (if any) is
    /// the one whose credential should be injected; `None` means forward
    /// without credentials (passthrough).
    Selected(Option<SelectedRoute<'a>>),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct SelectedRoute<'a> {
    pub id: &'a str,
    pub route: &'a crate::route::LoadedRoute,
}

pub(crate) struct InterceptRouteRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub websocket_path: Option<&'a str>,
    /// Resolved AWS operation, set only when the body was pre-read for an
    /// upstream with an `aws_auth` route. `None` evaluates as `Unknown`.
    pub operation: Option<&'a crate::aws::operation::ResolvedOperation>,
}

/// Evaluate endpoint policy for every candidate route on an intercepted
/// upstream and select the route whose credential (if any) applies.
///
/// This is the single source of truth for per-request L7 authorization on the
/// CONNECT-intercept path, shared by both [`handle_inner_request`] (HTTP/1.1)
/// and [`super::h2_forward`] (HTTP/2). It must not be duplicated per protocol:
/// a divergence here is a security gap, since gRPC traffic would otherwise
/// bypass deny/approve/default-deny policies that the HTTP/1.1 path enforces.
///
/// `endpoint_policy` subsumes the legacy `endpoint_rules` (they are merged at
/// compile time in `route::LoadedRoute::load`), so it is the authoritative
/// source for allow / deny / approve decisions. The loop evaluates every
/// route and emits L7 audit records; `approve` outcomes are asked once, after
/// every `deny`, gate, and ambiguity check has passed (see
/// [`crate::endpoint_approval::authorize`]). Bucketing mirrors
/// `route::select_route` so a credential catch-all is not shadowed by a
/// passthrough endpoint route.
pub(crate) async fn select_intercept_route<'a>(
    route_store: &'a RouteStore,
    host: &str,
    port: u16,
    request: InterceptRouteRequest<'_>,
    audit_log: Option<&audit::SharedAuditLog>,
    approval_backends: Option<&crate::approval::ApprovalBackendRegistry>,
) -> RouteSelection<'a> {
    let method = request.method;
    let path = request.path;
    let host_port = format!("{}:{}", host.to_lowercase(), port);
    let candidates = route_store.lookup_all_by_upstream(&host_port);
    if candidates.is_empty() {
        warn!(
            "tls_intercept: no route for {} after intercept handshake",
            host_port
        );
        return RouteSelection::Rejected(502);
    }

    let mut matched_cred: Vec<(&str, &crate::route::LoadedRoute)> = Vec::new();
    let mut matched_passthrough: Vec<(&str, &crate::route::LoadedRoute)> = Vec::new();
    let mut catchall_cred: Vec<(&str, &crate::route::LoadedRoute)> = Vec::new();
    let mut catchall_passthrough: Vec<(&str, &crate::route::LoadedRoute)> = Vec::new();
    let mut has_endpoint_only_route = false;
    let mut endpoint_authorized = false;
    let mut ambiguous_path_refused = false;
    let mut endpoint_approvals: Vec<crate::endpoint_approval::PendingApproval<'_>> = Vec::new();
    let mut credential_approvals: Vec<crate::endpoint_approval::PendingApproval<'_>> = Vec::new();
    // The catch-all exemption for ambiguous paths is decided per route, but
    // which route is selected decides everything forwarded with the request:
    // a managed credential, redeemed phantoms, approvals, rate limits. A
    // route that refuses this path as ambiguous might match under another
    // reading of it and change that selection, whether or not it forwards a
    // credential itself. So the exemption holds only when no route on this
    // upstream refuses the path; otherwise every endpoint-constrained route
    // refuses it, exactly as before the exemption existed.
    let path_refused_as_ambiguous = candidates
        .iter()
        .any(|(_, route)| route.endpoint_policy.refuses_ambiguous_path(method, path));
    for (prefix, route) in &candidates {
        if request
            .websocket_path
            .is_some_and(|upgrade_path| !route.upgrade_rules.matches(upgrade_path))
        {
            continue;
        }
        if route.endpoint_policy.allows_all_without_l7() {
            if route.requires_managed_credential {
                catchall_cred.push((prefix, route));
            } else {
                catchall_passthrough.push((prefix, route));
            }
            continue;
        }
        // Only routes that resolve AWS operations may carry `operations`
        // rules; other routes are evaluated without an operation.
        let resolves_operation = route.resolves_aws_operation();
        let operation_name: Option<&str> = resolves_operation.then(|| {
            request
                .operation
                .map_or(crate::config::UNKNOWN_OPERATION, |op| op.name.as_str())
        });
        let operation_protocol: Option<&str> = request
            .operation
            .filter(|_| resolves_operation)
            .map(|op| op.protocol.as_str());
        let outcome = if path_refused_as_ambiguous {
            crate::config::CompiledEndpointPolicy::ambiguous_path_denial()
        } else {
            route
                .endpoint_policy
                .evaluate_request(&crate::config::EndpointRequest {
                    method,
                    path,
                    operation: operation_name,
                })
        };
        match outcome {
            EndpointPolicyOutcome::Allow { rule_label } => {
                audit::log_l7_policy_decision(
                    audit_log,
                    audit::ProxyMode::ConnectIntercept,
                    &audit::EventContext {
                        route_id: Some(prefix),
                        endpoint_operation: operation_name,
                        endpoint_protocol: operation_protocol,
                        endpoint_policy_action: Some("allow"),
                        endpoint_policy_rule: Some(&rule_label),
                        upstream: Some(&route.upstream),
                        ..audit::EventContext::default()
                    },
                    host,
                    Some(port),
                    method,
                    path,
                    nono::undo::NetworkAuditDecision::Allow,
                    "allow",
                    &rule_label,
                    None,
                );
                if route.requires_managed_credential {
                    matched_cred.push((prefix, route));
                } else {
                    matched_passthrough.push((prefix, route));
                    endpoint_authorized = true;
                }
            }
            EndpointPolicyOutcome::Approve {
                backend,
                reason,
                timeout_secs,
                rule_label,
            } => {
                // Asked after every route is evaluated, so a `deny` on any
                // route refuses without prompting. Bucketed as if granted; a
                // refusal rejects the request below.
                // AWS wildcard-region routes show the derived region; a host
                // that yields none is denied before prompting.
                let aws_region = match &route.aws_wildcard {
                    Some(pattern) => {
                        match crate::aws::endpoints::derive_region(host, port, pattern) {
                            Some(region) => Some(region),
                            None => {
                                let concrete_upstream = format!(
                                    "https://{}",
                                    reverse::format_host_header(UpstreamScheme::Https, host, port)
                                );
                                let deny_reason = aws_region_denial_reason(prefix, host);
                                warn!("tls_intercept: {}", deny_reason);
                                audit::log_denied(
                                    audit_log,
                                    audit::ProxyMode::ConnectIntercept,
                                    &audit::EventContext {
                                        denial_category: Some(
                                            nono::undo::NetworkAuditDenialCategory::HostDenied,
                                        ),
                                        route_id: Some(prefix),
                                        upstream: Some(&concrete_upstream),
                                        ..audit::EventContext::default()
                                    },
                                    host,
                                    port,
                                    &deny_reason,
                                );
                                return RouteSelection::Rejected(403);
                            }
                        }
                    }
                    None => None,
                };
                let approval = crate::endpoint_approval::PendingApproval {
                    route_id: prefix,
                    upstream: &route.upstream,
                    backend,
                    reason,
                    timeout_secs,
                    rule_label,
                    // Credential-route approvals stay one-shot.
                    session_scope: !route.requires_managed_credential,
                    aws_region,
                    operation: operation_name,
                    operation_protocol,
                };
                if route.requires_managed_credential {
                    credential_approvals.push(approval);
                    matched_cred.push((prefix, route));
                } else {
                    endpoint_approvals.push(approval);
                    matched_passthrough.push((prefix, route));
                    endpoint_authorized = true;
                }
            }
            EndpointPolicyOutcome::Deny { reason, rule_label } => {
                // A legacy `endpoint_rules` allow-list compiles to a
                // non-explicit default-deny policy. When the request path is
                // not in that list the route simply does not apply — it must
                // not hard-deny the whole request, because another route
                // sharing this upstream may still authorize and inject a
                // credential. Mirror `route::select_route`: drop a managed-
                // credential route, or let a credential-less endpoint-only
                // (`_ep_`) route gate the request via `has_endpoint_only_route`
                // so the post-loop check produces the 403 only when nothing
                // authorized it. Explicit endpoint policies keep their
                // authoritative hard-deny below.
                if !route.endpoint_policy.is_explicit() {
                    if !route.requires_managed_credential {
                        has_endpoint_only_route = true;
                        ambiguous_path_refused |=
                            rule_label == crate::config::AMBIGUOUS_PATH_RULE_LABEL;
                    }
                    continue;
                }
                let deny_reason = reason.unwrap_or("endpoint denied by policy");
                audit::log_l7_policy_decision(
                    audit_log,
                    audit::ProxyMode::ConnectIntercept,
                    &audit::EventContext {
                        route_id: Some(prefix),
                        endpoint_operation: operation_name,
                        endpoint_protocol: operation_protocol,
                        denial_category: Some(
                            nono::undo::NetworkAuditDenialCategory::EndpointPolicy,
                        ),
                        endpoint_policy_action: Some("deny"),
                        endpoint_policy_rule: Some(&rule_label),
                        upstream: Some(&route.upstream),
                        ..audit::EventContext::default()
                    },
                    host,
                    Some(port),
                    method,
                    path,
                    nono::undo::NetworkAuditDecision::Deny,
                    "deny",
                    &rule_label,
                    Some(deny_reason),
                );
                return RouteSelection::Rejected(403);
            }
        }
    }

    // A credential catch-all must not be shadowed by an endpoint-only route that
    // gated the request but failed authorization. Mirrors `route::select_route`.
    if has_endpoint_only_route && !endpoint_authorized {
        let reason = format!(
            "endpoint rules denied {} {}: {} on {}:{}",
            method,
            path,
            crate::config::endpoint_rules_denial_cause(ambiguous_path_refused),
            host,
            port
        );
        warn!("tls_intercept: {}", reason);
        audit::log_denied(
            audit_log,
            audit::ProxyMode::ConnectIntercept,
            &audit::EventContext {
                denial_category: Some(nono::undo::NetworkAuditDenialCategory::EndpointPolicy),
                ..audit::EventContext::default()
            },
            host,
            port,
            &reason,
        );
        return RouteSelection::Rejected(403);
    }

    // Ambiguity applies only to credential-injection routes within the active
    // layer; multiple endpoint-only authorization routes matching is fine.
    let credential_layer: &[(&str, &crate::route::LoadedRoute)] = if matched_cred.is_empty() {
        &catchall_cred
    } else {
        &matched_cred
    };
    if credential_layer.len() > 1 {
        let names: Vec<&str> = credential_layer.iter().map(|(p, _)| *p).collect();
        let reason = format!(
            "ambiguous route: {} {} matched {} credential routes: {:?}. \
             Narrow endpoint rules so each request matches exactly one route.",
            method,
            path,
            names.len(),
            names
        );
        warn!("tls_intercept: {}", reason);
        audit::log_denied(
            audit_log,
            audit::ProxyMode::ConnectIntercept,
            &audit::EventContext {
                denial_category: Some(nono::undo::NetworkAuditDenialCategory::EndpointPolicy),
                ..audit::EventContext::default()
            },
            host,
            port,
            &reason,
        );
        return RouteSelection::Rejected(403);
    }

    let selected = credential_layer
        .first()
        .copied()
        .or_else(|| matched_passthrough.first().copied())
        .or_else(|| catchall_passthrough.first().copied());
    if request.websocket_path.is_some() && selected.is_none() {
        audit::log_denied(
            audit_log,
            audit::ProxyMode::ConnectIntercept,
            &audit::EventContext {
                denial_category: Some(nono::undo::NetworkAuditDenialCategory::UnsupportedUpgrade),
                ..audit::EventContext::default()
            },
            host,
            port,
            "no matching WebSocket upgrade rule",
        );
        return RouteSelection::Rejected(403);
    }
    // One prompt for the request even when both the endpoint-authorization
    // (`_ep_`) route and the credential route ask. `_ep_` approvals go first so
    // the prompt names the route that gates the request; `credential_route`
    // tells the operator whether a credential will be injected.
    if !endpoint_approvals.is_empty() || !credential_approvals.is_empty() {
        endpoint_approvals.append(&mut credential_approvals);
        let credential_route = selected
            .filter(|(_, route)| route.requires_managed_credential)
            .map(|(prefix, _)| prefix);
        let request_id_scope = format!("{host}-{port}");
        let upstream = if port == 443 {
            format!("https://{}", host.to_lowercase())
        } else {
            format!("https://{}:{}", host.to_lowercase(), port)
        };
        let audit_ctx = audit::EventContext::default();
        let target = crate::endpoint_approval::ApprovalTarget {
            method,
            path,
            upstream: &upstream,
            credential_route,
            audit_log,
            mode: audit::ProxyMode::ConnectIntercept,
            audit_ctx: &audit_ctx,
            audit_target: host,
            audit_port: Some(port),
            request_id_scope: &request_id_scope,
        };
        if !crate::endpoint_approval::authorize(approval_backends, &endpoint_approvals, &target)
            .await
        {
            return RouteSelection::Rejected(403);
        }
    }

    match selected.map(|(s, _)| s) {
        Some(svc) => debug!(
            "tls_intercept: selected route '{}' for {} {}",
            svc, method, path
        ),
        None => debug!(
            "tls_intercept: no endpoint_rules matched {} {}, forwarding without credentials",
            method, path
        ),
    }

    // Route request rate limit (RouteRateLimiter) for the selected route. Gate
    // the authorized request before credential injection and upstream
    // forwarding. Both the HTTP/1.1 and h2 intercept paths route through this
    // function, so a 429 is emitted identically regardless of protocol. A
    // passthrough selection (no route) has no limiter and is unaffected.
    if let Some((prefix, route)) = selected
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
                warn!("tls_intercept: {} for route '{}'", reason, prefix);
                audit::log_denied(
                    audit_log,
                    audit::ProxyMode::ConnectIntercept,
                    &audit::EventContext {
                        route_id: Some(prefix),
                        upstream: Some(&route.upstream),
                        ..audit::EventContext::default()
                    },
                    host,
                    port,
                    reason,
                );
                return RouteSelection::Rejected(429);
            }
        }
    }

    RouteSelection::Selected(selected.map(|(id, route)| SelectedRoute { id, route }))
}

/// A managed credential resolved for an intercept request. Borrowed for static
/// credentials (the hot path; no secret copy), owned for command-backed
/// captures which are minted per request.
pub(crate) enum ResolvedCredential<'a> {
    Static(&'a crate::credential::LoadedCredential),
    Captured(Box<crate::credential::LoadedCredential>),
}

impl ResolvedCredential<'_> {
    pub(crate) fn as_ref(&self) -> &crate::credential::LoadedCredential {
        match self {
            ResolvedCredential::Static(cred) => cred,
            ResolvedCredential::Captured(cred) => cred,
        }
    }
}

/// Outcome of resolving the managed credential for an already-authorized
/// intercept request. Shared by the HTTP/1.1 and HTTP/2 forwarders so the two
/// protocols apply identical credential gating, AWS handling, and command
/// capture — a divergence here would let one protocol forward a request the
/// other rejects (e.g. an unsigned AWS request, or one missing a managed key).
pub(crate) enum CredentialResolution<'a> {
    /// The request must be rejected with this HTTP status; the denial has
    /// already been audited.
    Rejected(u16),
    /// Host credential capture failed; return a safe diagnostic, not backend output.
    CaptureFailed,
    /// The route requires a managed credential, but none is available.
    Unavailable,
    /// Forward the request, optionally injecting `credential`.
    Forward {
        credential: Option<ResolvedCredential<'a>>,
    },
}

/// Resolve the managed credential for an authorized intercept request.
///
/// Runs the shared post-selection credential pipeline: the
/// [`LoadedRoute::missing_managed_credential`] gate, the AWS SigV4 stub (not
/// yet implemented → reject), and command-backed credential capture. Static
/// credentials are returned cloned. OAuth2 routes are not injected on the
/// CONNECT-intercept path (parity with the legacy behavior); their presence
/// only satisfies the gate.
///
/// This is the single source of truth shared by [`handle_inner_request`]
/// (HTTP/1.1) and [`super::h2_forward`] (HTTP/2).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_managed_credential<'a>(
    credential_store: &'a CredentialStore,
    credential_capture_backend: Option<&Arc<dyn CredentialCaptureBackend>>,
    audit_log: Option<&audit::SharedAuditLog>,
    host: &str,
    port: u16,
    service: Option<&str>,
    route: Option<&crate::route::LoadedRoute>,
    method: &str,
    path: &str,
) -> CredentialResolution<'a> {
    let static_cred = service.and_then(|s| credential_store.get(s));
    let cmd_route = service.and_then(|s| credential_store.get_cmd(s));
    let oauth2_route = service.and_then(|s| credential_store.get_oauth2(s));
    let spiffe_assertion_route = service.and_then(|s| credential_store.get_spiffe_assertion(s));
    let aws_route = service.and_then(|s| credential_store.get_aws(s));
    let has_spiffe = route.is_some_and(|rt| rt.has_spiffe_source());

    if let Some(rt) = route
        && rt.missing_managed_credential(
            static_cred.is_some() || (cmd_route.is_some() && credential_capture_backend.is_some()),
            oauth2_route.is_some() || spiffe_assertion_route.is_some(),
            aws_route.is_some(),
            has_spiffe,
        )
    {
        let svc = service.unwrap_or("unknown");
        let reason = format!(
            "managed credential unavailable for route '{}': intercepted request requires proxy-supplied auth",
            svc
        );
        warn!("tls_intercept: {}", reason);
        audit::log_denied(
            audit_log,
            audit::ProxyMode::ConnectIntercept,
            &audit::EventContext {
                route_id: service,
                auth_mechanism: rt.managed_auth_mechanism.clone(),
                auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                managed_credential_active: Some(false),
                injection_mode: rt.managed_injection_mode.clone(),
                denial_category: Some(
                    nono::undo::NetworkAuditDenialCategory::ManagedCredentialUnavailable,
                ),
                ..audit::EventContext::default()
            },
            host,
            port,
            &reason,
        );
        return CredentialResolution::Unavailable;
    }

    // AWS SigV4 signing is not yet implemented. Return 501 so the caller knows
    // the route exists but is not functional. Crucially this rejects rather
    // than forwarding an unsigned request — the HTTP/2 path must not silently
    // pass AWS traffic upstream just because it lacks a signing branch.
    if aws_route.is_some() {
        return CredentialResolution::Rejected(501);
    }

    // Command-backed credential capture (mints a per-request credential).
    if let (Some(svc), Some(cmd)) = (service, cmd_route)
        && static_cred.is_none()
    {
        match reverse::capture_cmd_credential(
            cmd,
            svc,
            route.map(|r| r.upstream.as_str()).unwrap_or(""),
            path,
            method,
            host,
            port,
            audit::ProxyMode::ConnectIntercept,
            audit_log,
            credential_capture_backend.cloned(),
        )
        .await
        {
            Ok(credential) => {
                return CredentialResolution::Forward {
                    credential: Some(ResolvedCredential::Captured(Box::new(credential))),
                };
            }
            Err(err) => {
                let reason = err.to_string();
                warn!("tls_intercept: {}", reason);
                audit::log_denied(
                    audit_log,
                    audit::ProxyMode::ConnectIntercept,
                    &audit::EventContext {
                        route_id: service,
                        auth_mechanism: route.and_then(|r| r.managed_auth_mechanism.clone()),
                        auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                        managed_credential_active: Some(false),
                        injection_mode: route.and_then(|r| r.managed_injection_mode.clone()),
                        denial_category: Some(
                            nono::undo::NetworkAuditDenialCategory::ManagedCredentialUnavailable,
                        ),
                        ..audit::EventContext::default()
                    },
                    host,
                    port,
                    &reason,
                );
                return CredentialResolution::CaptureFailed;
            }
        }
    }

    CredentialResolution::Forward {
        credential: static_cred.map(ResolvedCredential::Static),
    }
}

/// Read one inner HTTP/1.1 request, select the matching route, inject
/// credentials if matched, and forward upstream.
async fn handle_inner_request<S>(tls_stream: &mut S, ctx: &InterceptCtx<'_>) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut req = match parse_inner_request(tls_stream).await? {
        Some(r) => r,
        None => return Ok(()),
    };
    debug!("tls_intercept: inner request {} {}", req.method, req.path);

    // Endpoint policy matches origin-form paths. An absolute-form target
    // (`GET https://host/a/b`) would normalize to `/https:/host/a/b` and miss
    // fixed-depth rules while the upstream still serves `/a/b`, so refuse
    // anything but origin-form and `OPTIONS *`.
    if !is_origin_form_target(&req.method, &req.path) {
        let reason = "request target is not in origin form";
        warn!("tls_intercept: {}: {} {}", reason, req.method, req.path);
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::ConnectIntercept,
            &audit::EventContext {
                denial_category: Some(nono::undo::NetworkAuditDenialCategory::EndpointPolicy),
                ..audit::EventContext::default()
            },
            ctx.host,
            ctx.port,
            reason,
        );
        reverse::send_error_generic(tls_stream, 400, "Bad Request").await?;
        return Ok(());
    }

    // For upstreams with a route that resolves AWS operations, buffer the
    // body before policy evaluation so the operation can be resolved. The
    // same body, header list and path are then signed (or, on a
    // credential-free route, forwarded under the agent's own signature), so
    // what policy inspected is exactly what is sent.
    let host_port_key = format!("{}:{}", ctx.host.to_lowercase(), ctx.port);
    let has_aws_route = ctx
        .route_store
        .lookup_all_by_upstream(&host_port_key)
        .iter()
        .any(|(_, route)| route.resolves_aws_operation());
    let mut aws_headers: Option<Vec<(String, String)>> = None;
    let mut resolved_operation: Option<crate::aws::operation::ResolvedOperation> = None;
    if has_aws_route {
        if !handle_expect_continue(tls_stream, &mut req, DEFAULT_MAX_REQUEST_BODY_BYTES).await? {
            return Ok(());
        }
        let strict_ok = super::http1::parse_header_fields(&req.header_bytes).is_ok();
        // Keep the agent's auth headers: signing-profile selection reads them.
        let agent_headers = reverse::filter_headers(&req.header_bytes, "");
        let mut headers = agent_headers.clone();
        headers.retain(|(name, _)| !crate::aws::sign::is_aws_auth_header(name));
        let Some(body) = reverse::read_request_body(
            tls_stream,
            &req.header_bytes,
            &req.buffered,
            DEFAULT_MAX_REQUEST_BODY_BYTES,
        )
        .await?
        else {
            return Ok(());
        };
        resolved_operation = Some(crate::aws::operation::resolve(
            &req.method,
            &req.path,
            &headers,
            strict_ok,
            &body,
        ));
        aws_headers = Some(agent_headers);
        req.body = Some(body);
    }

    // Detect and validate an HTTP `Upgrade` attempt before any route lookup,
    // credential resolution, or upstream connection. Malformed attempts fail
    // fast here so they never reach `resolve_managed_credential` or an
    // upstream dial; valid ones fall through the normal pipeline unchanged
    // and are dispatched to the tunnel only after route/credential
    // resolution decides they're allowed (see below).
    let is_websocket_upgrade =
        match reverse::classify_upgrade_attempt(&req.method, &req.version, &req.header_bytes) {
            reverse::UpgradeAttempt::None => false,
            reverse::UpgradeAttempt::Malformed(reason) => {
                warn!("tls_intercept: malformed upgrade attempt: {}", reason);
                audit::log_denied(
                    ctx.audit_log,
                    audit::ProxyMode::ConnectIntercept,
                    &audit::EventContext {
                        denial_category: Some(
                            nono::undo::NetworkAuditDenialCategory::UnsupportedUpgrade,
                        ),
                        ..audit::EventContext::default()
                    },
                    ctx.host,
                    ctx.port,
                    reason,
                );
                reverse::send_error_generic(tls_stream, 400, "Bad Request").await?;
                return Ok(());
            }
            reverse::UpgradeAttempt::Valid => true,
        };

    // Endpoint authorization + credential route selection. Shared with the
    // HTTP/2 path via [`select_intercept_route`] so the two protocols cannot
    // diverge in L7 policy enforcement.
    let method = req.method.clone();
    let path = req.path.clone();
    let host_port = format!("{}:{}", ctx.host.to_lowercase(), ctx.port);
    let is_oauth_capture_host = ctx.oauth_capture_store.host_policy(&host_port).is_some();
    let oauth_endpoint = ctx.oauth_capture_store.lookup(&host_port, &req.path);
    // A profile-listed non-token path on a capture host that no credential
    // route serves is forwarded without credentials; its response still goes
    // through `inspect_capture_host_response` below.
    let oauth_passthrough = oauth_endpoint.is_none()
        && ctx
            .oauth_capture_store
            .is_passthrough(&host_port, &req.path)
        && ctx
            .route_store
            .lookup_all_by_upstream(&host_port)
            .is_empty();
    let selected = if oauth_endpoint.is_some() || oauth_passthrough {
        None
    } else {
        match select_intercept_route(
            &ctx.route_store,
            ctx.host,
            ctx.port,
            InterceptRouteRequest {
                method: &method,
                path: &path,
                websocket_path: is_websocket_upgrade.then_some(path.as_str()),
                operation: resolved_operation.as_ref(),
            },
            ctx.audit_log,
            ctx.approval_backends.as_ref(),
        )
        .await
        {
            RouteSelection::Rejected(status) => {
                let msg = match status {
                    502 => "Bad Gateway",
                    429 => "Too Many Requests",
                    _ => "Forbidden",
                };
                reverse::send_error_generic(tls_stream, status, msg).await?;
                return Ok(());
            }
            RouteSelection::Selected(selected) => selected,
        }
    };
    let service = selected.map(|selected| selected.id);
    let route = selected.map(|selected| selected.route);
    if let Some(limit) = route.and_then(|r| r.max_request_body_bytes)
        && req.body.as_ref().is_some_and(|body| body.len() > limit)
    {
        reverse::send_request_body_too_large(tls_stream, limit).await?;
        return Ok(());
    }

    if is_websocket_upgrade
        && (route.is_some_and(|rt| rt.has_spiffe_source())
            || service
                .and_then(|s| ctx.credential_store.get_aws(s))
                .is_some())
    {
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::ConnectIntercept,
            &audit::EventContext {
                route_id: service,
                denial_category: Some(nono::undo::NetworkAuditDenialCategory::UnsupportedUpgrade),
                ..audit::EventContext::default()
            },
            ctx.host,
            ctx.port,
            "WebSocket upgrade is unsupported for this authentication mechanism",
        );
        reverse::send_error_generic(tls_stream, 501, "Not Implemented").await?;
        return Ok(());
    }

    // SPIFFE routes bypass the normal credential resolution path entirely and
    // use mTLS / JWT-SVID auth instead of injected headers.
    if route.is_some_and(|rt| rt.has_spiffe_source())
        && let (Some(svc), Some(rt)) = (service, route)
    {
        return handle_spiffe_intercept_request(tls_stream, ctx, &mut req, svc, rt, &method, &path)
            .await;
    }

    // OAuth2 presence only affects the audit `managed_credential_active` flag
    // on this path; injection is not performed for intercepted requests.
    let oauth2_route = service.and_then(|s| ctx.credential_store.get_oauth2(s));
    let spiffe_assertion_route = service.and_then(|s| ctx.credential_store.get_spiffe_assertion(s));

    // Early branch: AWS SigV4 path is completely self-contained and runs
    // before resolve_managed_credential.
    let aws_route = service.and_then(|s| ctx.credential_store.get_aws(s));
    if let Some(aws) = aws_route {
        // `has_aws_route` guarantees the pre-read for any host with an AWS route.
        let (Some(headers), Some(operation)) = (aws_headers, resolved_operation.as_ref()) else {
            reverse::send_error_generic(tls_stream, 500, "Internal Server Error").await?;
            return Ok(());
        };
        debug!(
            "tls_intercept: AWS operation={} protocol={}",
            operation.name,
            operation.protocol.as_str()
        );
        return handle_inner_request_aws(tls_stream, ctx, aws, route, service, &req, headers).await;
    }

    // Managed credential gating and command-backed capture are shared with the
    // HTTP/2 path via [`resolve_managed_credential`] so the two protocols
    // cannot diverge (e.g. forwarding an unsigned request).
    let resolved = match resolve_managed_credential(
        &ctx.credential_store,
        ctx.credential_capture_backend.as_ref(),
        ctx.audit_log,
        ctx.host,
        ctx.port,
        service,
        route,
        &method,
        &path,
    )
    .await
    {
        CredentialResolution::Rejected(status) => {
            let msg = match status {
                501 => "Not Implemented",
                _ => "Service Unavailable",
            };
            reverse::send_error_generic(tls_stream, status, msg).await?;
            return Ok(());
        }
        CredentialResolution::CaptureFailed => {
            reverse::send_credential_capture_error(tls_stream, req.method == "HEAD").await?;
            return Ok(());
        }
        CredentialResolution::Unavailable => {
            reverse::send_credential_unavailable_error(tls_stream, req.method == "HEAD").await?;
            return Ok(());
        }
        CredentialResolution::Forward { credential } => credential,
    };
    let cred = resolved.as_ref().map(|c| c.as_ref());

    // WebSocket upgrades are tunneled separately: only for routes that
    // declare a matching `upgrades` rule, and only after the same
    // credential-resolution pipeline every other intercepted request goes
    // through (above). This keeps AWS/SPIFFE (which branch out earlier) and
    // ordinary managed-credential/passthrough routes on identical L7 policy,
    // while still refusing to tunnel anything not explicitly allow-listed.
    if is_websocket_upgrade {
        return handle_websocket_upgrade(tls_stream, ctx, route, service, &req, cred).await;
    }

    if let Some(endpoint) =
        oauth_endpoint.filter(|endpoint| ctx.oauth_capture_store.has_command_store(endpoint))
    {
        let Some(body) = take_or_read_body(tls_stream, &mut req, None).await? else {
            return Ok(());
        };
        let content_type = reverse::filter_headers(&req.header_bytes, "")
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value);
        let store = Arc::clone(&ctx.oauth_capture_store);
        let endpoint = endpoint.clone();
        let is_post = req.method == "POST";
        let (mut body, refresh) = tokio::task::spawn_blocking(move || {
            let body = Zeroizing::new(body);
            let refresh = store.command_refresh(&endpoint, &body, content_type.as_deref(), is_post);
            (body, refresh)
        })
        .await
        .map_err(|_| ProxyError::Credential("OAuth refresh task failed".into()))?;
        match refresh {
            Ok(Some((content_type, body))) => {
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nPragma: no-cache\r\nConnection: close\r\n\r\n",
                    body.len(),
                );
                tls_stream.write_all(headers.as_bytes()).await?;
                tls_stream.write_all(&body).await?;
                tls_stream.flush().await?;
                audit::log_l7_request(
                    ctx.audit_log,
                    audit::ProxyMode::ConnectIntercept,
                    &audit::EventContext::default(),
                    ctx.host,
                    &req.method,
                    &req.path,
                    200,
                );
                return Ok(());
            }
            Ok(None) => req.body = Some(std::mem::take(&mut *body)),
            Err(_) => {
                reverse::send_credential_capture_error(tls_stream, req.method == "HEAD").await?;
                return Ok(());
            }
        }
    }

    // --- Path / credential transformation ---
    // Shared with the HTTP/2 path so URL-mode injection cannot diverge.
    let transformed_path = reverse::transform_path_for_credential(cred, &req.path)?;

    // --- Resolve upstream IPs (DNS-rebind-safe via filter) ---
    let resolved_addrs = match resolve_upstream_or_deny(
        tls_stream,
        ctx,
        audit::EventContext {
            route_id: service,
            managed_credential_active: Some(cred.is_some() || oauth2_route.is_some()),
            injection_mode: cred
                .map(|c| reverse::audit_injection_mode_for_inject_mode(&c.inject_mode)),
            ..audit::EventContext::default()
        },
    )
    .await?
    {
        Some(addrs) => addrs,
        None => return Ok(()),
    };

    // If there's a SPIFFE assertion route, fetch the access token now.
    // Fail the request if the SVID is revoked (Credential error); use stale on transient failures.
    let spiffe_bearer = if let Some(assertion_route) = spiffe_assertion_route {
        match assertion_route.cache.get_or_refresh().await {
            Ok(token) => Some(token),
            Err(e) => {
                warn!("tls_intercept: SPIFFE assertion token unavailable: {}", e);
                reverse::send_error_generic(tls_stream, 503, "Service Unavailable").await?;
                return Ok(());
            }
        }
    } else {
        None
    };

    // Read the body before filtering headers so a handled Expect header
    // is not forwarded upstream.
    let selected_route_limit = route.map(crate::route::LoadedRoute::request_body_limit);
    let body = match take_or_read_body(tls_stream, &mut req, selected_route_limit).await? {
        Some(b) => b,
        None => return Ok(()),
    };
    let strip_header = cred.map(|c| c.proxy_header_name.as_str()).unwrap_or("");
    let mut filtered_headers = reverse::filter_headers(&req.header_bytes, strip_header);
    if is_oauth_capture_host {
        filtered_headers.retain(|(name, _)| !name.eq_ignore_ascii_case("accept-encoding"));
        filtered_headers.push(("Accept-Encoding".to_string(), "identity".to_string()));
    }
    let body = if let Some(endpoint) = oauth_endpoint {
        ctx.oauth_capture_store
            .rewrite_request_body(endpoint, &body)?
    } else {
        body
    };

    // --- Build upstream request bytes ---
    let upstream_authority = reverse::format_host_header(UpstreamScheme::Https, ctx.host, ctx.port);
    let mut request = Zeroizing::new(format!(
        "{} {} {}\r\nHost: {}\r\n",
        req.method, transformed_path, req.version, upstream_authority
    ));
    if let Some(cred) = cred {
        reverse::inject_credential_for_mode(cred, &mut request);
    } else if let Some(token) = &spiffe_bearer {
        request.push_str(&format!("Authorization: Bearer {}\r\n", token.as_str()));
    }
    let injected_header_names = reverse::injected_credential_header_names(cred);
    let nonce_consumer = service.map(|s| format!("proxy.{s}"));
    let redeem_phantoms: &[String] = route.map_or(&[], |r| r.redeem_phantoms.as_slice());
    for (name, value) in &filtered_headers {
        if injected_header_names
            .iter()
            .any(|header| name.eq_ignore_ascii_case(header))
        {
            continue;
        }
        let mut resolved_value = nonce_consumer
            .as_deref()
            .and_then(|consumer| {
                ctx.nonce_resolver.as_deref().and_then(|resolver| {
                    resolve_nonce_in_header_value(value, consumer, redeem_phantoms, resolver)
                })
            })
            .or_else(|| {
                // Token endpoint requests bypass route selection, so without
                // this the Bearer phantom would reach the upstream verbatim.
                oauth_endpoint.and_then(|endpoint| {
                    ctx.oauth_capture_store
                        .rewrite_request_header_value(endpoint, value)
                })
            });
        // A DCR client sends its phantom client_secret inside Basic
        // credentials, where the raw marker scan cannot see it.
        if resolved_value.is_none() && name.eq_ignore_ascii_case("authorization") {
            let basic = if let Some(endpoint) = oauth_endpoint {
                ctx.oauth_capture_store
                    .rewrite_request_basic_authorization(endpoint, value)
            } else if ctx
                .oauth_capture_store
                .basic_authorization_hides_phantom(value)
            {
                // Off the token endpoint there is nothing to redeem
                // against, so reject rather than forward the phantom.
                Err(ProxyError::Credential(
                    "Basic authorization carries a phantom with no token endpoint \
                     to redeem it"
                        .to_string(),
                ))
            } else {
                Ok(None)
            };
            match basic {
                Ok(Some(rewritten)) => resolved_value = Some(rewritten),
                Ok(None) => {}
                Err(error) => {
                    warn!("tls_intercept: {}", error);
                    audit::log_denied(
                        ctx.audit_log,
                        audit::ProxyMode::ConnectIntercept,
                        &audit::EventContext {
                            route_id: service,
                            denial_category: Some(
                                nono::undo::NetworkAuditDenialCategory::ManagedCredentialUnavailable,
                            ),
                            ..audit::EventContext::default()
                        },
                        ctx.host,
                        ctx.port,
                        &error.to_string(),
                    );
                    reverse::send_error_generic(tls_stream, 403, "Forbidden").await?;
                    return Ok(());
                }
            }
        }
        let resolved_value = resolved_value.unwrap_or_else(|| value.clone());
        request.push_str(&format!("{}: {}\r\n", name, resolved_value));
    }
    request.push_str("Connection: close\r\n");
    push_content_length(&mut request, &req.header_bytes, &body);
    request.push_str("\r\n");

    // --- Forward via shared pipeline ---
    let connector = route
        .and_then(|r| r.tls_connector.as_ref())
        .unwrap_or(ctx.tls_connector);
    let strategy = select_upstream_strategy(&ctx.upstream_proxy, &resolved_addrs);
    let upstream_spec = UpstreamSpec {
        scheme: UpstreamScheme::Https,
        host: ctx.host,
        port: ctx.port,
        strategy,
        tls_connector: connector,
    };
    let spiffe_audit_ctx = spiffe_bearer.as_ref().and_then(|_| {
        spiffe_assertion_route.map(|r| {
            let id = &r.cache.workload_spiffe_id;
            let trust_domain = crate::auth::extract_trust_domain(id);
            nono::undo::SpiffeAuditContext {
                workload_spiffe_id: id.clone(),
                trust_domain,
                svid_type: "jwt".to_string(),
                source: "spire-workload-api".to_string(),
                upstream_spiffe_id: None,
                delegation: None,
            }
        })
    });
    let event_ctx = audit::EventContext {
        route_id: service,
        auth_mechanism: cred
            .map(|c| reverse::auth_mechanism_for_inject_mode(&c.proxy_inject_mode))
            .or_else(|| {
                spiffe_bearer
                    .as_ref()
                    .map(|_| nono::undo::NetworkAuditAuthMechanism::SpiffeJwtBearer)
            }),
        auth_outcome: cred
            .map(|_| nono::undo::NetworkAuditAuthOutcome::Succeeded)
            .or_else(|| {
                spiffe_bearer
                    .as_ref()
                    .map(|_| nono::undo::NetworkAuditAuthOutcome::Succeeded)
            }),
        managed_credential_active: Some(
            cred.is_some() || oauth2_route.is_some() || spiffe_bearer.is_some(),
        ),
        injection_mode: cred
            .map(|c| reverse::audit_injection_mode_for_inject_mode(&c.inject_mode))
            .or_else(|| {
                spiffe_bearer
                    .as_ref()
                    .map(|_| nono::undo::NetworkAuditInjectionMode::SpiffeJwt)
            }),
        spiffe_context: spiffe_audit_ctx,
        denial_category: None,
        ..audit::EventContext::default()
    };
    let audit_ctx = AuditCtx {
        log: ctx.audit_log,
        mode: audit::ProxyMode::ConnectIntercept,
        event_ctx: event_ctx.clone(),
        target: ctx.host,
        method: &req.method,
        path: &req.path,
    };
    let response_rewrite: Option<forward::OwnedResponseRewrite> =
        if let Some(endpoint) = oauth_endpoint.cloned() {
            let store = Arc::clone(&ctx.oauth_capture_store);
            Some(Box::new(move |status, headers, body| {
                if (200..300).contains(&status) {
                    store.rewrite_response_body(&endpoint, headers, body)
                } else {
                    store.inspect_capture_host_response(&host_port, &path, status, body)
                }
            }))
        } else if is_oauth_capture_host {
            let store = Arc::clone(&ctx.oauth_capture_store);
            Some(Box::new(move |status, _headers, body| {
                store.inspect_capture_host_response(&host_port, &path, status, body)
            }))
        } else {
            None
        };
    if let Err(e) = forward::forward_request_with_blocking_rewrite(
        tls_stream,
        request.as_bytes(),
        &body,
        upstream_spec,
        audit_ctx,
        response_rewrite,
    )
    .await
    {
        warn!("tls_intercept: upstream forwarding failed: {}", e);
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::ConnectIntercept,
            &audit::EventContext {
                denial_category: Some(
                    nono::undo::NetworkAuditDenialCategory::UpstreamConnectFailed,
                ),
                ..event_ctx
            },
            ctx.host,
            ctx.port,
            &e.to_string(),
        );
        let _ = reverse::send_error_generic(tls_stream, 502, "Bad Gateway").await;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_spiffe_intercept_request<S>(
    tls_stream: &mut S,
    ctx: &InterceptCtx<'_>,
    req: &mut ParsedRequest,
    service: &str,
    route: &crate::route::LoadedRoute,
    method: &str,
    path: &str,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let auth_result = route.managed_auth.as_ref().ok_or_else(|| {
        crate::error::ProxyError::Credential("no managed auth on SPIFFE route".into())
    });
    let material = match auth_result {
        Ok(auth) => match auth.acquire().await {
            Ok(m) => m,
            Err(e) => {
                let reason = e.to_string();
                warn!("tls_intercept: SPIFFE credential unavailable: {}", reason);
                audit::log_denied(
                    ctx.audit_log,
                    audit::ProxyMode::ConnectIntercept,
                    &audit::EventContext {
                        route_id: Some(service),
                        auth_mechanism: route.managed_auth_mechanism.clone(),
                        auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                        managed_credential_active: Some(false),
                        injection_mode: route.managed_injection_mode.clone(),
                        denial_category: Some(
                            nono::undo::NetworkAuditDenialCategory::ManagedCredentialUnavailable,
                        ),
                        ..audit::EventContext::default()
                    },
                    ctx.host,
                    ctx.port,
                    &reason,
                );
                reverse::send_error_generic(tls_stream, 503, "Service Unavailable").await?;
                return Ok(());
            }
        },
        Err(e) => {
            let reason = e.to_string();
            warn!("tls_intercept: SPIFFE credential unavailable: {}", reason);
            audit::log_denied(
                ctx.audit_log,
                audit::ProxyMode::ConnectIntercept,
                &audit::EventContext {
                    route_id: Some(service),
                    auth_mechanism: route.managed_auth_mechanism.clone(),
                    auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                    managed_credential_active: Some(false),
                    injection_mode: route.managed_injection_mode.clone(),
                    denial_category: Some(
                        nono::undo::NetworkAuditDenialCategory::ManagedCredentialUnavailable,
                    ),
                    ..audit::EventContext::default()
                },
                ctx.host,
                ctx.port,
                &reason,
            );
            reverse::send_error_generic(tls_stream, 503, "Service Unavailable").await?;
            return Ok(());
        }
    };

    let spiffe_ctx = material.spiffe_audit_context();
    let event_ctx = audit::EventContext {
        route_id: Some(service),
        auth_mechanism: route.managed_auth_mechanism.clone(),
        auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Succeeded),
        managed_credential_active: Some(true),
        injection_mode: route.managed_injection_mode.clone(),
        spiffe_context: Some(spiffe_ctx),
        ..audit::EventContext::default()
    };

    let resolved_addrs = match resolve_upstream_or_deny(
        tls_stream,
        ctx,
        audit::EventContext {
            route_id: Some(service),
            managed_credential_active: Some(true),
            injection_mode: route.managed_injection_mode.clone(),
            ..audit::EventContext::default()
        },
    )
    .await?
    {
        Some(addrs) => addrs,
        None => return Ok(()),
    };

    let crate::auth::UpstreamAuthMaterial::BearerToken {
        ref header,
        ref token,
        ref credential_format,
        ..
    } = material;
    let inject_header = Some(header.clone());
    let inject_value = Some(credential_format.replace("{}", token.as_str()));
    let tls_connector_owned: Option<tokio_rustls::TlsConnector> = None;

    let body = match take_or_read_body(tls_stream, req, Some(route.request_body_limit())).await? {
        Some(b) => b,
        None => return Ok(()),
    };
    let strip_header = inject_header.as_deref().unwrap_or("");
    let filtered_headers = reverse::filter_headers(&req.header_bytes, strip_header);

    let upstream_authority = reverse::format_host_header(UpstreamScheme::Https, ctx.host, ctx.port);
    let mut request = Zeroizing::new(format!(
        "{} {} {}\r\nHost: {}\r\n",
        method, path, req.version, upstream_authority
    ));
    if let (Some(value), Some(header)) = (&inject_value, &inject_header) {
        request.push_str(&format!("{}: {}\r\n", header, value));
    }
    for (name, value) in &filtered_headers {
        if let Some(header) = &inject_header
            && name.eq_ignore_ascii_case(header)
        {
            continue;
        }
        request.push_str(&format!("{}: {}\r\n", name, value));
    }
    request.push_str("Connection: close\r\n");
    push_content_length(&mut request, &req.header_bytes, &body);
    request.push_str("\r\n");

    let default_connector;
    let connector = if let Some(ref owned) = tls_connector_owned {
        owned
    } else {
        default_connector = route
            .tls_connector
            .as_ref()
            .unwrap_or(ctx.tls_connector)
            .clone();
        &default_connector
    };
    let strategy = select_upstream_strategy(&ctx.upstream_proxy, &resolved_addrs);
    let upstream_spec = UpstreamSpec {
        scheme: UpstreamScheme::Https,
        host: ctx.host,
        port: ctx.port,
        strategy,
        tls_connector: connector,
    };
    let audit_ctx = AuditCtx {
        log: ctx.audit_log,
        mode: audit::ProxyMode::ConnectIntercept,
        event_ctx: event_ctx.clone(),
        target: ctx.host,
        method,
        path,
    };
    if let Err(e) = forward::forward_request(
        tls_stream,
        request.as_bytes(),
        &body,
        upstream_spec,
        audit_ctx,
    )
    .await
    {
        warn!("tls_intercept: SPIFFE upstream forwarding failed: {}", e);
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::ConnectIntercept,
            &audit::EventContext {
                denial_category: Some(
                    nono::undo::NetworkAuditDenialCategory::UpstreamConnectFailed,
                ),
                ..event_ctx
            },
            ctx.host,
            ctx.port,
            &e.to_string(),
        );
        let _ = reverse::send_error_generic(tls_stream, 502, "Bad Gateway").await;
    }
    Ok(())
}

/// Replace a broker phantom in a header value with the real credential. Empty
/// `allowed_credentials` authorizes by grant set, non-empty by credential name.
/// Fail-closed: an unauthorized phantom is left raw so the upstream 401s.
///
/// A value with no bare `nono_<64hex>` marker falls back to the resolver's own
/// (template-aware) rewrite: a templated phantom's visible shape carries no
/// marker for this function's substring scan to find.
pub(crate) fn resolve_nonce_in_header_value(
    value: &str,
    consumer: &str,
    allowed_credentials: &[String],
    resolver: &dyn crate::token::NonceResolver,
) -> Option<String> {
    const NONCE_PREFIX: &str = "nono_";
    const NONCE_LEN: usize = 5 + 64; // "nono_" + 64 hex chars

    let Some(start) = value.find(NONCE_PREFIX) else {
        return if allowed_credentials.is_empty() {
            resolver.rewrite_header_value(value, consumer)
        } else {
            resolver.rewrite_header_value_for_credentials(value, allowed_credentials)
        };
    };
    let end = start.checked_add(NONCE_LEN)?;
    if end > value.len() {
        return None;
    }
    // The fixed byte window may end inside a UTF-8 codepoint. Treat malformed
    // candidates as non-matches instead of panicking.
    let nonce = value.get(start..end)?;
    if !nonce[NONCE_PREFIX.len()..]
        .bytes()
        .all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let real = if allowed_credentials.is_empty() {
        resolver.resolve(nonce, consumer)?
    } else {
        resolver.resolve_for_credentials(nonce, allowed_credentials)?
    };
    let real_str = std::str::from_utf8(&real).ok()?;
    // Resolved values are interpolated directly into a raw "name: value\r\n"
    // request line at every call site. A resolved secret containing CR, LF,
    // or NUL would allow request-splitting/header injection into the
    // upstream request, so reject rather than substitute (fail closed, same
    // as any other unresolvable nonce).
    if real_str.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return None;
    }

    // Replace the whole shaped token, or a JWT real value splices into the
    // signature segment and yields 5 segments. Anchored at the phantom already
    // parsed at `start` so a re-search can't match a different occurrence.
    if let Ok(shaped) = crate::jwt_phantom::jwt_shaped_phantom(nonce)
        && let Some(shaped_prefix) = shaped.strip_suffix(nonce)
        && let Some(shaped_start) = start.checked_sub(shaped_prefix.len())
        // `.get` (not indexing): shaped_start may fall mid-UTF-8 on a crafted header.
        && value.get(shaped_start..start) == Some(shaped_prefix)
    {
        return Some(format!(
            "{}{}{}",
            &value[..shaped_start],
            real_str,
            &value[end..]
        ));
    }

    Some(format!("{}{}{}", &value[..start], real_str, &value[end..]))
}

/// Handle the AWS SigV4 arm of an intercepted inner request.
///
/// Owns the full pipeline for that credential type: header stripping, body reading,
/// SigV4 signing, request assembly, filter check, and upstream forwarding.
async fn handle_inner_request_aws<S>(
    tls_stream: &mut S,
    ctx: &InterceptCtx<'_>,
    aws: &crate::aws::route::AwsRoute,
    route: Option<&crate::route::LoadedRoute>,
    service: Option<&str>,
    req: &ParsedRequest,
    agent_headers: Vec<(String, String)>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut filtered_headers = agent_headers;

    // Pick the signing identity before the agent's auth headers are stripped:
    // a multi-profile route selects it by the placeholder access key ID the
    // agent signed with. Unknown or missing keys fail closed.
    let selected = match aws.select_provider(&filtered_headers) {
        Ok(selected) => selected,
        Err(e) => {
            let svc = service.unwrap_or("unknown");
            let reason = format!("AWS signing profile not allowed for route '{}': {}", svc, e);
            warn!("tls_intercept: {}", reason);
            audit::log_denied(
                ctx.audit_log,
                audit::ProxyMode::ConnectIntercept,
                &audit::EventContext {
                    route_id: service,
                    auth_mechanism: route.and_then(|r| r.managed_auth_mechanism.clone()),
                    auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                    managed_credential_active: Some(false),
                    injection_mode: route.and_then(|r| r.managed_injection_mode.clone()),
                    denial_category: Some(
                        nono::undo::NetworkAuditDenialCategory::AuthenticationFailed,
                    ),
                    ..audit::EventContext::default()
                },
                ctx.host,
                ctx.port,
                &reason,
            );
            reverse::send_error_generic(tls_stream, 403, "Forbidden").await?;
            return Ok(());
        }
    };

    // Strip the five auth-bearing headers so the agent's dummy credentials are
    // never forwarded or included in the canonical request. All other
    // x-amz-* headers (X-Amz-Target, meta, etc.) are preserved and signed.
    filtered_headers.retain(|(name, _)| !crate::aws::sign::is_aws_auth_header(name));

    // Resolve the SigV4 region before touching the network.
    // Wildcard-region routes derive it from the raw CONNECT host only (never the
    // inner `Host` header or client SNI) and deny hosts that yield none.
    let concrete_upstream = format!(
        "https://{}",
        reverse::format_host_header(UpstreamScheme::Https, ctx.host, ctx.port)
    );
    let (region, region_source) = match (&aws.region, aws.wildcard.as_ref()) {
        (SigningRegion::Fixed(r), _) => (r.clone(), "route"),
        (SigningRegion::FromRequestHost, Some(pattern)) => {
            match crate::aws::endpoints::derive_region(ctx.host, ctx.port, pattern) {
                Some(r) => (r, "request_host"),
                None => {
                    let reason = aws_region_denial_reason(service.unwrap_or("unknown"), ctx.host);
                    warn!("tls_intercept: {}", reason);
                    audit::log_denied(
                        ctx.audit_log,
                        audit::ProxyMode::ConnectIntercept,
                        &audit::EventContext {
                            route_id: service,
                            managed_credential_active: Some(true),
                            injection_mode: Some(nono::undo::NetworkAuditInjectionMode::Header),
                            denial_category: Some(
                                nono::undo::NetworkAuditDenialCategory::HostDenied,
                            ),
                            upstream: Some(&concrete_upstream),
                            ..audit::EventContext::default()
                        },
                        ctx.host,
                        ctx.port,
                        &reason,
                    );
                    reverse::send_error_generic(tls_stream, 403, "Forbidden").await?;
                    return Ok(());
                }
            }
        }
        (SigningRegion::FromRequestHost, None) => {
            warn!("tls_intercept: wildcard-region AWS route has no service label");
            reverse::send_error_generic(tls_stream, 403, "Forbidden").await?;
            return Ok(());
        }
    };

    // The body was read before policy evaluation; sign and forward that exact
    // buffer.
    let Some(body) = req.body.as_deref() else {
        reverse::send_error_generic(tls_stream, 500, "Internal Server Error").await?;
        return Ok(());
    };

    // --- Resolve upstream IPs (DNS-rebind-safe via filter) ---
    let resolved_addrs = match resolve_upstream_or_deny(
        tls_stream,
        ctx,
        audit::EventContext {
            route_id: service,
            managed_credential_active: Some(true),
            injection_mode: Some(nono::undo::NetworkAuditInjectionMode::Header),
            upstream: Some(&concrete_upstream),
            ..audit::EventContext::default()
        },
    )
    .await?
    {
        Some(addrs) => addrs,
        None => return Ok(()),
    };

    // --- Build upstream request bytes ---
    let upstream_authority = reverse::format_host_header(UpstreamScheme::Https, ctx.host, ctx.port);
    let mut request = Zeroizing::new(format!(
        "{} {} {}\r\nHost: {}\r\n",
        req.method, req.path, req.version, upstream_authority
    ));

    // SigV4 signing: resolve credentials via the route's provider and inject
    // Authorization, X-Amz-Date, X-Amz-Content-Sha256, and (if present)
    // X-Amz-Security-Token.
    let full_url = format!("https://{}{}", upstream_authority, req.path);
    debug!(
        "tls_intercept: signing AWS request: method={} url='{}' \
         service='{}' region='{}' region_source={} body_len={} header_count={}",
        req.method,
        full_url,
        aws.service,
        region,
        region_source,
        body.len(),
        filtered_headers.len(),
    );
    // Record which host identity signs: on a multi-profile route this is the
    // only trace of which allowed profile the agent selected.
    info!(
        target: audit::AUDIT_TARGET,
        "aws sigv4 signing route={} target={} profile={}",
        service.unwrap_or("unknown"),
        ctx.host,
        selected.profile.unwrap_or("<default chain>"),
    );
    match crate::aws::sign::sign_request(
        aws,
        &region,
        selected.provider,
        &req.method,
        &full_url,
        &filtered_headers,
        body,
    )
    .await
    {
        Ok(sign_headers) => {
            debug!(
                "tls_intercept: SigV4 signing succeeded; injecting {} headers",
                sign_headers.len(),
            );
            for (name, value) in &sign_headers {
                request.push_str(&format!("{}: {}\r\n", name, value));
            }
        }
        Err(e) => {
            let svc = service.unwrap_or("unknown");
            let reason = format!(
                "AWS credential resolution failed for route '{}': {}",
                svc, e
            );
            warn!("tls_intercept: {}", reason);
            audit::log_denied(
                ctx.audit_log,
                audit::ProxyMode::ConnectIntercept,
                &audit::EventContext {
                    route_id: service,
                    auth_mechanism: route.and_then(|r| r.managed_auth_mechanism.clone()),
                    auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Failed),
                    managed_credential_active: Some(false),
                    injection_mode: route.and_then(|r| r.managed_injection_mode.clone()),
                    denial_category: Some(
                        nono::undo::NetworkAuditDenialCategory::ManagedCredentialUnavailable,
                    ),
                    ..audit::EventContext::default()
                },
                ctx.host,
                ctx.port,
                &reason,
            );
            reverse::send_error_generic(tls_stream, 502, "Bad Gateway").await?;
            return Ok(());
        }
    }

    for (name, value) in &filtered_headers {
        request.push_str(&format!("{}: {}\r\n", name, value));
    }
    request.push_str("Connection: close\r\n");
    push_content_length(&mut request, &req.header_bytes, body);
    request.push_str("\r\n");

    // --- Forward via shared pipeline ---
    let connector = route
        .and_then(|r| r.tls_connector.as_ref())
        .unwrap_or(ctx.tls_connector);
    let strategy = select_upstream_strategy(&ctx.upstream_proxy, &resolved_addrs);
    let upstream_spec = UpstreamSpec {
        scheme: UpstreamScheme::Https,
        host: ctx.host,
        port: ctx.port,
        strategy,
        tls_connector: connector,
    };
    let event_ctx = audit::EventContext {
        route_id: service,
        auth_mechanism: Some(nono::undo::NetworkAuditAuthMechanism::PhantomHeader),
        auth_outcome: Some(nono::undo::NetworkAuditAuthOutcome::Succeeded),
        managed_credential_active: Some(true),
        injection_mode: Some(nono::undo::NetworkAuditInjectionMode::Header),
        denial_category: None,
        upstream: Some(&concrete_upstream),
        ..audit::EventContext::default()
    };
    let audit_ctx = AuditCtx {
        log: ctx.audit_log,
        mode: audit::ProxyMode::ConnectIntercept,
        event_ctx: event_ctx.clone(),
        target: ctx.host,
        method: &req.method,
        path: &req.path,
    };
    if let Err(e) = forward::forward_request(
        tls_stream,
        request.as_bytes(),
        body,
        upstream_spec,
        audit_ctx,
    )
    .await
    {
        warn!("tls_intercept: upstream forwarding failed: {}", e);
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::ConnectIntercept,
            &audit::EventContext {
                denial_category: Some(
                    nono::undo::NetworkAuditDenialCategory::UpstreamConnectFailed,
                ),
                ..event_ctx
            },
            ctx.host,
            ctx.port,
            &e.to_string(),
        );
        let _ = reverse::send_error_generic(tls_stream, 502, "Bad Gateway").await;
    }
    Ok(())
}

/// Tunnel an authenticated WebSocket upgrade to its upstream.
///
/// Reuses the same header filtering, credential injection, and nonce
/// resolution as [`handle_inner_request`]'s ordinary HTTP/1.1 path, but dials
/// the upstream raw (bypassing [`forward::forward_request_with_response_rewrite`],
/// which is HTTP request/response shaped and can't carry post-101 frames),
/// validates the `101` handshake itself, and relays raw bytes afterward via
/// [`tokio::io::copy_bidirectional`]. Only reached for routes whose static or
/// captured credential already resolved above — SPIFFE and AWS branch out of
/// [`handle_inner_request`] before this point and never call this function.
async fn handle_websocket_upgrade<S>(
    tls_stream: &mut S,
    ctx: &InterceptCtx<'_>,
    route: Option<&crate::route::LoadedRoute>,
    service: Option<&str>,
    req: &ParsedRequest,
    cred: Option<&crate::credential::LoadedCredential>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let resolved_addrs = match resolve_upstream_or_deny(
        tls_stream,
        ctx,
        audit::EventContext {
            route_id: service,
            managed_credential_active: Some(cred.is_some()),
            injection_mode: cred
                .map(|c| reverse::audit_injection_mode_for_inject_mode(&c.inject_mode)),
            ..audit::EventContext::default()
        },
    )
    .await?
    {
        Some(addrs) => addrs,
        None => return Ok(()),
    };

    // `classify_upgrade_attempt` guarantees a single, valid, base64-decoded
    // Sec-WebSocket-Key before this handler is ever reached; extract it here
    // (rather than unwrapping) so a defensive failure closes rather than
    // panics if that invariant is ever violated.
    let client_key = match super::http1::parse_header_fields(&req.header_bytes) {
        Ok(fields) => match super::http1::values(&fields, "sec-websocket-key").as_slice() {
            [key] => key.to_string(),
            _ => {
                warn!("tls_intercept: WS upgrade missing a single Sec-WebSocket-Key");
                reverse::send_error_generic(tls_stream, 400, "Bad Request").await?;
                return Ok(());
            }
        },
        Err(_) => {
            warn!("tls_intercept: WS upgrade headers failed to parse");
            reverse::send_error_generic(tls_stream, 400, "Bad Request").await?;
            return Ok(());
        }
    };

    let upstream_authority = reverse::format_host_header(UpstreamScheme::Https, ctx.host, ctx.port);
    let request = match build_websocket_upstream_request(
        req,
        &upstream_authority,
        cred,
        service,
        route.map_or(&[], |r| r.redeem_phantoms.as_slice()),
        ctx.nonce_resolver.as_deref(),
    ) {
        Ok(request) => request,
        Err(error) => {
            audit::log_denied(
                ctx.audit_log,
                audit::ProxyMode::ConnectIntercept,
                &audit::EventContext {
                    route_id: service,
                    denial_category: Some(
                        nono::undo::NetworkAuditDenialCategory::ManagedCredentialUnavailable,
                    ),
                    ..audit::EventContext::default()
                },
                ctx.host,
                ctx.port,
                &error.to_string(),
            );
            reverse::send_error_generic(tls_stream, 403, "Forbidden").await?;
            return Ok(());
        }
    };

    let connector = route
        .and_then(|r| r.tls_connector.as_ref())
        .unwrap_or(ctx.tls_connector);
    let strategy = select_upstream_strategy(&ctx.upstream_proxy, &resolved_addrs);
    let upstream_spec = UpstreamSpec {
        scheme: UpstreamScheme::Https,
        host: ctx.host,
        port: ctx.port,
        strategy,
        tls_connector: connector,
    };
    let deny_ctx = audit::EventContext {
        route_id: service,
        denial_category: Some(nono::undo::NetworkAuditDenialCategory::UpstreamConnectFailed),
        ..audit::EventContext::default()
    };

    let mut upstream = match forward::open_https_upstream(&upstream_spec).await {
        Ok(s) => s,
        Err(e) => {
            warn!("tls_intercept: WS upstream connect failed: {}", e);
            audit::log_denied(
                ctx.audit_log,
                audit::ProxyMode::ConnectIntercept,
                &deny_ctx,
                ctx.host,
                ctx.port,
                &e.to_string(),
            );
            reverse::send_error_generic(tls_stream, 502, "Bad Gateway").await?;
            return Ok(());
        }
    };

    run_websocket_tunnel(
        tls_stream,
        &mut upstream,
        ctx,
        service,
        cred,
        req,
        &request,
        &client_key,
    )
    .await
}

/// Drive a WebSocket tunnel once the upstream connection is established:
/// write the rewritten request headers plus any early client bytes the
/// client sent immediately after its handshake headers (`req.buffered`,
/// which a naive/optimistic client may fill with its first WS frame before
/// waiting for `101`), validate the upstream's handshake response
/// (including `Sec-WebSocket-Accept` per RFC 6455), and either relay an
/// invalid response as a normal HTTP error or tunnel raw bytes
/// bidirectionally.
///
/// Generic over the upstream stream so it's testable against
/// `tokio::io::duplex` mocks without a real TLS/DNS dial.
#[allow(clippy::too_many_arguments)]
async fn run_websocket_tunnel<S, U>(
    tls_stream: &mut S,
    upstream: &mut U,
    ctx: &InterceptCtx<'_>,
    service: Option<&str>,
    cred: Option<&crate::credential::LoadedCredential>,
    req: &ParsedRequest,
    request: &Zeroizing<String>,
    client_key: &str,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let deny_ctx = audit::EventContext {
        route_id: service,
        denial_category: Some(nono::undo::NetworkAuditDenialCategory::UpstreamConnectFailed),
        ..audit::EventContext::default()
    };

    if let Err(e) = upstream.write_all(request.as_bytes()).await {
        warn!("tls_intercept: failed writing WS handshake upstream: {}", e);
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::ConnectIntercept,
            &deny_ctx,
            ctx.host,
            ctx.port,
            &e.to_string(),
        );
        reverse::send_error_generic(tls_stream, 502, "Bad Gateway").await?;
        return Ok(());
    }
    // Forward any client bytes that arrived immediately after the handshake
    // headers (an optimistic client's first WS frame) in order, before
    // waiting on the handshake response. The handshake itself carries no
    // body (enforced by `classify_upgrade_attempt`), so these bytes belong
    // to the post-101 stream, not an HTTP request body.
    if !req.buffered.is_empty()
        && let Err(e) = upstream.write_all(&req.buffered).await
    {
        warn!(
            "tls_intercept: failed writing buffered WS client bytes upstream: {}",
            e
        );
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::ConnectIntercept,
            &deny_ctx,
            ctx.host,
            ctx.port,
            &e.to_string(),
        );
        reverse::send_error_generic(tls_stream, 502, "Bad Gateway").await?;
        return Ok(());
    }
    if let Err(e) = upstream.flush().await {
        warn!(
            "tls_intercept: failed flushing WS handshake upstream: {}",
            e
        );
        reverse::send_error_generic(tls_stream, 502, "Bad Gateway").await?;
        return Ok(());
    }

    let handshake = match websocket::read_response(upstream, ctx.host).await {
        Ok(h) => h,
        Err(e) => {
            warn!("tls_intercept: WS upstream handshake read failed: {}", e);
            audit::log_denied(
                ctx.audit_log,
                audit::ProxyMode::ConnectIntercept,
                &deny_ctx,
                ctx.host,
                ctx.port,
                &e.to_string(),
            );
            reverse::send_error_generic(tls_stream, 502, "Bad Gateway").await?;
            return Ok(());
        }
    };

    if !websocket::is_valid_response(handshake.status, &handshake.header_bytes, client_key) {
        warn!(
            "tls_intercept: upstream WS handshake response invalid (status {})",
            handshake.status
        );
        audit::log_denied(
            ctx.audit_log,
            audit::ProxyMode::ConnectIntercept,
            &audit::EventContext {
                route_id: service,
                denial_category: Some(nono::undo::NetworkAuditDenialCategory::UnsupportedUpgrade),
                ..audit::EventContext::default()
            },
            ctx.host,
            ctx.port,
            "upstream did not return a valid 101 WebSocket handshake",
        );
        // The `101` was never forwarded, so relaying this as a normal HTTP
        // error response (rather than tunneling) is correct.
        tls_stream
            .write_all(handshake.status_line_raw.as_bytes())
            .await?;
        tls_stream.write_all(&handshake.header_bytes).await?;
        tls_stream.write_all(b"\r\n").await?;
        tls_stream.flush().await?;
        super::http1::relay_response_body(
            upstream,
            tls_stream,
            handshake.status,
            &handshake.header_fields,
            handshake.leftover,
        )
        .await?;
        return Ok(());
    }

    audit::log_l7_request(
        ctx.audit_log,
        audit::ProxyMode::ConnectIntercept,
        &audit::EventContext {
            route_id: service,
            managed_credential_active: Some(cred.is_some()),
            injection_mode: cred
                .map(|c| reverse::audit_injection_mode_for_inject_mode(&c.inject_mode)),
            ..audit::EventContext::default()
        },
        ctx.host,
        &req.method,
        &req.path,
        101,
    );

    tls_stream
        .write_all(handshake.status_line_raw.as_bytes())
        .await?;
    tls_stream.write_all(&handshake.header_bytes).await?;
    tls_stream.write_all(b"\r\n").await?;
    if !handshake.leftover.is_empty() {
        tls_stream.write_all(&handshake.leftover).await?;
    }
    tls_stream.flush().await?;

    match tokio::io::copy_bidirectional(tls_stream, upstream).await {
        Ok((client_to_upstream, upstream_to_client)) => debug!(
            "tls_intercept: WS tunnel closed for {}:{} ({} bytes client->upstream, {} bytes upstream->client)",
            ctx.host, ctx.port, client_to_upstream, upstream_to_client
        ),
        Err(e) => debug!(
            "tls_intercept: WS tunnel error for {}:{}: {}",
            ctx.host, ctx.port, e
        ),
    }
    Ok(())
}

fn build_websocket_upstream_request(
    req: &ParsedRequest,
    upstream_authority: &str,
    cred: Option<&crate::credential::LoadedCredential>,
    service: Option<&str>,
    redeem_phantoms: &[String],
    nonce_resolver: Option<&dyn crate::token::NonceResolver>,
) -> Result<Zeroizing<String>> {
    let injected_header_names = reverse::injected_credential_header_names(cred);
    let filtered_headers =
        reverse::filter_headers_for_upgrade(&req.header_bytes, &injected_header_names)?;
    let mut request = Zeroizing::new(format!(
        "{} {} {}\r\nHost: {}\r\n",
        req.method, req.path, req.version, upstream_authority
    ));
    if let Some(cred) = cred {
        reverse::inject_credential_for_mode(cred, &mut request);
    }
    let nonce_consumer = service.map(|name| format!("proxy.{name}"));
    for field in filtered_headers {
        // Ask the resolver, not a bare `nono_` scan: a templated phantom carries
        // no marker and would otherwise be forwarded upstream unrewritten.
        let carries_phantom = match nonce_resolver {
            Some(resolver) => resolver.contains_phantom(&field.value),
            None => crate::token::contains_phantom(field.value.as_bytes(), &[]),
        };
        let resolved_value = if carries_phantom {
            let consumer = nonce_consumer.as_deref().ok_or_else(|| {
                ProxyError::Credential("phantom nonce has no selected route consumer".to_string())
            })?;
            let resolver = nonce_resolver.ok_or_else(|| {
                ProxyError::Credential("phantom nonce resolver is unavailable".to_string())
            })?;
            resolve_nonce_in_header_value(&field.value, consumer, redeem_phantoms, resolver)
                .ok_or_else(|| {
                    ProxyError::Credential(
                        "phantom nonce is invalid, expired, or not admitted for this route"
                            .to_string(),
                    )
                })?
        } else {
            field.value
        };
        request.push_str(&format!("{}: {}\r\n", field.name, resolved_value));
    }
    request.push_str("\r\n");
    Ok(request)
}

/// Parse a request line into (method, path, version).
/// `true` for an origin-form request target (`/path?query`) or the
/// asterisk form of `OPTIONS`.
fn is_origin_form_target(method: &str, target: &str) -> bool {
    target.starts_with('/') || (target == "*" && method.eq_ignore_ascii_case("OPTIONS"))
}

fn parse_request_line(line: &str) -> Result<(String, String, String)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(ProxyError::HttpParse(format!(
            "malformed inner request line: {}",
            line
        )));
    }
    Ok((
        parts[0].to_string(),
        parts[1].to_string(),
        parts[2].to_string(),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::capture::tests::FailureKind;

    #[test]
    fn handshake_validity_errors_suggest_clocks_and_expiry() {
        let time = rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(1));
        for error in [
            rustls::Error::AlertReceived(rustls::AlertDescription::CertificateExpired),
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYet),
            rustls::Error::InvalidCertificate(rustls::CertificateError::ExpiredContext {
                time,
                not_after: time,
            }),
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYetContext {
                time,
                not_before: time,
            }),
        ] {
            let error = std::io::Error::new(std::io::ErrorKind::InvalidData, error);
            let hint = handshake_failure_hint(&error);
            assert!(hint.contains("clocks"));
            assert!(hint.contains("expiry"));
            assert!(!hint.contains("pinning"));
        }
    }

    #[test]
    fn handshake_eof_and_ambiguous_alerts_do_not_diagnose_pinning() {
        for error in [
            std::io::Error::from(std::io::ErrorKind::UnexpectedEof),
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate),
            ),
        ] {
            let hint = handshake_failure_hint(&error);
            assert!(hint.contains("client TLS diagnostics"));
            assert!(!hint.contains("pinning"));
            assert!(!hint.contains("Remove"));
        }
    }

    #[test]
    fn parse_request_line_extracts_components() {
        let (m, p, v) = parse_request_line("GET /v1/models HTTP/1.1").unwrap();
        assert_eq!(m, "GET");
        assert_eq!(p, "/v1/models");
        assert_eq!(v, "HTTP/1.1");
    }

    #[test]
    fn parse_request_line_rejects_malformed() {
        assert!(parse_request_line("malformed").is_err());
        assert!(parse_request_line("").is_err());
    }

    #[test]
    fn parse_response_status_line_extracts_code() {
        assert_eq!(
            websocket::parse_status_line("HTTP/1.1 101 Switching Protocols\r\n").unwrap(),
            101
        );
        assert_eq!(
            websocket::parse_status_line("HTTP/1.1 403 Forbidden").unwrap(),
            403
        );
    }

    #[test]
    fn parse_response_status_line_rejects_malformed() {
        assert!(websocket::parse_status_line("garbage").is_err());
        assert!(websocket::parse_status_line("").is_err());
        assert!(websocket::parse_status_line("HTTP/1.1 notanumber\r\n").is_err());
        assert!(websocket::parse_status_line("101 Switching Protocols\r\n").is_err());
    }

    // RFC 6455 section 1.3 worked example.
    const RFC6455_CLIENT_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const RFC6455_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    #[test]
    fn websocket_expected_accept_matches_rfc6455_example() {
        assert_eq!(
            websocket::expected_accept(RFC6455_CLIENT_KEY),
            RFC6455_ACCEPT
        );
    }

    #[test]
    fn websocket_handshake_response_accepts_valid_101() {
        assert!(websocket::is_valid_response(
            101,
            format!("Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {RFC6455_ACCEPT}\r\n").as_bytes(),
            RFC6455_CLIENT_KEY,
        ));
        // Case-insensitivity and multi-token Connection values are legal.
        assert!(websocket::is_valid_response(
            101,
            format!("connection: keep-alive, Upgrade\r\nupgrade: WebSocket\r\nsec-websocket-accept: {RFC6455_ACCEPT}\r\n").as_bytes(),
            RFC6455_CLIENT_KEY,
        ));
    }

    #[test]
    fn websocket_handshake_response_rejects_wrong_status() {
        assert!(!websocket::is_valid_response(
            200,
            format!("Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {RFC6455_ACCEPT}\r\n").as_bytes(),
            RFC6455_CLIENT_KEY,
        ));
        assert!(!websocket::is_valid_response(
            403,
            format!("Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {RFC6455_ACCEPT}\r\n").as_bytes(),
            RFC6455_CLIENT_KEY,
        ));
    }

    #[test]
    fn websocket_handshake_response_rejects_missing_upgrade_headers() {
        assert!(!websocket::is_valid_response(
            101,
            b"Connection: Upgrade\r\n",
            RFC6455_CLIENT_KEY,
        ));
        assert!(!websocket::is_valid_response(
            101,
            b"Upgrade: websocket\r\n",
            RFC6455_CLIENT_KEY,
        ));
        assert!(!websocket::is_valid_response(
            101,
            b"Connection: keep-alive\r\nUpgrade: websocket\r\n",
            RFC6455_CLIENT_KEY,
        ));
        assert!(!websocket::is_valid_response(101, b"", RFC6455_CLIENT_KEY));
    }

    #[test]
    fn websocket_handshake_response_rejects_wrong_accept() {
        assert!(!websocket::is_valid_response(
            101,
            format!("Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {RFC6455_ACCEPT}\r\n").as_bytes(),
            "a-different-client-key==",
        ));
        assert!(!websocket::is_valid_response(
            101,
            b"Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: not-the-right-value=\r\n",
            RFC6455_CLIENT_KEY,
        ));
    }

    #[tokio::test]
    async fn read_upstream_ws_response_parses_status_headers_and_leftover() {
        let (mut client, server) = tokio::io::duplex(4096);
        client
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\n\
                  Connection: Upgrade\r\n\
                  Upgrade: websocket\r\n\
                  Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
                  \r\n\
                  early-frame-bytes",
            )
            .await
            .unwrap();
        client.flush().await.unwrap();
        drop(client);

        let mut server = server;
        let resp = websocket::read_response(&mut server, "example.com")
            .await
            .unwrap();
        assert_eq!(resp.status, 101);
        assert_eq!(resp.status_line_raw, "HTTP/1.1 101 Switching Protocols\r\n");
        let header_str = String::from_utf8(resp.header_bytes).unwrap();
        assert!(header_str.contains("Connection: Upgrade"));
        assert!(header_str.contains("Upgrade: websocket"));
        assert_eq!(resp.leftover, b"early-frame-bytes");
    }

    #[tokio::test]
    async fn read_upstream_ws_response_rejects_malformed_status_line() {
        let (mut client, server) = tokio::io::duplex(4096);
        client
            .write_all(b"not a status line\r\n\r\n")
            .await
            .unwrap();
        client.flush().await.unwrap();
        drop(client);

        let mut server = server;
        let result = websocket::read_response(&mut server, "example.com").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn read_upstream_ws_response_rejects_oversized_headers() {
        let (mut client, server) = tokio::io::duplex(MAX_HEADER_SIZE + 4096);
        client
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\n")
            .await
            .unwrap();
        let oversized_line = format!("X-Filler: {}\r\n", "a".repeat(MAX_HEADER_SIZE + 1));
        client.write_all(oversized_line.as_bytes()).await.unwrap();
        client.write_all(b"\r\n").await.unwrap();
        client.flush().await.unwrap();
        drop(client);

        let mut server = server;
        let result = websocket::read_response(&mut server, "example.com").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn read_upstream_ws_response_rejects_immediate_eof() {
        let (client, server) = tokio::io::duplex(4096);
        drop(client);

        let mut server = server;
        let result = websocket::read_response(&mut server, "example.com").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn read_upstream_ws_response_rejects_eof_before_header_terminator() {
        let (mut client, server) = tokio::io::duplex(4096);
        client
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n")
            .await
            .unwrap();
        drop(client);

        let mut server = server;
        let result = websocket::read_response(&mut server, "example.com").await;
        assert!(result.is_err());
    }

    #[test]
    fn upstream_strategy_selects_external_proxy_when_configured() {
        // When InterceptUpstreamProxy is set, the strategy must be
        // ExternalProxy, not Direct. Regression test for #1048.
        let proxy = InterceptUpstreamProxy {
            proxy_addr: "proxy.corp:80",
            proxy_auth_header: None,
        };
        let some_proxy = Some(proxy);
        let strategy = select_upstream_strategy(&some_proxy, &[]);
        match strategy {
            UpstreamStrategy::ExternalProxy {
                proxy_addr,
                proxy_auth_header,
            } => {
                assert_eq!(proxy_addr, "proxy.corp:80");
                assert!(proxy_auth_header.is_none());
            }
            UpstreamStrategy::Direct { .. } => {
                panic!("expected ExternalProxy strategy, got Direct");
            }
        }
    }

    #[test]
    fn upstream_strategy_selects_direct_when_no_proxy() {
        // When upstream_proxy is None, the strategy must fall back to
        // Direct (pre-existing behaviour).
        let addrs: Vec<std::net::SocketAddr> = vec![];
        let strategy = select_upstream_strategy(&None, &addrs);
        match strategy {
            UpstreamStrategy::Direct { resolved_addrs } => {
                assert!(resolved_addrs.is_empty());
            }
            UpstreamStrategy::ExternalProxy { .. } => {
                panic!("expected Direct strategy, got ExternalProxy");
            }
        }
    }

    #[test]
    fn upstream_strategy_external_proxy_with_auth_header() {
        // When auth header is provided, it must be carried through.
        let proxy = InterceptUpstreamProxy {
            proxy_addr: "proxy.corp:3128",
            proxy_auth_header: Some("Basic dXNlcjpwYXNz"),
        };
        let some_proxy = Some(proxy);
        let strategy = select_upstream_strategy(&some_proxy, &[]);
        match strategy {
            UpstreamStrategy::ExternalProxy {
                proxy_addr,
                proxy_auth_header,
            } => {
                assert_eq!(proxy_addr, "proxy.corp:3128");
                assert_eq!(proxy_auth_header, Some("Basic dXNlcjpwYXNz"));
            }
            UpstreamStrategy::Direct { .. } => {
                panic!("expected ExternalProxy strategy, got Direct");
            }
        }
    }

    #[tokio::test]
    async fn h2_tls_connector_for_target_uses_custom_route_config() {
        let ca = crate::tls_intercept::ca::EphemeralCa::generate().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("upstream-ca.pem");
        std::fs::write(&ca_path, ca.cert_pem()).unwrap();

        let routes = vec![route_config(
            "custom",
            "localhost",
            9443,
            Some(ca_path.to_string_lossy().as_ref()),
        )];
        let route_store = RouteStore::load(&routes).await.unwrap();
        let default_connector = test_default_h2_connector();

        let (_connector, key) =
            select_h2_tls_connector_for_target(&route_store, "localhost", 9443, &default_connector)
                .unwrap();

        assert!(
            key.starts_with("route:"),
            "custom route TLS config should be selected for h2"
        );
    }

    #[tokio::test]
    async fn h2_tls_connector_for_target_accepts_matching_custom_route_configs() {
        let ca = crate::tls_intercept::ca::EphemeralCa::generate().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("upstream-ca.pem");
        std::fs::write(&ca_path, ca.cert_pem()).unwrap();
        let ca_path = ca_path.to_string_lossy();

        let routes = vec![
            route_config("custom-a", "localhost", 9443, Some(ca_path.as_ref())),
            route_config("custom-b", "localhost", 9443, Some(ca_path.as_ref())),
        ];
        let route_store = RouteStore::load(&routes).await.unwrap();
        let default_connector = test_default_h2_connector();

        let (_connector, key) =
            select_h2_tls_connector_for_target(&route_store, "localhost", 9443, &default_connector)
                .unwrap();

        assert!(
            key.starts_with("route:"),
            "matching custom route TLS configs can share an h2 upstream"
        );
    }

    #[tokio::test]
    async fn h2_tls_connector_for_target_rejects_mixed_route_configs() {
        let ca = crate::tls_intercept::ca::EphemeralCa::generate().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("upstream-ca.pem");
        std::fs::write(&ca_path, ca.cert_pem()).unwrap();

        let routes = vec![
            route_config("default", "localhost", 9443, None),
            route_config(
                "custom",
                "localhost",
                9443,
                Some(ca_path.to_string_lossy().as_ref()),
            ),
        ];
        let route_store = RouteStore::load(&routes).await.unwrap();
        let default_connector = test_default_h2_connector();

        assert!(
            select_h2_tls_connector_for_target(
                &route_store,
                "localhost",
                9443,
                &default_connector,
            )
            .is_err(),
            "h2 should not guess between incompatible route TLS configs"
        );
    }

    fn route_config(
        prefix: &str,
        host: &str,
        port: u16,
        tls_ca: Option<&str>,
    ) -> crate::config::RouteConfig {
        crate::config::RouteConfig {
            redeem_phantoms: Vec::new(),
            prefix: prefix.to_string(),
            upstream: format!("https://{}:{}", host, port),
            credential_key: Some(format!("env://{}_TOKEN", prefix.to_uppercase())),
            inject_mode: crate::config::InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![crate::config::EndpointRule {
                method: "*".to_string(),
                path: "/**".into(),
            }],
            tls_ca: tls_ca.map(str::to_string),
            tls_client_cert: None,
            tls_client_key: None,
            oauth2: None,
            aws_auth: None,
            endpoint_policy: None,
            spiffe: None,
            upgrades: vec![],
            rate_limit: None,
            max_request_body_bytes: None,
        }
    }

    /// Two managed-credential routes sharing one upstream with disjoint
    /// `endpoint_rules` must each authorize their own path and inject their own
    /// credential; a path covered by neither is an un-credentialed passthrough.
    fn cred_route(prefix: &str, path: &str) -> crate::config::RouteConfig {
        crate::config::RouteConfig {
            redeem_phantoms: Vec::new(),
            prefix: prefix.to_string(),
            upstream: "https://example.com".to_string(),
            credential_key: Some(format!("env://{}_TOKEN", prefix.to_uppercase())),
            inject_mode: crate::config::InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![crate::config::EndpointRule {
                method: "GET".to_string(),
                path: path.into(),
            }],
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            oauth2: None,
            aws_auth: None,
            endpoint_policy: None,
            spiffe: None,
            upgrades: vec![],
            rate_limit: None,
            max_request_body_bytes: None,
        }
    }

    fn req<'a>(method: &'a str, path: &'a str) -> InterceptRouteRequest<'a> {
        InterceptRouteRequest {
            method,
            path,
            websocket_path: None,
            operation: None,
        }
    }

    /// #1956 review: the catch-all exemption for ambiguous paths must not
    /// change credential selection. A `/**` credential route overlapping a
    /// path-specific one is rejected for clean paths matching both, so an
    /// ambiguous path (which the upstream may read as such a path) must not
    /// get the `/**` route's credential on its own.
    #[tokio::test]
    async fn select_intercept_route_ambiguous_path_keeps_credential_selection_fail_closed() {
        let ambiguous = "/other%2f..%2frepos%2fx";

        let routes = vec![cred_route("all", "/**"), cred_route("repos", "/repos/**")];
        let store = RouteStore::load(&routes).await.unwrap();
        // Controls: a clean path matching both is rejected; one matching only
        // the catch-all selects it.
        assert!(matches!(
            select_intercept_route(
                &store,
                "example.com",
                443,
                req("GET", "/repos/x"),
                None,
                None
            )
            .await,
            RouteSelection::Rejected(_)
        ));
        match select_intercept_route(&store, "example.com", 443, req("GET", "/other"), None, None)
            .await
        {
            RouteSelection::Selected(Some(selected)) => assert_eq!(selected.id, "all"),
            _ => panic!("/other must select the catch-all route"),
        }
        if let RouteSelection::Selected(Some(selected)) = select_intercept_route(
            &store,
            "example.com",
            443,
            req("GET", ambiguous),
            None,
            None,
        )
        .await
        {
            panic!(
                "ambiguous path must not inject a credential, selected route '{}'",
                selected.id
            );
        }

        // A lone catch-all credential route has no selection to change: the
        // exemption applies.
        let routes = vec![cred_route("all", "/**")];
        let store = RouteStore::load(&routes).await.unwrap();
        match select_intercept_route(
            &store,
            "example.com",
            443,
            req("GET", ambiguous),
            None,
            None,
        )
        .await
        {
            RouteSelection::Selected(Some(selected)) => assert_eq!(selected.id, "all"),
            _ => panic!("a lone /** credential route must admit the ambiguous path"),
        }
    }

    /// A credential-less route, optionally redeeming phantoms.
    fn passthrough_route(prefix: &str, path: &str, redeem: &[&str]) -> crate::config::RouteConfig {
        crate::config::RouteConfig {
            credential_key: None,
            credential_format: None,
            redeem_phantoms: redeem.iter().map(|s| (*s).to_string()).collect(),
            ..cred_route(prefix, path)
        }
    }

    /// A managed-credential route with no endpoint rules.
    fn no_rule_cred_route(prefix: &str) -> crate::config::RouteConfig {
        crate::config::RouteConfig {
            endpoint_rules: Vec::new(),
            ..cred_route(prefix, "/unused")
        }
    }

    fn catch_all_policy_rule() -> crate::config::EndpointPolicyRule {
        crate::config::EndpointPolicyRule {
            method: "GET".to_string(),
            path: "/**".into(),
            backend: None,
            reason: None,
            timeout_secs: None,
            operations: None,
        }
    }

    const AMBIGUOUS_REPOS_PATH: &str = "/other%2f..%2frepos%2fx";

    async fn select_ambiguous<'a>(store: &'a RouteStore) -> RouteSelection<'a> {
        let request = req("GET", AMBIGUOUS_REPOS_PATH);
        select_intercept_route(store, "example.com", 443, request, None, None).await
    }

    /// #1956 review: a sibling that refuses the ambiguous path restores the
    /// pre-exemption outcome for every route, whatever the sibling forwards.
    /// A path-specific route that redeems nothing can still win selection for
    /// a clean path, so dropping it must not let a `/**` sibling redeem.
    #[tokio::test]
    async fn select_intercept_route_ambiguous_path_refused_by_any_sibling_denies() {
        for (specific_redeem, broad_redeem) in [
            (&["repos-token"][..], &["broad-token"][..]),
            (&[][..], &["broad-token"][..]),
            (&[][..], &[][..]),
        ] {
            let routes = vec![
                passthrough_route("repos", "/repos/**", specific_redeem),
                passthrough_route("all", "/**", broad_redeem),
            ];
            let store = RouteStore::load(&routes).await.unwrap();
            assert!(
                matches!(
                    select_ambiguous(&store).await,
                    RouteSelection::Rejected(403)
                ),
                "specific={specific_redeem:?} broad={broad_redeem:?}"
            );
        }

        // An explicit `/**` allow beside a path-specific credential route
        // refuses the path, as an explicit policy did before the exemption.
        let mut explicit = passthrough_route("explicit", "/unused", &[]);
        explicit.endpoint_rules = Vec::new();
        explicit.endpoint_policy = Some(crate::config::EndpointPolicyConfig {
            allow: vec![catch_all_policy_rule()],
            ..crate::config::EndpointPolicyConfig::default()
        });
        let routes = vec![cred_route("repos", "/repos/**"), explicit];
        let store = RouteStore::load(&routes).await.unwrap();
        assert!(matches!(
            select_ambiguous(&store).await,
            RouteSelection::Rejected(403)
        ));

        // A lone catch-all route has no selection to change: admitted.
        let routes = vec![passthrough_route("all", "/**", &["broad-token"])];
        let store = RouteStore::load(&routes).await.unwrap();
        match select_ambiguous(&store).await {
            RouteSelection::Selected(Some(selected)) => assert_eq!(selected.id, "all"),
            _ => panic!("a lone /** route must admit the ambiguous path"),
        }
    }

    /// #1956 review: a `/**` approval on a managed route must not be skipped.
    /// With a path-specific sibling refusing the path, the approval route
    /// hard-denies (as before the exemption) instead of being dropped in
    /// favour of a no-rule route's credential without a prompt.
    #[tokio::test]
    async fn select_intercept_route_ambiguous_path_does_not_skip_approval_for_fallback() {
        let mut approve = no_rule_cred_route("approve");
        approve.endpoint_policy = Some(crate::config::EndpointPolicyConfig {
            default: crate::config::EndpointPolicyDefault {
                decision: crate::config::EndpointPolicyDecision::Allow,
                backend: None,
                timeout_secs: None,
            },
            approve: vec![catch_all_policy_rule()],
            ..crate::config::EndpointPolicyConfig::default()
        });
        let routes = vec![
            cred_route("repos", "/repos/**"),
            approve,
            no_rule_cred_route("fallback"),
        ];
        let store = RouteStore::load(&routes).await.unwrap();
        // A backend that would grant: the denial must not depend on a prompt,
        // and no credential may be selected even if one were answered.
        let registry = decision_registry(|| Ok(nono::ApprovalDecision::Granted));
        let request = req("GET", AMBIGUOUS_REPOS_PATH);
        assert!(matches!(
            select_intercept_route(&store, "example.com", 443, request, None, Some(&registry))
                .await,
            RouteSelection::Rejected(403)
        ));
    }

    /// Regression test: a sibling route's legacy default-deny must not
    /// hard-deny (403) a request another route on the same upstream allows.
    #[tokio::test]
    async fn select_intercept_route_disjoint_credential_routes_do_not_cross_deny() {
        let routes = vec![cred_route("foo", "/foo"), cred_route("bar", "/bar")];
        let store = RouteStore::load(&routes).await.unwrap();

        // Each path selects its own route; the sibling route's default-deny must
        // not turn this into a 403.
        match select_intercept_route(&store, "example.com", 443, req("GET", "/foo"), None, None)
            .await
        {
            RouteSelection::Selected(Some(selected)) => assert_eq!(selected.id, "foo"),
            RouteSelection::Selected(None) => {
                panic!("/foo must select the foo route, not passthrough")
            }
            RouteSelection::Rejected(status) => {
                panic!("/foo must be allowed, got rejection with status {status}")
            }
        }
        match select_intercept_route(&store, "example.com", 443, req("GET", "/bar"), None, None)
            .await
        {
            RouteSelection::Selected(Some(selected)) => assert_eq!(selected.id, "bar"),
            RouteSelection::Selected(None) => {
                panic!("/bar must select the bar route, not passthrough")
            }
            RouteSelection::Rejected(status) => {
                panic!("/bar must be allowed, got rejection with status {status}")
            }
        }
        // A path covered by neither route: passthrough without credentials, not a 403.
        match select_intercept_route(&store, "example.com", 443, req("GET", "/other"), None, None)
            .await
        {
            RouteSelection::Selected(None) => {}
            RouteSelection::Selected(Some(selected)) => {
                panic!(
                    "/other must not inject a credential, selected route '{}'",
                    selected.id
                )
            }
            RouteSelection::Rejected(status) => {
                panic!("/other must pass through, got rejection with status {status}")
            }
        }
    }

    /// On the intercept path route selection is authoritative: each request
    /// resolves phantoms against the list of the one route selected for it, so a
    /// sibling route sharing the upstream neither widens nor narrows the gate.
    /// (The absolute-form path has no selection and intersects instead — see
    /// `server::shared_redeem_phantoms`.)
    #[tokio::test]
    async fn select_intercept_route_uses_only_the_selected_routes_redeem_phantoms() {
        fn route(prefix: &str, path: &str, redeem: &[&str]) -> crate::config::RouteConfig {
            crate::config::RouteConfig {
                redeem_phantoms: redeem.iter().map(|s| (*s).to_string()).collect(),
                prefix: prefix.to_string(),
                upstream: "https://example.com".to_string(),
                credential_key: None,
                inject_mode: crate::config::InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: None,
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                proxy: None,
                env_var: None,
                phantom_format: None,
                endpoint_rules: vec![crate::config::EndpointRule {
                    method: "GET".to_string(),
                    path: path.into(),
                }],
                tls_ca: None,
                tls_client_cert: None,
                tls_client_key: None,
                oauth2: None,
                aws_auth: None,
                endpoint_policy: None,
                spiffe: None,
                upgrades: vec![],
                rate_limit: None,
                max_request_body_bytes: None,
            }
        }

        let routes = vec![
            route("gated", "/gated", &["partner-token"]),
            route("open", "/open", &[]),
        ];
        let store = RouteStore::load(&routes).await.unwrap();

        for (path, expected) in [
            ("/gated", vec!["partner-token".to_string()]),
            ("/open", Vec::new()),
        ] {
            let request = InterceptRouteRequest {
                method: "GET",
                path,
                websocket_path: None,
                operation: None,
            };
            match select_intercept_route(&store, "example.com", 443, request, None, None).await {
                RouteSelection::Selected(Some(selected)) => {
                    assert_eq!(selected.route.redeem_phantoms, expected, "for {path}");
                }
                _ => panic!("{path} must select its own route"),
            }
        }
    }

    /// A selected route whose `RouteRateLimiter` has exhausted its burst and has
    /// no delay budget must reject the request with HTTP 429. The first request
    /// consumes the single burst token and is selected; the second overshoots
    /// the empty bucket and is rejected. Both HTTP/1.1 and h2 intercept paths
    /// route through `select_intercept_route`, so the 429 is emitted identically.
    #[tokio::test]
    async fn select_intercept_route_rate_limited_returns_429() {
        let route = crate::config::RouteConfig {
            prefix: "limited".to_string(),
            upstream: "https://example.com".to_string(),
            credential_key: Some("env://LIMITED_TOKEN".to_string()),
            inject_mode: crate::config::InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![crate::config::EndpointRule {
                method: "GET".to_string(),
                path: "/foo".into(),
            }],
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            oauth2: None,
            aws_auth: None,
            endpoint_policy: None,
            spiffe: None,
            upgrades: vec![],
            // Burst of 1 with no delay budget: the first request passes, the
            // second is rejected within the same instant.
            rate_limit: Some(crate::config::RouteRateLimitConfig {
                requests_per_minute: 1,
                burst: 1,
                max_delay_secs: 0,
            }),
            max_request_body_bytes: None,
            redeem_phantoms: vec![],
        };

        let store = RouteStore::load(&[route]).await.unwrap();

        fn req<'a>(method: &'a str, path: &'a str) -> InterceptRouteRequest<'a> {
            InterceptRouteRequest {
                method,
                path,
                websocket_path: None,
                operation: None,
            }
        }

        // First request consumes the single burst token and selects the route.
        match select_intercept_route(&store, "example.com", 443, req("GET", "/foo"), None, None)
            .await
        {
            RouteSelection::Selected(Some(selected)) => assert_eq!(selected.id, "limited"),
            RouteSelection::Selected(None) => {
                panic!("first request must select the limited route, not passthrough")
            }
            RouteSelection::Rejected(status) => {
                panic!("first request must be allowed, got rejection with status {status}")
            }
        }

        // Second request within the same instant: bucket empty, zero delay
        // budget, so it is rejected with HTTP 429.
        match select_intercept_route(&store, "example.com", 443, req("GET", "/foo"), None, None)
            .await
        {
            RouteSelection::Rejected(status) => assert_eq!(status, 429),
            RouteSelection::Selected(Some(selected)) => {
                panic!(
                    "second request must be rate limited with 429, got route '{}'",
                    selected.id
                )
            }
            RouteSelection::Selected(None) => {
                panic!("second request must be rate limited with 429, got passthrough")
            }
        }
    }

    /// Approval backend returning a fixed decision, to exercise the approve
    /// arms of `select_intercept_route`.
    struct DecisionBackend {
        decision: fn() -> nono::Result<nono::ApprovalDecision>,
    }

    impl nono::ApprovalBackend for DecisionBackend {
        fn request_approval(
            &self,
            _request: &nono::ApprovalRequest,
        ) -> nono::Result<nono::ApprovalDecision> {
            (self.decision)()
        }

        fn backend_name(&self) -> &str {
            "test-backend"
        }
    }

    /// Managed-credential route whose explicit endpoint policy routes
    /// `GET /gated` through an approval backend and denies everything else.
    fn approval_gated_route(prefix: &str) -> crate::config::RouteConfig {
        crate::config::RouteConfig {
            redeem_phantoms: Vec::new(),
            prefix: prefix.to_string(),
            upstream: "https://example.com".to_string(),
            credential_key: Some(format!("env://{}_TOKEN", prefix.to_uppercase())),
            inject_mode: crate::config::InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            upgrades: vec![],
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            oauth2: None,
            aws_auth: None,
            endpoint_policy: Some(crate::config::EndpointPolicyConfig {
                default: crate::config::EndpointPolicyDefault::default(),
                deny: vec![],
                approve: vec![crate::config::EndpointPolicyRule {
                    method: "GET".to_string(),
                    path: "/gated".into(),
                    backend: None,
                    reason: None,
                    timeout_secs: Some(2),
                    operations: None,
                }],
                allow: vec![],
            }),
            spiffe: None,
            rate_limit: None,
            max_request_body_bytes: None,
        }
    }

    fn decision_registry(
        decision: fn() -> nono::Result<nono::ApprovalDecision>,
    ) -> crate::approval::ApprovalBackendRegistry {
        crate::approval::ApprovalBackendRegistry::singleton(std::sync::Arc::new(DecisionBackend {
            decision,
        }))
    }

    /// A denied endpoint approval on a managed-credential route must reject
    /// the request outright. Regression test: the denied route was previously
    /// dropped from selection, so the request forwarded upstream without the
    /// credential — approval "deny" only withheld injection instead of
    /// blocking (fail-open).
    #[tokio::test]
    async fn select_intercept_route_approve_denied_rejects_403() {
        let store = RouteStore::load(&[approval_gated_route("gated")])
            .await
            .unwrap();
        let registry = decision_registry(|| {
            Ok(nono::ApprovalDecision::Denied {
                reason: "operator said no".to_string(),
            })
        });

        match select_intercept_route(
            &store,
            "example.com",
            443,
            InterceptRouteRequest {
                method: "GET",
                path: "/gated",
                websocket_path: None,
                operation: None,
            },
            None,
            Some(&registry),
        )
        .await
        {
            RouteSelection::Rejected(status) => assert_eq!(status, 403),
            RouteSelection::Selected(selected) => {
                panic!("denied approval must reject the request, got Selected({selected:?})")
            }
        }
    }

    /// Records the session each endpoint approval request names.
    struct SessionRecordingBackend {
        sessions: std::sync::Mutex<Vec<String>>,
    }

    impl nono::ApprovalBackend for SessionRecordingBackend {
        fn request_approval(
            &self,
            request: &nono::ApprovalRequest,
        ) -> nono::Result<nono::ApprovalDecision> {
            if let nono::ApprovalRequest::Endpoint { session_id, .. } = request {
                self.sessions
                    .lock()
                    .map_err(|_| nono::NonoError::SandboxInit("poisoned".to_string()))?
                    .push(session_id.clone());
            }
            Ok(nono::ApprovalDecision::Denied {
                reason: "recorded".to_string(),
            })
        }

        fn backend_name(&self) -> &str {
            "recording"
        }
    }

    /// An endpoint approval names the sandbox session that owns the proxy, so
    /// a backend can attribute it rather than seeing the literal "proxy".
    #[tokio::test]
    async fn endpoint_approval_request_names_the_registry_session() {
        let store = RouteStore::load(&[approval_gated_route("gated")])
            .await
            .unwrap();
        let backend = std::sync::Arc::new(SessionRecordingBackend {
            sessions: std::sync::Mutex::new(Vec::new()),
        });
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone())
            .with_session_id("sess-intercept");

        let selection = select_intercept_route(
            &store,
            "example.com",
            443,
            InterceptRouteRequest {
                method: "GET",
                path: "/gated",
                websocket_path: None,
                operation: None,
            },
            None,
            Some(&registry),
        )
        .await;

        assert!(matches!(selection, RouteSelection::Rejected(403)));
        assert_eq!(
            *backend.sessions.lock().unwrap(),
            vec!["sess-intercept".to_string()]
        );
    }

    use tokio::io::AsyncReadExt as _;

    /// Records the `operation` of each endpoint approval request.
    struct OperationRecordingBackend {
        operations: std::sync::Mutex<Vec<Option<String>>>,
    }

    impl nono::ApprovalBackend for OperationRecordingBackend {
        fn request_approval(
            &self,
            request: &nono::ApprovalRequest,
        ) -> nono::Result<nono::ApprovalDecision> {
            if let nono::ApprovalRequest::Endpoint { operation, .. } = request {
                self.operations
                    .lock()
                    .map_err(|_| nono::NonoError::SandboxInit("poisoned".to_string()))?
                    .push(operation.clone());
            }
            Ok(nono::ApprovalDecision::Granted)
        }

        fn backend_name(&self) -> &str {
            "operation-recording"
        }
    }

    fn aws_ops_route(
        deny: &[&str],
        approve: &[&str],
        allow: &[&str],
    ) -> crate::config::RouteConfig {
        let rules = |ops: &[&str]| -> Vec<crate::config::EndpointPolicyRule> {
            if ops.is_empty() {
                return vec![];
            }
            vec![crate::config::EndpointPolicyRule {
                method: "POST".to_string(),
                path: "/".into(),
                backend: None,
                reason: None,
                timeout_secs: Some(2),
                operations: Some(ops.iter().map(|s| s.to_string()).collect()),
            }]
        };
        let mut route = approval_gated_route("ssm");
        route.upstream = "https://ssm.us-east-1.amazonaws.com".to_string();
        route.credential_key = None;
        route.aws_auth = Some(crate::config::AwsAuthConfig::default());
        route.endpoint_policy = Some(crate::config::EndpointPolicyConfig {
            default: crate::config::EndpointPolicyDefault::default(),
            deny: rules(deny),
            approve: rules(approve),
            allow: rules(allow),
        });
        route
    }

    fn resolved(name: &str) -> crate::aws::operation::ResolvedOperation {
        crate::aws::operation::ResolvedOperation {
            name: name.to_string(),
            protocol: crate::aws::operation::AwsProtocol::Json,
        }
    }

    async fn select_aws(
        store: &RouteStore,
        operation: Option<&crate::aws::operation::ResolvedOperation>,
        audit_log: Option<&audit::SharedAuditLog>,
        registry: Option<&crate::approval::ApprovalBackendRegistry>,
    ) -> u16 {
        match select_intercept_route(
            store,
            "ssm.us-east-1.amazonaws.com",
            443,
            InterceptRouteRequest {
                method: "POST",
                path: "/",
                websocket_path: None,
                operation,
            },
            audit_log,
            registry,
        )
        .await
        {
            RouteSelection::Rejected(status) => status,
            RouteSelection::Selected(_) => 200,
        }
    }

    #[tokio::test]
    async fn aws_route_allow_and_deny_follow_the_resolved_operation() {
        let store = RouteStore::load(&[aws_ops_route(&[], &[], &["Describe*"])])
            .await
            .unwrap();
        assert_eq!(
            select_aws(&store, Some(&resolved("DescribeParameters")), None, None).await,
            200
        );
        assert_eq!(
            select_aws(&store, Some(&resolved("DeleteParameter")), None, None).await,
            403
        );
        // No resolved operation evaluates as `Unknown`.
        assert_eq!(select_aws(&store, None, None, None).await, 403);
        assert_eq!(
            select_aws(&store, Some(&resolved("Unknown")), None, None).await,
            403
        );
    }

    #[tokio::test]
    async fn aws_route_deny_rule_blocks_operation_and_is_audited() {
        let store = RouteStore::load(&[aws_ops_route(&["Delete*"], &[], &["*"])])
            .await
            .unwrap();
        let log = audit::new_audit_log();
        assert_eq!(
            select_aws(&store, Some(&resolved("DeleteParameter")), Some(&log), None).await,
            403
        );
        let events = audit::drain_audit_events(&log);
        let event = events.last().expect("audit event");
        assert_eq!(event.endpoint_operation.as_deref(), Some("DeleteParameter"));
        assert_eq!(event.endpoint_protocol.as_deref(), Some("json"));
        assert_eq!(
            event.endpoint_policy_rule.as_deref(),
            Some("endpoint_policy.deny[POST / ops=Delete*]")
        );
    }

    #[tokio::test]
    async fn approval_request_carries_operation() {
        let store = RouteStore::load(&[aws_ops_route(&[], &["Terminate*", "Unknown"], &[])])
            .await
            .unwrap();
        let backend = std::sync::Arc::new(OperationRecordingBackend {
            operations: std::sync::Mutex::new(Vec::new()),
        });
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());
        let log = audit::new_audit_log();

        assert_eq!(
            select_aws(
                &store,
                Some(&resolved("TerminateInstances")),
                Some(&log),
                Some(&registry)
            )
            .await,
            200
        );
        assert_eq!(select_aws(&store, None, None, Some(&registry)).await, 200);
        assert_eq!(
            *backend.operations.lock().unwrap(),
            vec![
                Some("TerminateInstances".to_string()),
                Some("Unknown".to_string())
            ]
        );
        assert!(
            audit::drain_audit_events(&log)
                .iter()
                .all(|e| e.endpoint_operation.as_deref() == Some("TerminateInstances"))
        );
    }

    #[tokio::test]
    async fn non_aws_route_approval_has_no_operation() {
        let store = RouteStore::load(&[approval_gated_route("gated")])
            .await
            .unwrap();
        let backend = std::sync::Arc::new(OperationRecordingBackend {
            operations: std::sync::Mutex::new(Vec::new()),
        });
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());
        // A resolved operation must not leak onto a non-AWS route.
        let op = resolved("TerminateInstances");
        let selection = select_intercept_route(
            &store,
            "example.com",
            443,
            InterceptRouteRequest {
                method: "GET",
                path: "/gated",
                websocket_path: None,
                operation: Some(&op),
            },
            None,
            Some(&registry),
        )
        .await;
        assert!(matches!(selection, RouteSelection::Selected(_)));
        assert_eq!(*backend.operations.lock().unwrap(), vec![None]);
    }

    /// Credential-free `_ep_` route from an `allow_domain` entry: the agent
    /// signs its own requests and the proxy only filters by operation.
    fn ep_aws_ops_route(approve: &[&str], allow: &[&str]) -> crate::config::RouteConfig {
        let mut route = aws_ops_route(&[], approve, allow);
        route.prefix = format!(
            "{}ssm.us-east-1.amazonaws.com",
            crate::config::ENDPOINT_ROUTE_PREFIX
        );
        route.aws_auth = None;
        route
    }

    #[tokio::test]
    async fn ep_aws_route_filters_by_operation_without_signing() {
        let store = RouteStore::load(&[ep_aws_ops_route(&[], &["Describe*"])])
            .await
            .unwrap();
        let (_, route) = store
            .lookup_by_upstream("ssm.us-east-1.amazonaws.com:443")
            .unwrap();
        assert!(!route.requires_managed_credential);
        assert!(route.resolves_aws_operation());
        assert_eq!(
            select_aws(&store, Some(&resolved("DescribeParameters")), None, None).await,
            200
        );
        assert_eq!(
            select_aws(&store, Some(&resolved("DeleteParameter")), None, None).await,
            403
        );
        assert_eq!(select_aws(&store, None, None, None).await, 403);
    }

    /// Grants every endpoint request for the session and records its operation.
    struct SessionGrantingBackend {
        operations: std::sync::Mutex<Vec<Option<String>>>,
    }

    impl nono::ApprovalBackend for SessionGrantingBackend {
        fn request_approval(
            &self,
            request: &nono::ApprovalRequest,
        ) -> nono::Result<nono::ApprovalDecision> {
            if let nono::ApprovalRequest::Endpoint { operation, .. } = request {
                self.operations
                    .lock()
                    .map_err(|_| nono::NonoError::SandboxInit("poisoned".to_string()))?
                    .push(operation.clone());
            }
            Ok(nono::ApprovalDecision::GrantedForSession)
        }

        fn backend_name(&self) -> &str {
            "session-granting"
        }
    }

    #[tokio::test]
    async fn ep_aws_session_grant_covers_only_its_operation() {
        let store = RouteStore::load(&[ep_aws_ops_route(&["Terminate*"], &[])])
            .await
            .unwrap();
        let backend = std::sync::Arc::new(SessionGrantingBackend {
            operations: std::sync::Mutex::new(Vec::new()),
        });
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());
        for op in [
            "TerminateInstances",
            "TerminateInstances",
            "TerminateDBInstance",
        ] {
            assert_eq!(
                select_aws(&store, Some(&resolved(op)), None, Some(&registry)).await,
                200,
                "{op}"
            );
        }
        // The repeat is answered from the session cache; the other operation
        // under the same rule asks again.
        assert_eq!(
            *backend.operations.lock().unwrap(),
            vec![
                Some("TerminateInstances".to_string()),
                Some("TerminateDBInstance".to_string())
            ]
        );
    }

    fn parsed(header_bytes: &[u8], buffered: &[u8], body: Option<&[u8]>) -> ParsedRequest {
        ParsedRequest {
            method: "POST".to_string(),
            path: "/".to_string(),
            version: "HTTP/1.1".to_string(),
            header_bytes: header_bytes.to_vec(),
            buffered: buffered.to_vec(),
            body: body.map(<[u8]>::to_vec),
        }
    }

    #[tokio::test]
    async fn take_or_read_body_prefers_pre_read_body() {
        let (_client, mut server) = tokio::io::duplex(64);
        let mut req = parsed(b"Content-Length: 5\r\n\r\n", b"", Some(b"hello"));
        let body = take_or_read_body(&mut server, &mut req, None)
            .await
            .unwrap();
        assert_eq!(body.as_deref(), Some(b"hello".as_slice()));
    }

    #[tokio::test]
    async fn take_or_read_body_reads_stream_when_not_pre_read() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(b"world").await.unwrap();
        let mut req = parsed(b"Content-Length: 5\r\n\r\n", b"", None);
        let body = take_or_read_body(&mut server, &mut req, None)
            .await
            .unwrap();
        assert_eq!(body.as_deref(), Some(b"world".as_slice()));
    }

    /// The length-header writer shared by the three HTTP/1 intercept
    /// serializers. Regression test for #2345: an explicitly framed empty
    /// body must keep its `Content-Length: 0` — BigQuery answers 411 for an
    /// unframed intercepted POST.
    #[test]
    fn content_length_writer_preserves_explicit_empty_bodies() {
        // An empty POST with an explicit zero length emits one zero line.
        let mut request = String::new();
        push_content_length(&mut request, b"Content-Length: 0\r\n", b"");
        assert_eq!(request, "Content-Length: 0\r\n");

        // An empty decoded chunked body was framed too, so it keeps length 0.
        let mut request = String::new();
        push_content_length(&mut request, b"Transfer-Encoding: chunked\r\n", b"");
        assert_eq!(request, "Content-Length: 0\r\n");

        // An unframed request (no length header at all) stays unframed.
        let mut request = String::new();
        push_content_length(&mut request, b"Accept: */*\r\n", b"");
        assert_eq!(request, "");

        // A nonempty payload emits its actual byte count, including when the
        // original request carried no length header.
        let mut request = String::new();
        push_content_length(&mut request, b"Content-Length: 3\r\n", b"abc");
        assert_eq!(request, "Content-Length: 3\r\n");
        let mut request = String::new();
        push_content_length(&mut request, b"Accept: */*\r\n", b"abcd");
        assert_eq!(request, "Content-Length: 4\r\n");
    }

    #[tokio::test]
    async fn expect_continue_is_answered_and_header_dropped() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let mut req = parsed(
            b"Host: x\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n",
            b"",
            None,
        );
        assert!(
            handle_expect_continue(&mut server, &mut req, DEFAULT_MAX_REQUEST_BODY_BYTES)
                .await
                .unwrap()
        );
        drop(server);
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"HTTP/1.1 100 Continue\r\n\r\n");
        let kept = String::from_utf8(req.header_bytes).unwrap();
        assert!(!kept.to_ascii_lowercase().contains("expect"));
        assert!(kept.contains("Host: x") && kept.contains("Content-Length: 2"));
    }

    #[tokio::test]
    async fn expect_continue_is_ignored_on_http_1_0() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let mut req = parsed(
            b"Expect: 100-continue\r\nContent-Length: 2\r\n\r\n",
            b"",
            None,
        );
        req.version = "HTTP/1.0".to_string();

        assert!(
            handle_expect_continue(&mut server, &mut req, DEFAULT_MAX_REQUEST_BODY_BYTES)
                .await
                .unwrap()
        );
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(response.is_empty());
        assert_eq!(req.header_bytes, b"Content-Length: 2\r\n\r\n");
    }

    #[tokio::test]
    async fn expect_continue_accepts_combined_field_values() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let mut req = parsed(
            b"Expect: 100-Continue, , 100-continue\r\nContent-Length: 2\r\n\r\n",
            b"",
            None,
        );

        assert!(
            handle_expect_continue(&mut server, &mut req, DEFAULT_MAX_REQUEST_BODY_BYTES)
                .await
                .unwrap()
        );
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"HTTP/1.1 100 Continue\r\n\r\n");
        assert_eq!(req.header_bytes, b"Content-Length: 2\r\n\r\n");
    }

    #[tokio::test]
    async fn expect_continue_skips_100_when_body_already_buffered() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let mut req = parsed(b"Expect: 100-continue\r\n\r\n", b"ab", None);
        assert!(
            handle_expect_continue(&mut server, &mut req, DEFAULT_MAX_REQUEST_BODY_BYTES)
                .await
                .unwrap()
        );
        drop(server);
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert!(out.is_empty());
        assert!(
            !String::from_utf8(req.header_bytes)
                .unwrap()
                .contains("Expect")
        );
    }

    #[tokio::test]
    async fn unsupported_expectation_gets_417() {
        for header in [
            "Expect: something-else\r\n\r\n",
            "Expect: 100-continue, something-else\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(512);
            let mut req = parsed(header.as_bytes(), b"", None);
            assert!(
                !handle_expect_continue(&mut server, &mut req, DEFAULT_MAX_REQUEST_BODY_BYTES)
                    .await
                    .unwrap()
            );
            drop(server);
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            assert!(out.starts_with(b"HTTP/1.1 417"));
        }
    }

    #[tokio::test]
    async fn expect_continue_rejects_invalid_or_oversized_lengths_before_100() {
        for (length, status) in [
            (
                (DEFAULT_MAX_REQUEST_BODY_BYTES + 1).to_string(),
                b"HTTP/1.1 413",
            ),
            (format!("{}0", usize::MAX), b"HTTP/1.1 413"),
            ("invalid".to_string(), b"HTTP/1.1 400"),
        ] {
            let (mut client, mut server) = tokio::io::duplex(512);
            let headers = format!("Expect: 100-continue\r\nContent-Length: {length}\r\n\r\n");
            let mut req = parsed(headers.as_bytes(), b"", None);
            assert!(
                !handle_expect_continue(&mut server, &mut req, DEFAULT_MAX_REQUEST_BODY_BYTES)
                    .await
                    .unwrap(),
                "accepted non-usable Content-Length {length}"
            );
            drop(server);
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            assert!(out.starts_with(status), "{out:?}");
            assert!(!String::from_utf8_lossy(&out).contains("100 Continue"));
        }
    }

    #[tokio::test]
    async fn no_expect_header_is_a_no_op() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let mut req = parsed(b"Host: x\r\n\r\n", b"", None);
        assert!(
            handle_expect_continue(&mut server, &mut req, DEFAULT_MAX_REQUEST_BODY_BYTES)
                .await
                .unwrap()
        );
        assert_eq!(req.header_bytes, b"Host: x\r\n\r\n");
        drop(server);
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert!(out.is_empty());
    }

    /// An approval backend failure must fail closed, mirroring the reverse
    /// proxy path, not forward the request without its credential.
    #[tokio::test]
    async fn select_intercept_route_approve_backend_error_rejects_403() {
        let store = RouteStore::load(&[approval_gated_route("gated")])
            .await
            .unwrap();
        let registry = decision_registry(|| {
            Err(nono::NonoError::SandboxInit(
                "approval backend unreachable".to_string(),
            ))
        });

        match select_intercept_route(
            &store,
            "example.com",
            443,
            InterceptRouteRequest {
                method: "GET",
                path: "/gated",
                websocket_path: None,
                operation: None,
            },
            None,
            Some(&registry),
        )
        .await
        {
            RouteSelection::Rejected(status) => assert_eq!(status, 403),
            RouteSelection::Selected(selected) => {
                panic!("backend error must reject the request, got Selected({selected:?})")
            }
        }
    }

    /// A backend may return an explicit timeout decision before the outer task
    /// deadline. It still fails closed, but must be audited as a timeout rather
    /// than an operator denial.
    #[tokio::test]
    async fn select_intercept_route_approve_timeout_rejects_and_audits_timeout() {
        let store = RouteStore::load(&[approval_gated_route("gated")])
            .await
            .unwrap();
        let registry = decision_registry(|| Ok(nono::ApprovalDecision::Timeout));
        let audit_log = audit::new_audit_log();

        match select_intercept_route(
            &store,
            "example.com",
            443,
            InterceptRouteRequest {
                method: "GET",
                path: "/gated",
                websocket_path: None,
                operation: None,
            },
            Some(&audit_log),
            Some(&registry),
        )
        .await
        {
            RouteSelection::Rejected(status) => assert_eq!(status, 403),
            RouteSelection::Selected(selected) => {
                panic!("timed-out approval must reject the request, got Selected({selected:?})")
            }
        }

        let events = audit::drain_audit_events(&audit_log);
        assert!(
            events.iter().any(|event| {
                event.decision == nono::undo::NetworkAuditDecision::ApproveTimeout
            })
        );
        assert!(
            !events
                .iter()
                .any(|event| { event.decision == nono::undo::NetworkAuditDecision::ApproveDenied })
        );
    }

    /// A granted endpoint approval selects the managed-credential route so the
    /// credential is injected for the approved request.
    #[tokio::test]
    async fn select_intercept_route_approve_granted_selects_route() {
        let store = RouteStore::load(&[approval_gated_route("gated")])
            .await
            .unwrap();
        let registry = decision_registry(|| Ok(nono::ApprovalDecision::Granted));

        match select_intercept_route(
            &store,
            "example.com",
            443,
            InterceptRouteRequest {
                method: "GET",
                path: "/gated",
                websocket_path: None,
                operation: None,
            },
            None,
            Some(&registry),
        )
        .await
        {
            RouteSelection::Selected(Some(selected)) => assert_eq!(selected.id, "gated"),
            RouteSelection::Selected(None) => {
                panic!("granted approval must select the gated route, not passthrough")
            }
            RouteSelection::Rejected(status) => {
                panic!("granted approval must be allowed, got rejection with status {status}")
            }
        }
    }

    fn policy_rule(
        method: &str,
        path: &str,
        reason: Option<&str>,
    ) -> crate::config::EndpointPolicyRule {
        crate::config::EndpointPolicyRule {
            method: method.to_string(),
            path: path.into(),
            backend: None,
            reason: reason.map(str::to_string),
            timeout_secs: Some(5),
            operations: None,
        }
    }

    /// `_ep_` route built from an `allow_domain` entry with `endpoint_policy`:
    /// `/login` is allowed, pushes are denied, and any repository asks.
    /// `approve` is checked before `allow`, so the two must not overlap.
    fn ep_policy_route() -> crate::config::RouteConfig {
        crate::config::RouteConfig {
            prefix: "_ep_example.com".to_string(),
            credential_key: None,
            credential_format: None,
            endpoint_policy: Some(crate::config::EndpointPolicyConfig {
                default: crate::config::EndpointPolicyDefault::default(),
                deny: vec![policy_rule("*", "/*/*/git-receive-pack", None)],
                approve: vec![policy_rule(
                    "*",
                    "/*/*/**",
                    Some("repository outside the allowed orgs"),
                )],
                allow: vec![policy_rule("*", "/login", None)],
            }),
            ..approval_gated_route("_ep_example.com")
        }
    }

    /// Credential route on the same upstream with the given endpoint policy.
    fn credential_route_with(
        policy: crate::config::EndpointPolicyConfig,
    ) -> crate::config::RouteConfig {
        crate::config::RouteConfig {
            endpoint_policy: Some(policy),
            ..approval_gated_route("example_https")
        }
    }

    /// Records each endpoint approval request and answers with `decision`
    /// after `delay`.
    struct RecordingBackend {
        requests: std::sync::Mutex<Vec<nono::ApprovalRequest>>,
        decision: nono::ApprovalDecision,
        delay: std::time::Duration,
    }

    impl RecordingBackend {
        fn new(decision: nono::ApprovalDecision) -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                requests: std::sync::Mutex::new(Vec::new()),
                decision,
                delay: std::time::Duration::ZERO,
            })
        }

        fn calls(&self) -> usize {
            self.requests.lock().unwrap().len()
        }

        fn last(&self) -> nono::ApprovalRequest {
            self.requests.lock().unwrap().last().cloned().unwrap()
        }
    }

    impl nono::ApprovalBackend for RecordingBackend {
        fn request_approval(
            &self,
            request: &nono::ApprovalRequest,
        ) -> nono::Result<nono::ApprovalDecision> {
            std::thread::sleep(self.delay);
            self.requests.lock().unwrap().push(request.clone());
            Ok(self.decision.clone())
        }

        fn backend_name(&self) -> &str {
            "recording"
        }
    }

    async fn select(
        store: &RouteStore,
        registry: &crate::approval::ApprovalBackendRegistry,
        method: &str,
        path: &str,
    ) -> std::result::Result<Option<String>, u16> {
        match select_intercept_route(
            store,
            "example.com",
            443,
            InterceptRouteRequest {
                method,
                path,
                websocket_path: None,
                operation: None,
            },
            None,
            Some(registry),
        )
        .await
        {
            RouteSelection::Selected(selected) => Ok(selected.map(|s| s.id.to_string())),
            RouteSelection::Rejected(status) => Err(status),
        }
    }

    #[tokio::test]
    async fn allow_domain_endpoint_policy_approve_asks_with_ep_route() {
        let store = RouteStore::load(&[ep_policy_route()]).await.unwrap();
        let backend = RecordingBackend::new(nono::ApprovalDecision::Granted);
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());

        let selected = select(&store, &registry, "GET", "/torvalds/linux/info/refs").await;

        assert_eq!(selected, Ok(Some("_ep_example.com".to_string())));
        assert_eq!(backend.calls(), 1);
        match backend.last() {
            nono::ApprovalRequest::Endpoint {
                route_id,
                credential_route,
                upstream,
                rule_label,
                reason,
                method,
                path,
                ..
            } => {
                assert_eq!(route_id, "_ep_example.com");
                assert_eq!(credential_route, None);
                assert_eq!(upstream, "https://example.com");
                assert_eq!(
                    rule_label,
                    "endpoint_policy.approve[GET /torvalds/linux/**]"
                );
                assert_eq!(
                    reason.as_deref(),
                    Some("repository outside the allowed orgs")
                );
                assert_eq!(method, "GET");
                assert_eq!(path, "/torvalds/linux/info/refs");
            }
            other => panic!("expected an endpoint request, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn allow_domain_endpoint_policy_allow_and_deny_never_ask() {
        let store = RouteStore::load(&[ep_policy_route()]).await.unwrap();
        let backend = RecordingBackend::new(nono::ApprovalDecision::Granted);
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());

        assert_eq!(
            select(&store, &registry, "GET", "/login").await,
            Ok(Some("_ep_example.com".to_string()))
        );
        assert_eq!(
            select(
                &store,
                &registry,
                "POST",
                "/torvalds/linux/git-receive-pack"
            )
            .await,
            Err(403)
        );
        assert_eq!(
            select(&store, &registry, "GET", "/robots.txt").await,
            Err(403)
        );
        assert_eq!(
            backend.calls(),
            0,
            "allow, deny, and default deny must not ask"
        );
    }

    #[tokio::test]
    async fn endpoint_session_grant_covers_the_scope_only() {
        let store = RouteStore::load(&[ep_policy_route()]).await.unwrap();
        let backend = RecordingBackend::new(nono::ApprovalDecision::GrantedForSession);
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());

        assert!(
            select(&store, &registry, "GET", "/torvalds/linux/info/refs")
                .await
                .is_ok()
        );
        assert!(
            select(&store, &registry, "GET", "/torvalds/linux/HEAD")
                .await
                .is_ok()
        );
        assert_eq!(
            backend.calls(),
            1,
            "same scope must reuse the session grant"
        );

        assert!(
            select(&store, &registry, "POST", "/torvalds/linux/git-upload-pack")
                .await
                .is_ok()
        );
        assert_eq!(backend.calls(), 2, "another method must ask again");

        assert!(
            select(&store, &registry, "GET", "/torvalds/other/info/refs")
                .await
                .is_ok()
        );
        assert_eq!(backend.calls(), 3, "a different repository must ask again");

        assert_eq!(
            select(
                &store,
                &registry,
                "POST",
                "/torvalds/linux/git-receive-pack"
            )
            .await,
            Err(403),
            "a session grant must not override a deny rule"
        );
        assert_eq!(backend.calls(), 3);
    }

    #[tokio::test]
    async fn endpoint_session_denial_is_cached_and_one_shot_answers_are_not() {
        let store = RouteStore::load(&[ep_policy_route()]).await.unwrap();
        let denying = RecordingBackend::new(nono::ApprovalDecision::DeniedForSession);
        let registry = crate::approval::ApprovalBackendRegistry::singleton(denying.clone());
        for _ in 0..2 {
            assert_eq!(
                select(&store, &registry, "GET", "/torvalds/linux/info/refs").await,
                Err(403)
            );
        }
        assert_eq!(denying.calls(), 1);

        let granting = RecordingBackend::new(nono::ApprovalDecision::Granted);
        let registry = crate::approval::ApprovalBackendRegistry::singleton(granting.clone());
        for _ in 0..2 {
            assert!(
                select(&store, &registry, "GET", "/torvalds/linux/info/refs")
                    .await
                    .is_ok()
            );
        }
        assert_eq!(granting.calls(), 2, "a one-shot grant must not be cached");
    }

    #[tokio::test]
    async fn endpoint_session_cache_is_per_registry() {
        let store = RouteStore::load(&[ep_policy_route()]).await.unwrap();
        let backend = RecordingBackend::new(nono::ApprovalDecision::GrantedForSession);
        let first = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());
        let second = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());

        assert!(
            select(&store, &first, "GET", "/torvalds/linux/info/refs")
                .await
                .is_ok()
        );
        assert!(
            select(&store, &first.clone(), "GET", "/torvalds/linux/info/refs")
                .await
                .is_ok()
        );
        assert_eq!(backend.calls(), 1, "clones share one proxy session");
        assert!(
            select(&store, &second, "GET", "/torvalds/linux/info/refs")
                .await
                .is_ok()
        );
        assert_eq!(backend.calls(), 2, "another proxy session must ask again");
    }

    #[tokio::test]
    async fn concurrent_identical_endpoint_approvals_share_one_prompt() {
        let store = RouteStore::load(&[ep_policy_route()]).await.unwrap();
        let backend = std::sync::Arc::new(RecordingBackend {
            requests: std::sync::Mutex::new(Vec::new()),
            decision: nono::ApprovalDecision::GrantedForSession,
            delay: std::time::Duration::from_millis(200),
        });
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());

        let (first, second, third) = tokio::join!(
            select(&store, &registry, "GET", "/torvalds/linux/info/refs"),
            select(&store, &registry, "GET", "/torvalds/linux/objects/pack"),
            select(&store, &registry, "GET", "/torvalds/linux/HEAD"),
        );

        assert!(first.is_ok() && second.is_ok() && third.is_ok());
        assert_eq!(backend.calls(), 1);
    }

    #[tokio::test]
    async fn approved_request_on_both_layers_asks_once_and_injects_credential() {
        let store = RouteStore::load(&[
            ep_policy_route(),
            credential_route_with(crate::config::EndpointPolicyConfig {
                approve: vec![policy_rule("*", "/**", None)],
                ..crate::config::EndpointPolicyConfig::default()
            }),
        ])
        .await
        .unwrap();
        let backend = RecordingBackend::new(nono::ApprovalDecision::Granted);
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());

        let selected = select(&store, &registry, "GET", "/torvalds/linux/info/refs").await;

        assert_eq!(selected, Ok(Some("example_https".to_string())));
        assert_eq!(backend.calls(), 1, "both layers asking must prompt once");
        match backend.last() {
            nono::ApprovalRequest::Endpoint {
                route_id,
                credential_route,
                ..
            } => {
                assert_eq!(route_id, "_ep_example.com");
                assert_eq!(credential_route.as_deref(), Some("example_https"));
            }
            other => panic!("expected an endpoint request, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn session_answer_for_both_layers_caches_only_the_shown_scope() {
        let store = RouteStore::load(&[
            ep_policy_route(),
            credential_route_with(crate::config::EndpointPolicyConfig {
                approve: vec![policy_rule("*", "/**", None)],
                ..crate::config::EndpointPolicyConfig::default()
            }),
        ])
        .await
        .unwrap();
        let backend = RecordingBackend::new(nono::ApprovalDecision::GrantedForSession);
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());

        assert!(
            select(&store, &registry, "GET", "/torvalds/linux/info/refs")
                .await
                .is_ok()
        );
        assert_eq!(backend.calls(), 1);
        // The prompt showed only the `_ep_` scope, so only it is cached. The
        // credential route's approval stays one-shot: it asks again, naming
        // itself.
        assert!(
            select(&store, &registry, "GET", "/torvalds/linux/HEAD")
                .await
                .is_ok()
        );
        assert_eq!(backend.calls(), 2);
        match backend.last() {
            nono::ApprovalRequest::Endpoint { route_id, .. } => {
                assert_eq!(route_id, "example_https");
            }
            other => panic!("expected an endpoint request, got {other:?}"),
        }
        // A path only the credential route asks for is never covered by the
        // earlier session answer.
        for _ in 0..2 {
            assert!(select(&store, &registry, "GET", "/login").await.is_ok());
        }
        assert_eq!(backend.calls(), 4);
    }

    #[tokio::test]
    async fn credential_route_asking_alone_names_itself() {
        let store = RouteStore::load(&[
            ep_policy_route(),
            credential_route_with(crate::config::EndpointPolicyConfig {
                approve: vec![policy_rule("POST", "/**", None)],
                default: crate::config::EndpointPolicyDefault {
                    decision: crate::config::EndpointPolicyDecision::Allow,
                    backend: None,
                    timeout_secs: None,
                },
                ..crate::config::EndpointPolicyConfig::default()
            }),
        ])
        .await
        .unwrap();
        let backend = RecordingBackend::new(nono::ApprovalDecision::Granted);
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());

        assert_eq!(
            select(&store, &registry, "POST", "/login").await,
            Ok(Some("example_https".to_string()))
        );
        match backend.last() {
            nono::ApprovalRequest::Endpoint {
                route_id,
                credential_route,
                ..
            } => {
                assert_eq!(route_id, "example_https");
                assert_eq!(credential_route.as_deref(), Some("example_https"));
            }
            other => panic!("expected an endpoint request, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_deny_on_either_layer_refuses_without_asking() {
        let allow_all = crate::config::EndpointPolicyDefault {
            decision: crate::config::EndpointPolicyDecision::Allow,
            backend: None,
            timeout_secs: None,
        };
        // The credential route allows everything: it must not authorize what
        // the `_ep_` layer denies.
        let store = RouteStore::load(&[
            ep_policy_route(),
            credential_route_with(crate::config::EndpointPolicyConfig {
                allow: vec![policy_rule("*", "/**", None)],
                default: allow_all.clone(),
                ..crate::config::EndpointPolicyConfig::default()
            }),
        ])
        .await
        .unwrap();
        let backend = RecordingBackend::new(nono::ApprovalDecision::Granted);
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());
        assert_eq!(
            select(
                &store,
                &registry,
                "POST",
                "/torvalds/linux/git-receive-pack"
            )
            .await,
            Err(403)
        );
        assert_eq!(
            select(&store, &registry, "GET", "/robots.txt").await,
            Err(403)
        );

        // The `_ep_` layer would ask, but the credential route denies.
        let store = RouteStore::load(&[
            ep_policy_route(),
            credential_route_with(crate::config::EndpointPolicyConfig {
                deny: vec![policy_rule("*", "/torvalds/**", None)],
                default: allow_all,
                ..crate::config::EndpointPolicyConfig::default()
            }),
        ])
        .await
        .unwrap();
        assert_eq!(
            select(&store, &registry, "GET", "/torvalds/linux/info/refs").await,
            Err(403)
        );
        assert_eq!(backend.calls(), 0);
    }

    fn test_default_h2_connector() -> tokio_rustls::TlsConnector {
        let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
    }
    /// Bare-nonce resolver: exercises the trait's default `rewrite_header_value`.
    struct TestResolver {
        nonce: String,
        real: Vec<u8>,
        /// Admitted for the consumer/grant-set path (`resolve`).
        admitted_consumer: String,
        /// Broker credential name for the route-authoritative path
        /// (`resolve_for_credentials`).
        credential_name: String,
    }

    impl crate::token::NonceResolver for TestResolver {
        fn resolve(&self, nonce: &str, consumer: &str) -> Option<Zeroizing<Vec<u8>>> {
            if nonce == self.nonce && consumer == self.admitted_consumer {
                Some(Zeroizing::new(self.real.clone()))
            } else {
                None
            }
        }

        fn resolve_for_credentials(
            &self,
            nonce: &str,
            allowed: &[String],
        ) -> Option<Zeroizing<Vec<u8>>> {
            if nonce == self.nonce && allowed.iter().any(|a| a == &self.credential_name) {
                Some(Zeroizing::new(self.real.clone()))
            } else {
                None
            }
        }
    }

    fn make_nonce() -> String {
        format!("nono_{}", "a".repeat(64))
    }

    fn test_resolver(nonce: &str, real: &[u8]) -> TestResolver {
        TestResolver {
            nonce: nonce.to_string(),
            real: real.to_vec(),
            admitted_consumer: "proxy.anthropic".to_string(),
            credential_name: "partner-token".to_string(),
        }
    }

    // Empty allow-list selects the consumer/grant-set resolution path.
    const CONSUMER_PATH: &[String] = &[];

    #[test]
    fn resolves_bearer_nonce() {
        let nonce = make_nonce();
        let resolver = test_resolver(&nonce, b"sk-ant-real");
        let value = format!("Bearer {nonce}");
        let result =
            resolve_nonce_in_header_value(&value, "proxy.anthropic", CONSUMER_PATH, &resolver);
        assert_eq!(result, Some("Bearer sk-ant-real".to_string()));
    }

    #[test]
    fn returns_none_for_unadmitted_consumer() {
        let nonce = make_nonce();
        let resolver = test_resolver(&nonce, b"sk-ant-real");
        let value = format!("Bearer {nonce}");
        let result = resolve_nonce_in_header_value(&value, "proxy.other", CONSUMER_PATH, &resolver);
        assert!(result.is_none(), "unadmitted consumer must not resolve");
    }

    #[test]
    fn returns_none_when_no_nonce_present() {
        let resolver = test_resolver(&make_nonce(), b"secret");
        let result = resolve_nonce_in_header_value(
            "Bearer plain-token",
            "proxy.anthropic",
            CONSUMER_PATH,
            &resolver,
        );
        assert!(result.is_none());
    }

    #[test]
    fn rejects_resolved_value_containing_crlf() {
        let nonce = make_nonce();
        let resolver = test_resolver(&nonce, b"evil\r\nX-Injected: yes");
        let value = format!("Bearer {nonce}");
        assert!(
            resolve_nonce_in_header_value(&value, "proxy.anthropic", CONSUMER_PATH, &resolver)
                .is_none(),
            "CRLF in resolved value must not substitute (grant-set path)"
        );
        let allowed = vec!["partner-token".to_string()];
        assert!(
            resolve_nonce_in_header_value(&value, "proxy.anthropic", &allowed, &resolver).is_none(),
            "CRLF in resolved value must not substitute (by-value path)"
        );
    }

    #[test]
    fn rejects_resolved_value_containing_nul() {
        let nonce = make_nonce();
        let resolver = test_resolver(&nonce, b"evil\0byte");
        let value = format!("Bearer {nonce}");
        assert!(
            resolve_nonce_in_header_value(&value, "proxy.anthropic", CONSUMER_PATH, &resolver)
                .is_none(),
            "NUL in resolved value must not substitute (grant-set path)"
        );
        let allowed = vec!["partner-token".to_string()];
        assert!(
            resolve_nonce_in_header_value(&value, "proxy.anthropic", &allowed, &resolver).is_none(),
            "NUL in resolved value must not substitute (by-value path)"
        );
    }

    #[test]
    fn preserves_prefix_and_suffix_around_nonce() {
        let nonce = make_nonce();
        let mut resolver = test_resolver(&nonce, b"REAL");
        resolver.admitted_consumer = "proxy.svc".to_string();
        let value = format!("prefix-{nonce}-suffix");
        let result = resolve_nonce_in_header_value(&value, "proxy.svc", CONSUMER_PATH, &resolver);
        assert_eq!(result, Some("prefix-REAL-suffix".to_string()));
    }

    const REAL_JWT: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyYXBpZCJ9.c2lnbmF0dXJlLWJ5dGVz";

    #[test]
    fn jwt_shaped_phantom_resolves_to_clean_real_jwt() {
        // The real value is a JWT: a substring splice would mangle it to 5 segments.
        let nonce = make_nonce();
        let shaped = crate::jwt_phantom::jwt_shaped_phantom(&nonce).expect("shape");
        let resolver = test_resolver(&nonce, REAL_JWT.as_bytes());
        let allowed = vec!["partner-token".to_string()];
        let value = format!("Bearer {shaped}");
        let result =
            resolve_nonce_in_header_value(&value, "proxy.partner-api", &allowed, &resolver)
                .expect("resolves");
        assert_eq!(result, format!("Bearer {REAL_JWT}"));
        let token = result.strip_prefix("Bearer ").expect("bearer prefix");
        assert_eq!(
            token.matches('.').count(),
            2,
            "expected exactly 3 JWT segments"
        );
    }

    #[test]
    fn opaque_phantom_uses_substring_replacement() {
        let nonce = make_nonce();
        let mut resolver = test_resolver(&nonce, b"opaque-secret");
        resolver.admitted_consumer = "proxy.svc".to_string();
        let value = format!("token={nonce}&scope=all");
        let result = resolve_nonce_in_header_value(&value, "proxy.svc", CONSUMER_PATH, &resolver);
        assert_eq!(result, Some("token=opaque-secret&scope=all".to_string()));
    }

    #[test]
    fn multibyte_before_phantom_does_not_panic() {
        // A multibyte char positioned so the shaped-prefix anchor offset lands
        // mid-codepoint must not panic (crafted-header DoS); falls to opaque.
        let nonce = make_nonce();
        let shaped = crate::jwt_phantom::jwt_shaped_phantom(&nonce).expect("shape");
        let prefix_len = shaped.len() - nonce.len();
        // 'é' is 2 bytes; start = prefix_len + 1, so shaped_start = 1 (inside 'é').
        let filler = "a".repeat(prefix_len - 1);
        let value = format!("é{filler}{nonce}");
        let resolver = test_resolver(&nonce, b"REAL");
        let result =
            resolve_nonce_in_header_value(&value, "proxy.anthropic", CONSUMER_PATH, &resolver);
        assert_eq!(result, Some(format!("é{filler}REAL")));
    }

    #[test]
    fn multibyte_nonce_candidate_does_not_panic() {
        // The 69-byte nonce window ends inside the final euro sign.
        let value = format!("nono_{}", "€".repeat(22));
        assert_eq!(value.len(), 71);
        let resolver = test_resolver(&make_nonce(), b"REAL");

        assert!(
            resolve_nonce_in_header_value(&value, "proxy.anthropic", CONSUMER_PATH, &resolver)
                .is_none(),
            "a non-ASCII nonce candidate must fail closed"
        );
    }

    #[test]
    fn valid_nonce_surrounded_by_multibyte_text_resolves() {
        let nonce = make_nonce();
        let resolver = test_resolver(&nonce, b"REAL");
        let value = format!("préfix-{nonce}-süffix");

        assert_eq!(
            resolve_nonce_in_header_value(&value, "proxy.anthropic", CONSUMER_PATH, &resolver),
            Some("préfix-REAL-süffix".to_string())
        );
    }

    #[test]
    fn route_resolves_only_listed_credential() {
        // Route-authoritative gate: the phantom resolves because the route lists
        // its credential name, regardless of consumer/grant-set.
        let nonce = make_nonce();
        let resolver = test_resolver(&nonce, b"real-partner-jwt");
        let allowed = vec!["partner-token".to_string()];
        let value = format!("Bearer {nonce}");
        let result =
            resolve_nonce_in_header_value(&value, "proxy.partner-api", &allowed, &resolver);
        assert_eq!(result, Some("Bearer real-partner-jwt".to_string()));
    }

    #[test]
    fn route_fails_closed_for_unlisted_credential() {
        // The presented phantom is for `partner-token`, but the route only
        // resolves `some-other-token`, so it must not resolve (fail-closed).
        let nonce = make_nonce();
        let resolver = test_resolver(&nonce, REAL_JWT.as_bytes());
        let allowed = vec!["some-other-token".to_string()];
        let value = format!("Bearer {nonce}");
        let result =
            resolve_nonce_in_header_value(&value, "proxy.partner-api", &allowed, &resolver);
        assert!(
            result.is_none(),
            "route must not resolve a credential it does not list"
        );
    }

    #[test]
    fn short_phantom_marker_never_resolves() {
        // A `nono_` marker shorter than the fixed phantom length fails closed.
        let resolver = test_resolver(&make_nonce(), REAL_JWT.as_bytes());
        let allowed = vec!["partner-token".to_string()];
        assert!(
            resolve_nonce_in_header_value("Bearer nono_deadbeef", "proxy.svc", &allowed, &resolver)
                .is_none()
        );
        assert!(
            resolve_nonce_in_header_value(
                "Bearer nono_deadbeef",
                "proxy.svc",
                CONSUMER_PATH,
                &resolver
            )
            .is_none()
        );
    }

    #[test]
    fn websocket_request_rejects_nonce_for_wrong_consumer() {
        let nonce = make_nonce();
        let resolver = TestResolver {
            credential_name: "partner-token".to_string(),
            nonce: nonce.clone(),
            real: b"REAL".to_vec(),
            admitted_consumer: "proxy.chat".to_string(),
        };
        let request = ParsedRequest {
            method: "GET".to_string(),
            path: "/socket".to_string(),
            version: "HTTP/1.1".to_string(),
            header_bytes: format!(
                "Host: chat.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Session: {nonce}\r\n"
            )
            .into_bytes(),
            buffered: Vec::new(),
            body: None,
        };
        assert!(
            build_websocket_upstream_request(
                &request,
                "chat.example",
                None,
                Some("other"),
                &[],
                Some(&resolver),
            )
            .is_err()
        );
    }

    #[test]
    fn websocket_request_resolves_admitted_nonce_before_forwarding() {
        let nonce = make_nonce();
        let resolver = TestResolver {
            credential_name: "partner-token".to_string(),
            nonce: nonce.clone(),
            real: b"REAL".to_vec(),
            admitted_consumer: "proxy.chat".to_string(),
        };
        let request = ParsedRequest {
            method: "GET".to_string(),
            path: "/socket".to_string(),
            version: "HTTP/1.1".to_string(),
            header_bytes: format!(
                "Host: chat.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Session: {nonce}\r\n"
            )
            .into_bytes(),
            buffered: Vec::new(),
            body: None,
        };
        let outbound = build_websocket_upstream_request(
            &request,
            "chat.example",
            None,
            Some("chat"),
            &[],
            Some(&resolver),
        )
        .unwrap();
        assert!(outbound.contains("x-session: REAL\r\n"));
        assert!(!outbound.contains(&nonce));
    }

    /// Templated resolver: its phantoms carry no `nono_` marker, so the WS path
    /// must consult `contains_phantom` rather than scan for one.
    struct TemplatedTestResolver {
        templates: Vec<crate::token::PhantomTemplate>,
        phantom: String,
        real: Vec<u8>,
    }

    impl crate::token::NonceResolver for TemplatedTestResolver {
        fn resolve(&self, nonce: &str, _consumer: &str) -> Option<Zeroizing<Vec<u8>>> {
            (nonce == self.phantom).then(|| Zeroizing::new(self.real.clone()))
        }

        fn rewrite_header_value(&self, value: &str, consumer: &str) -> Option<String> {
            crate::token::rewrite_first_phantom(value, &self.templates, |nonce| {
                self.resolve(nonce, consumer)
            })
        }

        fn contains_phantom(&self, value: &str) -> bool {
            crate::token::contains_phantom(value.as_bytes(), &self.templates)
        }
    }

    fn templated_ws_request(phantom: &str) -> ParsedRequest {
        ParsedRequest {
            method: "GET".to_string(),
            path: "/socket".to_string(),
            version: "HTTP/1.1".to_string(),
            header_bytes: format!(
                "Host: chat.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nAuthorization: Bearer {phantom}\r\n"
            )
            .into_bytes(),
            buffered: Vec::new(),
            body: None,
        }
    }

    #[test]
    fn websocket_request_resolves_templated_phantom() {
        let phantom = format!("sk-ant-oat01-{}", "a".repeat(64));
        let resolver = TemplatedTestResolver {
            templates: vec![crate::token::PhantomTemplate::parse("sk-ant-oat01-{}").unwrap()],
            phantom: phantom.clone(),
            real: b"sk-ant-oat01-REAL".to_vec(),
        };
        let outbound = build_websocket_upstream_request(
            &templated_ws_request(&phantom),
            "chat.example",
            None,
            Some("chat"),
            &[],
            Some(&resolver),
        )
        .unwrap();
        assert!(outbound.contains("authorization: Bearer sk-ant-oat01-REAL\r\n"));
        assert!(!outbound.contains(&phantom));
    }

    #[test]
    fn websocket_request_rejects_unresolvable_templated_phantom() {
        let phantom = format!("sk-ant-oat01-{}", "a".repeat(64));
        let resolver = TemplatedTestResolver {
            templates: vec![crate::token::PhantomTemplate::parse("sk-ant-oat01-{}").unwrap()],
            phantom: format!("sk-ant-oat01-{}", "b".repeat(64)),
            real: b"sk-ant-oat01-REAL".to_vec(),
        };
        assert!(
            build_websocket_upstream_request(
                &templated_ws_request(&phantom),
                "chat.example",
                None,
                Some("chat"),
                &[],
                Some(&resolver),
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn websocket_route_selection_is_default_deny() {
        let route: crate::config::RouteConfig = serde_json::from_str(
            r#"{
                "prefix": "chat",
                "upstream": "https://chat.example",
                "upgrades": [{"path": "/allowed"}]
            }"#,
        )
        .unwrap();
        let store = RouteStore::load(&[route]).await.unwrap();
        let selection = select_intercept_route(
            &store,
            "chat.example",
            443,
            InterceptRouteRequest {
                method: "GET",
                path: "/other",
                websocket_path: Some("/other"),
                operation: None,
            },
            None,
            None,
        )
        .await;
        assert!(matches!(selection, RouteSelection::Rejected(403)));
    }

    #[tokio::test]
    async fn http1_intercept_reports_credential_capture_failure() {
        assert_http1_credential_failure("POST", FailureKind::Capture).await;
    }

    #[tokio::test]
    async fn http1_head_reports_credential_capture_failure_without_body() {
        assert_http1_credential_failure("HEAD", FailureKind::Capture).await;
    }

    #[tokio::test]
    async fn http1_intercept_reports_credential_unavailable() {
        assert_http1_credential_failure("POST", FailureKind::Unavailable).await;
    }

    #[tokio::test]
    async fn http1_intercept_head_reports_credential_unavailable_without_body() {
        assert_http1_credential_failure("HEAD", FailureKind::Unavailable).await;
    }

    async fn assert_http1_credential_failure(method: &str, failure: FailureKind) {
        use crate::capture::tests::{FailingCaptureBackend, FailureFixture, assert_http1_failure};
        use tokio::io::AsyncReadExt;

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let fixture = FailureFixture::new(failure).await;
            let session_token = Zeroizing::new("session-token".to_string());
            let filter = ProxyFilter::allow_all();
            let mut ctx = test_intercept_ctx(&session_token, &fixture.connector, &filter);
            ctx.host = "127.0.0.1";
            ctx.port = fixture.port();
            ctx.route_id = Some("capture");
            ctx.route_store = Arc::clone(&fixture.route_store);
            ctx.credential_store = Arc::clone(&fixture.credential_store);
            ctx.credential_capture_backend = Some(Arc::new(FailingCaptureBackend));

            let (mut client, mut server) = tokio::io::duplex(4096);
            client.write_all(format!(
                "{method} /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer session-token\r\nContent-Length: 0\r\n\r\n",
                fixture.port(),
            ).as_bytes()).await.unwrap();
            handle_inner_request(&mut server, &ctx).await.unwrap();
            drop(server);
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert_http1_failure(&response, method == "HEAD", failure);
            fixture.assert_no_upstream_connection();
        }).await.unwrap();
    }

    fn test_intercept_ctx<'a>(
        session_token: &'a Zeroizing<String>,
        connector: &'a tokio_rustls::TlsConnector,
        filter: &'a ProxyFilter,
    ) -> InterceptCtx<'a> {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        InterceptCtx {
            route_id: None,
            host: "example.com",
            port: 443,
            route_store: Arc::new(RouteStore::empty()),
            credential_store: Arc::new(CredentialStore::empty()),
            oauth_capture_store: Arc::new(OAuthCaptureStore::empty()),
            session_token,
            cert_cache: Arc::new(CertCache::new(ca)),
            tls_connector: connector,
            tls_connector_h2: connector,
            filter,
            audit_log: None,
            upstream_proxy: None,
            approval_backends: None,
            credential_capture_backend: None,
            nonce_resolver: None,
            enable_h2: false,
        }
    }

    #[tokio::test]
    async fn websocket_tunnel_forwards_buffered_bytes_and_relays_handshake() {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;

        let session_token = Zeroizing::new("session-tok".to_string());
        let connector = test_default_h2_connector();
        let filter = ProxyFilter::allow_all();
        let ctx = test_intercept_ctx(&session_token, &connector, &filter);

        let (mut client_test_side, mut proxy_client_side) = tokio::io::duplex(4096);
        let (mut proxy_upstream_side, mut upstream_test_side) = tokio::io::duplex(4096);

        let request = Zeroizing::new(format!(
            "GET /socket HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {RFC6455_CLIENT_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ));
        let req = ParsedRequest {
            method: "GET".to_string(),
            path: "/socket".to_string(),
            version: "HTTP/1.1".to_string(),
            header_bytes: Vec::new(),
            buffered: b"early-client-frame".to_vec(),
            body: None,
        };

        let tunnel_result = tokio::time::timeout(Duration::from_secs(5), async {
            let (tunnel, _driver) = tokio::join!(
                run_websocket_tunnel(
                    &mut proxy_client_side,
                    &mut proxy_upstream_side,
                    &ctx,
                    None,
                    None,
                    &req,
                    &request,
                    RFC6455_CLIENT_KEY,
                ),
                async {
                    // Upstream receives the rewritten request headers
                    // immediately followed by the buffered early client
                    // bytes, in order (regression test for the
                    // buffered-bytes drop).
                    let expected_upstream = format!(
                        "GET /socket HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {RFC6455_CLIENT_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\nearly-client-frame"
                    );
                    let mut received = vec![0u8; expected_upstream.len()];
                    upstream_test_side.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, expected_upstream.as_bytes());

                    upstream_test_side
                        .write_all(
                            format!(
                                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {RFC6455_ACCEPT}\r\n\r\nupstream-leftover"
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                    upstream_test_side.flush().await.unwrap();

                    // Client receives the 101 status/headers followed by the
                    // upstream's leftover bytes.
                    let expected_client = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {RFC6455_ACCEPT}\r\n\r\nupstream-leftover"
                    );
                    let mut client_received = vec![0u8; expected_client.len()];
                    client_test_side
                        .read_exact(&mut client_received)
                        .await
                        .unwrap();
                    assert_eq!(client_received, expected_client.as_bytes());

                    // A further round-trip frame on each side shows up on
                    // the other, validating the `copy_bidirectional` wiring.
                    client_test_side
                        .write_all(b"client-frame-2")
                        .await
                        .unwrap();
                    client_test_side.flush().await.unwrap();
                    let mut buf = vec![0u8; "client-frame-2".len()];
                    upstream_test_side.read_exact(&mut buf).await.unwrap();
                    assert_eq!(buf, b"client-frame-2");

                    upstream_test_side
                        .write_all(b"upstream-frame-2")
                        .await
                        .unwrap();
                    upstream_test_side.flush().await.unwrap();
                    let mut buf2 = vec![0u8; "upstream-frame-2".len()];
                    client_test_side.read_exact(&mut buf2).await.unwrap();
                    assert_eq!(buf2, b"upstream-frame-2");

                    drop(client_test_side);
                    drop(upstream_test_side);
                }
            );
            tunnel
        })
        .await
        .unwrap();

        assert!(tunnel_result.is_ok());
    }

    #[tokio::test]
    async fn websocket_tunnel_rejects_mismatched_accept_and_relays_as_error() {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;

        let session_token = Zeroizing::new("session-tok".to_string());
        let connector = test_default_h2_connector();
        let filter = ProxyFilter::allow_all();
        let ctx = test_intercept_ctx(&session_token, &connector, &filter);

        let (mut client_test_side, mut proxy_client_side) = tokio::io::duplex(4096);
        let (mut proxy_upstream_side, mut upstream_test_side) = tokio::io::duplex(4096);

        let request = Zeroizing::new(format!(
            "GET /socket HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {RFC6455_CLIENT_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ));
        let req = ParsedRequest {
            method: "GET".to_string(),
            path: "/socket".to_string(),
            version: "HTTP/1.1".to_string(),
            header_bytes: Vec::new(),
            buffered: Vec::new(),
            body: None,
        };

        let bogus_response = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: not-the-right-value=\r\n\r\n";

        let tunnel_result = tokio::time::timeout(Duration::from_secs(5), async {
            let (tunnel, _driver) = tokio::join!(
                run_websocket_tunnel(
                    &mut proxy_client_side,
                    &mut proxy_upstream_side,
                    &ctx,
                    None,
                    None,
                    &req,
                    &request,
                    RFC6455_CLIENT_KEY,
                ),
                async {
                    // Drain the request the tunnel writes upstream so it
                    // doesn't block on a full duplex buffer.
                    let mut drained = vec![0u8; request.len()];
                    upstream_test_side.read_exact(&mut drained).await.unwrap();

                    upstream_test_side
                        .write_all(bogus_response.as_bytes())
                        .await
                        .unwrap();
                    upstream_test_side.flush().await.unwrap();

                    // The tunnel must not be established: the mismatched
                    // handshake is relayed to the client as a plain HTTP
                    // response (status line + headers verbatim), not
                    // raw-copied as a tunnel.
                    let mut client_received = vec![0u8; bogus_response.len()];
                    client_test_side
                        .read_exact(&mut client_received)
                        .await
                        .unwrap();
                    assert_eq!(client_received, bogus_response.as_bytes());
                }
            );
            tunnel
        })
        .await
        .unwrap();

        assert!(tunnel_result.is_ok());
    }

    // --- OAuth token endpoint request forwarding (issue #1954) ---

    fn oauth_capture_config(port: u16) -> crate::config::OAuthCaptureConfig {
        use crate::config::{
            OAuthCaptureConfig, OAuthTokenEndpointConfig, OAuthTokenRequestBodyFormat,
            OAuthTokenResponseFieldConfig, OAuthTokenResponseFieldKind,
        };

        OAuthCaptureConfig {
            provider: "github".to_string(),
            token_endpoints: vec![OAuthTokenEndpointConfig {
                host: format!("https://localhost:{port}"),
                path: "/copilot_internal/v2/token".to_string(),
                response_fields: vec![
                    OAuthTokenResponseFieldConfig {
                        path: "access_token".to_string(),
                        kind: OAuthTokenResponseFieldKind::Opaque,
                        format: None,
                    },
                    OAuthTokenResponseFieldConfig {
                        path: "refresh_token".to_string(),
                        kind: OAuthTokenResponseFieldKind::Opaque,
                        format: None,
                    },
                ],
                request_body: OAuthTokenRequestBodyFormat::Auto,
                response_body: OAuthTokenRequestBodyFormat::Auto,
                request_nonce_fields: vec!["refresh_token".to_string()],
                passthrough_paths: Vec::new(),
            }],
            admitted_consumers: vec!["proxy.github_oauth".to_string()],
        }
    }

    /// Mint access and refresh phantoms the way a real capture would, and
    /// return the strings a sandboxed client would hold afterwards.
    fn mint_oauth_phantoms(store: &OAuthCaptureStore, port: u16) -> (String, String) {
        let endpoint = store
            .lookup(&format!("localhost:{port}"), "/copilot_internal/v2/token")
            .unwrap();
        let rewritten = store
            .rewrite_response_body(
                endpoint,
                &[],
                br#"{"access_token":"gho_real_access","refresh_token":"gho_real_refresh"}"#,
            )
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&rewritten).unwrap();
        (
            json["access_token"].as_str().unwrap().to_string(),
            json["refresh_token"].as_str().unwrap().to_string(),
        )
    }

    /// TLS server config for a mock HTTP/1.1 upstream, signed by the
    /// session CA so the proxy's connector trusts it.
    fn http1_upstream_server_config(
        ca: &crate::tls_intercept::ca::EphemeralCa,
    ) -> Arc<rustls::server::ServerConfig> {
        use rcgen::{CertificateParams, KeyPair};
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use time::OffsetDateTime;

        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.not_before = OffsetDateTime::now_utc();
        params.not_after = OffsetDateTime::now_utc() + time::Duration::hours(1);
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.signed_by(&key_pair, ca.issuer()).unwrap();
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

        let config = rustls::server::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], private_key)
        .unwrap();
        Arc::new(config)
    }

    /// Client TLS config trusting only the session CA, mirroring the
    /// production HTTP/1.1 upstream connector (no ALPN).
    fn https_connector_trusting(ca_pem: &str) -> tokio_rustls::TlsConnector {
        use rustls::pki_types::pem::PemObject;

        let mut roots = rustls::RootCertStore::empty();
        let cert = rustls::pki_types::CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap();
        roots.add(cert).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(config))
    }

    /// Serve one HTTPS request over HTTP/1.1, then send `response_body` with
    /// a 200 and hand the raw received request back through the channel.
    async fn spawn_mock_https_upstream(
        ca: &crate::tls_intercept::ca::EphemeralCa,
        response_body: &'static str,
    ) -> (u16, tokio::sync::oneshot::Receiver<String>) {
        use tokio::io::AsyncReadExt;

        let server_config = http1_upstream_server_config(ca);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            let (tcp_stream, _) = listener.accept().await.unwrap();
            let tls_acceptor = tokio_rustls::TlsAcceptor::from(server_config);
            let mut tls_stream = tls_acceptor.accept(tcp_stream).await.unwrap();

            let mut received: Vec<u8> = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                let n = tls_stream.read(&mut buf).await.unwrap();
                received.extend_from_slice(&buf[..n]);
                if let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&received[..header_end]).to_string();
            let content_length = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while received.len() < header_end + content_length {
                let n = tls_stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }

            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            tls_stream.write_all(response.as_bytes()).await.unwrap();
            let _ = tls_stream.shutdown().await;
            let _ = tx.send(String::from_utf8_lossy(&received).to_string());
        });
        (port, rx)
    }

    fn oauth_intercept_ctx<'a>(
        ca: Arc<crate::tls_intercept::ca::EphemeralCa>,
        connector: &'a tokio_rustls::TlsConnector,
        filter: &'a ProxyFilter,
        session_token: &'a Zeroizing<String>,
        store: Arc<OAuthCaptureStore>,
        port: u16,
    ) -> InterceptCtx<'a> {
        InterceptCtx {
            route_id: None,
            host: "localhost",
            port,
            route_store: Arc::new(RouteStore::empty()),
            credential_store: Arc::new(CredentialStore::empty()),
            oauth_capture_store: store,
            session_token,
            cert_cache: Arc::new(CertCache::new(ca)),
            tls_connector: connector,
            tls_connector_h2: connector,
            filter,
            audit_log: None,
            upstream_proxy: None,
            approval_backends: None,
            credential_capture_backend: None,
            nonce_resolver: None,
            enable_h2: false,
        }
    }

    /// Feed `request` to [`handle_inner_request`] through a duplex standing in
    /// for the decrypted client TLS stream, and return the response bytes the
    /// client received.
    async fn drive_token_endpoint_request(ctx: &InterceptCtx<'_>, request: String) -> String {
        use tokio::io::AsyncReadExt;

        let (mut client_io, mut server_io) = tokio::io::duplex(65536);
        client_io.write_all(request.as_bytes()).await.unwrap();
        handle_inner_request(&mut server_io, ctx).await.unwrap();
        drop(server_io);

        let mut response = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = client_io.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buf[..n]);
        }
        String::from_utf8_lossy(&response).to_string()
    }

    fn command_oauth_capture_config(port: u16) -> crate::config::OAuthCaptureConfig {
        use crate::config::{OAuthTokenResponseFieldConfig, OAuthTokenResponseFieldKind};

        let mut config = oauth_capture_config(port);
        config.token_endpoints[0]
            .response_fields
            .push(OAuthTokenResponseFieldConfig {
                path: "id_token".into(),
                kind: OAuthTokenResponseFieldKind::Jwt,
                format: None,
            });
        config
    }

    fn command_oauth_id_phantom() -> String {
        crate::jwt_phantom::jwt_shaped_phantom(&format!("nono_{}", "d".repeat(64))).unwrap()
    }

    #[derive(Debug)]
    struct CommandOAuthBroker {
        capture_phantoms: Option<Vec<String>>,
    }
    impl crate::oauth_capture::OAuthTokenStoreBackend for CommandOAuthBroker {
        fn credential_name(&self) -> &str {
            "broker"
        }

        fn cache_ttl(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }

        fn put(
            &self,
            _: &crate::oauth_capture::LoadedOAuthEndpoint,
            _: &[crate::oauth_capture::OAuthCapturedField<'_>],
        ) -> Result<Vec<String>> {
            Ok(self.capture_phantoms.clone().expect("unexpected capture"))
        }

        fn resolve(&self, _: &str, _: &str) -> Result<Option<Zeroizing<String>>> {
            panic!("refresh must not resolve the real refresh token");
        }

        fn refresh(
            &self,
            _: &crate::oauth_capture::LoadedOAuthEndpoint,
            phantom: &str,
        ) -> Result<crate::oauth_capture::OAuthRefresh> {
            if phantom != format!("nono_{}", "b".repeat(64)) {
                return Err(ProxyError::Credential("fixture broker error".into()));
            }
            Ok(crate::oauth_capture::OAuthRefresh {
                phantoms: [
                    ("access_token".into(), format!("nono_{}", "a".repeat(64))),
                    ("refresh_token".into(), phantom.to_owned()),
                    ("id_token".into(), command_oauth_id_phantom()),
                ]
                .into(),
                expires_in: Some(42),
                refresh_token_expires_in: Some(84),
                token_type: Some("Bearer".into()),
                scope: Some(Zeroizing::new("openid profile".into())),
            })
        }
    }

    #[tokio::test]
    async fn oauth_capture_command_put_rejects_unredeemable_phantoms() {
        use crate::oauth_capture::OAuthTokenStoreBackend;
        use std::collections::HashMap;
        use std::time::Duration;

        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let connector = https_connector_trusting(ca.cert_pem());
        let token = Zeroizing::new("session-tok".to_owned());
        let filter = ProxyFilter::allow_all();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("providers.json");

        for (access_phantom, status) in [
            ("service-unredeemable-token".to_owned(), "502"),
            (format!("service-{}-token", "a".repeat(64)), "200"),
        ] {
            let (port, upstream_request) = spawn_mock_https_upstream(
                &ca,
                r#"{"access_token":"upstream-access","refresh_token":"upstream-refresh","id_token":"upstream-id"}"#,
            )
            .await;
            let mut config = command_oauth_capture_config(port);
            config.token_endpoints[0].response_fields[0].format = Some("service-{}-token".into());
            let refresh_phantom = format!("nono_{}", "b".repeat(64));
            let id_phantom = command_oauth_id_phantom();
            let backend: Arc<dyn OAuthTokenStoreBackend> = Arc::new(CommandOAuthBroker {
                capture_phantoms: Some(vec![
                    access_phantom.clone(),
                    refresh_phantom.clone(),
                    id_phantom.clone(),
                ]),
            });
            let store = OAuthCaptureStore::load_with_command_stores(
                &[config],
                Some(path.clone()),
                HashMap::from([("github".into(), backend)]),
            )
            .unwrap();
            let ctx = oauth_intercept_ctx(
                ca.clone(),
                &connector,
                &filter,
                &token,
                Arc::new(store),
                port,
            );
            let body = "grant_type=authorization_code&code=synthetic";
            let request = format!(
                "POST /copilot_internal/v2/token HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len(),
            );
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                drive_token_endpoint_request(&ctx, request),
            )
            .await
            .unwrap();
            let request = tokio::time::timeout(Duration::from_secs(2), upstream_request)
                .await
                .unwrap()
                .unwrap();
            assert!(request.ends_with(body));
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status}")),
                "{response}"
            );
            assert!(!response.contains("upstream-access"));
            assert!(!response.contains("upstream-refresh"));
            assert!(!response.contains("upstream-id"));
            if status == "200" {
                let (_, body) = response.split_once("\r\n\r\n").unwrap();
                let json: serde_json::Value = serde_json::from_str(body).unwrap();
                assert_eq!(json["access_token"], access_phantom);
                assert_eq!(json["refresh_token"], refresh_phantom);
                assert_eq!(json["id_token"], id_phantom);
            }
            assert!(!path.exists());
        }
    }

    #[tokio::test]
    async fn oauth_capture_command_refresh_never_connects_upstream() {
        use std::collections::HashMap;
        use std::time::Duration;

        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let backend: Arc<dyn crate::oauth_capture::OAuthTokenStoreBackend> =
            Arc::new(CommandOAuthBroker {
                capture_phantoms: None,
            });
        let store = OAuthCaptureStore::load_with_command_stores(
            &[command_oauth_capture_config(port)],
            None,
            HashMap::from([("github".into(), backend)]),
        )
        .unwrap();
        let connector = https_connector_trusting(ca.cert_pem());
        let token = Zeroizing::new("session-tok".to_owned());
        let filter = ProxyFilter::allow_all();
        let ctx = oauth_intercept_ctx(ca, &connector, &filter, &token, Arc::new(store), port);

        for (digit, status) in [('b', "200"), ('c', "503")] {
            let refresh = format!("nono_{}", digit.to_string().repeat(64));
            let body = format!("grant_type=refresh_token&refresh_token={refresh}");
            let request = format!(
                "POST /copilot_internal/v2/token HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len(),
            );
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                drive_token_endpoint_request(&ctx, request),
            )
            .await
            .unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status}")),
                "{response}"
            );
            assert!(!response.contains("fixture broker error"));
            if status == "200" {
                let (_, body) = response.split_once("\r\n\r\n").unwrap();
                let json: serde_json::Value = serde_json::from_str(body).unwrap();
                assert_eq!(json["refresh_token"], refresh);
                assert_eq!(json["access_token"], format!("nono_{}", "a".repeat(64)));
                assert_eq!(json["id_token"], command_oauth_id_phantom());
                assert_eq!(json["expires_in"], 42);
                assert_eq!(json["refresh_token_expires_in"], 84);
                assert_eq!(json["token_type"], "Bearer");
                assert_eq!(json["scope"], "openid profile");
            }
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn intercepted_git_upload_uses_the_selected_routes_body_limit() {
        assert_intercepted_git_upload(false).await;
    }

    #[tokio::test]
    async fn intercepted_git_upload_with_default_limit_answers_100_continue() {
        assert_intercepted_git_upload(true).await;
    }

    async fn assert_intercepted_git_upload(use_default_limit: bool) {
        use tokio::io::AsyncReadExt;

        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, mut upstream_rx) = spawn_mock_https_upstream(&ca, r#"{"ok":true}"#).await;
        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, "test-git-token").unwrap();

        let configured_limit = DEFAULT_MAX_REQUEST_BODY_BYTES + 1;
        let git_route = |prefix: &str, path: &str, limit| crate::config::RouteConfig {
            prefix: prefix.to_string(),
            upstream: format!("https://localhost:{port}"),
            credential_key: Some(format!("file://{}", secret.display())),
            env_var: Some(format!("{}_TOKEN", prefix.to_ascii_uppercase())),
            inject_header: "Authorization".to_string(),
            endpoint_rules: vec![crate::config::EndpointRule {
                method: "POST".to_string(),
                path: path.into(),
            }],
            max_request_body_bytes: limit,
            ..Default::default()
        };
        let configured_path = "/configured/repo/git-receive-pack";
        let default_path = "/default/repo/git-receive-pack";
        let routes = [
            git_route("configured", configured_path, Some(configured_limit)),
            git_route("default", default_path, None),
        ];
        let ctx = InterceptCtx {
            route_store: Arc::new(RouteStore::load(&routes).await.unwrap()),
            credential_store: Arc::new(
                CredentialStore::load_with_diagnostics(&routes, &connector, None)
                    .await
                    .unwrap()
                    .store,
            ),
            ..oauth_intercept_ctx(
                ca,
                &connector,
                &filter,
                &session_token,
                Arc::new(OAuthCaptureStore::load(&[]).unwrap()),
                port,
            )
        };
        let headers = |path: &str, length, expect: &str| {
            format!(
                "POST {path} HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer client-placeholder\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: {length}\r\n{expect}\r\n"
            )
        };
        let expect = "Expect: 100-continue\r\n";
        let wait = std::time::Duration::from_secs(20);

        let (upload_path, body_len) = if use_default_limit {
            (default_path, 3)
        } else {
            for request in [
                headers(default_path, configured_limit, expect),
                headers(configured_path, configured_limit + 1, expect),
            ] {
                let response =
                    tokio::time::timeout(wait, drive_token_endpoint_request(&ctx, request))
                        .await
                        .unwrap();
                assert!(response.starts_with("HTTP/1.1 413"), "{response:?}");
            }
            assert!(matches!(
                upstream_rx.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ));
            (configured_path, configured_limit)
        };
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let exchange = async {
            let proxy = async {
                handle_inner_request(&mut server, &ctx).await.unwrap();
                drop(server);
            };
            let upload = async {
                client
                    .write_all(headers(upload_path, body_len, expect).as_bytes())
                    .await
                    .unwrap();
                const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
                let mut response_head = [0; CONTINUE.len()];
                client.read_exact(&mut response_head).await.unwrap();
                assert_eq!(response_head, CONTINUE);
                client.write_all(&vec![b'x'; body_len]).await.unwrap();
                let mut response = String::new();
                client.read_to_string(&mut response).await.unwrap();
                assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
            };
            tokio::join!(proxy, upload);
        };
        tokio::time::timeout(wait, exchange).await.unwrap();

        let upstream = tokio::time::timeout(wait, upstream_rx)
            .await
            .unwrap()
            .unwrap();
        let (head, body) = upstream.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with(&format!("POST {upload_path} HTTP/1.1\r\n")));
        assert!(head.contains("\r\nAuthorization: Bearer test-git-token\r\n"));
        assert!(!head.contains("client-placeholder"));
        assert!(!head.contains("Expect:"));
        assert_eq!(body.len(), body_len);
        assert!(body.bytes().all(|byte| byte == b'x'));
    }

    #[tokio::test]
    async fn absolute_form_request_target_is_refused() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let store = Arc::new(OAuthCaptureStore::load(&[]).unwrap());
        let ctx = oauth_intercept_ctx(ca, &connector, &filter, &session_token, store, 443);

        let response = drive_token_endpoint_request(
            &ctx,
            "POST https://localhost/acme/repo/git-receive-pack HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
                .to_string(),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 400"), "got {response:?}");
    }

    #[test]
    fn origin_form_targets_are_recognized() {
        assert!(is_origin_form_target("GET", "/a/b?c=d"));
        assert!(is_origin_form_target("options", "*"));
        assert!(!is_origin_form_target("GET", "*"));
        assert!(!is_origin_form_target("GET", "https://host/a"));
        assert!(!is_origin_form_target("CONNECT", "host:443"));
    }

    #[tokio::test]
    async fn token_endpoint_request_resolves_authorization_phantom() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, upstream_rx) = spawn_mock_https_upstream(&ca, r#"{"ok":true}"#).await;
        let store = Arc::new(OAuthCaptureStore::load(&[oauth_capture_config(port)]).unwrap());
        let (phantom, _) = mint_oauth_phantoms(&store, port);

        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            Arc::clone(&store),
            port,
        );

        let request = format!(
            "GET /copilot_internal/v2/token HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {phantom}\r\n\r\n"
        );
        let response = drive_token_endpoint_request(&ctx, request).await;
        assert!(
            response.contains("200"),
            "upstream call should succeed: {response}"
        );

        let upstream_received = upstream_rx.await.unwrap();
        assert!(
            upstream_received.contains("Authorization: Bearer gho_real_access\r\n"),
            "upstream must receive the real access token, got: {upstream_received}"
        );
        assert!(
            !upstream_received.contains(&phantom),
            "the phantom must not reach the upstream, got: {upstream_received}"
        );
    }

    #[tokio::test]
    async fn token_endpoint_request_forwards_plain_authorization_verbatim() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, upstream_rx) = spawn_mock_https_upstream(&ca, r#"{"ok":true}"#).await;
        let store = Arc::new(OAuthCaptureStore::load(&[oauth_capture_config(port)]).unwrap());

        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            Arc::clone(&store),
            port,
        );

        let request = format!(
            "GET /copilot_internal/v2/token HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer gho_plain_client_credential\r\nUser-Agent: copilot-test/1.0\r\n\r\n"
        );
        let response = drive_token_endpoint_request(&ctx, request).await;
        assert!(
            response.contains("200"),
            "upstream call should succeed: {response}"
        );

        let upstream_received = upstream_rx.await.unwrap();
        assert!(
            upstream_received.contains("Authorization: Bearer gho_plain_client_credential\r\n"),
            "plain Authorization must pass through byte-identical, got: {upstream_received}"
        );
        assert!(
            upstream_received.contains("User-Agent: copilot-test/1.0\r\n"),
            "unrelated headers must pass through unchanged, got: {upstream_received}"
        );
    }

    #[tokio::test]
    async fn token_endpoint_request_forwards_unknown_phantom_unchanged() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, upstream_rx) = spawn_mock_https_upstream(&ca, r#"{"ok":true}"#).await;
        let store = Arc::new(OAuthCaptureStore::load(&[oauth_capture_config(port)]).unwrap());

        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            Arc::clone(&store),
            port,
        );

        let unknown = format!("nono_{}", "f".repeat(64));
        let request = format!(
            "GET /copilot_internal/v2/token HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {unknown}\r\n\r\n"
        );
        let response = drive_token_endpoint_request(&ctx, request).await;
        assert!(
            response.contains("200"),
            "upstream call should succeed: {response}"
        );

        let upstream_received = upstream_rx.await.unwrap();
        assert!(
            upstream_received.contains(&format!("Authorization: Bearer {unknown}\r\n")),
            "an unresolvable phantom must pass through unchanged, got: {upstream_received}"
        );
    }

    #[tokio::test]
    async fn token_endpoint_request_still_rewrites_body_and_captures_response() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, upstream_rx) =
            spawn_mock_https_upstream(&ca, r#"{"access_token":"gho_new_upstream_token"}"#).await;
        let store = Arc::new(OAuthCaptureStore::load(&[oauth_capture_config(port)]).unwrap());
        let (access_phantom, refresh_phantom) = mint_oauth_phantoms(&store, port);

        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            Arc::clone(&store),
            port,
        );

        let body =
            format!(r#"{{"grant_type":"refresh_token","refresh_token":"{refresh_phantom}"}}"#);
        let request = format!(
            "POST /copilot_internal/v2/token HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {access_phantom}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = drive_token_endpoint_request(&ctx, request).await;
        assert!(
            response.contains("200"),
            "upstream call should succeed: {response}"
        );

        let upstream_received = upstream_rx.await.unwrap();
        assert!(
            upstream_received.contains("Authorization: Bearer gho_real_access\r\n"),
            "upstream must receive the real access token, got: {upstream_received}"
        );
        assert!(
            upstream_received.contains(r#""refresh_token":"gho_real_refresh""#),
            "body refresh phantom must resolve to the real token, got: {upstream_received}"
        );
        assert!(
            !upstream_received.contains(&refresh_phantom),
            "no phantom may reach the upstream, got: {upstream_received}"
        );

        assert!(
            response.contains("nono_"),
            "response access_token must be captured to a phantom, got: {response}"
        );
        assert!(
            !response.contains("gho_new_upstream_token"),
            "the new upstream token must not reach the client, got: {response}"
        );
    }

    // --- Authorization: Basic phantoms on token endpoints (DCR) ---

    /// DCR shape: registration mints the client_secret phantom; the token
    /// endpoint receives it inside Basic credentials.
    fn dcr_oauth_capture_configs(port: u16) -> Vec<crate::config::OAuthCaptureConfig> {
        use crate::config::{
            OAuthCaptureConfig, OAuthTokenEndpointConfig, OAuthTokenRequestBodyFormat,
            OAuthTokenResponseFieldConfig, OAuthTokenResponseFieldKind,
        };

        vec![OAuthCaptureConfig {
            provider: "example_mcp".to_string(),
            token_endpoints: vec![
                OAuthTokenEndpointConfig {
                    host: format!("https://localhost:{port}"),
                    path: "/oauth/register".to_string(),
                    response_fields: vec![OAuthTokenResponseFieldConfig {
                        path: "client_secret".to_string(),
                        kind: OAuthTokenResponseFieldKind::Opaque,
                        format: None,
                    }],
                    request_body: OAuthTokenRequestBodyFormat::Json,
                    response_body: OAuthTokenRequestBodyFormat::Json,
                    request_nonce_fields: vec!["client_secret".to_string()],
                    passthrough_paths: Vec::new(),
                },
                OAuthTokenEndpointConfig {
                    host: format!("https://localhost:{port}"),
                    path: "/oauth/token".to_string(),
                    response_fields: vec![OAuthTokenResponseFieldConfig {
                        path: "access_token".to_string(),
                        kind: OAuthTokenResponseFieldKind::Opaque,
                        format: None,
                    }],
                    request_body: OAuthTokenRequestBodyFormat::Form,
                    response_body: OAuthTokenRequestBodyFormat::Json,
                    request_nonce_fields: vec![
                        "refresh_token".to_string(),
                        "client_secret".to_string(),
                    ],
                    passthrough_paths: Vec::new(),
                },
            ],
            admitted_consumers: vec!["proxy.example_mcp".to_string()],
        }]
    }

    /// Mint a client_secret phantom the way the registration capture would,
    /// and return the string the DCR client would hold afterwards.
    fn mint_dcr_client_secret_phantom(store: &OAuthCaptureStore, port: u16) -> String {
        let endpoint = store
            .lookup(&format!("localhost:{port}"), "/oauth/register")
            .unwrap();
        let rewritten = store
            .rewrite_response_body(
                endpoint,
                &[],
                br#"{"client_id":"nono-client-id","client_secret":"real-dcr-secret"}"#,
            )
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&rewritten).unwrap();
        json["client_secret"].as_str().unwrap().to_string()
    }

    fn basic_credentials(username: &str, password: &str) -> String {
        use base64::Engine as _;

        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
        )
    }

    #[tokio::test]
    async fn token_endpoint_request_rewrites_basic_authorization_phantom() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, upstream_rx) = spawn_mock_https_upstream(&ca, r#"{"ok":true}"#).await;
        let store = Arc::new(OAuthCaptureStore::load(&dcr_oauth_capture_configs(port)).unwrap());
        let client_secret_phantom = mint_dcr_client_secret_phantom(&store, port);

        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            Arc::clone(&store),
            port,
        );

        let body = "grant_type=refresh_token&refresh_token=real-refresh";
        let request = format!(
            "POST /oauth/token HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: {}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            basic_credentials("nono-client-id", &client_secret_phantom),
            body.len(),
        );
        let response = drive_token_endpoint_request(&ctx, request).await;
        assert!(
            response.contains("200"),
            "upstream call should succeed: {response}"
        );

        let upstream_received = upstream_rx.await.unwrap();
        assert!(
            upstream_received.contains(&format!(
                "Authorization: {}\r\n",
                basic_credentials("nono-client-id", "real-dcr-secret")
            )),
            "upstream must receive the real client secret, got: {upstream_received}"
        );
        assert!(
            !upstream_received.contains(&client_secret_phantom),
            "the phantom must not reach the upstream, got: {upstream_received}"
        );
    }

    /// A phantom in the user-id slot of Basic credentials has no redemption
    /// meaning and must fail closed, never be forwarded.
    #[tokio::test]
    async fn token_endpoint_request_rejects_basic_authorization_username_phantom() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, _upstream_rx) = spawn_mock_https_upstream(&ca, r#"{"ok":true}"#).await;
        let store = Arc::new(OAuthCaptureStore::load(&dcr_oauth_capture_configs(port)).unwrap());
        let client_secret_phantom = mint_dcr_client_secret_phantom(&store, port);

        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            Arc::clone(&store),
            port,
        );

        let request = format!(
            "POST /oauth/token HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: {}\r\n\r\n",
            basic_credentials(&client_secret_phantom, "whatever"),
        );
        let response = drive_token_endpoint_request(&ctx, request).await;
        assert!(
            response.contains("403"),
            "a phantom username must fail closed, got: {response}"
        );
        assert!(
            !response.contains(&client_secret_phantom),
            "the phantom must not be echoed to the client, got: {response}"
        );
    }

    /// A provider that never receives a client_secret (the github copilot
    /// shape) has no way to redeem one hidden in Basic credentials.
    #[tokio::test]
    async fn token_endpoint_request_rejects_basic_phantom_without_client_secret_redemption() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, _upstream_rx) = spawn_mock_https_upstream(&ca, r#"{"ok":true}"#).await;
        let store = Arc::new(OAuthCaptureStore::load(&[oauth_capture_config(port)]).unwrap());
        let (phantom, _) = mint_oauth_phantoms(&store, port);

        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            Arc::clone(&store),
            port,
        );

        let request = format!(
            "POST /copilot_internal/v2/token HTTP/1.1\r\nHost: localhost:{port}\r\n\
             Authorization: {}\r\n\r\n",
            basic_credentials("client-id", &phantom),
        );
        let response = drive_token_endpoint_request(&ctx, request).await;
        assert!(
            response.contains("403"),
            "a Basic phantom without client_secret redemption must fail closed, got: {response}"
        );
        assert!(
            !response.contains(&phantom),
            "the phantom must not be echoed to the client, got: {response}"
        );
    }

    /// A phantom minted by another provider's capture must not redeem as
    /// this provider's client secret.
    #[tokio::test]
    async fn token_endpoint_request_rejects_cross_provider_basic_phantom() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, _upstream_rx) = spawn_mock_https_upstream(&ca, r#"{"ok":true}"#).await;
        let mut configs = dcr_oauth_capture_configs(port);
        configs.push(oauth_capture_config(port));
        let store = Arc::new(OAuthCaptureStore::load(&configs).unwrap());
        let (foreign_phantom, _) = mint_oauth_phantoms(&store, port);

        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            Arc::clone(&store),
            port,
        );

        let request = format!(
            "POST /oauth/token HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: {}\r\n\r\n",
            basic_credentials("nono-client-id", &foreign_phantom),
        );
        let response = drive_token_endpoint_request(&ctx, request).await;
        assert!(
            response.contains("403"),
            "a cross-provider phantom must fail closed, got: {response}"
        );
        assert!(
            !response.contains(&foreign_phantom),
            "the phantom must not be echoed to the client, got: {response}"
        );
    }

    /// Real Basic credentials with no phantom inside must pass through
    /// byte-identical, like plain Bearer values do.
    #[tokio::test]
    async fn token_endpoint_request_forwards_plain_basic_credentials() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, upstream_rx) = spawn_mock_https_upstream(&ca, r#"{"ok":true}"#).await;
        let store = Arc::new(OAuthCaptureStore::load(&dcr_oauth_capture_configs(port)).unwrap());

        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            Arc::clone(&store),
            port,
        );

        let request = format!(
            "POST /oauth/token HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: {}\r\n\
             User-Agent: dcr-test/1.0\r\n\r\n",
            basic_credentials("nono-client-id", "real-known-secret"),
        );
        let response = drive_token_endpoint_request(&ctx, request).await;
        assert!(
            response.contains("200"),
            "upstream call should succeed: {response}"
        );

        let upstream_received = upstream_rx.await.unwrap();
        assert!(
            upstream_received.contains(&format!(
                "Authorization: {}\r\n",
                basic_credentials("nono-client-id", "real-known-secret")
            )),
            "plain Basic credentials must pass through byte-identical, got: {upstream_received}"
        );
        assert!(
            upstream_received.contains("User-Agent: dcr-test/1.0\r\n"),
            "unrelated headers must pass through unchanged, got: {upstream_received}"
        );
    }

    /// Each Authorization header is resolved independently, so a phantom
    /// hidden in the second of two duplicate headers cannot slip through.
    #[tokio::test]
    async fn token_endpoint_request_rewrites_each_duplicate_authorization_header() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, upstream_rx) = spawn_mock_https_upstream(&ca, r#"{"ok":true}"#).await;
        let store = Arc::new(OAuthCaptureStore::load(&dcr_oauth_capture_configs(port)).unwrap());
        let client_secret_phantom = mint_dcr_client_secret_phantom(&store, port);

        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            Arc::clone(&store),
            port,
        );

        let request = format!(
            "POST /oauth/token HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: {}\r\n\
             Authorization: {}\r\n\r\n",
            basic_credentials("nono-client-id", "real-known-secret"),
            basic_credentials("nono-client-id", &client_secret_phantom),
        );
        let response = drive_token_endpoint_request(&ctx, request).await;
        assert!(
            response.contains("200"),
            "upstream call should succeed: {response}"
        );

        let upstream_received = upstream_rx.await.unwrap();
        assert!(
            upstream_received.contains(&format!(
                "Authorization: {}\r\n",
                basic_credentials("nono-client-id", "real-known-secret")
            )),
            "the plain duplicate must pass through, got: {upstream_received}"
        );
        assert!(
            upstream_received.contains(&format!(
                "Authorization: {}\r\n",
                basic_credentials("nono-client-id", "real-dcr-secret")
            )),
            "the phantom-bearing duplicate must be redeemed, got: {upstream_received}"
        );
        assert!(
            !upstream_received.contains(&client_secret_phantom),
            "the phantom must not reach the upstream, got: {upstream_received}"
        );
    }

    /// Not a token endpoint: nothing to redeem against, and the raw scan
    /// cannot see through base64, so the request must fail closed.
    #[tokio::test]
    async fn non_token_endpoint_path_rejects_basic_phantom() {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, _upstream_rx) = spawn_mock_https_upstream(&ca, r#"{"ok":true}"#).await;
        let store = Arc::new(OAuthCaptureStore::load(&dcr_oauth_capture_configs(port)).unwrap());
        let client_secret_phantom = mint_dcr_client_secret_phantom(&store, port);

        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let mut ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            Arc::clone(&store),
            port,
        );
        // A catch-all passthrough route so the non-token path reaches the
        // header loop instead of being rejected by route selection.
        ctx.route_store = Arc::new(
            RouteStore::load(&[crate::config::RouteConfig {
                prefix: "example_api".to_string(),
                upstream: format!("https://localhost:{port}"),
                ..Default::default()
            }])
            .await
            .unwrap(),
        );

        let request = format!(
            "GET /unrelated/path HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: {}\r\n\r\n",
            basic_credentials("nono-client-id", &client_secret_phantom),
        );
        let response = drive_token_endpoint_request(&ctx, request).await;
        assert!(
            response.contains("403"),
            "a Basic phantom off the token endpoint must fail closed, got: {response}"
        );
        assert!(
            !response.contains(&client_secret_phantom),
            "the phantom must not be echoed to the client, got: {response}"
        );
    }

    fn passthrough_oauth_capture_configs(port: u16) -> Vec<crate::config::OAuthCaptureConfig> {
        let mut configs = dcr_oauth_capture_configs(port);
        configs[0].token_endpoints[1].passthrough_paths = vec!["/v1/oauth/hello".to_string()];
        configs
    }

    async fn drive_passthrough_request(
        response_body: &'static str,
        path: &str,
    ) -> (String, tokio::sync::oneshot::Receiver<String>) {
        let ca = Arc::new(crate::tls_intercept::ca::EphemeralCa::generate().unwrap());
        let (port, upstream_rx) = spawn_mock_https_upstream(&ca, response_body).await;
        let store =
            Arc::new(OAuthCaptureStore::load(&passthrough_oauth_capture_configs(port)).unwrap());
        let connector = https_connector_trusting(ca.cert_pem());
        let filter = ProxyFilter::allow_all();
        let session_token = Zeroizing::new("session-tok".to_string());
        let ctx = oauth_intercept_ctx(
            Arc::clone(&ca),
            &connector,
            &filter,
            &session_token,
            store,
            port,
        );
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
        (
            drive_token_endpoint_request(&ctx, request).await,
            upstream_rx,
        )
    }

    /// A listed non-token path on a capture host with no credential route is
    /// forwarded rather than rejected for lack of a route.
    #[tokio::test]
    async fn capture_host_passthrough_path_is_forwarded() {
        let (response, upstream_rx) =
            drive_passthrough_request(r#"{"ok":true}"#, "/v1/oauth/hello?probe=1").await;
        assert!(response.starts_with("HTTP/1.1 200"), "got: {response}");
        assert!(response.ends_with(r#"{"ok":true}"#), "got: {response}");
        let upstream_received = upstream_rx.await.unwrap();
        assert!(
            upstream_received.starts_with("GET /v1/oauth/hello?probe=1 HTTP/1.1"),
            "got: {upstream_received}"
        );
    }

    #[tokio::test]
    async fn capture_host_unlisted_path_is_still_rejected() {
        let (response, _upstream_rx) =
            drive_passthrough_request(r#"{"ok":true}"#, "/v1/oauth/other").await;
        assert!(response.starts_with("HTTP/1.1 502"), "got: {response}");
    }

    /// The passthrough path is not a token endpoint, so a token-shaped
    /// response must fail closed instead of reaching the sandbox.
    #[tokio::test]
    async fn capture_host_passthrough_path_rejects_token_response() {
        let (response, _upstream_rx) =
            drive_passthrough_request(r#"{"access_token":"real-access"}"#, "/v1/oauth/hello").await;
        assert!(
            !response.contains("real-access"),
            "a token on a passthrough path must not reach the client, got: {response}"
        );
        assert!(!response.starts_with("HTTP/1.1 200"), "got: {response}");
    }

    /// Records the upstream and reason each endpoint approval request shows.
    struct PromptRecordingBackend {
        prompts: std::sync::Mutex<Vec<(String, Option<String>)>>,
    }

    impl nono::ApprovalBackend for PromptRecordingBackend {
        fn request_approval(
            &self,
            request: &nono::ApprovalRequest,
        ) -> nono::Result<nono::ApprovalDecision> {
            if let nono::ApprovalRequest::Endpoint {
                upstream, reason, ..
            } = request
            {
                self.prompts
                    .lock()
                    .map_err(|_| nono::NonoError::SandboxInit("poisoned".to_string()))?
                    .push((upstream.clone(), reason.clone()));
            }
            Ok(nono::ApprovalDecision::Denied {
                reason: "recorded".to_string(),
            })
        }

        fn backend_name(&self) -> &str {
            "prompt-recording"
        }
    }

    fn wildcard_aws_approval_route() -> crate::config::RouteConfig {
        crate::config::RouteConfig {
            upstream: "https://eks.*.amazonaws.com".to_string(),
            credential_key: None,
            credential_format: None,
            aws_auth: Some(crate::config::AwsAuthConfig {
                region: None,
                service: Some("eks".to_string()),
                ..Default::default()
            }),
            ..approval_gated_route("eks")
        }
    }

    /// The approval prompt for a wildcard AWS route names the concrete host and
    /// the derived region, not the route pattern.
    #[tokio::test]
    async fn wildcard_aws_approval_prompt_shows_concrete_upstream_and_region() {
        let store = RouteStore::load(&[wildcard_aws_approval_route()])
            .await
            .unwrap();
        let backend = std::sync::Arc::new(PromptRecordingBackend {
            prompts: std::sync::Mutex::new(Vec::new()),
        });
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());

        let selection = select_intercept_route(
            &store,
            "eks.eu-west-1.amazonaws.com",
            443,
            InterceptRouteRequest {
                method: "GET",
                path: "/gated",
                websocket_path: None,
                operation: None,
            },
            None,
            Some(&registry),
        )
        .await;

        assert!(matches!(selection, RouteSelection::Rejected(403)));
        let prompts = backend.prompts.lock().unwrap();
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].0, "https://eks.eu-west-1.amazonaws.com");
        assert!(
            prompts[0]
                .1
                .as_deref()
                .is_some_and(|r| r.contains("AWS region: eu-west-1")),
            "{:?}",
            prompts[0].1
        );
    }

    /// A host that yields no region is denied before the user is prompted.
    #[tokio::test]
    async fn wildcard_aws_approval_denies_underivable_region_without_prompting() {
        let store = RouteStore::load(&[wildcard_aws_approval_route()])
            .await
            .unwrap();
        let backend = std::sync::Arc::new(PromptRecordingBackend {
            prompts: std::sync::Mutex::new(Vec::new()),
        });
        let registry = crate::approval::ApprovalBackendRegistry::singleton(backend.clone());

        // `zz-fake-9` matches the route pattern but is not a valid region label.
        for host in [
            "eks.us-iso-east-1.amazonaws.com",
            "eks.zz-fake-9.amazonaws.com",
        ] {
            let selection = select_intercept_route(
                &store,
                host,
                443,
                InterceptRouteRequest {
                    method: "GET",
                    path: "/gated",
                    websocket_path: None,
                    operation: None,
                },
                None,
                Some(&registry),
            )
            .await;
            assert!(matches!(selection, RouteSelection::Rejected(403)), "{host}");
        }
        assert!(backend.prompts.lock().unwrap().is_empty());
    }
}
