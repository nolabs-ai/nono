//! Shared L7 upstream-forwarding pipeline.
//!
//! Used by both the reverse-proxy path ([`crate::reverse`]) and the
//! TLS-intercept CONNECT path ([`crate::tls_intercept`]). The two callers
//! differ in how they parse the inbound request, look up the route, and
//! transform/inject credentials, but converge on the same wire-level
//! upstream operation:
//!
//! 1. Establish an upstream byte stream — direct TCP (with optional TLS)
//!    or chained CONNECT through an enterprise proxy (then TLS).
//! 2. Write the pre-built HTTP/1.1 request bytes + body.
//! 3. Stream the response back into the inbound sink.
//! 4. Emit one L7 audit event with the response status.
//!
//! ## Why pre-built request bytes
//!
//! Each caller has its own rules for header filtering, credential
//! injection, and path transformation. Asking this module to handle that
//! would mean smuggling all of that policy through a parameter struct.
//! Instead, the caller hands in finished bytes: a clean separation
//! between "build the request" and "speak it on the wire".

use crate::audit;
use crate::error::{ProxyError, Result};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::debug;
use zeroize::Zeroizing;

/// Timeout for upstream TCP connect (matches the historical reverse-proxy value).
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_REWRITE_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Scheme of the upstream connection. `Http` is only legal for loopback
/// targets; the caller is responsible for enforcing that invariant
/// (`reverse.rs` does so via `validate_http_upstream_target`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamScheme {
    Http,
    Https,
}

/// How the upstream byte stream is established.
pub enum UpstreamStrategy<'a> {
    /// Connect directly to one of `resolved_addrs` (DNS rebinding-safe:
    /// the addresses must already have been validated by the host filter).
    Direct { resolved_addrs: &'a [SocketAddr] },
    /// Chain a CONNECT through an enterprise proxy. `proxy_addr` is the
    /// `host:port` of the corporate proxy; `proxy_auth_header` is the literal
    /// value to send in `Proxy-Authorization` (e.g. `"Basic …"`), or `None`
    /// for unauthenticated proxies.
    ExternalProxy {
        proxy_addr: &'a str,
        proxy_auth_header: Option<&'a str>,
    },
}

/// Description of the upstream the caller wants to reach.
pub struct UpstreamSpec<'a> {
    pub scheme: UpstreamScheme,
    pub host: &'a str,
    pub port: u16,
    pub strategy: UpstreamStrategy<'a>,
    /// TLS connector to use for an `Https` scheme. Reverse-proxy callers
    /// pass either the route's per-route connector (custom CA / mTLS) or
    /// the shared default; intercept callers do the same.
    pub tls_connector: &'a TlsConnector,
}

/// Audit-emission context.
pub struct AuditCtx<'a> {
    pub log: Option<&'a audit::SharedAuditLog>,
    pub mode: audit::ProxyMode,
    pub event_ctx: audit::EventContext<'a>,
    /// Logical target string (route prefix for reverse, hostname for intercept).
    pub target: &'a str,
    pub method: &'a str,
    /// Path as it should appear in the audit log (the *inbound* path before
    /// any rewriting — e.g. `/v1/chat/completions`, not the upstream URL).
    pub path: &'a str,
}

/// Optional HTTP/1.1 response body rewrite hook.
///
/// Used for OAuth token capture, where the proxy must buffer a token endpoint
/// response, replace real token fields with phantoms, and only then release the
/// response to the sandboxed client.
pub type ResponseRewrite<'a> =
    &'a (dyn Fn(u16, &[(String, String)], &[u8]) -> Result<Vec<u8>> + Send + Sync);

pub(crate) type OwnedResponseRewrite =
    Box<dyn Fn(u16, &[(String, String)], &[u8]) -> Result<Vec<u8>> + Send + Sync>;

/// Connect to the upstream, write `request_bytes + body`, stream the
/// response back into `inbound`, and emit the L7 audit event.
///
/// Returns the response status code (or 502 if the upstream sent something
/// unparseable).
pub async fn forward_request<S>(
    inbound: &mut S,
    request_bytes: &[u8],
    body: &[u8],
    upstream: UpstreamSpec<'_>,
    audit: AuditCtx<'_>,
) -> Result<u16>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    forward_request_inner(inbound, request_bytes, body, upstream, audit, None, false).await
}

/// Like [`forward_request`], for callers that serve exactly one request per
/// inbound connection and close it afterwards.
///
/// The final response head is rewritten to carry `Connection: close` so the
/// client does not reuse a connection the proxy is about to drop. Without it,
/// a keep-alive client (e.g. an MCP Streamable HTTP client) writes its next
/// request onto a socket nobody reads, and the request is lost when the
/// connection closes.
///
/// `request_bytes` must already ask the upstream for `Connection: close`: the
/// response body is relayed until upstream EOF.
pub async fn forward_request_closing_inbound<S>(
    inbound: &mut S,
    request_bytes: &[u8],
    body: &[u8],
    upstream: UpstreamSpec<'_>,
    audit: AuditCtx<'_>,
) -> Result<u16>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    forward_request_inner(inbound, request_bytes, body, upstream, audit, None, true).await
}

pub async fn forward_request_with_response_rewrite<S>(
    inbound: &mut S,
    request_bytes: &[u8],
    body: &[u8],
    upstream: UpstreamSpec<'_>,
    audit: AuditCtx<'_>,
    response_rewrite: Option<ResponseRewrite<'_>>,
) -> Result<u16>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    forward_request_inner(
        inbound,
        request_bytes,
        body,
        upstream,
        audit,
        response_rewrite.map(Rewrite::Inline),
        false,
    )
    .await
}

pub(crate) async fn forward_request_with_blocking_rewrite<S>(
    inbound: &mut S,
    request_bytes: &[u8],
    body: &[u8],
    upstream: UpstreamSpec<'_>,
    audit: AuditCtx<'_>,
    response_rewrite: Option<OwnedResponseRewrite>,
) -> Result<u16>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    forward_request_inner(
        inbound,
        request_bytes,
        body,
        upstream,
        audit,
        response_rewrite.map(Rewrite::Blocking),
        false,
    )
    .await
}

enum Rewrite<'a> {
    Inline(ResponseRewrite<'a>),
    Blocking(OwnedResponseRewrite),
}

async fn forward_request_inner<S>(
    inbound: &mut S,
    request_bytes: &[u8],
    body: &[u8],
    upstream: UpstreamSpec<'_>,
    audit: AuditCtx<'_>,
    response_rewrite: Option<Rewrite<'_>>,
    close_inbound: bool,
) -> Result<u16>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let status = match upstream.scheme {
        UpstreamScheme::Https => {
            let mut tls_stream = open_https_upstream(&upstream).await?;
            write_request(&mut tls_stream, request_bytes, body).await?;
            stream_or_rewrite_response(&mut tls_stream, inbound, response_rewrite, close_inbound)
                .await?
        }
        UpstreamScheme::Http => {
            let mut tcp_stream = open_http_upstream(&upstream).await?;
            write_request(&mut tcp_stream, request_bytes, body).await?;
            stream_or_rewrite_response(&mut tcp_stream, inbound, response_rewrite, close_inbound)
                .await?
        }
    };

    audit::log_l7_request(
        audit.log,
        audit.mode,
        &audit.event_ctx,
        audit.target,
        audit.method,
        audit.path,
        status,
    );
    Ok(status)
}

async fn stream_or_rewrite_response<U, I>(
    upstream: &mut U,
    inbound: &mut I,
    response_rewrite: Option<Rewrite<'_>>,
    close_inbound: bool,
) -> Result<u16>
where
    U: AsyncRead + AsyncWrite + Unpin,
    I: AsyncWrite + Unpin,
{
    match (response_rewrite, close_inbound) {
        // The rewrite path re-frames the whole response itself.
        (Some(rewrite), _) => buffer_rewrite_response(upstream, inbound, rewrite).await,
        (None, true) => stream_response_closing_inbound(upstream, inbound).await,
        (None, false) => stream_response(upstream, inbound).await,
    }
}

/// Open an upstream HTTPS connection (Direct TLS or ExternalProxy + TLS).
pub(crate) async fn open_https_upstream(
    upstream: &UpstreamSpec<'_>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = open_tcp_upstream(upstream).await?;
    let server_name =
        rustls::pki_types::ServerName::try_from(upstream.host.to_string()).map_err(|_| {
            ProxyError::UpstreamConnect {
                host: upstream.host.to_string(),
                reason: "invalid server name for TLS".to_string(),
            }
        })?;
    upstream
        .tls_connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| ProxyError::UpstreamConnect {
            host: upstream.host.to_string(),
            reason: format!("TLS handshake failed: {}", e),
        })
}

/// Open an upstream HTTP (plain) connection. Caller has already validated
/// that this is a loopback target.
async fn open_http_upstream(upstream: &UpstreamSpec<'_>) -> Result<TcpStream> {
    open_tcp_upstream(upstream).await
}

/// Establish the TCP layer of the upstream connection (without TLS).
pub(crate) async fn open_tcp_upstream(upstream: &UpstreamSpec<'_>) -> Result<TcpStream> {
    match upstream.strategy {
        UpstreamStrategy::Direct { resolved_addrs } => {
            if resolved_addrs.is_empty() {
                // Same fail-closed contract as CONNECT (`connect.rs`): never
                // re-resolve the hostname. An empty slice means DNS failed or
                // was skipped, so a second lookup would bypass the link-local
                // metadata check already applied to `resolved_addrs`.
                Err(ProxyError::UpstreamConnect {
                    host: upstream.host.to_string(),
                    reason: "DNS resolution returned no addresses".to_string(),
                })
            } else {
                connect_to_resolved(resolved_addrs, upstream.host).await
            }
        }
        UpstreamStrategy::ExternalProxy {
            proxy_addr,
            proxy_auth_header,
        } => crate::external::connect_via_proxy(
            proxy_addr,
            upstream.host,
            upstream.port,
            proxy_auth_header,
        )
        .await
        .map_err(|e| match e {
            ProxyError::ExternalProxy(reason) => ProxyError::UpstreamConnect {
                host: upstream.host.to_string(),
                reason,
            },
            other => other,
        }),
    }
}

/// Connect to one of the pre-resolved socket addresses with timeout.
///
/// Tries each address in order until one succeeds. Connecting to the IP
/// directly (not re-resolving the hostname) prevents DNS rebinding TOCTOU.
async fn connect_to_resolved(addrs: &[SocketAddr], host: &str) -> Result<TcpStream> {
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                crate::upstream_socket::set_liveness(&stream);
                return Ok(stream);
            }
            Ok(Err(e)) => {
                debug!("Connect to {} failed: {}", addr, e);
                last_err = Some(e.to_string());
            }
            Err(_) => {
                debug!("Connect to {} timed out", addr);
                last_err = Some("connection timed out".to_string());
            }
        }
    }
    Err(ProxyError::UpstreamConnect {
        host: host.to_string(),
        reason: last_err.unwrap_or_else(|| "no addresses to connect to".to_string()),
    })
}

async fn write_request<S>(stream: &mut S, request: &[u8], body: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all(request).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

/// Stream the upstream response back to the inbound sink.
///
/// Returns the HTTP status code parsed from the first chunk. Streams
/// chunked / SSE / HTTP-streaming bodies transparently because we never
/// buffer the body — each upstream read is mirrored to the inbound write.
async fn stream_response<U, I>(upstream: &mut U, inbound: &mut I) -> Result<u16>
where
    U: AsyncRead + AsyncWrite + Unpin,
    I: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8192];
    let mut status_code: u16 = 502;
    let mut first_chunk = true;

    loop {
        let n = match upstream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                debug!("Upstream read error: {}", e);
                break;
            }
        };

        if first_chunk {
            status_code = parse_response_status(&buf[..n]);
            first_chunk = false;
        }

        inbound.write_all(&buf[..n]).await?;
        inbound.flush().await?;
    }

    Ok(status_code)
}

/// Cap on a buffered response head while looking for its terminator. A head
/// that exceeds it is relayed unmodified rather than buffered without bound.
const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;

/// Stream the upstream response back, forcing `Connection: close` on the
/// final response head.
///
/// Interim `1xx` heads (e.g. `100 Continue`) are relayed untouched. Body bytes
/// read together with the final head are written after the rewritten head, so
/// nothing read past the header terminator is lost. The body is then relayed
/// until upstream EOF.
async fn stream_response_closing_inbound<U, I>(upstream: &mut U, inbound: &mut I) -> Result<u16>
where
    U: AsyncRead + AsyncWrite + Unpin,
    I: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8192];
    let mut pending: Vec<u8> = Vec::new();
    let mut status_code: Option<u16> = None;

    loop {
        if let Some(head_end) = find_header_end(&pending) {
            let head_len = head_end + 4;
            let status = parse_response_status(&pending);
            if (100..200).contains(&status) && status != 101 {
                inbound.write_all(&pending[..head_len]).await?;
                pending.drain(..head_len);
                continue;
            }
            inbound
                .write_all(&rewrite_head_connection_close(&pending[..head_end]))
                .await?;
            inbound.write_all(&pending[head_len..]).await?;
            status_code = Some(status);
            break;
        }
        if pending.len() > MAX_RESPONSE_HEAD_BYTES {
            debug!("Upstream response head exceeds limit; relaying unmodified");
            break;
        }
        match upstream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => pending.extend_from_slice(&buf[..n]),
            Err(e) => {
                debug!("Upstream read error: {}", e);
                break;
            }
        }
    }

    let status_code = match status_code {
        Some(status) => status,
        None => {
            // No complete head (EOF, read error, or oversized): pass through
            // whatever arrived, as `stream_response` would.
            inbound.write_all(&pending).await?;
            parse_response_status(&pending)
        }
    };
    inbound.flush().await?;

    loop {
        let n = match upstream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                debug!("Upstream read error: {}", e);
                break;
            }
        };
        inbound.write_all(&buf[..n]).await?;
        inbound.flush().await?;
    }

    Ok(status_code)
}

/// Rebuild a response head (without its terminating blank line) with every
/// `Connection`, `Keep-Alive`, and `Proxy-Connection` field replaced by a
/// single `Connection: close`. Works on bytes so non-UTF-8 values survive.
fn rewrite_head_connection_close(head: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 24);
    let mut dropping = false;
    for (i, line) in head.split(|&b| b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if i > 0 {
            // obs-fold continuation lines belong to the previous field.
            let is_continuation = line.first().is_some_and(|&b| b == b' ' || b == b'\t');
            if !is_continuation {
                let name = line
                    .iter()
                    .position(|&b| b == b':')
                    .map(|colon| line[..colon].trim_ascii())
                    .unwrap_or_default();
                dropping = name.eq_ignore_ascii_case(b"connection")
                    || name.eq_ignore_ascii_case(b"keep-alive")
                    || name.eq_ignore_ascii_case(b"proxy-connection");
            }
            if dropping {
                continue;
            }
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out
}

/// Parse HTTP status code from the first response chunk.
///
/// Returns 502 when the response doesn't contain a valid status line.
fn parse_response_status(data: &[u8]) -> u16 {
    let line_end = data
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(data.len());
    let first_line = &data[..line_end.min(64)];

    if let Ok(line) = std::str::from_utf8(first_line) {
        let mut parts = line.split_whitespace();
        if let Some(version) = parts.next()
            && version.starts_with("HTTP/")
            && let Some(code_str) = parts.next()
            && code_str.len() == 3
        {
            return code_str.parse().unwrap_or(502);
        }
    }
    502
}

const MAX_REWRITE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

async fn buffer_rewrite_response<U, I>(
    upstream: &mut U,
    inbound: &mut I,
    rewrite: Rewrite<'_>,
) -> Result<u16>
where
    U: AsyncRead + AsyncWrite + Unpin,
    I: AsyncWrite + Unpin,
{
    let mut raw = Zeroizing::new(Vec::new());
    let mut buf = Zeroizing::new([0u8; 8192]);
    loop {
        let n = match tokio::time::timeout(UPSTREAM_REWRITE_READ_TIMEOUT, upstream.read(&mut *buf))
            .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                // rustls surfaces a peer TCP-closing without a TLS `close_notify` as
                // `UnexpectedEof` rather than `Ok(0)` (see the rustls manual's "Unexpected
                // EOF" section). Many real upstreams skip `close_notify` on an otherwise
                // clean shutdown, so we can't treat every occurrence as a transport
                // failure without breaking them. It's still only safe to treat as EOF once
                // the response's own HTTP framing shows the body was fully received —
                // otherwise a truncated body could hide an unrewritten token field.
                if e.kind() == std::io::ErrorKind::UnexpectedEof && is_complete_http1_response(&raw)
                {
                    break;
                }
                return Err(ProxyError::HttpParse(format!(
                    "upstream read error while buffering response for OAuth capture rewrite: {e}"
                )));
            }
            Err(_) => {
                return Err(ProxyError::HttpParse(
                    "timed out reading response for OAuth capture rewrite".to_string(),
                ));
            }
        };
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > MAX_REWRITE_RESPONSE_BYTES {
            return Err(ProxyError::HttpParse(
                "response too large for OAuth capture rewrite".to_string(),
            ));
        }
    }

    let rewritten = match rewrite {
        Rewrite::Inline(rewrite) => rewrite_http1_response(&raw, rewrite)?,
        Rewrite::Blocking(rewrite) => {
            tokio::task::spawn_blocking(move || rewrite_http1_response(&raw, rewrite.as_ref()))
                .await
                .map_err(|_| ProxyError::HttpParse("OAuth response rewrite failed".into()))??
        }
    };
    let status = parse_response_status(&rewritten);
    inbound.write_all(&rewritten).await?;
    inbound.flush().await?;
    Ok(status)
}

fn rewrite_http1_response(raw: &[u8], rewrite: ResponseRewrite<'_>) -> Result<Vec<u8>> {
    let Some(header_end) = find_header_end(raw) else {
        return Err(ProxyError::HttpParse(
            "upstream response missing header terminator".to_string(),
        ));
    };
    let head = &raw[..header_end];
    let mut body = Zeroizing::new(raw[header_end + 4..].to_vec());
    let head_str = std::str::from_utf8(head).map_err(|_| {
        ProxyError::HttpParse("upstream response headers are not UTF-8".to_string())
    })?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ProxyError::HttpParse("upstream response missing status".to_string()))?;
    let status = parse_response_status(raw);
    let mut headers = Vec::new();
    let mut chunked = false;
    let mut content_encoded = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name_trimmed = name.trim().to_string();
        let value_trimmed = value.trim().to_string();
        if is_chunked_transfer_encoding(&name_trimmed, &value_trimmed) {
            chunked = true;
        }
        if name_trimmed.eq_ignore_ascii_case("content-encoding") && !value_trimmed.is_empty() {
            content_encoded = true;
        }
        headers.push((name_trimmed, value_trimmed));
    }

    if chunked {
        body = Zeroizing::new(decode_chunked_body(&body)?);
    }
    if content_encoded {
        return Err(ProxyError::HttpParse(
            "cannot safely rewrite or inspect content-encoded OAuth capture response".to_string(),
        ));
    }

    let rewritten_body = rewrite(status, &headers, &body)?;
    let mut out = Vec::new();
    out.extend_from_slice(status_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n", rewritten_body.len()).as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&rewritten_body);
    Ok(out)
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Whether `raw` already holds a complete HTTP/1.1 response by its own framing:
/// a `Content-Length` body that has been fully received, or a chunked body
/// whose terminal chunk has arrived. Conflicting duplicate `Content-Length`
/// values never count as complete.
///
/// A body with neither header is close-delimited per RFC 7230 §3.3.3, but this
/// function is only reached on a peer closing *without* TLS `close_notify` —
/// exactly the truncation `close_notify` exists to detect. Without a length or
/// terminal chunk to corroborate that the close was intentional, there is no
/// way to tell a clean close-delimited end from an attacker cutting the
/// connection mid-body, so that case returns `false` (fail closed) rather than
/// assuming completion.
///
/// Returns `false` if the headers themselves haven't finished arriving yet,
/// since completeness can't be judged without them.
fn is_complete_http1_response(raw: &[u8]) -> bool {
    let Some(header_end) = find_header_end(raw) else {
        return false;
    };
    let Ok(head_str) = std::str::from_utf8(&raw[..header_end]) else {
        return false;
    };
    let body = &raw[header_end + 4..];

    let mut content_lengths: Vec<usize> = Vec::new();
    let mut chunked = false;
    for line in head_str.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if is_chunked_transfer_encoding(name, value) {
            chunked = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            // Conflicting duplicate values are a request-smuggling vector
            // (RFC 7230 §3.3.2) and an unparseable one proves nothing, so
            // neither may vouch for the body's completeness.
            let Ok(len) = value.parse::<usize>() else {
                return false;
            };
            content_lengths.push(len);
        }
    }

    if chunked {
        return decode_chunked_body(body).is_ok();
    }
    if let Some(first) = content_lengths.first() {
        return content_lengths.iter().all(|len| len == first) && body.len() >= *first;
    }
    false
}

/// Whether a header is `Transfer-Encoding` listing the `chunked` coding,
/// matched case-insensitively (RFC 9112 §6.1).
pub(crate) fn is_chunked_transfer_encoding(name: &str, value: &str) -> bool {
    name.trim().eq_ignore_ascii_case("transfer-encoding")
        && value
            .split(',')
            .any(|coding| coding.trim().eq_ignore_ascii_case("chunked"))
}

/// Decode an HTTP/1.1 chunked body (`<hex-size>[;ext]\r\n<data>\r\n`...,
/// ending in a zero-size chunk) into raw bytes.
///
/// Works on bytes with checked arithmetic and bounds-checked slicing, so
/// malformed framing from an untrusted peer returns an error and never panics.
pub(crate) fn decode_chunked_body(body: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0;
    let mut out = Vec::new();
    loop {
        let Some(line_end_rel) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(ProxyError::HttpParse(
                "malformed chunked response".to_string(),
            ));
        };
        let line_end = pos + line_end_rel;
        let size_line = std::str::from_utf8(&body[pos..line_end])
            .map_err(|_| ProxyError::HttpParse("invalid chunk size".to_string()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ProxyError::HttpParse("invalid chunk size".to_string()))?;
        pos = line_end + 2;
        if size == 0 {
            break;
        }
        let end = pos
            .checked_add(size)
            .ok_or_else(|| ProxyError::HttpParse("chunk size overflow".to_string()))?;
        let next = end
            .checked_add(2)
            .ok_or_else(|| ProxyError::HttpParse("chunk size overflow".to_string()))?;
        if body.get(end..next) != Some(b"\r\n".as_slice()) {
            return Err(ProxyError::HttpParse(
                "malformed chunked response".to_string(),
            ));
        }
        out.extend_from_slice(&body[pos..end]);
        pos = next;
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_response_status_extracts_code() {
        assert_eq!(parse_response_status(b"HTTP/1.1 200 OK\r\n"), 200);
        assert_eq!(parse_response_status(b"HTTP/1.1 404 Not Found\r\n"), 404);
        assert_eq!(parse_response_status(b"HTTP/1.1 502 Bad Gateway\r\n"), 502);
    }

    #[test]
    fn parse_response_status_handles_garbage() {
        assert_eq!(parse_response_status(b""), 502);
        assert_eq!(parse_response_status(b"garbage"), 502);
        assert_eq!(parse_response_status(b"NOT-HTTP 200 OK"), 502);
    }

    #[test]
    fn is_chunked_transfer_encoding_matches_header_variants() {
        let cases = [
            ("Transfer-Encoding", "chunked", true),
            (" transfer-encoding ", " Chunked ", true),
            ("Transfer-Encoding", "gzip, chunked", true),
            ("Transfer-Encoding", "gzip", false),
            ("Transfer-Encoding", "notchunked", false),
            ("X-Transfer-Encoding", "chunked", false),
        ];
        for (name, value, want) in cases {
            assert_eq!(
                is_chunked_transfer_encoding(name, value),
                want,
                "{name}: {value}"
            );
        }
    }

    // ── decode_chunked_body: must never panic on malformed input ─────────

    #[test]
    fn decode_chunked_body_well_formed() {
        let out = decode_chunked_body(b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n").unwrap();
        assert_eq!(out, b"hello world");
    }

    #[test]
    fn decode_chunked_body_rejects_malformed_framing() {
        let cases: &[(&str, &[u8], &str)] = &[
            ("no line break", b"5", "malformed chunked response"),
            ("truncated data", b"a\r\nabc", "malformed chunked response"),
            (
                "size larger than data",
                b"ff\r\nshort\r\n0\r\n\r\n",
                "malformed chunked response",
            ),
            (
                "missing CRLF after data",
                b"5\r\nhelloXX0\r\n\r\n",
                "malformed chunked response",
            ),
            (
                "non-hex size",
                b"not-hex\r\ndata\r\n0\r\n\r\n",
                "invalid chunk size",
            ),
            (
                "size overflows offset",
                b"ffffffffffffffff\r\ndata\r\n0\r\n\r\n",
                "overflow",
            ),
        ];
        for (name, body, want) in cases {
            let err = decode_chunked_body(body).unwrap_err().to_string();
            assert!(err.contains(want), "{name}: {err}");
        }
    }

    #[test]
    fn decode_chunked_body_size_ending_at_usize_max_errors() {
        // pos + size lands exactly on usize::MAX, so only the trailing CRLF
        // offset overflows.
        let pos = format!("{:x}", usize::MAX).len() + 2;
        let body = format!("{:x}\r\ndata\r\n0\r\n\r\n", usize::MAX - pos);
        let err = decode_chunked_body(body.as_bytes())
            .unwrap_err()
            .to_string();
        assert!(err.contains("overflow"), "{err}");
    }

    #[test]
    fn decode_chunked_body_utf8_char_split_across_chunks() {
        // 'é' is two UTF-8 bytes; a chunk boundary between them must still
        // reassemble into valid UTF-8.
        let word = "café";
        let (first, second) = word.as_bytes().split_at(word.len() - 1);
        let mut chunked = Vec::new();
        chunked.extend(format!("{:x}\r\n", first.len()).into_bytes());
        chunked.extend_from_slice(first);
        chunked.extend(format!("\r\n{:x}\r\n", second.len()).into_bytes());
        chunked.extend_from_slice(second);
        chunked.extend(b"\r\n0\r\n\r\n");

        let out = decode_chunked_body(&chunked).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), word);
    }

    #[test]
    fn rewrite_head_connection_close_replaces_connection_fields() {
        let head = b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nmcp-session-id: abc\r\nCONNECTION : upgrade,\r\n  te\r\nContent-Type: text/event-stream";
        let rewritten = rewrite_head_connection_close(head);
        assert_eq!(
            rewritten,
            b"HTTP/1.1 200 OK\r\nmcp-session-id: abc\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
        );
    }

    async fn relay_closing(upstream_bytes: &[u8]) -> (u16, Vec<u8>) {
        let (mut upstream, mut upstream_peer) = tokio::io::duplex(64 * 1024);
        upstream_peer.write_all(upstream_bytes).await.unwrap();
        drop(upstream_peer);
        let mut inbound = Vec::new();
        let status = stream_response_closing_inbound(&mut upstream, &mut inbound)
            .await
            .unwrap();
        (status, inbound)
    }

    #[tokio::test]
    async fn closing_relay_keeps_body_bytes_read_with_head() {
        let body = "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1}\r\n\r\n";
        let upstream = format!(
            "HTTP/1.1 200 OK\r\nconnection: keep-alive\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        );
        let (status, inbound) = relay_closing(upstream.as_bytes()).await;
        assert_eq!(status, 200);
        assert_eq!(
            String::from_utf8(inbound).unwrap(),
            format!(
                "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                body.len()
            )
        );
    }

    #[tokio::test]
    async fn closing_relay_passes_interim_responses_through() {
        let (status, inbound) = relay_closing(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert_eq!(status, 202);
        assert_eq!(
            inbound,
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn closing_relay_passes_through_incomplete_head() {
        let (status, inbound) = relay_closing(b"garbage without terminator").await;
        assert_eq!(status, 502);
        assert_eq!(inbound, b"garbage without terminator");
    }

    #[test]
    fn rewrite_http1_response_decodes_chunked_body_before_rewrite() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        let rewritten = rewrite_http1_response(raw, &|_, _, body| {
            assert_eq!(body, br#"{"a":1}"#);
            Ok(br#"{"b":2}"#.to_vec())
        })
        .unwrap();

        let text = std::str::from_utf8(&rewritten).unwrap();
        assert!(text.contains("Content-Length: 7"));
        assert!(!text.to_ascii_lowercase().contains("transfer-encoding"));
        assert!(text.ends_with(r#"{"b":2}"#));
    }

    #[tokio::test]
    async fn open_tcp_upstream_fails_closed_when_resolved_addrs_empty() {
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let connector = TlsConnector::from(std::sync::Arc::new(config));
        let spec = UpstreamSpec {
            scheme: UpstreamScheme::Http,
            host: "does-not-resolve.invalid",
            port: 80,
            strategy: UpstreamStrategy::Direct {
                resolved_addrs: &[],
            },
            tls_connector: &connector,
        };
        let err = open_tcp_upstream(&spec).await.expect_err("empty addrs");
        match err {
            ProxyError::UpstreamConnect { host, reason } => {
                assert_eq!(host, "does-not-resolve.invalid");
                assert!(
                    reason.contains("DNS resolution returned no addresses"),
                    "unexpected reason: {reason}"
                );
            }
            other => panic!("expected UpstreamConnect, got {other}"),
        }
    }

    #[tokio::test]
    async fn open_tcp_upstream_sets_liveness_on_both_strategies() {
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let connector = TlsConnector::from(std::sync::Arc::new(config));

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let resolved_addrs = [upstream.local_addr().unwrap()];
        let direct = UpstreamSpec {
            scheme: UpstreamScheme::Http,
            host: "upstream.test",
            port: 80,
            strategy: UpstreamStrategy::Direct {
                resolved_addrs: &resolved_addrs,
            },
            tls_connector: &connector,
        };
        let stream = open_tcp_upstream(&direct).await.unwrap();
        crate::upstream_socket::assert_liveness(&stream);

        // An enterprise proxy that accepts the CONNECT and holds the tunnel.
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut sock, _) = proxy.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                sock.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            let _ = sock.read_to_end(&mut Vec::new()).await;
        });
        let via_proxy = UpstreamSpec {
            scheme: UpstreamScheme::Http,
            host: "upstream.test",
            port: 80,
            strategy: UpstreamStrategy::ExternalProxy {
                proxy_addr: &proxy_addr,
                proxy_auth_header: None,
            },
            tls_connector: &connector,
        };
        let stream = open_tcp_upstream(&via_proxy).await.unwrap();
        crate::upstream_socket::assert_liveness(&stream);
    }

    #[test]
    fn rewrite_http1_response_rejects_content_encoded_body_for_all_statuses() {
        let raw =
            b"HTTP/1.1 400 Bad Request\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nxxxx";
        let err = rewrite_http1_response(raw, &|_, _, body| Ok(body.to_vec())).unwrap_err();

        assert!(
            err.to_string()
                .contains("content-encoded OAuth capture response"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn is_complete_http1_response_false_before_headers_finish() {
        assert!(!is_complete_http1_response(
            b"HTTP/1.1 200 OK\r\nContent-Len"
        ));
    }

    #[test]
    fn is_complete_http1_response_content_length_needs_full_body() {
        let full = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd";
        let truncated = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab";
        assert!(is_complete_http1_response(full));
        assert!(!is_complete_http1_response(truncated));
    }

    #[test]
    fn is_complete_http1_response_chunked_needs_terminal_chunk() {
        let full = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n";
        let truncated = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nab";
        assert!(is_complete_http1_response(full));
        assert!(!is_complete_http1_response(truncated));
    }

    #[test]
    fn is_complete_http1_response_no_framing_fails_closed() {
        // No Content-Length and no chunked Transfer-Encoding means an EOF here
        // (already known to lack TLS close_notify, see the caller) can't be
        // distinguished from truncation, so it must not be treated as complete
        // even when the server declares `Connection: close`.
        let raw = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nwhatever bytes arrived";
        assert!(!is_complete_http1_response(raw));
    }

    #[test]
    fn is_complete_http1_response_rejects_conflicting_duplicate_content_length() {
        // RFC 7230 §3.3.2 treats conflicting values as a smuggling vector, so
        // the last parseable copy must not be able to vouch for the whole body.
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nContent-Length: 4\r\n\r\nabcd";
        assert!(!is_complete_http1_response(raw));
    }

    #[test]
    fn is_complete_http1_response_allows_repeated_identical_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nabcd";
        assert!(is_complete_http1_response(raw));
    }

    #[test]
    fn is_complete_http1_response_rejects_unparseable_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\nabcd";
        assert!(!is_complete_http1_response(raw));
    }
}
