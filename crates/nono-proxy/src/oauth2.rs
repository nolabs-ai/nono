//! OAuth2 `client_credentials` token exchange and caching.
//!
//! Provides [`TokenCache`] — a thread-safe cache that holds an OAuth2 access
//! token and refreshes it on demand before expiry. Designed for the reverse
//! proxy credential injection flow where the agent never sees the real
//! client_id/client_secret.
//!
//! ## Design
//!
//! - **No background tasks**: Token validity is checked on each use via
//!   [`TokenCache::get_or_refresh()`]. If the cached token is about to expire
//!   (within 30 seconds), a synchronous refresh is attempted.
//! - **Graceful degradation**: If a refresh attempt fails but a stale token
//!   exists, the stale token is returned with a warning log. This avoids
//!   transient auth-server outages from cascading into request failures.
//! - **TLS via rustls**: Uses the same `webpki-roots` + `tokio-rustls` stack
//!   as the rest of the proxy. No additional HTTP client dependencies.

use crate::error::{ProxyError, Result};
use crate::secret_registry::SecretRegistry;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use zeroize::Zeroizing;

/// Buffer subtracted from `expires_in` to refresh before the token actually
/// expires. Avoids edge cases where a token expires between check and use.
const EXPIRY_BUFFER_SECS: u64 = 30;

/// Default TTL when the token endpoint omits `expires_in`.
const DEFAULT_EXPIRES_IN_SECS: u64 = 3600;

/// Timeout for the TCP connect + TLS handshake + HTTP exchange.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum response body size from the token endpoint (64 KiB).
const MAX_TOKEN_RESPONSE: usize = 64 * 1024;

// ────────────────────────────────────────────────────────────────────────────
// Public types
// ────────────────────────────────────────────────────────────────────────────

/// Resolved OAuth2 credentials ready for token exchange.
///
/// All secret fields use [`Zeroizing`] so they are zeroed on drop.
pub struct OAuth2ExchangeConfig {
    pub token_url: String,
    pub client_id: Zeroizing<String>,
    pub client_secret: Zeroizing<String>,
    pub scope: String,
    /// Extra form parameters appended to the token request body.
    pub extra_params: Vec<(String, String)>,
    /// RFC 8707 resource indicator, already validated and resolved by
    /// [`crate::config::validate_oauth2_config`]. `None` omits the parameter.
    pub resource: Option<String>,
}

/// Custom Debug that redacts secrets.
impl std::fmt::Debug for OAuth2ExchangeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth2ExchangeConfig")
            .field("token_url", &self.token_url)
            .field("client_id", &"[REDACTED]")
            .field("client_secret", &"[REDACTED]")
            .field("scope", &self.scope)
            .field(
                "extra_params",
                &self
                    .extra_params
                    .iter()
                    .map(|(k, _)| k.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("resource", &self.resource)
            .finish()
    }
}

/// Thread-safe OAuth2 access-token cache with on-demand refresh.
pub struct TokenCache {
    token: Arc<RwLock<CachedToken>>,
    config: OAuth2ExchangeConfig,
    tls_connector: TlsConnector,
    /// Where each newly obtained access token is registered for terminal
    /// redaction, with the non-secret name it is registered under.
    secret_registry: Option<RegistryTarget>,
}

/// A session secret registry plus the non-secret name values are filed under.
#[derive(Clone)]
struct RegistryTarget {
    registry: SecretRegistry,
    name: String,
}

impl RegistryTarget {
    fn register(&self, value: &str) {
        self.registry.register(&self.name, value);
    }
}

impl std::fmt::Debug for TokenCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenCache")
            .field("config", &self.config)
            .finish()
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Internal types
// ────────────────────────────────────────────────────────────────────────────

struct CachedToken {
    access_token: Zeroizing<String>,
    expires_at: Instant,
}

// ────────────────────────────────────────────────────────────────────────────
// TokenCache implementation
// ────────────────────────────────────────────────────────────────────────────

impl TokenCache {
    /// Create a new cache and perform the **initial** token exchange.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::OAuth2Exchange`] if the initial exchange fails
    /// (DNS, TCP, TLS, non-200, malformed JSON). The calling code skips the
    /// route so the proxy can still start for other routes.
    pub async fn new(config: OAuth2ExchangeConfig, tls_connector: TlsConnector) -> Result<Self> {
        let (access_token, expires_in) = exchange_token(&config, &tls_connector).await?;

        let expires_at = Instant::now() + expires_in;
        debug!(
            "OAuth2 initial token acquired, expires in {}s",
            expires_in.as_secs()
        );

        Ok(Self {
            token: Arc::new(RwLock::new(CachedToken {
                access_token,
                expires_at,
            })),
            config,
            tls_connector,
            secret_registry: None,
        })
    }

    /// Register the current access token, and every token obtained by a later
    /// refresh, in `registry` under `name` (NEP-0010 §3.1).
    #[must_use]
    pub fn with_secret_registry(mut self, registry: SecretRegistry, name: &str) -> Self {
        let target = RegistryTarget {
            registry,
            name: name.to_string(),
        };
        // `new` and `new_from_parts` are the only writers, and both return
        // before this runs, so the lock is uncontended.
        if let Ok(guard) = self.token.try_read() {
            target.register(guard.access_token.as_str());
        }
        self.secret_registry = Some(target);
        self
    }

    /// Create a `TokenCache` with a pre-populated token (for testing).
    ///
    /// Skips the initial token exchange. Used by tests that need a cache
    /// without a real OAuth2 server.
    #[cfg(test)]
    pub(crate) fn new_from_parts(
        config: OAuth2ExchangeConfig,
        tls_connector: TlsConnector,
        token: &str,
        ttl: Duration,
    ) -> Self {
        Self {
            token: Arc::new(RwLock::new(CachedToken {
                access_token: Zeroizing::new(token.to_string()),
                expires_at: Instant::now() + ttl,
            })),
            config,
            tls_connector,
            secret_registry: None,
        }
    }

    /// Return a valid access token, refreshing if needed.
    ///
    /// If the cached token is still valid (expires > 30 s from now), returns
    /// the cached value without any network call.
    ///
    /// If expired, attempts one exchange. On failure, returns the **stale**
    /// token with a warning — better to try a possibly-expired token than to
    /// fail the request outright.
    pub async fn get_or_refresh(&self) -> Zeroizing<String> {
        // Fast path — token still valid.
        {
            let guard = self.token.read().await;
            if Instant::now() + Duration::from_secs(EXPIRY_BUFFER_SECS) < guard.expires_at {
                return guard.access_token.clone();
            }
        }

        // Slow path — need to refresh.
        let mut guard = self.token.write().await;

        // Double-check after acquiring write lock (another task may have refreshed).
        if Instant::now() + Duration::from_secs(EXPIRY_BUFFER_SECS) < guard.expires_at {
            return guard.access_token.clone();
        }

        match exchange_token(&self.config, &self.tls_connector).await {
            Ok((new_token, expires_in)) => {
                debug!(
                    "OAuth2 token refreshed, expires in {}s",
                    expires_in.as_secs()
                );
                // Register before the token is handed out for injection.
                if let Some(target) = &self.secret_registry {
                    target.register(new_token.as_str());
                }
                guard.access_token = new_token;
                guard.expires_at = Instant::now() + expires_in;
                guard.access_token.clone()
            }
            Err(e) => {
                warn!("OAuth2 token refresh failed, returning stale token: {}", e);
                guard.access_token.clone()
            }
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Token exchange (HTTP POST)
// ────────────────────────────────────────────────────────────────────────────

/// HTTP request-target for a token POST (`path` plus query when present).
fn token_request_target(parsed: &url::Url) -> String {
    let path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    match parsed.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    }
}

/// Perform a single `client_credentials` token exchange against the token
/// endpoint described in `config`.
///
/// Returns `(access_token, expires_in_duration)`.
async fn exchange_token(
    config: &OAuth2ExchangeConfig,
    tls_connector: &TlsConnector,
) -> Result<(Zeroizing<String>, Duration)> {
    let parsed = url::Url::parse(&config.token_url).map_err(|e| {
        ProxyError::OAuth2Exchange(format!("invalid token_url '{}': {}", config.token_url, e))
    })?;

    let scheme = parsed.scheme();
    let is_https = match scheme {
        "https" => true,
        "http" => {
            // HTTP is only permitted for loopback addresses (testing / local
            // mock servers). Sending a JWT-SVID or client_secret over plaintext
            // HTTP to a non-loopback host exposes the credential on the network.
            let is_loopback = parsed.host_str().is_some_and(|h| {
                h == "localhost"
                    || h.parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            if !is_loopback {
                return Err(ProxyError::OAuth2Exchange(format!(
                    "token_url '{}' must use https:// (http:// is only permitted for loopback addresses)",
                    config.token_url
                )));
            }
            false
        }
        other => {
            return Err(ProxyError::OAuth2Exchange(format!(
                "unsupported scheme '{}' in token_url",
                other
            )));
        }
    };

    let host = parsed
        .host_str()
        .ok_or_else(|| {
            ProxyError::OAuth2Exchange(format!("missing host in token_url '{}'", config.token_url))
        })?
        .to_string();

    let default_port: u16 = if is_https { 443 } else { 80 };
    let port = parsed.port().unwrap_or(default_port);
    let path_with_query = token_request_target(&parsed);

    // ── Build form body ──────────────────────────────────────────────────
    let body = build_token_request_body(
        &config.client_id,
        &config.client_secret,
        &config.scope,
        config.resource.as_deref(),
        &config.extra_params,
    );

    // ── Build HTTP/1.1 request ───────────────────────────────────────────
    let request = Zeroizing::new(format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n\
         \r\n\
         {}",
        path_with_query,
        host,
        body.len(),
        body.as_str()
    ));

    // ── TCP + optional TLS ───────────────────────────────────────────────
    let addr = format!("{}:{}", host, port);

    let response_bytes = tokio::time::timeout(EXCHANGE_TIMEOUT, async {
        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|e| ProxyError::OAuth2Exchange(format!("TCP connect to {}: {}", addr, e)))?;

        async fn send_and_read<S: tokio::io::AsyncWrite + tokio::io::AsyncRead + Unpin>(
            stream: &mut S,
            request: &[u8],
            host: &str,
        ) -> Result<Vec<u8>> {
            stream
                .write_all(request)
                .await
                .map_err(|e| ProxyError::OAuth2Exchange(format!("write to {}: {}", host, e)))?;
            stream
                .flush()
                .await
                .map_err(|e| ProxyError::OAuth2Exchange(format!("flush to {}: {}", host, e)))?;
            read_http_response(stream).await
        }

        if is_https {
            let server_name =
                rustls::pki_types::ServerName::try_from(host.clone()).map_err(|_| {
                    ProxyError::OAuth2Exchange(format!("invalid TLS server name: {}", host))
                })?;

            let mut tls = tls_connector.connect(server_name, tcp).await.map_err(|e| {
                ProxyError::OAuth2Exchange(format!("TLS handshake with {}: {}", host, e))
            })?;

            send_and_read(&mut tls, request.as_bytes(), &host).await
        } else {
            let mut tcp = tcp;
            send_and_read(&mut tcp, request.as_bytes(), &host).await
        }
    })
    .await
    .map_err(|_| ProxyError::OAuth2Exchange(format!("token exchange with {} timed out", addr)))??;

    // ── Parse HTTP response ──────────────────────────────────────────────
    token_response_from_http(&response_bytes, config.resource.as_deref())
}

/// Read a full HTTP response from a stream up to [`MAX_TOKEN_RESPONSE`] bytes.
async fn read_http_response<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| ProxyError::OAuth2Exchange(format!("read response: {}", e)))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > MAX_TOKEN_RESPONSE {
            return Err(ProxyError::OAuth2Exchange(format!(
                "token response exceeds {} bytes",
                MAX_TOKEN_RESPONSE
            )));
        }
    }
    Ok(buf)
}

/// Parse the HTTP status code from the status line.
fn parse_status_code(line: &str) -> u16 {
    // "HTTP/1.1 200 OK" -> "200"
    let mut parts = line.split_whitespace();
    parts.nth(1).and_then(|code| code.parse().ok()).unwrap_or(0)
}

// ────────────────────────────────────────────────────────────────────────────
// Request / response helpers (pub(crate) for testing)
// ────────────────────────────────────────────────────────────────────────────

/// Build the `application/x-www-form-urlencoded` body for the token request.
///
/// The `scope` parameter is omitted when empty, and `resource` when `None`.
fn build_token_request_body(
    client_id: &str,
    client_secret: &str,
    scope: &str,
    resource: Option<&str>,
    extra_params: &[(String, String)],
) -> Zeroizing<String> {
    let mut body = Zeroizing::new(format!(
        "grant_type=client_credentials&client_id={}&client_secret={}",
        urlencoding::encode(client_id),
        urlencoding::encode(client_secret),
    ));
    if !scope.is_empty() {
        body.push_str(&format!("&scope={}", urlencoding::encode(scope)));
    }
    push_resource(&mut body, resource);
    append_form_params(&mut body, extra_params);
    body
}

/// Build the `jwt-bearer` token request body. `scope` is omitted when empty,
/// and `resource` when `None`.
fn build_jwt_bearer_request_body(
    assertion: &str,
    scope: &str,
    resource: Option<&str>,
    extra_params: &[(String, String)],
) -> Zeroizing<String> {
    let mut body = Zeroizing::new(format!(
        "grant_type={}&client_assertion_type={}&assertion={}",
        urlencoding::encode("urn:ietf:params:oauth:grant-type:jwt-bearer"),
        urlencoding::encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        urlencoding::encode(assertion),
    ));
    if !scope.is_empty() {
        body.push_str(&format!("&scope={}", urlencoding::encode(scope)));
    }
    push_resource(&mut body, resource);
    append_form_params(&mut body, extra_params);
    body
}

fn append_form_params(body: &mut Zeroizing<String>, params: &[(String, String)]) {
    for (k, v) in params {
        body.push_str(&format!(
            "&{}={}",
            urlencoding::encode(k),
            urlencoding::encode(v)
        ));
    }
}

/// Append the RFC 8707 `resource` parameter, percent-encoded, when set.
fn push_resource(body: &mut String, resource: Option<&str>) {
    if let Some(resource) = resource {
        body.push_str(&format!("&resource={}", urlencoding::encode(resource)));
    }
}

/// Longest server-supplied text echoed into a token endpoint diagnostic.
const MAX_ERROR_PREVIEW: usize = 200;

/// Describe a non-2xx token endpoint response.
///
/// For an RFC 6749 §5.2 error body only `error` and `error_description` are
/// shown, never the rest of the body. For any other body (not JSON, or no
/// `error` field), a preview of the raw body is shown instead. Either way the
/// text goes through [`sanitize_error_field`] first, so control characters
/// (including CR/LF) are stripped and the result is capped to
/// [`MAX_ERROR_PREVIEW`] chars: server-supplied text can never forge log
/// lines or grow unbounded. `invalid_target` (RFC 8707 §2) gets a hint
/// that depends on whether `resource` was sent. `extra_params` cannot carry
/// a resource (it is a reserved key), so `resource` is the only source, and
/// it is validated by [`crate::config::validate_oauth2_config`], so it is
/// safe to echo.
fn token_endpoint_error(status: u16, body: &str, resource: Option<&str>) -> ProxyError {
    let parsed: Option<serde_json::Value> = serde_json::from_str(body).ok();
    let Some(error) = parsed
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(|v| v.as_str())
    else {
        let preview = sanitize_error_field(body);
        return ProxyError::OAuth2Exchange(format!(
            "token endpoint returned HTTP {status}: {preview}"
        ));
    };
    let mut message = format!(
        "token endpoint returned HTTP {status}: {}",
        sanitize_error_field(error)
    );
    if let Some(description) = parsed
        .as_ref()
        .and_then(|v| v.get("error_description"))
        .and_then(|v| v.as_str())
    {
        message.push_str(&format!(" ({})", sanitize_error_field(description)));
    }
    if error == "invalid_target" {
        match resource {
            Some(resource) => {
                message.push_str(&format!(
                    "; the token endpoint rejected the RFC 8707 resource indicator \
                     sent (resource='{}'). Check auth.resource, or remove it if this \
                     endpoint does not support it",
                    sanitize_error_field(resource)
                ));
            }
            None => {
                message.push_str(
                    "; the token endpoint may require an RFC 8707 resource indicator, \
                     but none was sent. Set auth.resource (e.g. \"upstream\") to send one",
                );
            }
        }
    }
    ProxyError::OAuth2Exchange(message)
}

/// Turn a raw token endpoint HTTP response into a token and its validity,
/// or the appropriate [`ProxyError`].
///
/// Shared by `exchange_token` (client_credentials) and
/// `exchange_jwt_assertion` (SPIFFE jwt-bearer) so the non-2xx handling,
/// including the `invalid_target` hint, cannot drift between the two grants
/// again.
fn token_response_from_http(
    response: &[u8],
    resource: Option<&str>,
) -> Result<(Zeroizing<String>, Duration)> {
    let (status, body) = parse_http_response(response)?;
    if !(200..300).contains(&status) {
        // Lossy on purpose: this is a diagnostic preview, already sanitized
        // and capped by `token_endpoint_error`, and must never panic on
        // malformed or non-UTF-8 server input. A body with broken chunked
        // framing is described instead, so the status still gets reported.
        let preview = match &body {
            Ok(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            Err(e) => e.to_string(),
        };
        return Err(token_endpoint_error(status, &preview, resource));
    }
    let body_bytes = body?;
    let body = std::str::from_utf8(&body_bytes).map_err(|_| {
        ProxyError::OAuth2Exchange("token endpoint returned non-UTF-8 response body".to_string())
    })?;
    parse_token_response(body)
}

/// Make server-supplied text safe for a single log line: drop control
/// characters, replace anything else outside printable ASCII with `?`, and
/// cap the length. That also stops Unicode line separators, bidi overrides
/// and zero-width characters from disguising a diagnostic. RFC 6749 §5.2
/// limits `error` and `error_description` to printable ASCII, so only
/// non-conforming text changes.
fn sanitize_error_field(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c
            } else {
                '?'
            }
        })
        .take(MAX_ERROR_PREVIEW)
        .collect()
}

/// Parse a standard OAuth2 token response JSON.
///
/// Expects `{"access_token": "...", "expires_in": 3600, ...}`.
/// - `access_token` is required.
/// - `expires_in` defaults to [`DEFAULT_EXPIRES_IN_SECS`] if missing.
fn parse_token_response(json: &str) -> Result<(Zeroizing<String>, Duration)> {
    let value: serde_json::Value = serde_json::from_str(json).map_err(|e| {
        ProxyError::OAuth2Exchange(format!("invalid JSON from token endpoint: {}", e))
    })?;

    let access_token = value
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ProxyError::OAuth2Exchange("token response missing 'access_token' field".to_string())
        })?;

    let expires_in_secs = value
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .unwrap_or(DEFAULT_EXPIRES_IN_SECS);

    Ok((
        Zeroizing::new(access_token.to_string()),
        Duration::from_secs(expires_in_secs),
    ))
}

// ────────────────────────────────────────────────────────────────────────────
// SPIFFE JWT-SVID client assertion token cache
// ────────────────────────────────────────────────────────────────────────────

/// Like [`TokenCache`] but uses a SPIFFE JWT-SVID as the OAuth2 `client_assertion`
/// instead of a client_id/secret pair. Exchanges via `jwt-bearer` grant type.
pub struct SpiffeAssertionTokenCache {
    token: Arc<RwLock<CachedToken>>,
    jwt_source: Arc<crate::spiffe::SpiffeJwtSource>,
    token_url: String,
    assertion_audience: Vec<String>,
    scope: String,
    resource: Option<String>,
    extra_params: Vec<(String, String)>,
    tls_connector: TlsConnector,
    pub workload_spiffe_id: String,
    secret_registry: Option<RegistryTarget>,
}

impl std::fmt::Debug for SpiffeAssertionTokenCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpiffeAssertionTokenCache")
            .field("token_url", &self.token_url)
            .finish()
    }
}

impl SpiffeAssertionTokenCache {
    pub async fn new(
        token_url: String,
        jwt_source: Arc<crate::spiffe::SpiffeJwtSource>,
        assertion_audience: Vec<String>,
        scope: String,
        resource: Option<String>,
        extra_params: Vec<(String, String)>,
        tls_connector: TlsConnector,
    ) -> Result<Self> {
        let (access_token, expires_in, workload_spiffe_id) = exchange_jwt_assertion(
            &token_url,
            &jwt_source,
            &assertion_audience,
            &scope,
            resource.as_deref(),
            &extra_params,
            &tls_connector,
        )
        .await?;

        Ok(Self {
            token: Arc::new(RwLock::new(CachedToken {
                access_token,
                expires_at: Instant::now() + expires_in,
            })),
            jwt_source,
            token_url,
            assertion_audience,
            scope,
            resource,
            extra_params,
            tls_connector,
            workload_spiffe_id,
            secret_registry: None,
        })
    }

    /// Register the current access token, and every token obtained by a later
    /// refresh, in `registry` under `name` (NEP-0010 §3.1).
    #[must_use]
    pub fn with_secret_registry(mut self, registry: SecretRegistry, name: &str) -> Self {
        let target = RegistryTarget {
            registry,
            name: name.to_string(),
        };
        // Only `new` writes the token, and it returns before this runs, so
        // the lock is uncontended.
        if let Ok(guard) = self.token.try_read() {
            target.register(guard.access_token.as_str());
        }
        self.secret_registry = Some(target);
        self
    }

    pub async fn get_or_refresh(&self) -> Result<Zeroizing<String>> {
        {
            let guard = self.token.read().await;
            if Instant::now() + Duration::from_secs(EXPIRY_BUFFER_SECS) < guard.expires_at {
                return Ok(guard.access_token.clone());
            }
        }

        let mut guard = self.token.write().await;
        if Instant::now() + Duration::from_secs(EXPIRY_BUFFER_SECS) < guard.expires_at {
            return Ok(guard.access_token.clone());
        }

        match exchange_jwt_assertion(
            &self.token_url,
            &self.jwt_source,
            &self.assertion_audience,
            &self.scope,
            self.resource.as_deref(),
            &self.extra_params,
            &self.tls_connector,
        )
        .await
        {
            Ok((new_token, expires_in, _)) => {
                debug!(
                    "OAuth2 jwt-bearer token refreshed, expires in {}s",
                    expires_in.as_secs()
                );
                if let Some(target) = &self.secret_registry {
                    target.register(new_token.as_str());
                }
                guard.access_token = new_token;
                guard.expires_at = Instant::now() + expires_in;
                Ok(guard.access_token.clone())
            }
            // SVID fetch failed — workload identity is gone; fail the request.
            Err(e @ ProxyError::Credential(_)) => Err(e),
            // Token exchange failed (network/auth) — use stale token if available.
            Err(e) => {
                warn!(
                    "OAuth2 jwt-bearer token refresh failed, returning stale token: {}",
                    e
                );
                Ok(guard.access_token.clone())
            }
        }
    }
}

async fn exchange_jwt_assertion(
    token_url: &str,
    jwt_source: &crate::spiffe::SpiffeJwtSource,
    audience: &[String],
    scope: &str,
    resource: Option<&str>,
    extra_params: &[(String, String)],
    tls_connector: &TlsConnector,
) -> Result<(Zeroizing<String>, Duration, String)> {
    let (assertion, spiffe_id) = jwt_source.fetch_token(audience).await?;
    let body = build_jwt_bearer_request_body(assertion.as_str(), scope, resource, extra_params);

    let parsed = url::Url::parse(token_url)
        .map_err(|e| ProxyError::OAuth2Exchange(format!("invalid token_url '{token_url}': {e}")))?;

    let scheme = parsed.scheme();
    let is_https = match scheme {
        "https" => true,
        "http" => {
            let is_loopback = parsed.host_str().is_some_and(|h| {
                h == "localhost"
                    || h.parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            if !is_loopback {
                return Err(ProxyError::OAuth2Exchange(format!(
                    "token_url '{token_url}' must use https:// (http:// only allowed for loopback)"
                )));
            }
            false
        }
        other => {
            return Err(ProxyError::OAuth2Exchange(format!(
                "unsupported scheme '{other}' in token_url"
            )));
        }
    };

    let host = parsed
        .host_str()
        .ok_or_else(|| {
            ProxyError::OAuth2Exchange(format!("missing host in token_url '{token_url}'"))
        })?
        .to_string();
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let path_with_query = token_request_target(&parsed);

    let request = Zeroizing::new(format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n{}",
        path_with_query,
        host,
        body.len(),
        body.as_str()
    ));

    let addr = format!("{}:{}", host, port);
    let response_bytes = tokio::time::timeout(EXCHANGE_TIMEOUT, async {
        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|e| ProxyError::OAuth2Exchange(format!("TCP connect to {addr}: {e}")))?;

        async fn send_and_read<S: tokio::io::AsyncWrite + tokio::io::AsyncRead + Unpin>(
            stream: &mut S,
            request: &[u8],
            host: &str,
        ) -> Result<Vec<u8>> {
            stream
                .write_all(request)
                .await
                .map_err(|e| ProxyError::OAuth2Exchange(format!("write to {host}: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| ProxyError::OAuth2Exchange(format!("flush to {host}: {e}")))?;
            read_http_response(stream).await
        }

        if is_https {
            let server_name =
                rustls::pki_types::ServerName::try_from(host.clone()).map_err(|_| {
                    ProxyError::OAuth2Exchange(format!("invalid TLS server name: {host}"))
                })?;
            let mut tls = tls_connector.connect(server_name, tcp).await.map_err(|e| {
                ProxyError::OAuth2Exchange(format!("TLS handshake with {host}: {e}"))
            })?;
            send_and_read(&mut tls, request.as_bytes(), &host).await
        } else {
            let mut tcp = tcp;
            send_and_read(&mut tcp, request.as_bytes(), &host).await
        }
    })
    .await
    .map_err(|_| ProxyError::OAuth2Exchange(format!("token exchange with {addr} timed out")))??;

    let (token, expires) = token_response_from_http(&response_bytes, resource)?;
    Ok((token, expires, spiffe_id))
}

/// Split an HTTP/1.1 response into its status code and body, decoding
/// `Transfer-Encoding: chunked` if present.
///
/// Operates on raw bytes end to end (headers are parsed with a lossy UTF-8
/// conversion only to read ASCII tokens; the body is never assumed to be
/// valid UTF-8 or well-formed). Never panics.
///
/// The outer error means there is no status to report (no header/body
/// separator). The body is its own `Result`, so broken chunked framing does
/// not hide the status: callers still see a non-2xx status and can describe
/// the framing error alongside it.
fn parse_http_response(response: &[u8]) -> Result<(u16, Result<Zeroizing<Vec<u8>>>)> {
    let header_end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| {
            response
                .windows(2)
                .position(|w| w == b"\n\n")
                .map(|i| i + 2)
        })
        .ok_or_else(|| {
            ProxyError::OAuth2Exchange(
                "malformed HTTP response: no header/body separator".to_string(),
            )
        })?;

    let header_str = String::from_utf8_lossy(&response[..header_end]);
    let status = parse_status_code(header_str.lines().next().unwrap_or(""));
    let is_chunked = header_str.lines().skip(1).any(|line| {
        line.split_once(':')
            .is_some_and(|(name, value)| crate::forward::is_chunked_transfer_encoding(name, value))
    });

    let raw_body = &response[header_end..];
    let body = if is_chunked {
        crate::forward::decode_chunked_body(raw_body)
    } else {
        Ok(raw_body.to_vec())
    };
    Ok((status, body.map(Zeroizing::new)))
}

// ────────────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};

    const FAKE_TOKEN_JSON: &str =
        r#"{"access_token":"fake-token","token_type":"Bearer","expires_in":3600}"#;

    // ── exchange_token response framing ──────────────────────────────────

    #[tokio::test]
    async fn test_exchange_token_chunked_response() {
        // A numeric first chunk-size line reproduces the reported JSON error
        // (trailing characters at line 2 column 1) without HTTP decoding.
        let (first, second) = FAKE_TOKEN_JSON.split_at(16);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
             {:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            first.len(),
            first,
            second.len(),
            second
        );
        let (token, expires) = exchange_mock_token_response(response).await.unwrap();
        assert!(token.as_str() == "fake-token");
        assert_eq!(expires, Duration::from_secs(3600));
    }

    #[tokio::test]
    async fn test_exchange_token_chunked_header_variants() {
        // No space after the colon, mixed case, and a coding list must all be
        // recognised as chunked (the old substring match missed the first).
        for header in [
            "transfer-encoding:chunked",
            "TRANSFER-ENCODING:  Chunked",
            "Transfer-Encoding: gzip, chunked",
        ] {
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{header}\r\n\
                 Connection: close\r\n\r\n{:x}\r\n{FAKE_TOKEN_JSON}\r\n0\r\n\r\n",
                FAKE_TOKEN_JSON.len(),
            );
            let (token, _) = exchange_mock_token_response(response)
                .await
                .unwrap_or_else(|e| panic!("{header}: {e}"));
            assert_eq!(token.as_str(), "fake-token", "{header}");
        }
    }

    #[tokio::test]
    async fn test_exchange_token_non_2xx_goes_through_chunked_decode() {
        // A non-2xx response must also be decoded safely, including a
        // malformed chunked body, rather than panicking, and the broken
        // framing must not hide the HTTP status.
        let response = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\
             Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
             zzz\r\nbroken\r\n0\r\n\r\n"
            .to_string();
        let err = exchange_mock_token_response(response)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("returned HTTP 400"), "{err}");
        assert!(err.contains("invalid chunk size"), "{err}");
    }

    #[tokio::test]
    async fn test_exchange_token_content_length_response() {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{}",
            FAKE_TOKEN_JSON.len(),
            FAKE_TOKEN_JSON
        );
        let (token, expires) = exchange_mock_token_response(response).await.unwrap();
        assert!(token.as_str() == "fake-token");
        assert_eq!(expires, Duration::from_secs(3600));
    }

    // ── parse_token_response ─────────────────────────────────────────────

    #[test]
    fn test_parse_token_response_success() {
        let json =
            r#"{"access_token":"eyJhbGciOiJSUzI1NiJ9","token_type":"Bearer","expires_in":3600}"#;
        let (token, expires) = parse_token_response(json).unwrap();
        assert_eq!(token.as_str(), "eyJhbGciOiJSUzI1NiJ9");
        assert_eq!(expires, Duration::from_secs(3600));
    }

    #[test]
    fn test_parse_token_response_missing_expires_defaults() {
        let json = r#"{"access_token":"tok_abc","token_type":"Bearer"}"#;
        let (token, expires) = parse_token_response(json).unwrap();
        assert_eq!(token.as_str(), "tok_abc");
        assert_eq!(expires, Duration::from_secs(DEFAULT_EXPIRES_IN_SECS));
    }

    #[test]
    fn test_parse_token_response_missing_access_token_errors() {
        let json = r#"{"token_type":"Bearer","expires_in":3600}"#;
        let err = parse_token_response(json).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("access_token"),
            "error should mention access_token: {}",
            msg
        );
    }

    #[test]
    fn test_parse_token_response_non_json_errors() {
        let err = parse_token_response("this is not json").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("invalid JSON"),
            "error should mention invalid JSON: {}",
            msg
        );
    }

    // ── build_token_request_body ─────────────────────────────────────────

    #[test]
    fn test_build_token_request_body() {
        let body = build_token_request_body("my-client", "s3cret!", "read write", None, &[]);
        assert!(body.contains("grant_type=client_credentials"));
        assert!(body.contains("client_id=my-client"));
        assert!(body.contains("client_secret=s3cret%21"));
        assert!(body.contains("scope=read%20write"));
    }

    #[test]
    fn test_build_token_request_body_without_resource_is_unchanged() {
        let cases: &[(&str, &str)] = &[
            (
                "",
                "grant_type=client_credentials&client_id=cid&client_secret=csec",
            ),
            (
                "read write",
                "grant_type=client_credentials&client_id=cid&client_secret=csec&scope=read%20write",
            ),
        ];
        for (scope, want) in cases {
            let body = build_token_request_body("cid", "csec", scope, None, &[]);
            assert_eq!(body.as_str(), *want);
        }
    }

    #[test]
    fn test_build_token_request_body_with_resource() {
        let cases: &[(&str, &str)] = &[
            (
                "https://api.greendale.example",
                "&resource=https%3A%2F%2Fapi.greendale.example",
            ),
            (
                "urn:greendale:human-being-api",
                "&resource=urn%3Agreendale%3Ahuman-being-api",
            ),
        ];
        for (resource, want_suffix) in cases {
            let body = build_token_request_body("cid", "csec", "read", Some(resource), &[]);
            assert_eq!(
                body.as_str(),
                format!(
                    "grant_type=client_credentials&client_id=cid&client_secret=csec\
                     &scope=read{want_suffix}"
                )
            );
        }
    }

    #[test]
    fn test_resource_goes_between_scope_and_extra_params() {
        let extra = vec![("organization".to_string(), "greendale".to_string())];
        let resource = Some("urn:greendale:human-being-api");
        let tail = "&scope=read&resource=urn%3Agreendale%3Ahuman-being-api&organization=greendale";

        let body = build_token_request_body("cid", "csec", "read", resource, &extra);
        assert_eq!(
            body.as_str(),
            format!("grant_type=client_credentials&client_id=cid&client_secret=csec{tail}")
        );

        let body = build_jwt_bearer_request_body("a.b.c", "read", resource, &extra);
        assert!(
            body.ends_with(&format!("&assertion=a.b.c{tail}")),
            "{}",
            *body
        );
    }

    #[test]
    fn test_build_jwt_bearer_request_body_with_resource() {
        let extra = vec![("audience".to_string(), "greendale".to_string())];
        let prefix = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer\
                      &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
                      &assertion=a.b.c";
        let cases: &[(Option<&str>, String)] = &[
            (None, format!("{prefix}&audience=greendale")),
            (
                Some("urn:greendale:human-being-api"),
                format!("{prefix}&resource=urn%3Agreendale%3Ahuman-being-api&audience=greendale"),
            ),
        ];
        for (resource, want) in cases {
            let body = build_jwt_bearer_request_body("a.b.c", "", *resource, &extra);
            assert_eq!(body.as_str(), want);
        }
    }

    // ── token_endpoint_error ─────────────────────────────────────────────

    #[test]
    fn test_token_endpoint_error_invalid_target_hint_with_resource() {
        let body = r#"{"error":"invalid_target","error_description":"unknown resource","echo":"client_secret=csec"}"#;
        let msg =
            token_endpoint_error(400, body, Some("https://api.greendale.example")).to_string();
        assert!(
            msg.contains("HTTP 400: invalid_target (unknown resource)"),
            "{msg}"
        );
        assert!(msg.contains("auth.resource"), "{msg}");
        assert!(
            msg.contains("resource='https://api.greendale.example'"),
            "the sent value should be shown so the operator does not have to guess: {msg}"
        );
        assert!(!msg.contains("csec"), "only error fields are shown: {msg}");
    }

    #[test]
    fn test_token_endpoint_error_invalid_target_hint_without_resource() {
        let body = r#"{"error":"invalid_target","error_description":"missing resource"}"#;
        let msg = token_endpoint_error(400, body, None).to_string();
        assert!(
            msg.contains("HTTP 400: invalid_target (missing resource)"),
            "{msg}"
        );
        assert!(
            msg.contains("auth.resource"),
            "the hint should still point at the field that sets a resource: {msg}"
        );
        assert!(
            !msg.contains("remove it"),
            "nothing was sent, so there is nothing to remove: {msg}"
        );
    }

    #[test]
    fn test_token_endpoint_error_oauth_error_without_hint() {
        let msg = token_endpoint_error(401, r#"{"error":"invalid_client"}"#, None).to_string();
        assert!(msg.ends_with("HTTP 401: invalid_client"), "{msg}");
        assert!(!msg.contains("auth.resource"), "{msg}");
    }

    #[test]
    fn test_token_endpoint_error_strips_control_characters() {
        let body = r#"{"error":"invalid_target","error_description":"bad\nFAKE LOG LINE"}"#;
        let msg = token_endpoint_error(400, body, None).to_string();
        assert!(!msg.contains('\n'), "{msg}");
        assert!(msg.contains("badFAKE LOG LINE"), "{msg}");
    }

    #[test]
    fn test_token_endpoint_error_replaces_unicode_separators_and_bidi() {
        // U+2028 reads as a line break in some log viewers; U+202E reverses
        // the text after it; U+200B is invisible. All become '?'.
        let body = "{\"error\":\"invalid_client\",\
                    \"error_description\":\"Se\u{f1}or\u{2028}Chang\u{202e}gnahc\u{200b}\"}";
        let msg = token_endpoint_error(401, body, None).to_string();
        assert!(msg.contains("(Se?or?Chang?gnahc?)"), "{msg}");
        assert!(msg.is_ascii(), "{msg}");
    }

    #[test]
    fn test_token_endpoint_error_non_json_falls_back_to_preview() {
        let msg = token_endpoint_error(502, "Bad Gateway", None).to_string();
        assert!(msg.ends_with("HTTP 502: Bad Gateway"), "{msg}");
    }

    #[test]
    fn test_token_endpoint_error_non_json_preview_is_sanitized() {
        // Not JSON, so this takes the fallback preview path, not the `error`
        // field path -- it must get the same sanitization and cap.
        let body = format!("not json\r\nFAKE LOG LINE\x07{}", "x".repeat(500));
        let msg = token_endpoint_error(502, &body, None).to_string();
        assert!(!msg.contains('\r'), "{msg}");
        assert!(!msg.contains('\n'), "{msg}");
        assert!(!msg.contains('\x07'), "{msg}");
        assert!(msg.contains("not jsonFAKE LOG LINE"), "{msg}");
        assert!(
            !msg.contains(&"x".repeat(500)),
            "preview must be capped, not echo the full 500-char tail: {msg}"
        );
        assert!(
            msg.contains(&"x".repeat(100)),
            "preview should still include most of the allowed text: {msg}"
        );
    }

    // ── resource indicator against a loopback token endpoint ────────────

    #[tokio::test]
    async fn test_token_cache_sends_resource_on_initial_and_refresh() {
        // expires_in 0 makes every get_or_refresh() do a fresh exchange.
        let (addr, server) = spawn_token_server(2, r#"{"access_token":"tok","expires_in":0}"#);
        let config = OAuth2ExchangeConfig {
            token_url: format!("http://{addr}/oauth/2/token"),
            client_id: Zeroizing::new("troy-barnes".to_string()),
            client_secret: Zeroizing::new("test-secret".to_string()),
            scope: String::new(),
            extra_params: Vec::new(),
            resource: Some("urn:greendale:human-being-api".to_string()),
        };
        let cache = TokenCache::new(config, make_test_tls_connector())
            .await
            .unwrap();
        cache.get_or_refresh().await;
        let bodies = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        let want = "grant_type=client_credentials&client_id=troy-barnes&client_secret=test-secret\
                    &resource=urn%3Agreendale%3Ahuman-being-api";
        assert_eq!(bodies, vec![want.to_string(), want.to_string()]);
    }

    #[tokio::test]
    async fn test_exchange_token_reports_invalid_target() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            read_request_body(&mut reader).await;
            let json = r#"{"error":"invalid_target","error_description":"no such resource"}"#;
            let response = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
            reader.get_mut().shutdown().await.unwrap();
        });
        let config = OAuth2ExchangeConfig {
            token_url: format!("http://{addr}/oauth/2/token"),
            client_id: Zeroizing::new("troy-barnes".to_string()),
            client_secret: Zeroizing::new("test-secret".to_string()),
            scope: String::new(),
            extra_params: Vec::new(),
            resource: Some("urn:greendale:missing".to_string()),
        };
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            exchange_token(&config, &make_test_tls_connector()),
        )
        .await
        .unwrap()
        .unwrap_err()
        .to_string();
        server.await.unwrap();
        assert!(err.contains("invalid_target (no such resource)"), "{err}");
        assert!(err.contains("auth.resource"), "{err}");
    }

    #[test]
    fn test_build_token_request_body_no_scope() {
        let body = build_token_request_body("cid", "csec", "", None, &[]);
        assert!(body.contains("grant_type=client_credentials"));
        assert!(body.contains("client_id=cid"));
        assert!(body.contains("client_secret=csec"));
        assert!(!body.contains("scope="), "empty scope should be omitted");
    }

    #[test]
    fn test_build_token_request_body_appends_extra_params() {
        let extra = vec![
            (
                "audience".to_string(),
                "https://tenant.example.com/api/v2/".to_string(),
            ),
            ("organization".to_string(), "org_123".to_string()),
        ];
        let body = build_token_request_body("cid", "csec", "read", None, &extra);
        assert_eq!(
            body.as_str(),
            "grant_type=client_credentials&client_id=cid&client_secret=csec&scope=read\
             &audience=https%3A%2F%2Ftenant.example.com%2Fapi%2Fv2%2F&organization=org_123"
        );
    }

    #[test]
    fn test_build_jwt_bearer_request_body_sends_scope_and_extra_params() {
        let extra = vec![("tenant".to_string(), "t1".to_string())];
        let body = build_jwt_bearer_request_body("a.b.c", "read write", None, &extra);
        assert_eq!(
            body.as_str(),
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer\
             &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
             &assertion=a.b.c&scope=read%20write&tenant=t1"
        );
    }

    #[test]
    fn test_build_jwt_bearer_request_body_no_scope() {
        let body = build_jwt_bearer_request_body("a.b.c", "", None, &[]);
        assert!(!body.contains("scope="), "empty scope should be omitted");
    }

    #[test]
    fn test_exchange_config_debug_omits_extra_param_values() {
        let config = OAuth2ExchangeConfig {
            token_url: "https://auth.example.com/oauth/token".to_string(),
            client_id: Zeroizing::new("cid".to_string()),
            client_secret: Zeroizing::new("csec".to_string()),
            scope: String::new(),
            extra_params: vec![("audience".to_string(), "aud-value".to_string())],
            resource: None,
        };
        let debug = format!("{config:?}");
        assert!(debug.contains("audience"));
        assert!(!debug.contains("aud-value"));
    }

    // ── parse_status_code ────────────────────────────────────────────────

    #[test]
    fn test_parse_status_code_200() {
        assert_eq!(parse_status_code("HTTP/1.1 200 OK"), 200);
    }

    #[test]
    fn test_parse_status_code_401() {
        assert_eq!(parse_status_code("HTTP/1.1 401 Unauthorized"), 401);
    }

    #[test]
    fn test_parse_status_code_garbage() {
        assert_eq!(parse_status_code("not http"), 0);
    }

    #[test]
    fn token_request_target_keeps_query_string() {
        let parsed =
            url::Url::parse("https://auth.example.com/oauth/token?api-version=2024-01-01").unwrap();
        assert_eq!(
            token_request_target(&parsed),
            "/oauth/token?api-version=2024-01-01"
        );
    }

    #[test]
    fn token_request_target_without_query_is_path() {
        let parsed = url::Url::parse("https://auth.example.com/oauth/token").unwrap();
        assert_eq!(token_request_target(&parsed), "/oauth/token");
    }

    // ── TokenCache expiry logic ──────────────────────────────────────────

    #[tokio::test]
    async fn test_token_cache_returns_valid_token() {
        // Construct a cache with a token that expires far in the future.
        let cache = make_test_cache("valid_token", Duration::from_secs(3600));
        let token = cache.get_or_refresh().await;
        assert_eq!(token.as_str(), "valid_token");
    }

    #[tokio::test]
    async fn test_token_cache_detects_expiry() {
        // Token that "expired" 10 seconds ago. Because exchange_token will
        // fail (no real server), the stale token is returned.
        let cache = make_test_cache("stale_token", Duration::from_secs(0));
        // Manually set expires_at to the past.
        {
            let mut guard = cache.token.write().await;
            guard.expires_at = Instant::now() - Duration::from_secs(10);
        }
        let token = cache.get_or_refresh().await;
        // Should still get the stale token (graceful degradation).
        assert_eq!(token.as_str(), "stale_token");
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    /// Read one HTTP request's headers and body; return the body.
    async fn read_request_body(reader: &mut BufReader<tokio::net::TcpStream>) -> String {
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                content_length = v.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; content_length];
        reader.read_exact(&mut body).await.unwrap();
        String::from_utf8(body).unwrap()
    }

    /// Loopback token endpoint that answers `count` requests with `json` and
    /// returns the request bodies it received.
    fn spawn_token_server(
        count: usize,
        json: &'static str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let mut bodies = Vec::with_capacity(count);
            for _ in 0..count {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                bodies.push(read_request_body(&mut reader).await);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{json}",
                    json.len()
                );
                reader
                    .get_mut()
                    .write_all(response.as_bytes())
                    .await
                    .unwrap();
                reader.get_mut().shutdown().await.unwrap();
            }
            bodies
        });
        (addr, server)
    }

    /// Exercise the real exchange against a loopback server using only fake
    /// credentials. Consume the request before responding, without logging it.
    async fn exchange_mock_token_response(
        response: String,
    ) -> Result<(Zeroizing<String>, Duration)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(5), async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).await.unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let expected_body =
                    b"grant_type=client_credentials&client_id=test-client&client_secret=test-secret";
                let mut body = vec![0; expected_body.len()];
                reader.read_exact(&mut body).await.unwrap();
                assert!(body == expected_body);
                reader.get_mut().write_all(response.as_bytes()).await.unwrap();
                reader.get_mut().shutdown().await.unwrap();
            })
            .await
            .unwrap();
        });
        let config = OAuth2ExchangeConfig {
            token_url: format!("http://{addr}/oauth/token"),
            client_id: Zeroizing::new("test-client".to_string()),
            client_secret: Zeroizing::new("test-secret".to_string()),
            scope: String::new(),
            extra_params: Vec::new(),
            resource: None,
        };
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            exchange_token(&config, &make_test_tls_connector()),
        )
        .await
        .unwrap();
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn test_refresh_registers_new_token_before_use() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).await.unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).await.unwrap();
            let json = r#"{"access_token":"refreshed-token-abc123","expires_in":3600}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                json.len(),
                json
            );
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
            reader.get_mut().shutdown().await.unwrap();
        });

        let config = OAuth2ExchangeConfig {
            token_url: format!("http://{addr}/oauth/token"),
            client_id: Zeroizing::new("test-client".to_string()),
            client_secret: Zeroizing::new("test-secret".to_string()),
            scope: String::new(),
            extra_params: Vec::new(),
            resource: None,
        };
        let registry = SecretRegistry::new();
        // Already expired, so the next use refreshes.
        let cache = TokenCache::new_from_parts(
            config,
            make_test_tls_connector(),
            "initial-token-xyz789",
            Duration::ZERO,
        )
        .with_secret_registry(registry.clone(), "my-api");
        assert_eq!(registry.version(), 1, "initial token registered");

        let token = tokio::time::timeout(Duration::from_secs(5), cache.get_or_refresh())
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(token.as_str(), "refreshed-token-abc123");

        let (_, entries) = registry.snapshot();
        let values: Vec<(&str, &str)> = entries
            .iter()
            .map(|e| (e.name.as_str(), e.value.as_str()))
            .collect();
        assert!(values.contains(&("my-api", "initial-token-xyz789")));
        assert!(values.contains(&("my-api", "refreshed-token-abc123")));
    }

    #[tokio::test]
    async fn test_refresh_sends_extra_params() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).await.unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).await.unwrap();
            let json = r#"{"access_token":"refreshed-token","expires_in":3600}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                json.len(),
                json
            );
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
            reader.get_mut().shutdown().await.unwrap();
            body
        });

        let config = OAuth2ExchangeConfig {
            token_url: format!("http://{addr}/oauth/token"),
            client_id: Zeroizing::new("test-client".to_string()),
            client_secret: Zeroizing::new("test-secret".to_string()),
            scope: String::new(),
            extra_params: vec![(
                "audience".to_string(),
                "https://api.example.com/".to_string(),
            )],
            resource: None,
        };
        // Already expired, so the next use refreshes.
        let cache = TokenCache::new_from_parts(
            config,
            make_test_tls_connector(),
            "initial-token",
            Duration::ZERO,
        );

        let token = tokio::time::timeout(Duration::from_secs(5), cache.get_or_refresh())
            .await
            .unwrap();
        let body = server.await.unwrap();
        assert_eq!(token.as_str(), "refreshed-token");
        assert_eq!(
            body,
            b"grant_type=client_credentials&client_id=test-client&client_secret=test-secret\
              &audience=https%3A%2F%2Fapi.example.com%2F"
        );
    }

    #[tokio::test]
    async fn test_cache_without_registry_is_unchanged() {
        let cache = make_test_cache("plain-token", Duration::from_secs(3600));
        assert_eq!(cache.get_or_refresh().await.as_str(), "plain-token");
    }

    /// Build a `TokenCache` with a pre-populated token for unit tests.
    /// The `exchange_token` config points to a non-routable address so any
    /// actual exchange attempt will fail (which is fine — we test cache logic).
    fn make_test_cache(token: &str, ttl: Duration) -> TokenCache {
        let config = OAuth2ExchangeConfig {
            token_url: "https://127.0.0.1:1/oauth/token".to_string(),
            client_id: Zeroizing::new("test-client".to_string()),
            client_secret: Zeroizing::new("test-secret".to_string()),
            scope: String::new(),
            extra_params: Vec::new(),
            resource: None,
        };

        TokenCache::new_from_parts(config, make_test_tls_connector(), token, ttl)
    }

    // The mock endpoint uses loopback HTTP, so this connector never sends secrets.
    fn make_test_tls_connector() -> TlsConnector {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();
        TlsConnector::from(Arc::new(tls_config))
    }
}
