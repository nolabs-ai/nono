//! Proxy configuration types.
//!
//! Defines the configuration for the proxy server, including allowed hosts,
//! credential routes, and external proxy settings.

use globset::GlobBuilder;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Credential injection mode determining how credentials are inserted into requests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectMode {
    /// Inject credential into an HTTP header (default)
    #[default]
    Header,
    /// Replace a pattern in the URL path with the credential
    UrlPath,
    /// Add or replace a query parameter with the credential
    QueryParam,
    /// Use HTTP Basic Authentication (credential format: "username:password")
    BasicAuth,
}

/// Configuration for the proxy server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// Bind address (default: 127.0.0.1)
    #[serde(default = "default_bind_addr")]
    pub bind_addr: IpAddr,

    /// Bind port (0 = OS-assigned ephemeral port)
    #[serde(default)]
    pub bind_port: u16,

    /// Allowed hosts for CONNECT mode (exact match + wildcards).
    /// Empty = allow all hosts (except deny list), unless `strict_filter`
    /// is `true`.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,

    /// Hosts to deny regardless of the allowlist (exact match + wildcards).
    /// Evaluated before the allowlist.
    #[serde(default)]
    pub denied_hosts: Vec<String>,

    /// When `true`, an empty `allowed_hosts` denies every host instead of
    /// falling back to allow-all.
    #[serde(default)]
    pub strict_filter: bool,

    /// When `true`, refuse loopback and unspecified destinations whatever the
    /// allowlist, routes or approvals say. For a proxy whose clients run on
    /// another machine, such as a microVM guest, which must not reach the
    /// services that listen only on this machine's loopback.
    #[serde(default)]
    pub deny_loopback_destinations: bool,

    /// When `true` (the default), the proxy enforces the per-session token
    /// on incoming requests via the `Proxy-Authorization` header. When
    /// `false`, token enforcement is skipped entirely — an open proxy on the
    /// bind address.
    ///
    /// This MUST remain `true` for the sandboxed `nono run`/`shell`/`wrap`
    /// path: the token is the localhost auth boundary that stops other local
    /// processes from using the proxy. It is set `false` only by the
    /// standalone `nono proxy --no-auth` command, which keeps the bind
    /// address on loopback.
    #[serde(default = "default_require_auth")]
    pub require_auth: bool,

    /// Make `Proxy-Authorization` validation fatal on the transparent CONNECT
    /// path (returns `407 Proxy Authentication Required` instead of tunnelling).
    ///
    /// Defaults to `false`, which preserves the lenient CONNECT behaviour the
    /// sandboxed `nono run`/`shell`/`wrap` path relies on: Node.js undici does
    /// not echo URL-userinfo credentials as `Proxy-Authorization` on CONNECT,
    /// and the sandbox itself is the trust boundary there.
    ///
    /// Set `true` only by the standalone `nono proxy` command (unless
    /// `--no-auth`), where the session token — not an OS sandbox — is the auth
    /// boundary for the external tools pointed at the proxy. Has no effect when
    /// `require_auth` is `false`.
    #[serde(default)]
    pub strict_connect_auth: bool,

    /// Optional caller-supplied auth password used in place of a freshly
    /// generated random session token.
    ///
    /// When `Some` (and non-empty), [`crate::server::start`] uses this exact
    /// value as the credential clients must present via the
    /// `Proxy-Authorization` header (Basic password or Bearer token), instead
    /// of minting 256 bits of randomness. Set only by the standalone
    /// `nono proxy --pass` flag so the operator controls the exact secret;
    /// the sandboxed `run`/`shell`/`wrap` path always leaves this `None` and
    /// uses a random per-session token.
    ///
    /// Skipped during (de)serialisation — a secret must never be persisted to
    /// or read from a config file on disk. Has no effect when
    /// `require_auth` is `false`.
    #[serde(default, skip)]
    pub session_token: Option<Zeroizing<String>>,

    /// Reverse proxy credential routes.
    #[serde(default)]
    pub routes: Vec<RouteConfig>,

    /// Declarative OAuth token capture routes.
    ///
    /// These are not reverse-proxy routes. They mark OAuth token endpoints
    /// whose JSON responses must be rewritten from real tokens to phantom
    /// nonces before reaching the sandboxed process.
    #[serde(default)]
    pub oauth_capture: Vec<OAuthCaptureConfig>,

    /// Optional host-only persistence file for OAuth capture phantom mappings.
    ///
    /// The sandboxed process never receives this path. It only sees phantom
    /// tokens in provider-owned credential files; the proxy uses this file to
    /// resolve those phantoms in later nono sessions.
    #[serde(default, skip)]
    pub oauth_capture_store_path: Option<PathBuf>,

    /// Host-only command store overrides.
    #[serde(skip)]
    pub oauth_capture_command_stores: std::collections::HashMap<
        String,
        std::sync::Arc<dyn crate::oauth_capture::OAuthTokenStoreBackend>,
    >,

    /// External (enterprise) proxy URL for passthrough mode.
    /// When set, CONNECT requests are chained to this proxy.
    #[serde(default)]
    pub external_proxy: Option<ExternalProxyConfig>,

    /// Outbound TCP ports that the sandbox allows direct connections on
    /// (via Landlock ConnectTcp). Hosts whose resolved port is NOT in this
    /// set must go through the proxy and should NOT appear in NO_PROXY.
    #[serde(default)]
    pub direct_connect_ports: Vec<u16>,

    /// Additional client-side proxy bypass entries to append to generated
    /// NO_PROXY/no_proxy values.
    ///
    /// These entries are host patterns only. They do not grant network access;
    /// they only tell standard HTTP clients not to use the local nono proxy for
    /// matching destinations. Route upstreams that require L7 filtering or
    /// credential injection are filtered out at proxy startup.
    #[serde(default)]
    pub no_proxy: Vec<String>,

    /// Maximum concurrent connections (0 = unlimited).
    #[serde(default)]
    pub max_connections: usize,

    /// Directory the proxy will write the TLS-intercept trust bundle into.
    ///
    /// When set together with at least one route requiring L7 visibility
    /// (`endpoint_rules`, `credential_key`, or `oauth2`), the proxy generates
    /// an ephemeral session CA and writes a PEM bundle (system roots +
    /// optional parent `SSL_CERT_FILE` + ephemeral CA) into this directory at
    /// startup. The path is exposed via `ProxyHandle::intercept_ca_path()`
    /// so the CLI can grant the sandboxed child a Landlock/Seatbelt read
    /// capability for it.
    ///
    /// The directory must exist and be owner-only readable (mode `0o700`)
    /// before `start()` is called. The CLI conventionally points this at
    /// `~/.nono/sessions/<session_id>/`.
    ///
    /// `None` disables TLS interception entirely; CONNECT requests behave
    /// as before (transparent tunnel for non-route hosts; 403 for routes
    /// without L7 requirements).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intercept_ca_dir: Option<PathBuf>,

    /// Optional contents of the parent process's `SSL_CERT_FILE`, merged
    /// into the trust bundle so any corporate CA configured on the host
    /// remains trusted by the sandboxed child.
    ///
    /// The CLI reads this from `std::env::var("SSL_CERT_FILE")` and
    /// `std::fs::read(...)` before calling `start()`. Skipped during
    /// (de)serialisation: it's not part of any user-authored config file.
    #[serde(default, skip)]
    pub intercept_parent_ca_pems: Option<Vec<u8>>,

    /// Environment variables that should point at the TLS-intercept trust
    /// bundle when interception is active.
    #[serde(default = "default_intercept_ca_env_vars")]
    pub intercept_ca_env_vars: Vec<String>,

    /// Pre-generated CA material for cross-session reuse (`--trust-proxy-ca`).
    ///
    /// When `Some`, the proxy uses this CA instead of generating a fresh
    /// ephemeral one. The private key was loaded from macOS Keychain by the
    /// CLI supervisor; the cert is already trusted in the user's trust store.
    #[serde(default, skip)]
    pub preloaded_ca: Option<PreloadedCa>,

    /// Optional CA validity override for TLS interception.
    /// Default (`None`) uses `CA_VALIDITY_DEFAULT` (24h).
    /// Set by CLI `--proxy-ca-validity` flag.
    #[serde(default, skip)]
    pub ca_validity: Option<std::time::Duration>,

    /// Optional leaf certificate validity override for TLS interception.
    /// Leaf expiry is capped by the issuer CA expiry.
    #[serde(default, skip)]
    pub leaf_validity: Option<std::time::Duration>,

    /// Enable HTTP/2 negotiation for upstream connections.
    /// When false (default), the reverse proxy pool uses HTTP/1.1 with
    /// keep-alive and the CONNECT intercept only advertises HTTP/1.1 ALPN.
    #[serde(default)]
    pub enable_h2: bool,

    /// Collect in-memory network audit events for later drain.
    ///
    /// Defaults to `true`. Set `false` when the CLI user passed `--no-audit`
    /// so the proxy does not allocate the 4096-event buffer or emit
    /// buffer-full warnings. Network filtering, credential injection, and
    /// fail-closed auth are independent of this flag.
    #[serde(default = "default_enable_network_audit")]
    pub enable_network_audit: bool,

    /// The sandboxed session's write policy, when this proxy instance is
    /// serving one. Used to strip sandbox-writable PATH entries before this
    /// host-side, unsandboxed proxy resolves `op`/`bw`/`security` by bare
    /// name to load a keystore-backed credential (see
    /// [`nono::keystore::load_secret_by_ref`]). `None` for the standalone
    /// `nono proxy` command, which has no sandboxed child.
    #[serde(default, skip)]
    pub outer_caps: Option<nono::CapabilitySet>,

    /// Session secret registry (NEP-0010 §3.1). When set, the proxy registers
    /// every credential value it loads, refreshes, or captures so the
    /// supervisor can redact it from terminal recordings. `None` leaves
    /// behaviour unchanged. Skipped during (de)serialisation.
    #[serde(default, skip)]
    pub secret_registry: Option<crate::secret_registry::SecretRegistry>,
}

/// Pre-generated CA key material for cross-session CA reuse.
///
/// Used by `--trust-proxy-ca` on macOS: the CLI persists the CA in Keychain
/// and passes it to the proxy so all sessions within the CA's validity window
/// share the same signing key (and the same trusted cert in the system store).
///
/// ## Security note
///
/// The Keychain item's access control depends on the binary's code-signing
/// identity. Release-signed builds get per-app isolation; unsigned dev builds
/// allow any local process to read the key.
///
/// Because the CA is trusted user-wide during its validity window, any
/// same-user process that can read the Keychain item could mint certificates
/// trusted by macOS trust consumers. Release-signed builds are expected to
/// receive stronger Keychain access isolation than unsigned development builds.
/// The configurable CA validity (`--proxy-ca-validity`) limits exposure.
#[derive(Clone)]
pub struct PreloadedCa {
    /// PKCS#8 DER-encoded private key for the CA. Zeroized on drop.
    pub key_der: Zeroizing<Vec<u8>>,
    /// PEM-encoded CA certificate (public).
    pub cert_pem: String,
}

impl std::fmt::Debug for PreloadedCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreloadedCa")
            .field("key_der", &"[REDACTED]")
            .field("cert_pem_len", &self.cert_pem.len())
            .finish()
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            bind_port: 0,
            allowed_hosts: Vec::new(),
            denied_hosts: Vec::new(),
            strict_filter: false,
            deny_loopback_destinations: false,
            require_auth: default_require_auth(),
            strict_connect_auth: false,
            session_token: None,
            routes: Vec::new(),
            oauth_capture: Vec::new(),
            oauth_capture_store_path: None,
            oauth_capture_command_stores: Default::default(),
            external_proxy: None,
            direct_connect_ports: Vec::new(),
            no_proxy: Vec::new(),
            max_connections: 256,
            intercept_ca_dir: None,
            intercept_parent_ca_pems: None,
            intercept_ca_env_vars: default_intercept_ca_env_vars(),
            preloaded_ca: None,
            ca_validity: None,
            leaf_validity: None,
            enable_h2: false,
            enable_network_audit: default_enable_network_audit(),
            outer_caps: None,
            secret_registry: None,
        }
    }
}

pub fn default_intercept_ca_env_vars() -> Vec<String> {
    [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        // AWS CLI / botocore reads AWS_CA_BUNDLE with higher priority than
        // SSL_CERT_FILE and REQUESTS_CA_BUNDLE. Without this, a session-inherited
        // AWS_CA_BUNDLE (e.g. a corporate Prisma bundle) overrides the intercept
        // CA and breaks TLS to the intercept proxy with "UnknownCA".
        "AWS_CA_BUNDLE",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// Declarative OAuth capture provider configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthCaptureConfig {
    /// Provider name from the profile.
    pub provider: String,
    /// OAuth token endpoints whose responses are rewritten.
    #[serde(default)]
    pub token_endpoints: Vec<OAuthTokenEndpointConfig>,
    /// Nonce consumers admitted for tokens minted by this provider.
    ///
    /// Values use the same namespace as [`crate::token::NonceResolver`], for
    /// example `proxy.anthropic_oauth`.
    #[serde(default)]
    pub admitted_consumers: Vec<String>,
}

/// OAuth token endpoint capture configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenEndpointConfig {
    /// URL origin serving the token endpoint, for example
    /// `https://platform.claude.com`.
    pub host: String,
    /// Absolute token endpoint path.
    pub path: String,
    /// JSON response fields containing real token material.
    pub response_fields: Vec<OAuthTokenResponseFieldConfig>,
    /// Request body encoding for token refresh/exchange requests.
    #[serde(default)]
    pub request_body: OAuthTokenRequestBodyFormat,
    /// Response body encoding for token endpoint replies. `Auto` selects JSON
    /// or form encoding from the response's `Content-Type` header; a body
    /// whose content type matches neither, or contradicts an explicit
    /// `Json`/`Form` setting, is rejected rather than guessed at.
    #[serde(default)]
    pub response_body: OAuthTokenRequestBodyFormat,
    /// JSON request fields where phantom tokens must be resolved before
    /// forwarding token refresh/exchange requests upstream.
    #[serde(default)]
    pub request_nonce_fields: Vec<String>,
    /// Other exact paths on this token host forwarded without capture or
    /// credential handling. Responses are still checked for token material.
    #[serde(default)]
    pub passthrough_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenResponseFieldConfig {
    pub path: String,
    #[serde(default)]
    pub kind: OAuthTokenResponseFieldKind,
    /// Literal template for the visible phantom, `{}` standing in for the random
    /// body (e.g. `"sk-ant-oat01-{}"`), so a client that classifies a credential by
    /// sniffing a token prefix still recognises it. The whole templated span is
    /// replaced on egress, so no template literal reaches upstream. `opaque` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthTokenResponseFieldKind {
    #[default]
    Opaque,
    Jwt,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthTokenRequestBodyFormat {
    #[default]
    Auto,
    Json,
    Form,
}

fn default_bind_addr() -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
}

fn default_enable_network_audit() -> bool {
    true
}

fn default_require_auth() -> bool {
    true
}

/// Validate a client-side NO_PROXY entry.
///
/// Accepts single-label local aliases, IP literals, `*.example.com` wildcard
/// suffixes, and `.example.com` suffix patterns. Bare multi-label domains are
/// rejected because common clients treat them as suffix matches. Full URLs,
/// credentials, ports, path/query/fragment-bearing values, comma-separated
/// lists, and catch-all `*` are rejected so profile values cannot silently
/// broaden proxy bypass behavior.
///
/// # Errors
///
/// Returns a human-readable validation error if `entry` is not a host pattern.
#[must_use = "the no_proxy validation result must be handled"]
pub fn validate_no_proxy_entry(entry: &str) -> crate::error::Result<()> {
    if entry.is_empty() {
        return Err(no_proxy_config_error("entry must not be empty"));
    }
    if entry.trim() != entry {
        return Err(no_proxy_config_error(
            "entry must not contain leading or trailing whitespace",
        ));
    }
    if entry
        .chars()
        .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return Err(no_proxy_config_error(
            "entry must not contain whitespace or control characters",
        ));
    }
    if entry.contains(',') {
        return Err(no_proxy_config_error(
            "entry must be a single host pattern, not a comma-separated list",
        ));
    }
    if entry.contains("://") {
        return Err(no_proxy_config_error("entry must not include a URL scheme"));
    }
    if entry.contains('@') {
        return Err(no_proxy_config_error("entry must not include credentials"));
    }
    if entry.contains('/') || entry.contains('?') || entry.contains('#') {
        return Err(no_proxy_config_error(
            "entry must not include a path, query, or fragment",
        ));
    }

    if entry.contains('[') || entry.contains(']') {
        if !entry.starts_with('[') || !entry.ends_with(']') {
            return Err(no_proxy_config_error(
                "brackets are only allowed around IPv6 literals",
            ));
        }
        let Some(host) = entry
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
        else {
            return Err(no_proxy_config_error(
                "brackets are only allowed around IPv6 literals",
            ));
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(no_proxy_config_error(
                "bracketed entry must be an IPv6 literal",
            ));
        }
    } else if has_host_port_separator(entry) {
        return Err(no_proxy_config_error("entry must not include a port"));
    }

    validate_no_proxy_host_pattern(entry)
}

fn no_proxy_config_error(message: impl Into<String>) -> crate::error::ProxyError {
    crate::error::ProxyError::Config(message.into())
}

fn has_host_port_separator(entry: &str) -> bool {
    entry
        .rsplit_once(':')
        .is_some_and(|(host, port)| !host.contains(':') && !port.is_empty())
}

pub(crate) fn no_proxy_host_pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern = normalise_no_proxy_host(pattern);
    let host = normalise_no_proxy_host(host);
    if pattern == host {
        return true;
    }

    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1);
    }

    if let Some(suffix) = pattern.strip_prefix('.') {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }

    false
}

/// Return true when a client-side NO_PROXY-style entry could overlap a proxy
/// allow/route host pattern.
///
/// The grammar and overlap semantics live in `nono-proxy` because this crate
/// owns proxy env generation, route protection, and startup fail-safe checks.
/// CLI profile validation calls this helper for parse-time UX but the proxy
/// still enforces the same semantics at startup.
#[must_use]
pub fn no_proxy_entry_overlaps_host_pattern(no_proxy_entry: &str, host_pattern: &str) -> bool {
    let entry_host = strip_no_proxy_port(no_proxy_entry);
    let host_pattern = strip_no_proxy_port(host_pattern);
    if entry_host.is_empty() || host_pattern.is_empty() {
        return true;
    }

    if no_proxy_host_pattern_matches(&entry_host, &host_pattern) {
        return true;
    }
    if bare_single_label_suffix_overlaps_host(&entry_host, &host_pattern) {
        return true;
    }

    let Some(entry_suffix) = no_proxy_suffix_for_overlap(&entry_host) else {
        return false;
    };

    if let Some(host_suffix) = host_pattern
        .strip_prefix("*.")
        .map(normalise_no_proxy_host_pattern)
    {
        if host_suffix.is_empty() {
            return true;
        }
        return domain_suffixes_overlap(&entry_suffix, &host_suffix);
    }

    let host = normalise_no_proxy_host_pattern(&host_pattern);
    host == entry_suffix || host.ends_with(&format!(".{entry_suffix}"))
}

fn bare_single_label_suffix_overlaps_host(entry: &str, host_pattern: &str) -> bool {
    let entry = normalise_no_proxy_host(entry);
    if entry.is_empty() || entry.contains('.') || entry.contains(':') || entry.contains('*') {
        return false;
    }

    let host = normalise_host_pattern_for_suffix_overlap(host_pattern);
    host == entry || host.ends_with(&format!(".{entry}"))
}

fn normalise_host_pattern_for_suffix_overlap(host_pattern: &str) -> String {
    let normalised = normalise_no_proxy_host(host_pattern);
    normalised
        .strip_prefix("*.")
        .or_else(|| normalised.strip_prefix('.'))
        .unwrap_or(&normalised)
        .to_string()
}

pub(crate) fn strip_no_proxy_port(entry: &str) -> String {
    if let Some(rest) = entry.strip_prefix('[') {
        if let Some((host, remainder)) = rest.split_once(']')
            && let Some(port) = remainder.strip_prefix(':')
            && port.parse::<u16>().is_ok()
        {
            return format!("[{host}]");
        }
        return entry.to_string();
    }

    if entry.parse::<std::net::Ipv6Addr>().is_ok() {
        return entry.to_string();
    }

    entry
        .rsplit_once(':')
        .and_then(|(host, port)| {
            if host.contains(':') {
                return None;
            }
            port.parse::<u16>().ok().map(|_| host.to_string())
        })
        .unwrap_or_else(|| entry.to_string())
}

fn no_proxy_suffix_for_overlap(entry: &str) -> Option<String> {
    let normalised = normalise_no_proxy_host_pattern(entry);
    let explicit_suffix = entry.starts_with('.') || normalised.starts_with("*.");
    let suffix = normalised.strip_prefix("*.").unwrap_or(&normalised);
    if suffix.is_empty() || suffix.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if explicit_suffix || suffix.contains('.') {
        Some(suffix.to_string())
    } else {
        None
    }
}

fn domain_suffixes_overlap(left: &str, right: &str) -> bool {
    left == right || left.ends_with(&format!(".{right}")) || right.ends_with(&format!(".{left}"))
}

pub(crate) fn normalise_no_proxy_host_pattern(pattern: &str) -> String {
    let normalised = normalise_no_proxy_host(pattern);
    normalised
        .strip_prefix('.')
        .unwrap_or(&normalised)
        .to_string()
}

pub(crate) fn normalise_no_proxy_env_entry(entry: &str) -> String {
    let host = strip_no_proxy_port(entry);
    let normalised = normalise_no_proxy_host(&host);
    if let Some(suffix) = normalised.strip_prefix("*.") {
        format!(".{suffix}")
    } else {
        normalised
    }
}

#[must_use = "no_proxy host pattern validation result must be handled"]
fn validate_no_proxy_host_pattern(pattern: &str) -> crate::error::Result<()> {
    if pattern.is_empty() {
        return Err(no_proxy_config_error("entry host must not be empty"));
    }
    if pattern == "*" {
        return Err(no_proxy_config_error("catch-all '*' is not allowed"));
    }

    let host = if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.is_empty() {
            return Err(no_proxy_config_error(
                "wildcard entry must include a suffix",
            ));
        }
        if suffix.contains('*') {
            return Err(no_proxy_config_error(
                "wildcards are only allowed as a leading '*.'",
            ));
        }
        suffix
    } else if let Some(suffix) = pattern.strip_prefix('.') {
        if suffix.is_empty() {
            return Err(no_proxy_config_error("suffix entry must include a domain"));
        }
        if suffix.contains('*') {
            return Err(no_proxy_config_error(
                "wildcards are only allowed as a leading '*.'",
            ));
        }
        suffix
    } else {
        if pattern.contains('*') {
            return Err(no_proxy_config_error(
                "wildcards are only allowed as a leading '*.'",
            ));
        }
        pattern
    };

    let host = normalise_no_proxy_host(host);
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(no_proxy_config_error(
            "entry host must be a non-empty hostname or IP literal",
        ));
    }
    if no_proxy_pattern_overlaps_always_denied_host(pattern) {
        return Err(no_proxy_config_error(
            "entry overlaps a proxy-denied metadata host",
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_proxy_denied_metadata_ip(&ip) {
            return Err(no_proxy_config_error(
                "entry overlaps a proxy-denied metadata IP",
            ));
        }
        if is_link_local_ip(&ip) {
            return Err(no_proxy_config_error(
                "entry must not bypass link-local or cloud metadata IP ranges",
            ));
        }
        return Ok(());
    }
    if normalise_no_proxy_host(pattern) == host && host.contains('.') {
        return Err(no_proxy_config_error(
            "bare multi-label domains are not allowed; use an explicit leading-dot or '*.' suffix pattern",
        ));
    }
    if host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Ok(());
    }

    Err(no_proxy_config_error(
        "entry host contains invalid characters",
    ))
}

const ALWAYS_DENIED_HOSTS: &[&str] = &[
    "169.254.169.254",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.azure.internal",
];

pub(crate) fn parse_host_ip_literal(host: &str) -> Option<IpAddr> {
    normalise_no_proxy_host(host).parse::<IpAddr>().ok()
}

pub(crate) fn is_proxy_denied_metadata_ip(ip: &IpAddr) -> bool {
    ALWAYS_DENIED_HOSTS
        .iter()
        .filter_map(|host| host.parse::<IpAddr>().ok())
        .any(|denied| denied == *ip)
}

// Mirrors the proxy HostFilter's non-overridable metadata deny list at the
// client-bypass boundary: NO_PROXY must not let clients skip that filter.
fn no_proxy_pattern_overlaps_always_denied_host(pattern: &str) -> bool {
    ALWAYS_DENIED_HOSTS
        .iter()
        .any(|denied| no_proxy_entry_overlaps_host_pattern(pattern, denied))
}

fn is_link_local_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 169 && v4.octets()[1] == 254,
        IpAddr::V6(v6) => {
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            v6.to_ipv4_mapped()
                .is_some_and(|v4| v4.octets()[0] == 169 && v4.octets()[1] == 254)
        }
    }
}

fn normalise_no_proxy_host(host: &str) -> String {
    let lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
    lower.parse::<IpAddr>().map_or(lower, |ip| ip.to_string())
}

/// Prefix marking a synthetic endpoint-authorization route created by the CLI
/// (`partition_allow_domain`) for an `allow_domain` entry with `endpoints`.
/// The route gates requests to the domain's endpoints and carries no
/// credential. Shared between the creation site (`nono-cli`) and the match
/// site (`credential_env_vars` in `server.rs`) so renaming one cannot
/// silently reintroduce the vars this prefix suppresses (see #2286).
pub const ENDPOINT_ROUTE_PREFIX: &str = "_ep_";

/// Configuration for a reverse proxy credential route.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteConfig {
    /// Path prefix for routing (e.g., "openai").
    /// Must NOT include leading or trailing slashes — it is a bare service name, not a URL path.
    pub prefix: String,

    /// Upstream URL to forward to (e.g., "https://api.openai.com")
    pub upstream: String,

    /// Keystore account name to load the credential from.
    /// If `None`, no credential is injected.
    pub credential_key: Option<String>,

    /// Broker credential names this route redeems from a caller-presented phantom.
    /// Non-empty forces `requires_intercept`; not honored with `aws_auth`/`spiffe`.
    #[serde(default)]
    pub redeem_phantoms: Vec<String>,

    /// Injection mode (default: "header")
    #[serde(default)]
    pub inject_mode: InjectMode,

    // --- Header mode fields ---
    /// HTTP header name for the credential (default: "Authorization")
    /// Only used when inject_mode is "header".
    #[serde(default = "default_inject_header")]
    pub inject_header: String,

    /// How the injected header value is built (`{}` is replaced by the secret). Only when `inject_mode` is header.
    ///
    /// If you set this field, that whole string is used as-is — `Authorization` or any other header.
    ///
    /// If you omit it: an `Authorization` header (any capitalization) defaults to `Bearer {}`; any other header defaults to `{}` (secret only, no prefix).
    #[serde(default)]
    pub credential_format: Option<String>,

    // --- URL path mode fields ---
    /// Pattern to match in incoming URL path. Use {} as placeholder for phantom token.
    /// Example: "/bot{}/" matches "/bot<token>/getMe"
    /// Only used when inject_mode is "url_path".
    #[serde(default)]
    pub path_pattern: Option<String>,

    /// Pattern for outgoing URL path. Use {} as placeholder for real credential.
    /// Defaults to same as path_pattern if not specified.
    /// Only used when inject_mode is "url_path".
    #[serde(default)]
    pub path_replacement: Option<String>,

    // --- Query param mode fields ---
    /// Name of the query parameter to add/replace with the credential.
    /// Only used when inject_mode is "query_param".
    #[serde(default)]
    pub query_param_name: Option<String>,

    /// Optional overrides for proxy-side phantom token handling.
    ///
    /// When set, these values are used to validate the incoming phantom token
    /// from the sandboxed client request. Outbound credential injection to the
    /// upstream continues to use the top-level route fields.
    #[serde(default)]
    pub proxy: Option<ProxyInjectConfig>,

    /// Explicit environment variable name for the phantom token (e.g., "OPENAI_API_KEY").
    ///
    /// When set, this is used as the SDK API key env var name instead of deriving
    /// it from `credential_key.to_uppercase()`. Required when `credential_key` is
    /// a URI manager reference (e.g., `op://`, `apple-password://`) which would
    /// otherwise produce a nonsensical env var name.
    #[serde(default)]
    pub env_var: Option<String>,

    /// Template for the phantom token placed in `env_var`, with `{}` replaced by
    /// the session token (e.g. `ghp_{}`), for clients that reject tokens lacking a
    /// known prefix. When set, the route accepts only the rendered value, not the
    /// bare token. A compatibility shim, not a per-route secret. Independent of
    /// `credential_format`, which shapes the outbound real credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phantom_format: Option<String>,

    /// Optional L7 endpoint rules for method+path filtering.
    ///
    /// When non-empty, only requests matching at least one rule are allowed
    /// (default-deny). When empty, all method+path combinations are permitted
    /// (backward compatible).
    #[serde(default)]
    pub endpoint_rules: Vec<EndpointRule>,

    /// Optional L7 endpoint policy with explicit allow/deny/approve routes.
    ///
    /// When omitted, `endpoint_rules` preserves the legacy behavior:
    /// empty means allow-all, non-empty means default-deny with matching
    /// rules allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_policy: Option<EndpointPolicyConfig>,

    /// Optional path to a PEM-encoded CA certificate file for upstream TLS.
    ///
    /// When set, the proxy trusts this CA in addition to the system roots
    /// when connecting to the upstream for this route. This is required for
    /// upstreams that use self-signed or private CA certificates (e.g.,
    /// Kubernetes API servers).
    #[serde(default)]
    pub tls_ca: Option<String>,

    /// Optional path to a PEM-encoded client certificate for upstream mTLS.
    ///
    /// When set together with `tls_client_key`, the proxy presents this
    /// certificate to the upstream during TLS handshake. Required for
    /// upstreams that enforce mutual TLS (e.g., Kubernetes API servers
    /// configured with client-certificate authentication).
    #[serde(default)]
    pub tls_client_cert: Option<String>,

    /// Optional path to a PEM-encoded private key for upstream mTLS.
    ///
    /// Must be set together with `tls_client_cert`. The key must correspond
    /// to the certificate in `tls_client_cert`.
    #[serde(default)]
    pub tls_client_key: Option<String>,

    /// Optional OAuth2 client_credentials configuration.
    /// When present, the proxy handles token exchange automatically instead
    /// of using a static credential from the keystore.
    /// Mutually exclusive with `credential_key` — use one or the other.
    #[serde(default)]
    pub oauth2: Option<OAuth2Config>,

    /// Optional AWS SigV4 signing configuration.
    ///
    /// When present, the proxy will sign outbound requests with AWS SigV4
    /// credentials. Mutually exclusive with `credential_key` and `oauth2`.
    #[serde(default)]
    pub aws_auth: Option<AwsAuthConfig>,

    /// SPIFFE/SPIRE workload identity auth. Mutually exclusive with `credential_key`, `oauth2`, and `aws_auth`.
    /// See `SpiffeAuthConfig` for JWT-SVID options.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spiffe: Option<SpiffeAuthConfig>,

    /// Optional allow-list of WebSocket upgrade targets for this route.
    ///
    /// When a client requests an HTTP `Upgrade` on this route, it is only
    /// tunneled if its normalized path matches one of these rules. Classic
    /// WebSockets imply HTTP/1.1 GET. Empty (the default) permits no upgrades — the request is
    /// rejected before any upstream contact is made.
    #[serde(default)]
    pub upgrades: Vec<WebSocketRuleConfig>,

    /// Optional per-route request-rate limit (RouteRateLimiter).
    ///
    /// Caps the rate of L7 requests forwarded to this route's upstream to
    /// contain a runaway or compromised agent. Absent means no limit.
    ///
    /// Applies **only to L7-visible traffic** — reverse-proxy routes and
    /// TLS-intercepted CONNECT. It has no effect on an opaque CONNECT tunnel
    /// (a route without interception), where the proxy sees a single TCP
    /// stream and cannot count individual requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RouteRateLimitConfig>,
}

/// A WebSocket path allow-listed on one concrete upstream route.
///
/// Origin selection belongs to the profile layer that expands a credential
/// provider into concrete routes. Keeping only the path here makes it
/// impossible for the runtime to silently ignore a security-relevant origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketRuleConfig {
    pub path: String,
}

/// SPIFFE/SPIRE auth for an upstream route.
///
/// Currently only `type: "jwt"` is supported — JWT-SVID injected as a bearer
/// token into the configured header.
///
/// The sandboxed process makes a plain request with no credentials; nono fetches
/// the SVID from the SPIRE Workload API and handles everything. The SPIRE
/// operator registers the workload entry and configures the agent — nono's
/// config is just the socket path and what to request.
///
/// Future variant: `type: "x509"` — mTLS with an X.509-SVID (client cert
/// presented during TLS handshake, with atomic rotation). Planned once the
/// TLS-intercept CONNECT path is wired to support it for HTTPS upstreams.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SpiffeAuthConfig {
    /// JWT-SVID injected as a bearer token. Tokens refresh before expiry via the agent cache.
    Jwt {
        /// Path to the SPIRE agent Unix domain socket.
        workload_api_socket: String,
        /// Audience(s) for the minted JWT-SVID.
        audience: Vec<String>,
        /// Header to inject the JWT into (default: `Authorization`).
        #[serde(default = "default_inject_header")]
        inject_header: String,
        /// Format string; `{}` is replaced by the token. Default: `Bearer {}`.
        #[serde(default)]
        credential_format: Option<String>,
        /// Select a specific SVID by SPIFFE ID when the Workload API returns multiple SVIDs for
        /// the same workload. When absent, nono uses the first SVID returned by the agent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        svid_hint: Option<String>,
    },
}

/// Per-route request-rate limit configuration for a [`RouteConfig`].
///
/// A token bucket refilling at `requests_per_minute` and holding up to `burst`
/// tokens. When the bucket is empty, overshoot is delayed up to
/// `max_delay_secs`; a request that would wait longer is rejected with HTTP
/// 429.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRateLimitConfig {
    /// Sustained request rate, in requests per minute. The token bucket refills
    /// at this rate. A value of 0 disables the limiter for the route.
    pub requests_per_minute: u32,

    /// Burst capacity: instantaneous requests allowed before throttling begins.
    /// Clamped to at least 1 at runtime so a single request always passes on an
    /// idle route.
    #[serde(default = "default_rate_limit_burst")]
    pub burst: u32,

    /// Maximum seconds a request may be delayed before it is rejected (429).
    /// Bounds the implicit delay queue so a flood cannot exhaust proxy
    /// resources.
    #[serde(default = "default_rate_limit_max_delay_secs")]
    pub max_delay_secs: u64,
}

fn default_rate_limit_burst() -> u32 {
    5
}

fn default_rate_limit_max_delay_secs() -> u64 {
    5
}

/// Optional proxy-side overrides for credential injection shape.
///
/// These settings apply only to how the proxy validates the phantom token from
/// the client request. Any field omitted here falls back to the corresponding
/// top-level route field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyInjectConfig {
    /// Optional injection mode override for proxy-side token parsing.
    #[serde(default)]
    pub inject_mode: Option<InjectMode>,

    /// Optional header name override for header/basic_auth modes.
    #[serde(default)]
    pub inject_header: Option<String>,

    /// Optional format override for header mode.
    #[serde(default)]
    pub credential_format: Option<String>,

    /// Optional path pattern override for url_path mode.
    #[serde(default)]
    pub path_pattern: Option<String>,

    /// Optional path replacement override for url_path mode.
    #[serde(default)]
    pub path_replacement: Option<String>,

    /// Optional query parameter override for query_param mode.
    #[serde(default)]
    pub query_param_name: Option<String>,
}

/// URL path glob of an endpoint rule, normalized on construction.
///
/// Request paths are matched after [`normalize_path`], which strips the
/// trailing slash, so a pattern such as `/3322/` could never match a request
/// for `/3322/` (normalized to `/3322`): allow rules silently failed and deny
/// or approve rules never fired. Every constructor (including
/// deserialization) therefore strips trailing slashes, keeping the root `/`.
/// The normalized pattern matches exactly what the slash-less form matches,
/// so this never broadens a grant. Nothing else is rewritten because the
/// value is a glob, not a request path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub struct EndpointPath(String);

impl EndpointPath {
    /// Build a normalized endpoint path pattern.
    #[must_use]
    pub fn new(pattern: impl Into<String>) -> Self {
        let mut pattern = pattern.into();
        let trimmed_len = pattern.trim_end_matches('/').len();
        if trimmed_len == 0 && !pattern.is_empty() {
            pattern.truncate(1);
        } else {
            pattern.truncate(trimmed_len);
        }
        Self(pattern)
    }

    /// The normalized pattern.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for EndpointPath {
    fn from(pattern: String) -> Self {
        Self::new(pattern)
    }
}

impl From<&str> for EndpointPath {
    fn from(pattern: &str) -> Self {
        Self::new(pattern)
    }
}

impl From<EndpointPath> for String {
    fn from(path: EndpointPath) -> Self {
        path.0
    }
}

impl std::ops::Deref for EndpointPath {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for EndpointPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for EndpointPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for EndpointPath {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for EndpointPath {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// An HTTP method+path access rule for reverse proxy endpoint filtering.
///
/// Used to restrict which API endpoints an agent can access through a
/// credential route. Patterns use `/` separated segments with wildcards:
/// - `*` matches exactly one path segment
/// - `**` matches zero or more path segments
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointRule {
    /// HTTP method to match ("GET", "POST", etc.) or "*" for any method.
    pub method: String,
    /// URL path pattern with glob segments.
    /// Example: "/api/v4/projects/*/merge_requests/**"
    pub path: EndpointPath,
}

/// L7 endpoint action used by route endpoint policies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointPolicyDecision {
    #[default]
    Deny,
    Approve,
    Allow,
}

/// Default endpoint-policy action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointPolicyDefault {
    pub decision: EndpointPolicyDecision,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

impl Default for EndpointPolicyDefault {
    fn default() -> Self {
        Self {
            decision: EndpointPolicyDecision::Deny,
            backend: None,
            timeout_secs: None,
        }
    }
}

/// An endpoint policy rule with optional approval routing metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointPolicyRule {
    pub method: String,
    pub path: EndpointPath,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// AWS operation-name globs (`aws_auth` routes only). `Unknown` is the
    /// literal name used when the operation cannot be determined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operations: Option<Vec<String>>,
}

/// Explicit L7 endpoint policy for a route.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointPolicyConfig {
    #[serde(default)]
    pub default: EndpointPolicyDefault,
    #[serde(default)]
    pub deny: Vec<EndpointPolicyRule>,
    #[serde(default)]
    pub approve: Vec<EndpointPolicyRule>,
    #[serde(default)]
    pub allow: Vec<EndpointPolicyRule>,
}

impl EndpointPolicyConfig {
    /// The policy a legacy `endpoint_rules` allow-list stands for: allow the
    /// listed rules and deny everything else, or allow everything when the
    /// list is empty.
    #[must_use]
    pub fn from_legacy_rules(rules: &[EndpointRule]) -> Self {
        let allow = rules
            .iter()
            .map(|rule| EndpointPolicyRule {
                method: rule.method.clone(),
                path: rule.path.clone(),
                backend: None,
                reason: None,
                timeout_secs: None,
                operations: None,
            })
            .collect::<Vec<_>>();
        let default = if allow.is_empty() {
            EndpointPolicyDefault {
                decision: EndpointPolicyDecision::Allow,
                backend: None,
                timeout_secs: None,
            }
        } else {
            EndpointPolicyDefault::default()
        };
        Self {
            default,
            deny: Vec::new(),
            approve: Vec::new(),
            allow,
        }
    }

    /// `true` when the policy does not require L7 visibility.
    #[must_use]
    pub fn allows_all_without_l7(&self) -> bool {
        self.deny.is_empty()
            && self.approve.is_empty()
            && self.allow.is_empty()
            && self.default.decision == EndpointPolicyDecision::Allow
    }
}

/// Pre-compiled endpoint rules for the request hot path.
///
/// Built once at proxy startup from `EndpointRule` definitions. Holds
/// compiled `globset::GlobMatcher`s so the hot path does a regex match,
/// not a glob compile.
pub struct CompiledEndpointRules {
    rules: Vec<CompiledRule>,
}

struct CompiledRule {
    method: String,
    matcher: globset::GlobMatcher,
    /// The pattern is the catch-all `/**` (see [`is_catch_all_path`]).
    catch_all: bool,
}

/// Compiled explicit endpoint policy for the request hot path.
pub struct CompiledEndpointPolicy {
    default: EndpointPolicyDefault,
    deny: Vec<CompiledPolicyRule>,
    approve: Vec<CompiledPolicyRule>,
    allow: Vec<CompiledPolicyRule>,
    explicit: bool,
}

struct CompiledPolicyRule {
    method: String,
    path: EndpointPath,
    matcher: globset::GlobMatcher,
    /// The pattern is the catch-all `/**` (see [`is_catch_all_path`]).
    catch_all: bool,
    backend: Option<String>,
    reason: Option<String>,
    timeout_secs: Option<u64>,
    operations: Option<globset::GlobSet>,
    operations_src: Vec<String>,
}

impl CompiledPolicyRule {
    fn label(&self) -> String {
        format!("{} {}{}", self.method, self.path, self.operations_suffix())
    }

    fn operations_suffix(&self) -> String {
        if self.operations_src.is_empty() {
            String::new()
        } else {
            format!(" ops={}", self.operations_src.join(","))
        }
    }
}

/// Request attributes evaluated by [`CompiledEndpointPolicy::evaluate_request`].
#[derive(Debug, Clone, Copy)]
pub struct EndpointRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    /// Resolved AWS operation name. `None` is evaluated as `Unknown`.
    pub operation: Option<&'a str>,
}

/// Operation name used when the AWS operation cannot be determined.
pub const UNKNOWN_OPERATION: &str = "Unknown";

/// `rule_label` of the denial for a path refused as ambiguous.
pub const AMBIGUOUS_PATH_RULE_LABEL: &str = "endpoint_policy.ambiguous_path";

/// Verdict of a legacy endpoint allow-list for one method and path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointRulesVerdict {
    /// A rule allows the request, or no rules are defined.
    Allowed,
    /// No rule for the method matches the path.
    NoRuleMatched,
    /// A path-specific rule applies to the method and the path is ambiguous,
    /// so it was refused before matching.
    AmbiguousPath,
}

/// Result of evaluating a compiled endpoint policy.
#[derive(Debug)]
pub enum EndpointPolicyOutcome<'a> {
    Allow {
        rule_label: String,
    },
    Deny {
        reason: Option<&'a str>,
        rule_label: String,
    },
    Approve {
        backend: Option<&'a str>,
        reason: Option<&'a str>,
        timeout_secs: Option<u64>,
        rule_label: String,
    },
}

/// Pre-compiled WebSocket upgrade allow-list for the request hot path.
///
/// Built once at proxy startup from route-local [`WebSocketRuleConfig`]
/// entries. Classic WebSocket handshakes are always HTTP/1.1 GET requests,
/// so the runtime policy only needs to retain normalized paths.
#[derive(Debug, Default)]
pub struct CompiledUpgradeRules {
    rules: Vec<CompiledUpgradeRule>,
}

#[derive(Debug)]
struct CompiledUpgradeRule {
    path: String,
}

impl CompiledUpgradeRules {
    /// Compile upgrade rules for one route. There is no glob support here —
    /// `path` is matched exactly (after normalization) on purpose, since
    /// upgrade targets are a small fixed set of endpoints, not a broad API
    /// surface.
    pub fn compile(rules: &[WebSocketRuleConfig]) -> Result<Self, String> {
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            if !rule.path.starts_with('/') {
                return Err(format!(
                    "WebSocket path must start with '/': '{}'",
                    rule.path
                ));
            }
            if rule.path.contains(['?', '#']) || rule.path.chars().any(char::is_control) {
                return Err(format!(
                    "WebSocket path must be an absolute path without query, fragment, or control characters: '{}'",
                    rule.path
                ));
            }
            let path = normalize_path(&rule.path);
            if !compiled
                .iter()
                .any(|entry: &CompiledUpgradeRule| entry.path == path)
            {
                compiled.push(CompiledUpgradeRule { path });
            }
        }
        Ok(Self { rules: compiled })
    }

    /// `true` if `protocol`+`method`+`path` matches one of the compiled
    /// rules. `path` is normalized (query string stripped, percent-decoded,
    /// trailing slash removed) before comparison so callers can pass the raw
    /// request path. Ambiguous paths (see [`path_is_ambiguous`]) never match.
    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        if path_is_ambiguous(path) {
            return false;
        }
        let normalized = normalize_path(path);
        self.rules.iter().any(|r| r.path == normalized)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

impl CompiledEndpointRules {
    /// Compile endpoint rules into matchers. Invalid glob patterns are
    /// rejected at startup with an error, not silently ignored at runtime.
    pub fn compile(rules: &[EndpointRule]) -> Result<Self, String> {
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            let glob = GlobBuilder::new(&rule.path)
                .literal_separator(true)
                .build()
                .map_err(|e| format!("invalid endpoint path pattern '{}': {}", rule.path, e))?;
            compiled.push(CompiledRule {
                method: rule.method.clone(),
                matcher: glob.compile_matcher(),
                catch_all: is_catch_all_path(&rule.path),
            });
        }
        Ok(Self { rules: compiled })
    }

    /// `true` if no endpoint rules are defined (allow-all).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// `true` if method+path matches a rule, or if no rules are defined.
    /// Ambiguous paths (see [`path_is_ambiguous`]) never match, unless every
    /// rule for `method` is the catch-all `/**`: the verdict is then the same
    /// for every reading of the path, so there is no boundary to bypass.
    #[must_use]
    pub fn is_allowed(&self, method: &str, path: &str) -> bool {
        self.check(method, path) == EndpointRulesVerdict::Allowed
    }

    /// Like [`Self::is_allowed`], but says why a request is refused.
    #[must_use]
    pub fn check(&self, method: &str, path: &str) -> EndpointRulesVerdict {
        if self.rules.is_empty() {
            return EndpointRulesVerdict::Allowed;
        }
        let mut for_method = self
            .rules
            .iter()
            .filter(|r| method_applies(&r.method, method))
            .peekable();
        if for_method.peek().is_none() {
            return EndpointRulesVerdict::NoRuleMatched;
        }
        if for_method.all(|r| r.catch_all) {
            return EndpointRulesVerdict::Allowed;
        }
        if path_is_ambiguous(path) {
            return EndpointRulesVerdict::AmbiguousPath;
        }
        let normalized = normalize_path(path);
        if self.rules.iter().any(|r| {
            method_applies(&r.method, method) && (r.catch_all || r.matcher.is_match(&normalized))
        }) {
            EndpointRulesVerdict::Allowed
        } else {
            EndpointRulesVerdict::NoRuleMatched
        }
    }
}

impl CompiledEndpointPolicy {
    /// Compile the route endpoint policy, preserving legacy endpoint_rules
    /// behavior when no explicit policy is configured.
    pub fn compile(
        policy: Option<&EndpointPolicyConfig>,
        legacy_rules: &[EndpointRule],
    ) -> Result<Self, String> {
        if let Some(policy) = policy {
            return Self::compile_explicit(policy);
        }

        Self::compile_explicit(&EndpointPolicyConfig::from_legacy_rules(legacy_rules)).map(
            |mut compiled| {
                compiled.explicit = false;
                compiled
            },
        )
    }

    fn compile_explicit(policy: &EndpointPolicyConfig) -> Result<Self, String> {
        Ok(Self {
            default: policy.default.clone(),
            deny: compile_policy_rules(&policy.deny)?,
            approve: compile_policy_rules(&policy.approve)?,
            allow: compile_policy_rules(&policy.allow)?,
            explicit: true,
        })
    }

    /// `true` when the policy does not require L7 visibility.
    #[must_use]
    pub fn allows_all_without_l7(&self) -> bool {
        self.deny.is_empty()
            && self.approve.is_empty()
            && self.allow.is_empty()
            && self.default.decision == EndpointPolicyDecision::Allow
    }

    /// `true` when this was authored as an explicit endpoint policy.
    #[must_use]
    pub fn is_explicit(&self) -> bool {
        self.explicit
    }

    /// Evaluate method+path using deny, approve, allow, default precedence.
    /// Ambiguous paths (see [`path_is_ambiguous`]) are denied whenever the
    /// policy's outcome for the method can depend on the path.
    #[must_use]
    pub fn evaluate<'a>(&'a self, method: &str, path: &str) -> EndpointPolicyOutcome<'a> {
        self.evaluate_request(&EndpointRequest {
            method,
            path,
            operation: None,
        })
    }

    /// `true` when any rule constrains the AWS operation name.
    #[must_use]
    pub fn has_operation_rules(&self) -> bool {
        self.deny
            .iter()
            .chain(&self.approve)
            .chain(&self.allow)
            .any(|r| r.operations.is_some())
    }

    /// `true` when a deny or approve rule with `operations` matches the
    /// `Unknown` operation for some method and path.
    #[must_use]
    pub fn restrictive_rule_matches_unknown(&self) -> bool {
        self.deny.iter().chain(&self.approve).any(|r| {
            r.operations
                .as_ref()
                .is_some_and(|set| set.is_match(UNKNOWN_OPERATION))
        })
    }

    /// `true` when the default decision is allow.
    #[must_use]
    pub fn default_allows(&self) -> bool {
        self.default.decision == EndpointPolicyDecision::Allow
    }

    /// `true` when the outcome for `method` is the same for every possible
    /// path, so no reading of an ambiguous path can change it: every rule
    /// that applies to the method is an unconditional catch-all `/**`, or no
    /// rule applies and the default allows or denies. Rules with `operations`
    /// and the `approve` default are excluded because their outcome or
    /// approval scope can still depend on the request.
    fn verdict_ignores_path(&self, method: &str) -> bool {
        let mut any_rule = false;
        for rule in self.deny.iter().chain(&self.approve).chain(&self.allow) {
            if !method_applies(&rule.method, method) {
                continue;
            }
            if !rule.catch_all || rule.operations.is_some() {
                return false;
            }
            any_rule = true;
        }
        any_rule || self.default.decision != EndpointPolicyDecision::Approve
    }

    /// `true` when this policy refuses `path` for `method` as ambiguous: the
    /// path is ambiguous and the policy's outcome for the method can depend
    /// on how the path is read.
    #[must_use]
    pub fn refuses_ambiguous_path(&self, method: &str, path: &str) -> bool {
        !self.allows_all_without_l7()
            && path_is_ambiguous(path)
            && !self.verdict_ignores_path(method)
    }

    /// The denial for a path refused as ambiguous.
    #[must_use]
    pub fn ambiguous_path_denial() -> EndpointPolicyOutcome<'static> {
        EndpointPolicyOutcome::Deny {
            reason: Some(
                "request path contains segments an upstream may resolve differently \
                 than the endpoint policy matcher (path parameters, encoded \
                 separators, or double-encoding); refusing to forward",
            ),
            rule_label: AMBIGUOUS_PATH_RULE_LABEL.to_string(),
        }
    }

    /// Evaluate a request using deny, approve, allow, default precedence.
    #[must_use]
    pub fn evaluate_request<'a>(&'a self, req: &EndpointRequest<'_>) -> EndpointPolicyOutcome<'a> {
        let EndpointRequest {
            method,
            path,
            operation,
        } = *req;
        let operation = operation.unwrap_or(UNKNOWN_OPERATION);
        if self.refuses_ambiguous_path(method, path) {
            return Self::ambiguous_path_denial();
        }
        let normalized = normalize_path(path);
        if let Some(rule) = first_policy_match(&self.deny, method, &normalized, operation) {
            return EndpointPolicyOutcome::Deny {
                reason: rule.reason.as_deref(),
                rule_label: format!("endpoint_policy.deny[{}]", rule.label()),
            };
        }
        if let Some(rule) = first_policy_match(&self.approve, method, &normalized, operation) {
            return EndpointPolicyOutcome::Approve {
                backend: rule.backend.as_deref(),
                reason: rule.reason.as_deref(),
                timeout_secs: rule.timeout_secs,
                rule_label: format!(
                    "endpoint_policy.approve[{} {}{}]",
                    approval_scope_method(method),
                    approval_scope_path(&rule.path, &normalized),
                    rule.operations_suffix()
                ),
            };
        }
        if let Some(rule) = first_policy_match(&self.allow, method, &normalized, operation) {
            return EndpointPolicyOutcome::Allow {
                rule_label: format!("endpoint_policy.allow[{}]", rule.label()),
            };
        }

        match self.default.decision {
            EndpointPolicyDecision::Allow => EndpointPolicyOutcome::Allow {
                rule_label: "endpoint_policy.default".to_string(),
            },
            EndpointPolicyDecision::Deny => EndpointPolicyOutcome::Deny {
                reason: None,
                rule_label: "endpoint_policy.default".to_string(),
            },
            // The default has no pattern to scope by, so an answer covers only
            // the exact method and path that reached it.
            EndpointPolicyDecision::Approve => EndpointPolicyOutcome::Approve {
                backend: self.default.backend.as_deref(),
                reason: None,
                timeout_secs: self.default.timeout_secs,
                rule_label: format!(
                    "endpoint_policy.default[{} {}]",
                    approval_scope_method(method),
                    escape_glob(&normalized)
                ),
            },
        }
    }
}

fn compile_policy_rules(rules: &[EndpointPolicyRule]) -> Result<Vec<CompiledPolicyRule>, String> {
    let mut compiled = Vec::with_capacity(rules.len());
    for rule in rules {
        let glob = GlobBuilder::new(&rule.path)
            .literal_separator(true)
            .build()
            .map_err(|e| format!("invalid endpoint path pattern '{}': {}", rule.path, e))?;
        let (operations, operations_src) = match &rule.operations {
            Some(ops) => (Some(compile_operation_globs(ops)?), ops.clone()),
            None => (None, Vec::new()),
        };
        compiled.push(CompiledPolicyRule {
            method: rule.method.clone(),
            path: rule.path.clone(),
            matcher: glob.compile_matcher(),
            catch_all: is_catch_all_path(&rule.path),
            backend: rule.backend.clone(),
            reason: rule.reason.clone(),
            timeout_secs: rule.timeout_secs,
            operations,
            operations_src,
        });
    }
    Ok(compiled)
}

/// The request method as it appears in an approval scope. Scopes always name
/// the request's method, never a rule's `*`, so a session answer for `GET`
/// does not cover `POST`.
fn approval_scope_method(method: &str) -> String {
    method.to_ascii_uppercase()
}

/// The part of an `approve` rule that one session answer covers: the rule
/// `pattern` with every wildcard segment before the first `**` replaced by the
/// request segment it matched. The first `**` and everything after it stay as
/// written, so `/*/*/**` on `/torvalds/linux/info/refs` yields
/// `/torvalds/linux/**`.
///
/// The result is both the approval `rule_label` shown to the backend and the
/// session-cache key, so it must never cover more than the rule matched. When
/// the pattern segments cannot be aligned with the request segments (a brace
/// spanning `/`, or any class, which may match `/`), the whole normalized
/// request path is the scope.
/// Filled-in values have glob metacharacters escaped so a request segment
/// named `*` cannot read as a wildcard.
fn approval_scope_path(pattern: &str, normalized_path: &str) -> String {
    let mut request_segments = normalized_path.split('/').skip(1);
    let mut scoped = Vec::new();
    let mut pattern_segments = pattern.split('/');
    if pattern_segments.next() != Some("") {
        return escape_glob(normalized_path);
    }
    while let Some(segment) = pattern_segments.next() {
        if segment == "**" {
            scoped.push(segment.to_string());
            scoped.extend(pattern_segments.map(str::to_string));
            return format!("/{}", scoped.join("/"));
        }
        // A class can match `/` even with `literal_separator` (`[!x]`,
        // `[.-0]`), so a segment holding one may span request segments.
        if !segment_is_balanced(segment) || segment.contains('[') {
            return escape_glob(normalized_path);
        }
        let Some(value) = request_segments.next() else {
            return escape_glob(normalized_path);
        };
        if segment.contains(GLOB_METACHARACTERS) {
            scoped.push(escape_glob(value));
        } else {
            scoped.push(segment.to_string());
        }
    }
    format!("/{}", scoped.join("/"))
}

const GLOB_METACHARACTERS: [char; 7] = ['*', '?', '[', ']', '{', '}', '\\'];

fn segment_is_balanced(segment: &str) -> bool {
    let mut braces = 0usize;
    let mut brackets = 0usize;
    for ch in segment.chars() {
        match ch {
            '{' => braces = braces.saturating_add(1),
            '}' => match braces.checked_sub(1) {
                Some(depth) => braces = depth,
                None => return false,
            },
            '[' => brackets = brackets.saturating_add(1),
            ']' => match brackets.checked_sub(1) {
                Some(depth) => brackets = depth,
                None => return false,
            },
            _ => {}
        }
    }
    braces == 0 && brackets == 0
}

fn escape_glob(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if GLOB_METACHARACTERS.contains(&ch) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// Validate and compile `operations` patterns: non-empty list of 1-256 byte
/// patterns over `[A-Za-z0-9_*?]` (no classes, alternation or separators).
pub fn compile_operation_globs(patterns: &[String]) -> Result<globset::GlobSet, String> {
    if patterns.is_empty() {
        return Err("endpoint policy 'operations' must not be empty".to_string());
    }
    let mut builder = globset::GlobSetBuilder::new();
    for p in patterns {
        validate_operation_pattern(p)?;
        let glob = GlobBuilder::new(p)
            .literal_separator(false)
            .build()
            .map_err(|e| format!("invalid operation pattern '{}': {}", p, e))?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|e| format!("invalid operations: {}", e))
}

/// `true` when the patterns are valid and match the `Unknown` operation.
#[must_use]
pub fn operations_match_unknown(patterns: &[String]) -> bool {
    compile_operation_globs(patterns).is_ok_and(|set| set.is_match(UNKNOWN_OPERATION))
}

/// Check a single `operations` pattern against the allowed charset.
pub fn validate_operation_pattern(p: &str) -> Result<(), String> {
    if p.is_empty() || p.len() > 256 {
        return Err(format!(
            "operation pattern must be 1-256 bytes (got {} bytes)",
            p.len()
        ));
    }
    if !p
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'*' | b'?'))
    {
        return Err(format!(
            "operation pattern '{}' may only contain [A-Za-z0-9_*?]",
            p
        ));
    }
    Ok(())
}

/// `true` if a rule written for `rule_method` applies to a request `method`.
fn method_applies(rule_method: &str, method: &str) -> bool {
    rule_method == "*" || rule_method.eq_ignore_ascii_case(method)
}

/// `true` for the catch-all pattern `/**`, which matches every request path.
/// Such a rule is matched without consulting the glob, so its verdict cannot
/// depend on how a path is decoded or normalized.
fn is_catch_all_path(pattern: &EndpointPath) -> bool {
    pattern.as_str() == "/**"
}

fn first_policy_match<'a>(
    rules: &'a [CompiledPolicyRule],
    method: &str,
    normalized_path: &str,
    operation: &str,
) -> Option<&'a CompiledPolicyRule> {
    rules.iter().find(|r| {
        method_applies(&r.method, method)
            && (r.catch_all || r.matcher.is_match(normalized_path))
            && r.operations
                .as_ref()
                .is_none_or(|set| set.is_match(operation))
    })
}

impl std::fmt::Debug for CompiledEndpointPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledEndpointPolicy")
            .field("default", &self.default)
            .field("deny_count", &self.deny.len())
            .field("approve_count", &self.approve.len())
            .field("allow_count", &self.allow.len())
            .field("explicit", &self.explicit)
            .finish()
    }
}

impl std::fmt::Debug for CompiledEndpointRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledEndpointRules")
            .field("count", &self.rules.len())
            .finish()
    }
}

/// Check if any endpoint rule permits the given method+path.
/// Returns `true` if rules is empty (allow-all, backward compatible).
///
/// Test convenience only — compiles globs on each call. Production code
/// should use `CompiledEndpointRules::is_allowed()` instead.
#[cfg(test)]
fn endpoint_allowed(rules: &[EndpointRule], method: &str, path: &str) -> bool {
    if rules.is_empty() {
        return true;
    }
    let normalized = normalize_path(path);
    rules.iter().any(|r| {
        (r.method == "*" || r.method.eq_ignore_ascii_case(method))
            && GlobBuilder::new(&r.path)
                .literal_separator(true)
                .build()
                .ok()
                .map(|g| g.compile_matcher())
                .is_some_and(|m| m.is_match(&normalized))
    })
}

/// Normalize a URL path for matching: percent-decode, strip query string,
/// collapse double slashes and `.`/`..` dot-segments, strip trailing slash
/// (but preserve root "/").
///
/// Percent-decoding prevents bypass via encoded characters (e.g.,
/// `/api/%70rojects` evading a rule for `/api/projects/*`). Dot-segment
/// collapsing prevents `/api/../secret` from being treated as a distinct
/// path from its resolved form by matchers that assume a canonical path.
fn normalize_path(path: &str) -> String {
    // Strip query string before percent-decoding: a literal %3F must not be
    // treated as a query delimiter, so the split must precede the decode.
    let path = path.split('?').next().unwrap_or(path);

    // Percent-decode to prevent bypass via encoded segments.
    // Use decode_binary + from_utf8_lossy so invalid UTF-8 sequences
    // (e.g., %FF) become U+FFFD instead of falling back to the raw path.
    let binary = urlencoding::decode_binary(path.as_bytes());
    let decoded = String::from_utf8_lossy(&binary);

    // Collapse double slashes and `.`/`..` dot-segments by splitting on '/'
    // and resolving segments in order. Attempts to climb above root are
    // clamped rather than allowed to escape (no negative traversal).
    let mut segments: Vec<&str> = Vec::new();
    for segment in decoded.split('/').filter(|s| !s.is_empty()) {
        match segment {
            "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

/// `true` if an upstream could resolve `path` to a different resource than
/// the form [`normalize_path`] produces for policy matching
/// (GHSA-8r33-hr9m-69wh). The raw path is what gets forwarded, and no single
/// normalization matches every upstream, so divergent paths are rejected
/// rather than normalized: `;` (servlet path parameters turn `..;x` into a
/// dot-segment), `\` (alternate separator), residual `%` after one decode
/// (double-decoding upstreams), raw `%2e`/`%2f` (segment-boundary
/// disagreement), and control characters (NUL truncation). The query string
/// is exempt, and literal `.`/`..` segments are resolved consistently by
/// both sides.
fn path_is_ambiguous(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") {
        return true;
    }
    let binary = urlencoding::decode_binary(path.as_bytes());
    let decoded = String::from_utf8_lossy(&binary);
    decoded
        .chars()
        .any(|c| c == ';' || c == '\\' || c == '%' || c.is_control())
}

/// Why an endpoint allow-list refused a request, for denial logs.
/// `ambiguous_path` is the matcher's own verdict (a denial labelled
/// [`AMBIGUOUS_PATH_RULE_LABEL`] or [`EndpointRulesVerdict::AmbiguousPath`]),
/// not a property of the path alone: a method no rule names is "no rule
/// matched" whatever the path.
#[must_use]
pub fn endpoint_rules_denial_cause(ambiguous_path: bool) -> &'static str {
    if ambiguous_path {
        "ambiguous path (encoded separator or dot, path parameter, backslash, \
         double-encoding, or control character) is only allowed where every rule \
         for the method is /**"
    } else {
        "no rule matched"
    }
}

fn default_inject_header() -> String {
    "Authorization".to_string()
}

/// Template for the header value before `{}` is replaced by the secret.
///
/// Set in config → use that string as-is. Omitted → `Bearer {}` for an `Authorization` header (case-insensitive), `{}` for any other header.
#[must_use]
pub fn resolved_credential_format(inject_header: &str, credential_format: Option<&str>) -> String {
    match credential_format {
        Some(fmt) => fmt.to_string(),
        None => {
            if inject_header.eq_ignore_ascii_case("Authorization") {
                "Bearer {}".to_string()
            } else {
                "{}".to_string()
            }
        }
    }
}

/// RFC 7230 `token`: whether `name` is a valid HTTP header field name.
/// Shared predicate for every header-name validation across the workspace.
#[must_use]
pub fn is_http_header_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Configuration for an external (enterprise) proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalProxyConfig {
    /// Proxy address (e.g., "squid.corp.internal:3128")
    pub address: String,

    /// Optional authentication for the external proxy.
    pub auth: Option<ExternalProxyAuth>,

    /// Hosts to bypass the external proxy and route directly.
    /// Supports exact hostnames and `*.` wildcard suffixes (case-insensitive).
    /// Empty = all traffic goes through the external proxy.
    #[serde(default)]
    pub bypass_hosts: Vec<String>,
}

/// Authentication for an external proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalProxyAuth {
    /// Keystore account name for proxy credentials.
    pub keyring_account: String,

    /// Authentication scheme (only "basic" supported).
    #[serde(default = "default_auth_scheme")]
    pub scheme: String,
}

fn default_auth_scheme() -> String {
    "basic".to_string()
}

/// OAuth2 client_credentials configuration for automatic token exchange.
///
/// When configured on a route, the proxy handles the token lifecycle:
/// 1. Exchanges client_id + client_secret for an access_token at startup
/// 2. Caches the token with TTL from the `expires_in` response
/// 3. Refreshes automatically before expiry (30s buffer)
/// 4. Injects the access_token as `Authorization: Bearer <token>`
///
/// The agent never sees client_id or client_secret — only a phantom token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuth2Config {
    pub token_url: String,
    /// Mutually exclusive with `client_assertion`.
    #[serde(default)]
    pub client_id: String,
    /// Mutually exclusive with `client_assertion`.
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub scope: String,
    /// Use a SPIFFE JWT-SVID as the OAuth2 client assertion instead of client_id/secret.
    /// Mutually exclusive with `client_id`/`client_secret`.
    #[serde(default)]
    pub client_assertion: Option<ClientAssertionConfig>,
    /// Extra parameters appended to the token exchange POST body. Keys that
    /// the grant itself sets are rejected; see [`validate_oauth2_extra_params`].
    #[serde(default)]
    pub extra_params: std::collections::HashMap<String, String>,
    /// RFC 8707 resource indicator sent in the token request.
    ///
    /// Unset sends no `resource` parameter. An absolute URI (URNs included) is
    /// sent exactly as written. [`OAUTH2_RESOURCE_UPSTREAM`] sends the route's
    /// `upstream`. See [`validate_oauth2_config`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// `auth.resource` value that sends the route's `upstream` as the resource.
pub const OAUTH2_RESOURCE_UPSTREAM: &str = "upstream";

/// Validate the token request parameters of an [`OAuth2Config`] and resolve
/// the `resource` value to send.
///
/// The single check shared by every surface that loads an OAuth2 route (the
/// CLI profile loader, `RouteStore::load` and `CredentialStore::load`) so the
/// rules cannot drift: `extra_params` via [`validate_oauth2_extra_params`],
/// then `resource`:
///
/// ```text
///   resource unset          -> None (request body unchanged)
///   resource = "upstream"   -> Some(upstream), validated like an explicit value
///   resource = <abs URI>    -> Some(value), sent exactly as configured
/// ```
///
/// A value must be an absolute URI (RFC 3986 §4.3) with no fragment (RFC 8707
/// §2 MUST), no query (§2 SHOULD NOT), and no userinfo (a resource indicator
/// names an API, never a username or password). It must consist only of
/// RFC 3986 characters with well-formed percent-encoding: no whitespace,
/// control, or non-ASCII characters. `"upstream"` is also rejected on a
/// wildcard upstream: the pattern names many hosts, not the one API the token
/// is for.
///
/// Errors about the `"upstream"` value never echo the upstream URL: it can
/// carry credentials in its userinfo or query, and the operator already
/// knows which upstream the route has.
///
/// # Errors
///
/// Returns a message describing the first invalid parameter.
pub fn validate_oauth2_config<'a>(
    oauth2: &'a OAuth2Config,
    upstream: &'a str,
) -> std::result::Result<Option<&'a str>, String> {
    validate_oauth2_extra_params(&oauth2.extra_params)?;
    let Some(resource) = oauth2.resource.as_deref() else {
        return Ok(None);
    };
    if resource == OAUTH2_RESOURCE_UPSTREAM {
        let upstream_error = |e: String| {
            format!("auth.resource \"{OAUTH2_RESOURCE_UPSTREAM}\": the route's upstream {e}")
        };
        let parsed = validate_resource_uri(upstream).map_err(upstream_error)?;
        if parsed.host_str().is_some_and(|host| host.contains('*')) {
            return Err(upstream_error(
                "is a wildcard pattern, not a single API; set auth.resource to the \
                 resource URI the token is for"
                    .to_string(),
            ));
        }
        return Ok(Some(upstream));
    }
    if resource.eq_ignore_ascii_case(OAUTH2_RESOURCE_UPSTREAM) {
        return Err(format!(
            "auth.resource: \"{OAUTH2_RESOURCE_UPSTREAM}\" is case-sensitive; \
             write it in lowercase to send the route's upstream"
        ));
    }
    validate_resource_uri(resource).map_err(|e| format!("auth.resource: {e}"))?;
    Ok(Some(resource))
}

/// Check `value` against the resource indicator rules and return it parsed.
fn validate_resource_uri(value: &str) -> std::result::Result<url::Url, String> {
    if value.is_empty() {
        return Err("must not be empty".to_string());
    }
    // Check the raw string: `Url::parse` silently strips tabs and newlines.
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("must not contain whitespace or control characters".to_string());
    }
    // `Url::parse` follows WHATWG, which accepts non-ASCII hosts (IDNA) and
    // reads `\` as `/`, but the value is sent as written, so it must already
    // be a plain RFC 3986 URI. The offending character is not echoed.
    if !value.chars().all(is_rfc3986_char) {
        return Err(
            "must contain only RFC 3986 URI characters (ASCII letters, digits and \
             -._~:/?#[]@!$&'()*+,;=%); percent-encode anything else"
                .to_string(),
        );
    }
    if !has_valid_percent_encoding(value) {
        return Err("must follow every '%' with two hex digits".to_string());
    }
    if value.contains('#') {
        return Err("must not contain a fragment (RFC 8707 §2)".to_string());
    }
    if value.contains('?') {
        return Err("must not contain a query (RFC 8707 §2)".to_string());
    }
    let not_absolute = |detail: String| {
        format!(
            "must be an absolute URI such as https://api.example.com or \
             urn:example:api: {detail}"
        )
    };
    let parsed = url::Url::parse(value).map_err(|e| not_absolute(e.to_string()))?;
    if parsed.host().is_none() && parsed.path().is_empty() {
        return Err(not_absolute("nothing follows the scheme".to_string()));
    }
    if parsed.has_host() {
        // WHATWG repairs a missing, short or long `//` for special schemes
        // (`https:api.example`, `https:/api.example`, `https:///api.example`),
        // but the raw value is what gets sent, so check it as written.
        let authority = value
            .get(parsed.scheme().len()..)
            .and_then(|rest| rest.strip_prefix("://"))
            .filter(|rest| !rest.starts_with('/'))
            .ok_or_else(|| {
                not_absolute(format!(
                    "expected \"{}://\" followed by the host",
                    parsed.scheme()
                ))
            })?
            .split('/')
            .next()
            .unwrap_or_default();
        // Any `@` in the authority is userinfo, even an empty one
        // (`https://@host`), which the parser reports as no username.
        if authority.contains('@') {
            return Err(
                "must not contain URL credentials (userinfo); a resource indicator \
                 names an API, it is never a place to carry a username or password"
                    .to_string(),
            );
        }
    }
    Ok(parsed)
}

/// RFC 3986 §2: unreserved, reserved (gen-delims and sub-delims), or `%`.
fn is_rfc3986_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-._~:/?#[]@!$&'()*+,;=%".contains(c)
}

/// RFC 3986 §2.1: every `%` starts a `%XX` triplet.
fn has_valid_percent_encoding(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes
        .iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'%')
        .all(|(i, _)| {
            bytes
                .get(i + 1..i + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        })
}

/// Token request parameters nono sets itself, from the grant or a dedicated
/// `auth` field (`scope`, `resource`), matched case-insensitively.
const RESERVED_OAUTH2_PARAMS: &[&str] = &[
    "grant_type",
    "client_id",
    "client_secret",
    "scope",
    "client_assertion",
    "client_assertion_type",
    "assertion",
    "resource",
];

/// Validate `OAuth2Config::extra_params`. Loaders call it through
/// [`validate_oauth2_config`].
///
/// Rejects empty keys and keys nono already sends: RFC 6749 §3.2 forbids
/// repeating a request parameter, and a repeated `grant_type` or credential
/// parameter could make the server read a different value than nono intends.
///
/// # Errors
///
/// Returns a message describing the first invalid key.
pub fn validate_oauth2_extra_params(
    params: &std::collections::HashMap<String, String>,
) -> std::result::Result<(), String> {
    let mut keys: Vec<&String> = params.keys().collect();
    keys.sort();
    for key in keys {
        if key.is_empty() {
            return Err("auth.extra_params keys cannot be empty".to_string());
        }
        if let Some(reserved) = RESERVED_OAUTH2_PARAMS
            .iter()
            .find(|reserved| key.eq_ignore_ascii_case(reserved))
        {
            let reason = match *reserved {
                "scope" => "use auth.scope instead",
                "resource" => "use auth.resource instead",
                _ => "nono sets it for the token request",
            };
            return Err(format!("auth.extra_params cannot set '{key}': {reason}"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientAssertionConfig {
    SpiffeJwt {
        workload_api_socket: String,
        audience: Vec<String>,
        /// Select a specific SVID by SPIFFE ID when the Workload API returns multiple.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        svid_hint: Option<String>,
    },
}

/// Validate an `aws_auth.profiles` map.
///
/// Shared by every config surface that accepts `aws_auth` so the rules cannot
/// drift. Requires at least one entry; each key must look like an AWS access
/// key ID (16-128 uppercase letters or digits) so it can match the `Credential=`
/// scope of a SigV4 header; each value follows the `profile` rules (non-empty,
/// no whitespace); and no profile may appear twice.
///
/// # Errors
///
/// Returns a message describing the first invalid entry.
pub fn validate_aws_auth_profiles(
    profiles: &std::collections::BTreeMap<String, String>,
) -> std::result::Result<(), String> {
    if profiles.is_empty() {
        return Err(
            "aws_auth.profiles must map at least one placeholder access key ID \
                    to a profile; omit the field to sign with a single profile"
                .to_string(),
        );
    }
    let mut seen = std::collections::BTreeSet::new();
    for (access_key_id, profile) in profiles {
        if !crate::aws::sign::is_access_key_id(access_key_id) {
            return Err(format!(
                "aws_auth.profiles key '{access_key_id}' is not a valid access key ID \
                 (16-128 uppercase letters or digits)"
            ));
        }
        if profile.is_empty() || profile.contains(char::is_whitespace) {
            return Err(format!(
                "aws_auth.profiles entry '{access_key_id}' must map to a non-empty \
                 profile name with no whitespace"
            ));
        }
        if !seen.insert(profile.as_str()) {
            return Err(format!(
                "aws_auth.profiles maps more than one access key ID to profile '{profile}'"
            ));
        }
    }
    Ok(())
}

/// AWS SigV4 signing configuration for a credential route.
///
/// When present on a route, the proxy will sign outbound requests using AWS
/// SigV4. All fields are optional: an empty `aws_auth: {}` block is valid and
/// uses the default credential chain with region and service auto-detected from
/// the upstream URL.
///
/// Mutually exclusive with `credential_key` and `oauth2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AwsAuthConfig {
    /// AWS profile name to use for credentials.
    /// If omitted, the default credential chain is used.
    /// Must be non-empty with no whitespace if provided (whitespace breaks the
    /// AWS INI config parser; profile names are case-sensitive).
    #[serde(default)]
    pub profile: Option<String>,

    /// Operator-approved signing profiles, keyed by placeholder access key ID.
    ///
    /// When set, each request picks its signing profile by the access key ID
    /// in the `Credential=` scope of its own `Authorization` header: the child
    /// holds one placeholder key per allowed profile, and the proxy signs with
    /// the mapped host profile. A request whose key ID is missing or unlisted
    /// is rejected with 403. Mutually exclusive with `profile`.
    #[serde(default)]
    pub profiles: Option<std::collections::BTreeMap<String, String>>,

    /// Explicit SigV4 signing region (e.g., `"us-east-1"`).
    /// If omitted, auto-detected from the upstream URL.
    /// Must be non-empty and lowercase if provided (SigV4 credential scope
    /// requires lowercase region codes).
    /// Must be omitted when the upstream is `https://{service}.*.amazonaws.com`;
    /// the region is then taken from each request's host.
    #[serde(default)]
    pub region: Option<String>,

    /// Explicit SigV4 service name (e.g., `"bedrock"`, `"s3"`, `"execute-api"`).
    /// If omitted, auto-detected from the upstream URL.
    /// Must be non-empty and lowercase if provided (SigV4 credential scope
    /// requires lowercase service codes).
    #[serde(default)]
    pub service: Option<String>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn test_http_header_token_char_alphanumeric() {
        assert!(is_http_header_token("aZ09"));
    }

    #[test]
    fn test_http_header_token_char_special_chars() {
        // valid special chars in header token names: !#$%&'*+-.^_`|~
        for c in "!#$%&'*+-.^_`|~".chars() {
            assert!(
                is_http_header_token(&c.to_string()),
                "Expected '{c}' to be a valid tchar"
            );
        }
    }

    #[test]
    fn test_http_header_token_char_rejects_invalid() {
        // Control chars, space, colon, parentheses should be rejected
        assert!(!is_http_header_token("a b"));
        assert!(!is_http_header_token("a:b"));
        assert!(!is_http_header_token("a(b"));
        assert!(!is_http_header_token("a)b"));
        assert!(!is_http_header_token("a\rb"));
        assert!(!is_http_header_token("a\nb"));
    }

    #[test]
    fn test_default_config() {
        let config = ProxyConfig::default();
        assert_eq!(config.bind_addr, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        assert_eq!(config.bind_port, 0);
        assert!(config.allowed_hosts.is_empty());
        assert!(config.routes.is_empty());
        assert!(config.external_proxy.is_none());
        assert!(config.no_proxy.is_empty());
    }

    #[test]
    fn test_validate_no_proxy_entry_accepts_host_patterns() {
        for entry in [
            "redis",
            "*.internal.example",
            ".dev.local",
            ".svc.cluster.local",
            "127.0.0.1",
            "::1",
            "[::1]",
        ] {
            assert!(
                validate_no_proxy_entry(entry).is_ok(),
                "no_proxy entry {entry:?} should be valid"
            );
        }
    }

    #[test]
    fn test_validate_no_proxy_entry_rejects_non_host_values() {
        for entry in [
            "",
            " https://dev.local",
            "https://dev.local",
            "user@dev.local",
            "dev.local/path",
            "dev.local?debug=true",
            "dev.local,other.local",
            "dev.local",
            "api.openai.com",
            "API.OPENAI.COM",
            "*",
            "*corp",
            "api.example.com:443",
            "169.254.169.254",
            "169.254.1.2",
            "internal",
            "fd00:ec2::254",
            "fd00:0ec2::254",
            "fd00:ec2:0:0:0:0:0:254",
            "[fd00:ec2::254]",
            "[fd00:0ec2::254]",
            "[fe80::1]",
            "metadata.google.internal",
            ".google.internal",
            "[::1]:8443",
            "[dev.local]",
            "dev.local]",
        ] {
            assert!(
                validate_no_proxy_entry(entry).is_err(),
                "no_proxy entry {entry:?} should be invalid"
            );
        }
    }

    #[test]
    fn test_no_proxy_host_pattern_matches_only_explicit_suffix_semantics() {
        assert!(!no_proxy_host_pattern_matches(
            "openai.com",
            "api.openai.com"
        ));
        assert!(!no_proxy_host_pattern_matches("com", "api.openai.com"));
        assert!(no_proxy_host_pattern_matches(
            ".openai.com",
            "api.openai.com"
        ));
        assert!(no_proxy_host_pattern_matches(
            "*.openai.com",
            "api.openai.com"
        ));
        assert!(!no_proxy_host_pattern_matches("*.openai.com", "openai.com"));
        assert!(no_proxy_host_pattern_matches("[0:0:0:0:0:0:0:1]", "::1"));
        assert!(no_proxy_host_pattern_matches("0:0:0:0:0:0:0:1", "[::1]"));
        assert!(!no_proxy_host_pattern_matches(
            "evilopenai.com",
            "api.openai.com"
        ));
    }

    #[test]
    fn test_no_proxy_overlap_models_common_client_bare_suffixes_for_protected_hosts() {
        assert!(no_proxy_entry_overlaps_host_pattern(
            "internal",
            "metadata.google.internal"
        ));
        assert!(no_proxy_entry_overlaps_host_pattern(
            "254",
            "169.254.169.254"
        ));
        assert!(no_proxy_entry_overlaps_host_pattern(
            "internal",
            "api.internal"
        ));
        assert!(!no_proxy_entry_overlaps_host_pattern(
            "redis",
            "metadata.google.internal"
        ));
    }

    #[test]
    fn test_config_serialization() {
        let config = ProxyConfig {
            allowed_hosts: vec!["api.openai.com".to_string()],
            no_proxy: vec!["redis".to_string()],
            ..Default::default()
        };
        let json = serde_json::to_string(&config).unwrap();
        let deserialized: ProxyConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.allowed_hosts, vec!["api.openai.com"]);
        assert_eq!(deserialized.no_proxy, vec!["redis"]);
        assert!(deserialized.enable_network_audit);
    }

    #[test]
    fn test_enable_network_audit_defaults_true_when_absent() {
        let config: ProxyConfig = serde_json::from_str(r#"{"allowed_hosts":[]}"#).unwrap();
        assert!(config.enable_network_audit);
    }

    #[test]
    fn test_external_proxy_config_with_bypass_hosts() {
        let config = ProxyConfig {
            external_proxy: Some(ExternalProxyConfig {
                address: "squid.corp:3128".to_string(),
                auth: None,
                bypass_hosts: vec!["internal.corp".to_string(), "*.private.net".to_string()],
            }),
            ..Default::default()
        };
        let json = serde_json::to_string(&config).unwrap();
        let deserialized: ProxyConfig = serde_json::from_str(&json).unwrap();
        let ext = deserialized.external_proxy.unwrap();
        assert_eq!(ext.address, "squid.corp:3128");
        assert_eq!(ext.bypass_hosts.len(), 2);
        assert_eq!(ext.bypass_hosts[0], "internal.corp");
        assert_eq!(ext.bypass_hosts[1], "*.private.net");
    }

    #[test]
    fn test_external_proxy_config_bypass_hosts_default_empty() {
        let json = r#"{"address": "proxy:3128", "auth": null}"#;
        let ext: ExternalProxyConfig = serde_json::from_str(json).unwrap();
        assert!(ext.bypass_hosts.is_empty());
    }

    // ========================================================================
    // EndpointRule + path matching tests
    // ========================================================================

    #[test]
    fn test_endpoint_allowed_empty_rules_allows_all() {
        assert!(endpoint_allowed(&[], "GET", "/anything"));
        assert!(endpoint_allowed(&[], "DELETE", "/admin/nuke"));
    }

    /// Helper: check a single rule against method+path via endpoint_allowed.
    fn check(rule: &EndpointRule, method: &str, path: &str) -> bool {
        endpoint_allowed(std::slice::from_ref(rule), method, path)
    }

    #[test]
    fn test_endpoint_rule_exact_path() {
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/v1/chat/completions".into(),
        };
        assert!(check(&rule, "GET", "/v1/chat/completions"));
        assert!(!check(&rule, "GET", "/v1/chat"));
        assert!(!check(&rule, "GET", "/v1/chat/completions/extra"));
    }

    #[test]
    fn test_endpoint_rule_method_case_insensitive() {
        let rule = EndpointRule {
            method: "get".to_string(),
            path: "/api".into(),
        };
        assert!(check(&rule, "GET", "/api"));
        assert!(check(&rule, "Get", "/api"));
    }

    #[test]
    fn test_endpoint_rule_method_wildcard() {
        let rule = EndpointRule {
            method: "*".to_string(),
            path: "/api/resource".into(),
        };
        assert!(check(&rule, "GET", "/api/resource"));
        assert!(check(&rule, "DELETE", "/api/resource"));
        assert!(check(&rule, "POST", "/api/resource"));
    }

    #[test]
    fn test_endpoint_rule_method_mismatch() {
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/api/resource".into(),
        };
        assert!(!check(&rule, "POST", "/api/resource"));
        assert!(!check(&rule, "DELETE", "/api/resource"));
    }

    #[test]
    fn test_endpoint_rule_single_wildcard() {
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/api/v4/projects/*/merge_requests".into(),
        };
        assert!(check(&rule, "GET", "/api/v4/projects/123/merge_requests"));
        assert!(check(
            &rule,
            "GET",
            "/api/v4/projects/my-proj/merge_requests"
        ));
        assert!(!check(&rule, "GET", "/api/v4/projects/merge_requests"));
    }

    // Regression test for https://github.com/nolabs-ai/nono/issues/1824:
    // `*` must not cross a `/` segment boundary the way `**` does.
    #[test]
    fn test_endpoint_rule_single_wildcard_rejects_multi_segment() {
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/api/v4/projects/*/merge_requests".into(),
        };
        assert!(!check(
            &rule,
            "GET",
            "/api/v4/projects/123/456/merge_requests"
        ));

        let one_star = EndpointRule {
            method: "*".to_string(),
            path: "/repos/*".into(),
        };
        assert!(check(&one_star, "GET", "/repos/one"));
        assert!(!check(&one_star, "GET", "/repos/one/two"));
        assert!(!check(&one_star, "GET", "/repos/a/b/c/d"));

        let two_star = EndpointRule {
            method: "*".to_string(),
            path: "/repos/**".into(),
        };
        assert!(check(&two_star, "GET", "/repos/one"));
        assert!(check(&two_star, "GET", "/repos/one/two"));
        assert!(check(&two_star, "GET", "/repos/a/b/c/d"));
    }

    #[test]
    fn test_endpoint_rule_double_wildcard() {
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/api/v4/projects/**".into(),
        };
        assert!(check(&rule, "GET", "/api/v4/projects/123"));
        assert!(check(&rule, "GET", "/api/v4/projects/123/merge_requests"));
        assert!(check(&rule, "GET", "/api/v4/projects/a/b/c/d"));
        assert!(!check(&rule, "GET", "/api/v4/other"));
    }

    #[test]
    fn test_endpoint_rule_double_wildcard_middle() {
        let rule = EndpointRule {
            method: "*".to_string(),
            path: "/api/**/notes".into(),
        };
        assert!(check(&rule, "GET", "/api/notes"));
        assert!(check(&rule, "POST", "/api/projects/123/notes"));
        assert!(check(&rule, "GET", "/api/a/b/c/notes"));
        assert!(!check(&rule, "GET", "/api/a/b/c/comments"));
    }

    #[test]
    fn test_endpoint_rule_strips_query_string() {
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/api/data".into(),
        };
        assert!(check(&rule, "GET", "/api/data?page=1&limit=10"));
    }

    #[test]
    fn test_endpoint_rule_trailing_slash_normalized() {
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/api/data".into(),
        };
        assert!(check(&rule, "GET", "/api/data/"));
        assert!(check(&rule, "GET", "/api/data"));
    }

    #[test]
    fn test_endpoint_rule_double_slash_normalized() {
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/api/data".into(),
        };
        assert!(check(&rule, "GET", "/api//data"));
    }

    #[test]
    fn test_endpoint_rule_root_path() {
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/".into(),
        };
        assert!(check(&rule, "GET", "/"));
        assert!(!check(&rule, "GET", "/anything"));
    }

    #[test]
    fn test_compiled_endpoint_rules_hot_path() {
        let rules = vec![
            EndpointRule {
                method: "GET".to_string(),
                path: "/repos/*/issues".into(),
            },
            EndpointRule {
                method: "POST".to_string(),
                path: "/repos/*/issues/*/comments".into(),
            },
        ];
        let compiled = CompiledEndpointRules::compile(&rules).unwrap();
        assert!(compiled.is_allowed("GET", "/repos/myrepo/issues"));
        assert!(compiled.is_allowed("POST", "/repos/myrepo/issues/42/comments"));
        assert!(!compiled.is_allowed("DELETE", "/repos/myrepo"));
        assert!(!compiled.is_allowed("GET", "/repos/myrepo/pulls"));
    }

    #[test]
    fn test_compiled_endpoint_rules_empty_allows_all() {
        let compiled = CompiledEndpointRules::compile(&[]).unwrap();
        assert!(compiled.is_allowed("DELETE", "/admin/nuke"));
    }

    #[test]
    fn test_compiled_endpoint_rules_invalid_pattern_rejected() {
        let rules = vec![EndpointRule {
            method: "GET".to_string(),
            path: "/api/[invalid".into(),
        }];
        assert!(CompiledEndpointRules::compile(&rules).is_err());
    }

    #[test]
    fn test_compiled_endpoint_policy_preserves_legacy_allow_list() {
        let rules = vec![EndpointRule {
            method: "GET".to_string(),
            path: "/v1/tasks/**".into(),
        }];
        let policy = CompiledEndpointPolicy::compile(None, &rules).unwrap();

        assert!(matches!(
            policy.evaluate("GET", "/v1/tasks/123"),
            EndpointPolicyOutcome::Allow { .. }
        ));
        assert!(matches!(
            policy.evaluate("POST", "/v1/tasks/123"),
            EndpointPolicyOutcome::Deny { .. }
        ));
    }

    #[test]
    fn test_compiled_endpoint_policy_deny_beats_approve_and_allow() {
        let policy = EndpointPolicyConfig {
            default: EndpointPolicyDefault {
                decision: EndpointPolicyDecision::Allow,
                backend: None,
                timeout_secs: None,
            },
            deny: vec![EndpointPolicyRule {
                method: "POST".to_string(),
                path: "/v1/tasks/*/comments".into(),
                backend: None,
                reason: Some("blocked".to_string()),
                timeout_secs: None,
                operations: None,
            }],
            approve: vec![EndpointPolicyRule {
                method: "POST".to_string(),
                path: "/v1/tasks/*/comments".into(),
                backend: Some("terminal".to_string()),
                reason: None,
                timeout_secs: Some(5),
                operations: None,
            }],
            allow: vec![EndpointPolicyRule {
                method: "POST".to_string(),
                path: "/v1/tasks/*/comments".into(),
                backend: None,
                reason: None,
                timeout_secs: None,
                operations: None,
            }],
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&policy), &[]).unwrap();

        assert!(matches!(
            compiled.evaluate("POST", "/v1/tasks/123/comments"),
            EndpointPolicyOutcome::Deny {
                reason: Some("blocked"),
                ..
            }
        ));
    }

    // Regression test for https://github.com/nolabs-ai/nono/issues/1824:
    // policy-config paths (allow/deny/approve) must honor the same
    // one-segment `*` semantics as legacy EndpointRule.
    #[test]
    fn test_compiled_endpoint_policy_single_wildcard_rejects_multi_segment() {
        let policy = EndpointPolicyConfig {
            allow: vec![EndpointPolicyRule {
                method: "GET".to_string(),
                path: "/repos/*".into(),
                backend: None,
                reason: None,
                timeout_secs: None,
                operations: None,
            }],
            ..EndpointPolicyConfig::default()
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&policy), &[]).unwrap();

        assert!(matches!(
            compiled.evaluate("GET", "/repos/one"),
            EndpointPolicyOutcome::Allow { .. }
        ));
        assert!(matches!(
            compiled.evaluate("GET", "/repos/one/two"),
            EndpointPolicyOutcome::Deny { .. }
        ));
        assert!(matches!(
            compiled.evaluate("GET", "/repos/a/b/c/d"),
            EndpointPolicyOutcome::Deny { .. }
        ));
    }

    #[test]
    fn path_is_ambiguous_flags_upstream_divergent_paths() {
        // GHSA-8r33-hr9m-69wh: servlet stacks strip `;...` path parameters,
        // turning `..;x` into a dot-segment the policy matcher never saw.
        assert!(path_is_ambiguous(
            "/v1/public/..;jsessionid=1/secrets/token"
        ));
        assert!(path_is_ambiguous("/a/b;v=1/c"));
        // Encoded dots and slashes: upstream may route on the encoded form.
        assert!(path_is_ambiguous("/a/%2e%2e/b"));
        assert!(path_is_ambiguous("/a/%2E%2E/b"));
        assert!(path_is_ambiguous("/a%2fb"));
        // Double-encoding: a double-decoding upstream sees `..`.
        assert!(path_is_ambiguous("/a/%252e%252e/b"));
        assert!(path_is_ambiguous("/a/%253b/b"));
        // Alternate separators and truncation.
        assert!(path_is_ambiguous("/a/b\\c"));
        assert!(path_is_ambiguous("/a/%5c/b"));
        assert!(path_is_ambiguous("/a/%00/b"));
    }

    #[test]
    fn path_is_ambiguous_allows_normal_paths() {
        assert!(!path_is_ambiguous("/v1/chat/completions"));
        // Benign percent-encoding decodes cleanly in one pass.
        assert!(!path_is_ambiguous("/repos/myrepo/%69ssues"));
        assert!(!path_is_ambiguous("/a/x%20y/b"));
        // Plain dot-segments resolve identically on both sides.
        assert!(!path_is_ambiguous("/a/../b"));
        // `;` and `%` in the query string are legitimate and never affect
        // upstream path routing.
        assert!(!path_is_ambiguous("/v1/tasks?filter=a;b&x=%2e"));
    }

    // Regression test for GHSA-8r33-hr9m-69wh: the policy matched a
    // normalized path while the raw path was forwarded, so a `..;param`
    // segment (opaque to the normalizer, a dot-segment to servlet
    // upstreams) escaped a deny rule. Ambiguous paths must be denied
    // outright, not normalized.
    #[test]
    fn test_endpoint_policy_denies_path_parameter_traversal() {
        let policy = EndpointPolicyConfig {
            default: EndpointPolicyDefault {
                decision: EndpointPolicyDecision::Allow,
                backend: None,
                timeout_secs: None,
            },
            deny: vec![EndpointPolicyRule {
                method: "*".to_string(),
                path: "/v1/secrets/**".into(),
                backend: None,
                reason: None,
                timeout_secs: None,
                operations: None,
            }],
            ..EndpointPolicyConfig::default()
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&policy), &[]).unwrap();

        // Control: the deny rule itself works, and clean paths still pass.
        assert!(matches!(
            compiled.evaluate("GET", "/v1/secrets/token"),
            EndpointPolicyOutcome::Deny { .. }
        ));
        assert!(matches!(
            compiled.evaluate("GET", "/v1/public/info"),
            EndpointPolicyOutcome::Allow { .. }
        ));

        // The advisory PoC path and its encoded relatives.
        for exploit in [
            "/v1/public/..;jsessionid=1/secrets/token",
            "/v1/public/%2e%2e/secrets/token",
            "/v1/public/%252e%252e/secrets/token",
            "/v1/public%2f../secrets/token",
        ] {
            match compiled.evaluate("GET", exploit) {
                EndpointPolicyOutcome::Deny { rule_label, .. } => {
                    assert_eq!(rule_label, "endpoint_policy.ambiguous_path");
                }
                other => panic!("expected Deny for {exploit}, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_endpoint_policy_without_l7_rules_ignores_ambiguity() {
        // A route with no endpoint constraints has no path boundary to
        // bypass; raw pass-through behavior is preserved for upstream APIs
        // that legitimately use path parameters.
        let compiled = CompiledEndpointPolicy::compile(None, &[]).unwrap();
        assert!(compiled.allows_all_without_l7());
        assert!(matches!(
            compiled.evaluate("GET", "/a/..;x/b"),
            EndpointPolicyOutcome::Allow { .. }
        ));
    }

    #[test]
    fn test_endpoint_rules_reject_ambiguous_paths() {
        let rules = vec![EndpointRule {
            method: "GET".to_string(),
            path: "/repos/**".into(),
        }];
        let compiled = CompiledEndpointRules::compile(&rules).unwrap();
        assert!(compiled.is_allowed("GET", "/repos/myrepo/issues"));
        assert!(!compiled.is_allowed("GET", "/repos/..;x/admin"));
        assert!(!compiled.is_allowed("GET", "/repos/%252e%252e/admin"));

        // Empty rules remain allow-all (no boundary to bypass).
        let empty = CompiledEndpointRules::compile(&[]).unwrap();
        assert!(empty.is_allowed("GET", "/repos/..;x/admin"));
    }

    fn policy_rule(method: &str, path: &str) -> EndpointPolicyRule {
        EndpointPolicyRule {
            method: method.to_string(),
            path: path.into(),
            backend: None,
            reason: None,
            timeout_secs: None,
            operations: None,
        }
    }

    // Paths that `path_is_ambiguous` flags, one per ambiguity class.
    const AMBIGUOUS_PATHS: [&str; 7] = [
        "/@mozilla%2ffirefox-devtools-mcp",
        "/api/v4/projects/group%2Fproject",
        "/a/%2e%2e/b",
        "/a/%252e%252e/b",
        "/a/..;x/b",
        "/a/%5c/b",
        "/a/%0a%00/b",
    ];

    // #1956: a method whose only rule is `/**` has no path boundary, so
    // encoded separators (npm scoped packages, GitLab project IDs) pass.
    #[test]
    fn test_catch_all_method_admits_ambiguous_paths() {
        let rules = vec![
            EndpointRule {
                method: "GET".to_string(),
                path: "/**".into(),
            },
            EndpointRule {
                method: "POST".to_string(),
                path: "/**/git-upload-pack".into(),
            },
        ];
        let policy = CompiledEndpointPolicy::compile(None, &rules).unwrap();
        let legacy = CompiledEndpointRules::compile(&rules).unwrap();

        for path in AMBIGUOUS_PATHS {
            assert!(
                matches!(
                    policy.evaluate("get", path),
                    EndpointPolicyOutcome::Allow { .. }
                ),
                "GET {path} must be allowed by GET /**"
            );
            assert!(legacy.is_allowed("GET", path), "GET {path}");

            // POST has a path-specific rule: the ambiguity check still applies.
            let post = format!("{path}/git-upload-pack");
            match policy.evaluate("POST", &post) {
                EndpointPolicyOutcome::Deny { rule_label, .. } => {
                    assert_eq!(rule_label, "endpoint_policy.ambiguous_path");
                }
                other => panic!("expected Deny for POST {post}, got {other:?}"),
            }
            assert!(!legacy.is_allowed("POST", &post), "POST {post}");

            // No rule names DELETE: default deny, whatever the path.
            assert!(matches!(
                policy.evaluate("DELETE", path),
                EndpointPolicyOutcome::Deny { .. }
            ));
            assert!(!legacy.is_allowed("DELETE", path), "DELETE {path}");
        }

        // The root and clean paths are unaffected.
        assert!(legacy.is_allowed("GET", "/"));
        assert!(legacy.is_allowed("GET", "/a/b"));
        assert!(legacy.is_allowed("POST", "/org/repo/git-upload-pack"));
        assert!(!legacy.is_allowed("POST", "/org/repo/other"));
    }

    // The exemption must not apply as soon as any rule for the method could
    // decide differently for two readings of the path.
    #[test]
    fn test_catch_all_exemption_requires_path_independent_verdict() {
        let expect_ambiguous = |policy: &EndpointPolicyConfig, method: &str| {
            let compiled = CompiledEndpointPolicy::compile(Some(policy), &[]).unwrap();
            for path in AMBIGUOUS_PATHS {
                match compiled.evaluate(method, path) {
                    EndpointPolicyOutcome::Deny { rule_label, .. } => {
                        assert_eq!(rule_label, "endpoint_policy.ambiguous_path", "{path}");
                    }
                    other => panic!("expected Deny for {method} {path}, got {other:?}"),
                }
            }
        };

        // A path-specific deny beside the catch-all allow (same or `*` method).
        for deny_method in ["GET", "*"] {
            expect_ambiguous(
                &EndpointPolicyConfig {
                    deny: vec![policy_rule(deny_method, "/v1/secrets/**")],
                    allow: vec![policy_rule("GET", "/**")],
                    ..EndpointPolicyConfig::default()
                },
                "GET",
            );
        }

        // A second, path-specific allow rule for the method.
        expect_ambiguous(
            &EndpointPolicyConfig {
                approve: vec![policy_rule("GET", "/admin/**")],
                allow: vec![policy_rule("*", "/**")],
                ..EndpointPolicyConfig::default()
            },
            "GET",
        );

        // A catch-all rule constrained by operations.
        let mut with_ops = policy_rule("GET", "/**");
        with_ops.operations = Some(vec!["Get*".to_string()]);
        expect_ambiguous(
            &EndpointPolicyConfig {
                allow: vec![with_ops],
                ..EndpointPolicyConfig::default()
            },
            "GET",
        );

        // No rule for the method and an `approve` default, whose approval
        // scope names the path.
        expect_ambiguous(
            &EndpointPolicyConfig {
                default: EndpointPolicyDefault {
                    decision: EndpointPolicyDecision::Approve,
                    backend: None,
                    timeout_secs: None,
                },
                allow: vec![policy_rule("POST", "/**")],
                ..EndpointPolicyConfig::default()
            },
            "GET",
        );
    }

    // A catch-all deny or approve keeps its verdict for ambiguous paths; it
    // never falls through to an allowing default.
    #[test]
    fn test_catch_all_deny_and_approve_hold_for_ambiguous_paths() {
        let allow_default = EndpointPolicyDefault {
            decision: EndpointPolicyDecision::Allow,
            backend: None,
            timeout_secs: None,
        };
        let deny = CompiledEndpointPolicy::compile(
            Some(&EndpointPolicyConfig {
                default: allow_default.clone(),
                deny: vec![policy_rule("POST", "/**")],
                ..EndpointPolicyConfig::default()
            }),
            &[],
        )
        .unwrap();
        let approve = CompiledEndpointPolicy::compile(
            Some(&EndpointPolicyConfig {
                default: allow_default,
                approve: vec![policy_rule("POST", "/**")],
                ..EndpointPolicyConfig::default()
            }),
            &[],
        )
        .unwrap();
        for path in AMBIGUOUS_PATHS.into_iter().chain(["/", "/a/b"]) {
            assert!(
                matches!(
                    deny.evaluate("POST", path),
                    EndpointPolicyOutcome::Deny { .. }
                ),
                "POST {path}"
            );
            match approve.evaluate("POST", path) {
                EndpointPolicyOutcome::Approve { rule_label, .. } => {
                    assert_eq!(rule_label, "endpoint_policy.approve[POST /**]", "{path}");
                }
                other => panic!("expected Approve for POST {path}, got {other:?}"),
            }
            // GET has no rule and the default allows: path-independent.
            assert!(matches!(
                deny.evaluate("GET", path),
                EndpointPolicyOutcome::Allow { .. }
            ));
        }
    }

    #[test]
    fn test_endpoint_rules_denial_cause_names_ambiguity() {
        assert_eq!(endpoint_rules_denial_cause(false), "no rule matched");
        assert!(endpoint_rules_denial_cause(true).starts_with("ambiguous path"));

        // The matcher blames ambiguity only when it was the cause: a method
        // no rule names is "no rule matched" even for an ambiguous path.
        let rules = vec![EndpointRule {
            method: "GET".to_string(),
            path: "/repos/**".into(),
        }];
        let legacy = CompiledEndpointRules::compile(&rules).unwrap();
        assert_eq!(
            legacy.check("GET", "/repos%2fx"),
            EndpointRulesVerdict::AmbiguousPath
        );
        assert_eq!(
            legacy.check("POST", "/repos%2fx"),
            EndpointRulesVerdict::NoRuleMatched
        );
        assert_eq!(
            legacy.check("GET", "/other"),
            EndpointRulesVerdict::NoRuleMatched
        );
        let policy = CompiledEndpointPolicy::compile(None, &rules).unwrap();
        match policy.evaluate("GET", "/repos%2fx") {
            EndpointPolicyOutcome::Deny { rule_label, .. } => {
                assert_eq!(rule_label, AMBIGUOUS_PATH_RULE_LABEL);
            }
            other => panic!("expected Deny, got {other:?}"),
        }
        match policy.evaluate("POST", "/repos%2fx") {
            EndpointPolicyOutcome::Deny { rule_label, .. } => {
                assert_eq!(rule_label, "endpoint_policy.default");
            }
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[test]
    fn test_compiled_endpoint_policy_approve_route_carries_backend() {
        let policy = EndpointPolicyConfig {
            approve: vec![EndpointPolicyRule {
                method: "GET".to_string(),
                path: "/v1/secrets/**".into(),
                backend: Some("terminal".to_string()),
                reason: Some("sensitive endpoint".to_string()),
                timeout_secs: Some(10),
                operations: None,
            }],
            ..EndpointPolicyConfig::default()
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&policy), &[]).unwrap();

        assert!(matches!(
            compiled.evaluate("GET", "/v1/secrets/token"),
            EndpointPolicyOutcome::Approve {
                backend: Some("terminal"),
                reason: Some("sensitive endpoint"),
                timeout_secs: Some(10),
                ..
            }
        ));
    }

    fn op_rule(method: &str, path: &str, ops: &[&str]) -> EndpointPolicyRule {
        EndpointPolicyRule {
            method: method.to_string(),
            path: path.into(),
            backend: None,
            reason: None,
            timeout_secs: None,
            operations: Some(ops.iter().map(|s| s.to_string()).collect()),
        }
    }

    fn eval_op<'a>(
        policy: &'a CompiledEndpointPolicy,
        operation: Option<&str>,
    ) -> EndpointPolicyOutcome<'a> {
        policy.evaluate_request(&EndpointRequest {
            method: "POST",
            path: "/",
            operation,
        })
    }

    #[test]
    fn test_operations_rule_requires_method_path_and_operation() {
        let policy = EndpointPolicyConfig {
            allow: vec![op_rule("POST", "/", &["Describe*", "GetParameter"])],
            ..EndpointPolicyConfig::default()
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&policy), &[]).unwrap();
        assert!(matches!(
            eval_op(&compiled, Some("DescribeInstances")),
            EndpointPolicyOutcome::Allow { .. }
        ));
        assert!(matches!(
            eval_op(&compiled, Some("GetParameter")),
            EndpointPolicyOutcome::Allow { .. }
        ));
        assert!(matches!(
            eval_op(&compiled, Some("TerminateInstances")),
            EndpointPolicyOutcome::Deny { .. }
        ));
        // Method and path must still match.
        assert!(matches!(
            compiled.evaluate_request(&EndpointRequest {
                method: "GET",
                path: "/",
                operation: Some("DescribeInstances"),
            }),
            EndpointPolicyOutcome::Deny { .. }
        ));
    }

    #[test]
    fn test_operations_match_is_case_sensitive() {
        let policy = EndpointPolicyConfig {
            allow: vec![op_rule("POST", "/", &["Describe*"])],
            ..EndpointPolicyConfig::default()
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&policy), &[]).unwrap();
        assert!(matches!(
            eval_op(&compiled, Some("describeinstances")),
            EndpointPolicyOutcome::Deny { .. }
        ));
    }

    #[test]
    fn test_operations_unknown_is_matchable() {
        let allow_only = EndpointPolicyConfig {
            allow: vec![op_rule("POST", "/", &["Describe*"])],
            ..EndpointPolicyConfig::default()
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&allow_only), &[]).unwrap();
        assert!(matches!(
            eval_op(&compiled, None),
            EndpointPolicyOutcome::Deny { .. }
        ));
        assert!(matches!(
            eval_op(&compiled, Some("Unknown")),
            EndpointPolicyOutcome::Deny { .. }
        ));

        let star = EndpointPolicyConfig {
            allow: vec![op_rule("POST", "/", &["*"])],
            ..EndpointPolicyConfig::default()
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&star), &[]).unwrap();
        assert!(matches!(
            eval_op(&compiled, None),
            EndpointPolicyOutcome::Allow { .. }
        ));
    }

    #[test]
    fn test_operations_precedence_and_labels() {
        let policy = EndpointPolicyConfig {
            default: EndpointPolicyDefault {
                decision: EndpointPolicyDecision::Allow,
                backend: None,
                timeout_secs: None,
            },
            deny: vec![op_rule("POST", "/", &["Delete*", "Put*"])],
            allow: vec![op_rule("POST", "/", &["*"])],
            ..EndpointPolicyConfig::default()
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&policy), &[]).unwrap();
        match eval_op(&compiled, Some("DeleteParameter")) {
            EndpointPolicyOutcome::Deny { rule_label, .. } => {
                assert_eq!(rule_label, "endpoint_policy.deny[POST / ops=Delete*,Put*]");
            }
            other => panic!("expected deny, got {other:?}"),
        }
        assert!(matches!(
            eval_op(&compiled, Some("GetParameter")),
            EndpointPolicyOutcome::Allow { .. }
        ));
        assert!(compiled.has_operation_rules());
        assert!(!compiled.restrictive_rule_matches_unknown());
    }

    #[test]
    fn test_restrictive_rule_matches_unknown_detection() {
        for (ops, expected) in [
            (vec!["Unknown"], true),
            (vec!["*"], true),
            (vec!["U*"], true),
            (vec!["Delete*"], false),
        ] {
            let policy = EndpointPolicyConfig {
                deny: vec![op_rule("POST", "/", &ops)],
                ..EndpointPolicyConfig::default()
            };
            let compiled = CompiledEndpointPolicy::compile(Some(&policy), &[]).unwrap();
            assert_eq!(
                compiled.restrictive_rule_matches_unknown(),
                expected,
                "{ops:?}"
            );
        }
        // Allow rules never count as restricting `Unknown`.
        let policy = EndpointPolicyConfig {
            allow: vec![op_rule("POST", "/", &["*"])],
            ..EndpointPolicyConfig::default()
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&policy), &[]).unwrap();
        assert!(!compiled.restrictive_rule_matches_unknown());
    }

    #[test]
    fn test_operations_rules_without_operations_unchanged() {
        let policy = EndpointPolicyConfig {
            allow: vec![EndpointPolicyRule {
                method: "POST".to_string(),
                path: "/".into(),
                backend: None,
                reason: None,
                timeout_secs: None,
                operations: None,
            }],
            ..EndpointPolicyConfig::default()
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&policy), &[]).unwrap();
        assert!(!compiled.has_operation_rules());
        assert!(matches!(
            eval_op(&compiled, Some("Anything")),
            EndpointPolicyOutcome::Allow { .. }
        ));
        assert!(matches!(
            compiled.evaluate("POST", "/"),
            EndpointPolicyOutcome::Allow { .. }
        ));
    }

    #[test]
    fn test_operations_compile_rejects_invalid_patterns() {
        for ops in [
            vec![],
            vec![""],
            vec!["Get[A]"],
            vec!["a.b"],
            vec!["a/b"],
            vec!["{A,B}"],
            vec!["Gét"],
            vec!["a b"],
        ] {
            let policy = EndpointPolicyConfig {
                allow: vec![op_rule("POST", "/", &ops)],
                ..EndpointPolicyConfig::default()
            };
            assert!(
                CompiledEndpointPolicy::compile(Some(&policy), &[]).is_err(),
                "{ops:?} should be rejected"
            );
        }
        let too_long = "a".repeat(257);
        assert!(compile_operation_globs(&[too_long]).is_err());
    }

    #[test]
    fn test_endpoint_allowed_multiple_rules() {
        let rules = vec![
            EndpointRule {
                method: "GET".to_string(),
                path: "/repos/*/issues".into(),
            },
            EndpointRule {
                method: "POST".to_string(),
                path: "/repos/*/issues/*/comments".into(),
            },
        ];
        assert!(endpoint_allowed(&rules, "GET", "/repos/myrepo/issues"));
        assert!(endpoint_allowed(
            &rules,
            "POST",
            "/repos/myrepo/issues/42/comments"
        ));
        assert!(!endpoint_allowed(&rules, "DELETE", "/repos/myrepo"));
        assert!(!endpoint_allowed(&rules, "GET", "/repos/myrepo/pulls"));
    }

    #[test]
    fn test_endpoint_rule_serde_default() {
        let json = r#"{
            "prefix": "test",
            "upstream": "https://example.com"
        }"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        assert!(route.endpoint_rules.is_empty());
        assert!(route.tls_ca.is_none());
    }

    #[test]
    fn test_tls_ca_serde_roundtrip() {
        let json = r#"{
            "prefix": "k8s",
            "upstream": "https://kubernetes.local:6443",
            "tls_ca": "/run/secrets/k8s-ca.crt"
        }"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        assert_eq!(route.tls_ca.as_deref(), Some("/run/secrets/k8s-ca.crt"));

        let serialized = serde_json::to_string(&route).unwrap();
        let deserialized: RouteConfig = serde_json::from_str(&serialized).unwrap();
        assert_eq!(
            deserialized.tls_ca.as_deref(),
            Some("/run/secrets/k8s-ca.crt")
        );
    }

    #[test]
    fn test_endpoint_rule_percent_encoded_path_decoded() {
        // Security: percent-encoded segments must not bypass rules.
        // e.g., /api/v4/%70rojects should match a rule for /api/v4/projects/*
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/api/v4/projects/*/issues".into(),
        };
        assert!(check(&rule, "GET", "/api/v4/%70rojects/123/issues"));
        assert!(check(&rule, "GET", "/api/v4/pro%6Aects/123/issues"));
    }

    #[test]
    fn test_endpoint_rule_percent_encoded_full_segment() {
        let rule = EndpointRule {
            method: "POST".to_string(),
            path: "/api/data".into(),
        };
        // %64%61%74%61 = "data"
        assert!(check(&rule, "POST", "/api/%64%61%74%61"));
    }

    #[test]
    fn test_compiled_endpoint_rules_percent_encoded() {
        let rules = vec![EndpointRule {
            method: "GET".to_string(),
            path: "/repos/*/issues".into(),
        }];
        let compiled = CompiledEndpointRules::compile(&rules).unwrap();
        // %69ssues = "issues"
        assert!(compiled.is_allowed("GET", "/repos/myrepo/%69ssues"));
        assert!(!compiled.is_allowed("GET", "/repos/myrepo/%70ulls"));
    }

    #[test]
    fn test_endpoint_rule_percent_encoded_invalid_utf8() {
        // Security: invalid UTF-8 percent sequences must not fall back to
        // the raw path (which could bypass rules). Lossy decoding replaces
        // invalid bytes with U+FFFD, so the path won't match real segments.
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/api/projects".into(),
        };
        // %FF is not valid UTF-8 — must not match "/api/projects"
        assert!(!check(&rule, "GET", "/api/%FFprojects"));
    }

    #[test]
    fn test_endpoint_rule_serde_roundtrip() {
        let rule = EndpointRule {
            method: "GET".to_string(),
            path: "/api/*/data".into(),
        };
        let json = serde_json::to_string(&rule).unwrap();
        let deserialized: EndpointRule = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.method, "GET");
        assert_eq!(deserialized.path, "/api/*/data");
    }

    // ========================================================================
    // OAuth2Config tests
    // ========================================================================

    #[test]
    fn test_oauth2_config_deserialization() {
        let json = r#"{
            "token_url": "https://auth.example.com/oauth/token",
            "client_id": "my-client",
            "client_secret": "env://CLIENT_SECRET",
            "scope": "read write"
        }"#;
        let config: OAuth2Config = serde_json::from_str(json).unwrap();
        assert_eq!(config.token_url, "https://auth.example.com/oauth/token");
        assert_eq!(config.client_id, "my-client");
        assert_eq!(config.client_secret, "env://CLIENT_SECRET");
        assert_eq!(config.scope, "read write");
    }

    #[test]
    fn test_oauth2_config_default_scope() {
        let json = r#"{
            "token_url": "https://auth.example.com/oauth/token",
            "client_id": "my-client",
            "client_secret": "env://SECRET"
        }"#;
        let config: OAuth2Config = serde_json::from_str(json).unwrap();
        assert_eq!(config.scope, "");
        assert_eq!(config.resource, None);
    }

    fn oauth2_with_resource(resource: Option<&str>) -> OAuth2Config {
        OAuth2Config {
            token_url: "https://zone.greendale.example/oauth/2/token".to_string(),
            client_id: "env://KC_CLIENT_ID".to_string(),
            client_secret: "env://KC_CLIENT_SECRET".to_string(),
            scope: String::new(),
            client_assertion: None,
            extra_params: Default::default(),
            resource: resource.map(str::to_string),
        }
    }

    #[test]
    fn test_oauth2_config_resource_deserialization() {
        let json = r#"{
            "token_url": "https://zone.greendale.example/oauth/2/token",
            "client_id": "env://KC_CLIENT_ID",
            "client_secret": "env://KC_CLIENT_SECRET",
            "resource": "urn:greendale:human-being-api"
        }"#;
        let config: OAuth2Config = serde_json::from_str(json).unwrap();
        assert_eq!(
            config.resource.as_deref(),
            Some("urn:greendale:human-being-api")
        );
    }

    #[test]
    fn test_validate_oauth2_config_valid() {
        let upstream = "https://api.greendale.example";
        let cases: &[(&str, Option<&str>, Option<&str>)] = &[
            ("unset sends nothing", None, None),
            ("upstream sentinel", Some("upstream"), Some(upstream)),
            (
                "https uri sent as written",
                Some("https://api.greendale.example/v1/"),
                Some("https://api.greendale.example/v1/"),
            ),
            (
                "urn",
                Some("urn:greendale:human-being-api"),
                Some("urn:greendale:human-being-api"),
            ),
            (
                "no trailing slash normalization",
                Some("https://api.greendale.example"),
                Some("https://api.greendale.example"),
            ),
            (
                "percent-encoded urn",
                Some("urn:greendale:human%20being%2Fapi"),
                Some("urn:greendale:human%20being%2Fapi"),
            ),
            (
                "punycode host",
                Some("https://xn--bcher-kva.greendale.example"),
                Some("https://xn--bcher-kva.greendale.example"),
            ),
            (
                "at sign in a urn path is not userinfo",
                Some("urn:greendale:troy@study-room"),
                Some("urn:greendale:troy@study-room"),
            ),
            (
                "at sign in an https path is not userinfo",
                Some("https://api.greendale.example/users/@abed"),
                Some("https://api.greendale.example/users/@abed"),
            ),
        ];
        for (name, resource, want) in cases {
            let oauth2 = oauth2_with_resource(*resource);
            assert_eq!(
                validate_oauth2_config(&oauth2, upstream),
                Ok(*want),
                "{name}"
            );
        }
    }

    #[test]
    fn test_validate_oauth2_config_invalid() {
        let upstream = "https://api.greendale.example";
        let cases: &[(&str, &str, &str)] = &[
            ("empty", "", "must not be empty"),
            ("crlf", "urn:greendale:x\r\nX-Evil: 1", "control"),
            ("lf", "urn:greendale:x\n", "control"),
            ("tab", "urn:greendale:\tx", "control"),
            ("space", "urn:greendale: x", "whitespace"),
            ("relative path", "/api/v1", "absolute URI"),
            ("bare host", "api.greendale.example", "absolute URI"),
            ("wrong case sentinel", "Upstream", "case-sensitive"),
            ("upper case sentinel", "UPSTREAM", "case-sensitive"),
            ("scheme only", "urn:", "absolute URI"),
            ("https without host", "https://", "absolute URI"),
            (
                "fragment",
                "https://api.greendale.example/#study-room",
                "fragment",
            ),
            (
                "query",
                "https://api.greendale.example/?dean=pelton",
                "query",
            ),
            (
                "userinfo user and pass",
                "https://troy:barnes@api.greendale.example",
                "userinfo",
            ),
            (
                "userinfo user only",
                "https://troy@api.greendale.example",
                "userinfo",
            ),
            (
                "non-ascii host",
                "https://ápi.greendale.example",
                "RFC 3986",
            ),
            ("non-ascii urn", "urn:greendale:señor-chang", "RFC 3986"),
            ("backslashes", "https:\\\\api.greendale.example", "RFC 3986"),
            ("pipe", "urn:greendale:troy|abed", "RFC 3986"),
            ("double quote", "urn:greendale:\"dean\"", "RFC 3986"),
            ("braces", "https://api.greendale.example/{id}", "RFC 3986"),
            ("bad percent hex", "urn:greendale:%zz", "two hex digits"),
            ("truncated percent", "urn:greendale:abc%4", "two hex digits"),
            ("trailing percent", "urn:greendale:abc%", "two hex digits"),
            ("missing slashes", "https:api.greendale.example", "://"),
            ("one slash", "https:/api.greendale.example", "://"),
            ("three slashes", "https:///api.greendale.example", "://"),
            (
                "empty userinfo",
                "https://@api.greendale.example",
                "userinfo",
            ),
            (
                "empty user and pass",
                "https://:@api.greendale.example",
                "userinfo",
            ),
        ];
        for (name, resource, want) in cases {
            let oauth2 = oauth2_with_resource(Some(resource));
            let err = validate_oauth2_config(&oauth2, upstream)
                .expect_err(&format!("{name} should be rejected"));
            assert!(err.contains(want), "{name}: {err}");
            assert!(
                !err.contains("barnes"),
                "{name}: error must not echo the password: {err}"
            );
        }
    }

    #[test]
    fn test_validate_oauth2_config_validates_upstream_value() {
        let oauth2 = oauth2_with_resource(Some(OAUTH2_RESOURCE_UPSTREAM));
        let cases: &[(&str, &str)] = &[
            (
                "https://api.greendale.example/?api_key=streets-ahead",
                "query",
            ),
            ("https://api.greendale.example/#paintball", "fragment"),
            ("https://*.greendale.example", "wildcard"),
            ("https://study.*.greendale.example", "wildcard"),
            ("https://ápi.greendale.example", "RFC 3986"),
            ("https:\\\\api.greendale.example", "RFC 3986"),
        ];
        for (upstream, want) in cases {
            let err = validate_oauth2_config(&oauth2, upstream).unwrap_err();
            assert!(err.contains("\"upstream\""), "{upstream}: {err}");
            assert!(err.contains(want), "{upstream}: {err}");
            assert!(
                !err.contains("greendale.example") && !err.contains("streets-ahead"),
                "error must not echo the upstream: {err}"
            );
            assert!(
                !err.contains("or \"upstream\""),
                "must not suggest the sentinel the operator already used: {err}"
            );
        }
    }

    #[test]
    fn test_validate_oauth2_config_rejects_upstream_userinfo_without_leaking_it() {
        let oauth2 = oauth2_with_resource(Some(OAUTH2_RESOURCE_UPSTREAM));
        let upstream = "https://troy:barnes-secret@api.greendale.example";
        let err = validate_oauth2_config(&oauth2, upstream).unwrap_err();
        assert!(err.contains("\"upstream\""), "{err}");
        assert!(err.contains("userinfo"), "{err}");
        assert!(
            !err.contains("barnes-secret") && !err.contains("troy"),
            "error must not leak the upstream's credentials: {err}"
        );
    }

    #[test]
    fn test_route_config_with_oauth2() {
        let json = r#"{
            "prefix": "/my-api",
            "upstream": "https://api.example.com",
            "oauth2": {
                "token_url": "https://auth.example.com/oauth/token",
                "client_id": "agent-1",
                "client_secret": "env://CLIENT_SECRET",
                "scope": "api.read"
            }
        }"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        assert!(route.oauth2.is_some());
        assert!(route.credential_key.is_none());
        let oauth2 = route.oauth2.unwrap();
        assert_eq!(oauth2.token_url, "https://auth.example.com/oauth/token");
    }

    #[test]
    fn test_route_config_without_oauth2() {
        let json = r#"{
            "prefix": "/openai",
            "upstream": "https://api.openai.com",
            "credential_key": "openai"
        }"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        assert!(route.oauth2.is_none());
        assert!(route.credential_key.is_some());
    }

    #[test]
    fn test_route_config_credential_format_omitted_is_none() {
        let json = r#"{
            "prefix": "anthropic",
            "upstream": "https://api.anthropic.com",
            "credential_key": "env://ANTHROPIC_API_KEY",
            "inject_header": "x-api-key"
        }"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        assert!(route.credential_format.is_none());
        assert_eq!(
            resolved_credential_format(&route.inject_header, route.credential_format.as_deref()),
            "{}"
        );
    }

    #[test]
    fn test_route_config_explicit_bearer_on_custom_header_preserved() {
        let json = r#"{
            "prefix": "litellm",
            "upstream": "https://litellm",
            "credential_key": "env://LITELLM_TOKEN",
            "inject_header": "x-litellm-api-key",
            "credential_format": "Bearer {}"
        }"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        assert_eq!(route.credential_format.as_deref(), Some("Bearer {}"));
        assert_eq!(
            resolved_credential_format(&route.inject_header, route.credential_format.as_deref()),
            "Bearer {}"
        );
    }

    #[test]
    fn test_resolved_credential_format_authorization_case_insensitive() {
        for header in ["authorization", "AUTHORIZATION", "Authorization"] {
            assert_eq!(
                resolved_credential_format(header, None),
                "Bearer {}",
                "omitted format: Authorization header name is matched case-insensitively for Bearer default"
            );
        }
    }

    // ========================================================================
    // AwsAuthConfig tests
    // ========================================================================

    #[test]
    fn test_aws_auth_config_minimal_deserializes() {
        let json = r#"{}"#;
        let aws: AwsAuthConfig = serde_json::from_str(json).unwrap();
        assert!(aws.profile.is_none());
        assert!(aws.region.is_none());
        assert!(aws.service.is_none());
    }

    #[test]
    fn test_aws_auth_config_all_fields_roundtrip() {
        let original = AwsAuthConfig {
            profile: Some("my-aws-profile".to_string()),
            profiles: None,
            region: Some("us-east-1".to_string()),
            service: Some("bedrock".to_string()),
        };
        let json = serde_json::to_string(&original).unwrap();
        let deserialized: AwsAuthConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.profile.as_deref(), Some("my-aws-profile"));
        assert_eq!(deserialized.region.as_deref(), Some("us-east-1"));
        assert_eq!(deserialized.service.as_deref(), Some("bedrock"));
    }

    #[test]
    fn test_aws_auth_config_profiles_deserializes() {
        let json = r#"{"profiles": {"NONOPROFILE0DEVRO01": "dev-ro", "NONOPROFILE0STGRO01": "staging-ro"}}"#;
        let aws: AwsAuthConfig = serde_json::from_str(json).unwrap();
        assert!(aws.profile.is_none());
        let profiles = aws.profiles.unwrap();
        assert_eq!(profiles.len(), 2);
        assert_eq!(
            profiles.get("NONOPROFILE0DEVRO01").map(String::as_str),
            Some("dev-ro")
        );
        assert_eq!(
            profiles.get("NONOPROFILE0STGRO01").map(String::as_str),
            Some("staging-ro")
        );
    }

    fn profiles_of(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn test_aws_auth_profiles_validation_accepts_well_formed_map() {
        let profiles = profiles_of(&[
            ("NONOPROFILE0DEVRO01", "dev-ro"),
            ("NONOPROFILE0STGRO01", "staging-ro"),
        ]);
        assert_eq!(validate_aws_auth_profiles(&profiles), Ok(()));
    }

    #[test]
    fn test_aws_auth_profiles_validation_rejects_empty_map() {
        let err = validate_aws_auth_profiles(&profiles_of(&[])).unwrap_err();
        assert!(err.contains("at least one"), "{err}");
    }

    #[test]
    fn test_aws_auth_profiles_validation_rejects_malformed_access_key_id() {
        for key in ["short", "nonoprofile0devro01", "NONO-PROFILE-DEVRO01", ""] {
            let err = validate_aws_auth_profiles(&profiles_of(&[(key, "dev-ro")])).unwrap_err();
            assert!(err.contains("access key ID"), "{key}: {err}");
        }
    }

    #[test]
    fn test_aws_auth_profiles_validation_rejects_bad_profile_name() {
        for profile in ["", "dev ro"] {
            let err = validate_aws_auth_profiles(&profiles_of(&[("NONOPROFILE0DEVRO01", profile)]))
                .unwrap_err();
            assert!(err.contains("profile"), "{profile:?}: {err}");
        }
    }

    #[test]
    fn test_aws_auth_profiles_validation_rejects_duplicate_profile() {
        let err = validate_aws_auth_profiles(&profiles_of(&[
            ("NONOPROFILE0DEVRO01", "dev-ro"),
            ("NONOPROFILE0DEVRO02", "dev-ro"),
        ]))
        .unwrap_err();
        assert!(err.contains("dev-ro"), "{err}");
    }

    fn extra_params_of(keys: &[&str]) -> std::collections::HashMap<String, String> {
        keys.iter()
            .map(|k| (k.to_string(), "v".to_string()))
            .collect()
    }

    #[test]
    fn test_oauth2_extra_params_validation_accepts_extension_params() {
        assert_eq!(
            validate_oauth2_extra_params(&extra_params_of(&["audience", "organization"])),
            Ok(())
        );
        assert_eq!(validate_oauth2_extra_params(&extra_params_of(&[])), Ok(()));
    }

    #[test]
    fn test_oauth2_extra_params_validation_rejects_reserved_keys() {
        for key in [
            "grant_type",
            "client_id",
            "client_secret",
            "scope",
            "client_assertion",
            "client_assertion_type",
            "assertion",
            "resource",
            "Grant_Type",
        ] {
            let err = validate_oauth2_extra_params(&extra_params_of(&[key])).unwrap_err();
            assert!(err.contains(key), "{err}");
        }
    }

    #[test]
    fn test_oauth2_extra_params_validation_points_to_auth_fields() {
        let cases = [
            ("resource", "use auth.resource"),
            ("RESOURCE", "use auth.resource"),
            ("scope", "use auth.scope"),
            ("Scope", "use auth.scope"),
            ("grant_type", "nono sets it"),
        ];
        for (key, want) in cases {
            let err = validate_oauth2_extra_params(&extra_params_of(&[key])).unwrap_err();
            assert!(err.contains(key), "{err}");
            assert!(err.contains(want), "{key}: {err}");
        }
    }

    #[test]
    fn test_oauth2_extra_params_validation_rejects_empty_key() {
        let err = validate_oauth2_extra_params(&extra_params_of(&[""])).unwrap_err();
        assert!(err.contains("empty"), "{err}");
    }

    #[test]
    fn test_aws_auth_config_profiles_absent_is_none() {
        let aws: AwsAuthConfig = serde_json::from_str(r#"{"profile": "dev"}"#).unwrap();
        assert!(aws.profiles.is_none());
    }

    #[test]
    fn test_aws_auth_field_absent_is_none() {
        let json = r#"{"prefix": "bedrock", "upstream": "https://bedrock-runtime.us-east-1.amazonaws.com"}"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        assert!(route.aws_auth.is_none());
    }

    #[test]
    fn test_oauth2_config_unknown_field_rejected() {
        // A misspelled `resource` must fail at load, not silently send no
        // resource indicator.
        let json = r#"{
            "token_url": "https://zone.greendale.example/oauth/2/token",
            "client_id": "env://KC_CLIENT_ID",
            "client_secret": "env://KC_CLIENT_SECRET",
            "resouce": "upstream"
        }"#;
        let err = serde_json::from_str::<OAuth2Config>(json)
            .unwrap_err()
            .to_string();
        assert!(err.contains("resouce"), "{err}");
    }

    #[test]
    fn test_validate_oauth2_config_rejects_extra_params_resource() {
        for resource in [None, Some("upstream")] {
            let mut oauth2 = oauth2_with_resource(resource);
            oauth2
                .extra_params
                .insert("RESOURCE".to_string(), "urn:greendale:other".to_string());
            let err = validate_oauth2_config(&oauth2, "https://api.greendale.example").unwrap_err();
            assert!(err.contains("use auth.resource"), "{resource:?}: {err}");
        }
    }

    #[test]
    fn test_aws_auth_config_unknown_field_rejected() {
        let json = r#"{"profile": "foo", "unknown_field": "bar"}"#;
        let result: std::result::Result<AwsAuthConfig, _> = serde_json::from_str(json);
        assert!(
            result.is_err(),
            "unknown fields must be rejected by deny_unknown_fields"
        );
    }

    #[test]
    fn test_route_config_with_aws_auth_deserializes() {
        let json = r#"{
            "prefix": "bedrock",
            "upstream": "https://bedrock-runtime.us-east-1.amazonaws.com",
            "aws_auth": {
                "profile": "my-aws-profile"
            }
        }"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        let aws = route.aws_auth.unwrap();
        assert_eq!(aws.profile.as_deref(), Some("my-aws-profile"));
        assert!(aws.region.is_none());
        assert!(aws.service.is_none());
    }

    #[test]
    fn test_route_config_with_full_aws_auth_deserializes() {
        let json = r#"{
            "prefix": "bedrock",
            "upstream": "https://bedrock-runtime.us-east-1.amazonaws.com",
            "aws_auth": {
                "profile": "my-aws-profile",
                "region": "us-west-2",
                "service": "bedrock"
            }
        }"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        let aws = route.aws_auth.unwrap();
        assert_eq!(aws.profile.as_deref(), Some("my-aws-profile"));
        assert_eq!(aws.region.as_deref(), Some("us-west-2"));
        assert_eq!(aws.service.as_deref(), Some("bedrock"));
    }

    #[test]
    fn test_aws_auth_empty_object_sets_all_none() {
        let json = r#"{
            "prefix": "bedrock",
            "upstream": "https://bedrock-runtime.us-east-1.amazonaws.com",
            "aws_auth": {}
        }"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        let aws = route.aws_auth.unwrap();
        assert!(aws.profile.is_none());
        assert!(aws.region.is_none());
        assert!(aws.service.is_none());
    }

    #[test]
    fn test_spiffe_jwt_config_roundtrip() {
        let json = r#"{
            "prefix": "inventory",
            "upstream": "https://inventory.internal.example",
            "spiffe": {
                "type": "jwt",
                "workload_api_socket": "/run/spire/sockets/agent.sock",
                "audience": ["inventory.internal.example"],
                "inject_header": "Authorization",
                "credential_format": "Bearer {}"
            }
        }"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        let SpiffeAuthConfig::Jwt {
            workload_api_socket,
            audience,
            inject_header,
            credential_format,
            ..
        } = route.spiffe.unwrap();
        assert_eq!(workload_api_socket, "/run/spire/sockets/agent.sock");
        assert_eq!(audience, vec!["inventory.internal.example"]);
        assert_eq!(inject_header, "Authorization");
        assert_eq!(credential_format.as_deref(), Some("Bearer {}"));
    }

    #[test]
    fn test_spiffe_absent_by_default() {
        let json = r#"{"prefix": "openai", "upstream": "https://api.openai.com"}"#;
        let route: RouteConfig = serde_json::from_str(json).unwrap();
        assert!(route.spiffe.is_none());
    }

    #[test]
    fn websocket_rules_validate_and_deduplicate_paths() {
        let rules = vec![
            WebSocketRuleConfig {
                path: "/backend-api/codex/responses".to_string(),
            },
            WebSocketRuleConfig {
                path: "/backend-api//codex/responses/".to_string(),
            },
        ];
        let compiled = CompiledUpgradeRules::compile(&rules).unwrap();
        assert!(compiled.matches("/backend-api/codex/responses?session=1"));
        assert!(!compiled.matches("/backend-api/codex/other"));
    }

    #[test]
    fn websocket_rules_reject_ambiguous_or_non_absolute_paths() {
        for path in ["relative", "/socket?scope=all", "/socket#fragment"] {
            assert!(
                CompiledUpgradeRules::compile(&[WebSocketRuleConfig {
                    path: path.to_string(),
                }])
                .is_err()
            );
        }
    }

    #[test]
    fn endpoint_path_strips_trailing_slash() {
        assert_eq!(EndpointPath::new("/3322/"), "/3322");
        assert_eq!(EndpointPath::new("/3322"), "/3322");
        assert_eq!(EndpointPath::new("/api/**/"), "/api/**");
        assert_eq!(EndpointPath::new("/a//"), "/a");
        assert_eq!(EndpointPath::new("/"), "/");
        assert_eq!(EndpointPath::new("//"), "/");
        assert_eq!(EndpointPath::new(""), "");
    }

    #[test]
    fn endpoint_path_is_normalized_when_deserialized() {
        let rule: EndpointRule =
            serde_json::from_str(r#"{"method":"GET","path":"/3322/"}"#).unwrap();
        assert_eq!(rule.path, "/3322");
        let policy_rule: EndpointPolicyRule =
            serde_json::from_str(r#"{"method":"GET","path":"/admin/"}"#).unwrap();
        assert_eq!(policy_rule.path, "/admin");
    }

    #[test]
    fn endpoint_rules_with_trailing_slash_match_request() {
        let compiled = CompiledEndpointRules::compile(&[EndpointRule {
            method: "GET".to_string(),
            path: "/3322/".into(),
        }])
        .unwrap();
        assert!(compiled.is_allowed("GET", "/3322/"));
        assert!(compiled.is_allowed("GET", "/3322"));
        assert!(!compiled.is_allowed("GET", "/3322/extra"));
        assert!(!compiled.is_allowed("GET", "/3323/"));
    }

    #[test]
    fn endpoint_policy_deny_with_trailing_slash_fires() {
        let policy = EndpointPolicyConfig {
            default: EndpointPolicyDefault {
                decision: EndpointPolicyDecision::Allow,
                backend: None,
                timeout_secs: None,
            },
            deny: vec![EndpointPolicyRule {
                method: "*".to_string(),
                path: "/admin/".into(),
                backend: None,
                reason: None,
                timeout_secs: None,
                operations: None,
            }],
            approve: Vec::new(),
            allow: Vec::new(),
        };
        let compiled = CompiledEndpointPolicy::compile(Some(&policy), &[]).unwrap();
        assert!(matches!(
            compiled.evaluate("GET", "/admin/"),
            EndpointPolicyOutcome::Deny { .. }
        ));
        assert!(matches!(
            compiled.evaluate("GET", "/admin"),
            EndpointPolicyOutcome::Deny { .. }
        ));
        assert!(matches!(
            compiled.evaluate("GET", "/other"),
            EndpointPolicyOutcome::Allow { .. }
        ));
    }

    #[test]
    fn normalize_path_collapses_dot_segments() {
        assert_eq!(normalize_path("/a/../b"), "/b");
        assert_eq!(normalize_path("/a/./b"), "/a/b");
        assert_eq!(normalize_path("/a/b/.."), "/a");
    }

    #[test]
    fn normalize_path_clamps_traversal_above_root() {
        assert_eq!(normalize_path("/a/../../b"), "/b");
        assert_eq!(normalize_path("/../../.."), "/");
        assert_eq!(normalize_path(".."), "/");
    }

    #[test]
    fn websocket_rules_do_not_match_dot_segment_traversal_of_denied_path() {
        let compiled = CompiledUpgradeRules::compile(&[WebSocketRuleConfig {
            path: "/backend-api/codex/responses".to_string(),
        }])
        .unwrap();
        assert!(compiled.matches("/backend-api/codex/../codex/responses"));
        assert!(!compiled.matches("/backend-api/codex/../other/responses"));
    }

    #[test]
    fn websocket_rules_do_not_match_ambiguous_paths() {
        let compiled = CompiledUpgradeRules::compile(&[WebSocketRuleConfig {
            path: "/backend-api/codex/responses".to_string(),
        }])
        .unwrap();
        // Would normalize to the allowed path, but an upstream may resolve
        // the raw form elsewhere (GHSA-8r33-hr9m-69wh).
        assert!(!compiled.matches("/backend-api/%2e%2e/backend-api/codex/responses"));
        assert!(!compiled.matches("/backend-api/codex/responses;v=1"));
    }

    #[test]
    fn approval_scope_fills_wildcards_before_the_first_double_star() {
        let cases = [
            ("/*/*/**", "/torvalds/linux/info/refs", "/torvalds/linux/**"),
            (
                "/*/*/**",
                "/torvalds/linux/git-upload-pack",
                "/torvalds/linux/**",
            ),
            ("/**", "/torvalds/linux/info/refs", "/**"),
            (
                "/repos/*/issues",
                "/repos/acme/issues",
                "/repos/acme/issues",
            ),
            ("/v*/items/**", "/v2/items/1", "/v2/items/**"),
            ("/**/admin/*", "/a/admin/b", "/**/admin/*"),
            ("/", "/", "/"),
        ];
        for (pattern, path, expected) in cases {
            assert_eq!(
                approval_scope_path(pattern, path),
                expected,
                "{pattern} on {path}"
            );
        }
    }

    #[test]
    fn approval_scope_escapes_values_and_falls_back_to_the_full_path() {
        assert_eq!(approval_scope_path("/*/**", "/*/x"), "/\\*/**");
        // A brace spanning `/` cannot be aligned with request segments.
        assert_eq!(approval_scope_path("/{a/b,c}/**", "/a/b/x"), "/a/b/x");
        assert_eq!(approval_scope_path("relative/*", "/a/b"), "/a/b");
        // A class can match `/`, so its segment cannot be aligned either.
        assert_eq!(approval_scope_path("/a[!x]b/**", "/a/b/c/d"), "/a/b/c/d");
    }

    #[test]
    fn default_approve_label_covers_the_exact_request_only() {
        let policy = CompiledEndpointPolicy::compile(
            Some(&EndpointPolicyConfig {
                default: EndpointPolicyDefault {
                    decision: EndpointPolicyDecision::Approve,
                    backend: None,
                    timeout_secs: None,
                },
                ..EndpointPolicyConfig::default()
            }),
            &[],
        )
        .unwrap();
        let label = |method: &str, path: &str| match policy.evaluate(method, path) {
            EndpointPolicyOutcome::Approve { rule_label, .. } => rule_label,
            other => panic!("expected approve, got {other:?}"),
        };
        assert_eq!(
            label("post", "/v1/comments?x=1"),
            "endpoint_policy.default[POST /v1/comments]"
        );
        assert_ne!(
            label("POST", "/v1/comments"),
            label("DELETE", "/v1/comments")
        );
        assert_ne!(label("POST", "/v1/comments"), label("POST", "/v1/other"));
        assert_eq!(label("GET", "/a*b"), "endpoint_policy.default[GET /a\\*b]");
    }

    #[test]
    fn policy_config_shares_the_l7_predicate_and_legacy_conversion() {
        assert!(EndpointPolicyConfig::from_legacy_rules(&[]).allows_all_without_l7());
        let legacy = EndpointPolicyConfig::from_legacy_rules(&[EndpointRule {
            method: "GET".to_string(),
            path: "/a/**".into(),
        }]);
        assert!(!legacy.allows_all_without_l7());
        assert_eq!(legacy.default.decision, EndpointPolicyDecision::Deny);
        assert_eq!(legacy.allow.len(), 1);
    }

    #[test]
    fn approve_rule_label_shows_the_scope() {
        let policy = CompiledEndpointPolicy::compile(
            Some(&EndpointPolicyConfig {
                approve: vec![EndpointPolicyRule {
                    method: "*".to_string(),
                    path: "/*/*/**".into(),
                    backend: None,
                    reason: None,
                    timeout_secs: None,
                    operations: None,
                }],
                ..EndpointPolicyConfig::default()
            }),
            &[],
        )
        .unwrap();
        match policy.evaluate("GET", "/torvalds/linux/info/refs?service=git-upload-pack") {
            EndpointPolicyOutcome::Approve { rule_label, .. } => {
                assert_eq!(
                    rule_label,
                    "endpoint_policy.approve[GET /torvalds/linux/**]"
                );
            }
            other => panic!("expected approve, got {other:?}"),
        }
    }
}
