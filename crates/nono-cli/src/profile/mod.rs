//! Profile system for pre-configured capability sets
//!
//! Profiles provide named capability configurations for sandboxed processes.
//! They can be built-in (compiled into the binary), installed from registry
//! packs (e.g. nolabs-ai/claude), or user-defined (in `$XDG_CONFIG_HOME/nono/profiles/`).

pub(crate) mod builtin;
pub(crate) mod bundle;
pub(crate) mod credential_provider;
pub(crate) mod inspection;

pub use credential_provider::{
    CredentialProviderDef, CredentialProviderRequestBodyFormat,
    CredentialProviderResponseFieldKind, CredentialProviderStore, CredentialRouteDef,
};
#[cfg(test)]
pub use credential_provider::{
    CredentialProviderResponseField, CredentialProviderTokenEndpoint, CredentialProviderType,
};
use credential_provider::{
    validate_credential_provider_entries, validate_credential_provider_resolved,
};

use crate::command_policy::{
    ApprovalBackendConfig, ApprovalDefaultsConfig, CommandPoliciesConfig,
    CommandPolicyValidationScope, validate_command_policies,
    validate_legacy_blocked_command_interactions,
};
use nono::{NonoError, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as DeError};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

// Re-export InjectMode and OAuth2Config from nono-proxy for use in profiles
pub use nono_proxy::config::{InjectMode, OAuth2Config};

use crate::package::PackageRef;

/// Profile metadata
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct ProfileMeta {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
}

pub(crate) fn deserialize_conditional_path_vec<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_conditional_string_vec(deserializer, "path")
}

fn deserialize_conditional_name_vec<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_conditional_string_vec(deserializer, "name")
}

fn deserialize_conditional_origin_vec<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_conditional_string_vec(deserializer, "origin")
}

fn deserialize_conditional_string_vec<'de, D>(
    deserializer: D,
    value_key: &'static str,
) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let values = Vec::<serde_json::Value>::deserialize(deserializer)?;
    let mut result = Vec::with_capacity(values.len());
    for value in values {
        match value {
            serde_json::Value::String(item) => result.push(item),
            serde_json::Value::Object(mut object) => {
                let item_value = object.remove(value_key).ok_or_else(|| {
                    serde::de::Error::custom(format!("conditional entry is missing '{value_key}'"))
                })?;
                let item = item_value
                    .as_str()
                    .ok_or_else(|| {
                        serde::de::Error::custom(format!(
                            "conditional entry '{value_key}' must be a string"
                        ))
                    })?
                    .to_string();
                let when = match object.remove("when") {
                    Some(when_value) => Some(
                        crate::platform::When::deserialize(when_value)
                            .map_err(serde::de::Error::custom)?,
                    ),
                    None => None,
                };
                if !object.is_empty() {
                    let keys = object.keys().cloned().collect::<Vec<_>>().join(", ");
                    return Err(serde::de::Error::custom(format!(
                        "conditional entry has unknown field(s): {keys}"
                    )));
                }
                if crate::platform::when_matches_current(when.as_ref())
                    .map_err(serde::de::Error::custom)?
                {
                    result.push(item);
                }
            }
            _ => {
                return Err(serde::de::Error::custom(format!(
                    "conditional entry must be a string or object with '{value_key}'"
                )));
            }
        }
    }
    Ok(result)
}

/// Filesystem configuration in a profile
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemConfig {
    /// Directories with read+write access
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub allow: Vec<String>,
    /// Directories with read-only access
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub read: Vec<String>,
    /// Directories with write-only access
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub write: Vec<String>,
    /// Single files with read+write access
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub allow_file: Vec<String>,
    /// Single files with read-only access
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub read_file: Vec<String>,
    /// Single files with write-only access
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub write_file: Vec<String>,
    /// Single AF_UNIX socket paths — connect only.
    /// Implies read access on the socket path. See issue #685.
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub unix_socket: Vec<String>,
    /// Single AF_UNIX socket paths — connect and bind.
    /// Implies read+write access on the socket path when it exists, or
    /// on its parent directory when it does not yet exist (the normal
    /// `bind(2)` workflow — the syscall creates the socket file).
    /// A covering deny therefore requires bypassing the parent directory.
    /// Dangling symlinks are rejected at grant time. For runtime-generated
    /// filenames (e.g. PID-suffixed paths) prefer `unix_socket_dir_bind`
    /// so the implied fs grant stays scoped to a dedicated directory.
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub unix_socket_bind: Vec<String>,
    /// Directories where any direct-child AF_UNIX socket may be connected to.
    /// Non-recursive. Implies read access on the directory.
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub unix_socket_dir: Vec<String>,
    /// Directories where any direct-child AF_UNIX socket may be connected to
    /// or bound. Non-recursive. Implies read+write access on the directory.
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub unix_socket_dir_bind: Vec<String>,
    /// Directories where any descendant AF_UNIX socket may be connected to.
    /// Recursive. Implies read access on the directory.
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub unix_socket_subtree: Vec<String>,
    /// Directories where any descendant AF_UNIX socket may be connected to or
    /// bound. Recursive. Implies read+write access on the directory.
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub unix_socket_subtree_bind: Vec<String>,
    /// Paths denied filesystem access.
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub deny: Vec<String>,
    /// Paths exempted from group-level deny rules.
    ///
    /// **This flag does not implicitly grant access** — `bypass_protection`
    /// only removes the deny rule. A matching filesystem or Unix socket grant
    /// must also provide the requested access. CLI equivalent: `--bypass-protection`.
    ///
    /// Renamed from the legacy deny-override key in the #594 schema;
    /// the new name makes the "does not grant access" semantics explicit.
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub bypass_protection: Vec<String>,
    /// Paths whose runtime denials should not be offered in the save-profile
    /// prompt. This does not grant access, remove deny rules, or hide the
    /// diagnostic footer; it only suppresses repeated save suggestions for
    /// paths the user has decided not to grant.
    #[serde(default, deserialize_with = "deserialize_conditional_path_vec")]
    pub suppress_save_prompt: Vec<String>,
}

/// Group composition — include/exclude pair for policy groups.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupsConfig {
    #[serde(default, deserialize_with = "deserialize_conditional_name_vec")]
    pub include: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_conditional_name_vec")]
    pub exclude: Vec<String>,
}

/// Command allow/deny pair.
///
/// **Deprecated in v0.33.0.** Both fields gate only the directly-invoked
/// startup command. They are not enforced for child processes, so they
/// cannot serve as a security boundary. Configured values still parse and
/// are surfaced via runtime warnings (see [`crate::command_blocking_deprecation`]).
/// Prefer filesystem, network, and command policies: filesystem deny rules,
/// narrower filesystem grants, `unlink_protection`, and network policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandsConfig {
    /// Startup-only command allowlist override. Not enforced for child
    /// processes; prefer filesystem, network, and command policies.
    #[serde(default)]
    #[deprecated(
        since = "0.33.0",
        note = "startup-only, not enforced for child processes; prefer filesystem, network, and command policies"
    )]
    pub allow: Vec<String>,
    /// Startup-only command denylist extension. Not enforced for child
    /// processes; prefer filesystem, network, and command policies.
    #[serde(default)]
    #[deprecated(
        since = "0.33.0",
        note = "startup-only, not enforced for child processes; prefer filesystem, network, and command policies"
    )]
    pub deny: Vec<String>,
}

/// Custom credential route definition for reverse proxy.
///
/// Allows users to define their own credential services in profiles,
/// enabling `--proxy-credential` to work with any API without requiring
/// changes to the built-in `network-policy.json`.
///
/// Supports multiple injection modes:
/// - `header`: Inject into HTTP header with format string (default)
/// - `url_path`: Replace pattern in URL path (e.g., Telegram Bot API `/bot{}/`)
/// - `query_param`: Add/replace query parameter (e.g., `?api_key=...`)
/// - `basic_auth`: HTTP Basic Authentication (credential as `username:password`)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomCredentialDef {
    /// Upstream URL to proxy requests to (e.g., "https://api.telegram.org")
    pub upstream: String,
    /// Keystore account name for the credential (e.g., "telegram_bot_token").
    /// Mutually exclusive with `auth` — use one or the other.
    #[serde(default)]
    pub credential_key: Option<String>,
    /// Broker credential names this route redeems from a caller-presented phantom.
    /// Not honored with `aws_auth`/`spiffe`, whose handlers skip phantom resolution.
    #[serde(default)]
    pub redeem_phantoms: Vec<String>,
    /// Optional OAuth2 client_credentials configuration.
    /// When present, the proxy handles token exchange automatically.
    /// Mutually exclusive with `credential_key` — use one or the other.
    #[serde(default)]
    pub auth: Option<OAuth2Config>,
    /// Injection mode (default: "header")
    #[serde(default)]
    pub inject_mode: InjectMode,

    // --- Header mode fields ---
    /// HTTP header to inject the credential into (default: "Authorization")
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

    // --- Form param mode fields ---
    /// Name of the `application/x-www-form-urlencoded` body parameter to
    /// add/replace with the credential. Only used when inject_mode is "form_param".
    #[serde(default)]
    pub form_param_name: Option<String>,

    /// Optional overrides for proxy-side phantom token handling.
    ///
    /// When set, these values control how the local proxy validates incoming
    /// phantom tokens from the sandboxed process. Outbound upstream injection
    /// still uses the top-level fields.
    #[serde(default)]
    pub proxy: Option<nono_proxy::config::ProxyInjectConfig>,

    /// Explicit environment variable name for the phantom token (e.g., "OPENAI_API_KEY").
    ///
    /// When set, the proxy uses this as the SDK API key env var instead of
    /// deriving it from `credential_key.to_uppercase()`. Required when
    /// `credential_key` is a URI manager reference (`op://`, `bw://`,
    /// `apple-password://`, or `file://`).
    #[serde(default)]
    pub env_var: Option<String>,

    /// Template for the phantom token placed in `env_var`, with `{}` replaced by
    /// the session token (e.g., "ghp_{}"), for clients that reject tokens
    /// lacking a known prefix. The route then accepts only the rendered value.
    /// A compatibility shim, not a per-route secret. Independent of
    /// `credential_format`, which shapes the outbound real credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phantom_format: Option<String>,

    /// Optional L7 endpoint rules for method+path filtering.
    /// When non-empty, only matching method+path combinations are allowed.
    #[serde(default)]
    pub endpoint_rules: Vec<nono_proxy::config::EndpointRule>,

    /// Optional explicit L7 endpoint policy with allow/deny/approve routes.
    #[serde(default)]
    pub endpoint_policy: Option<nono_proxy::config::EndpointPolicyConfig>,

    /// Optional path to a PEM-encoded CA certificate file for upstream TLS.
    ///
    /// When set, the proxy trusts this CA in addition to the system roots
    /// when connecting to the upstream for this route. Required for upstreams
    /// with self-signed or private CA certificates (e.g., Kubernetes API servers).
    ///
    /// Supports absolute paths and tilde (`~/…`) expansion. Relative paths
    /// resolve against the working directory; prefer absolute paths to avoid
    /// ambiguity.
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

    /// Optional AWS SigV4 signing configuration.
    ///
    /// When present, the proxy will sign outbound requests with AWS SigV4
    /// credentials resolved from the configured profile (or the default
    /// credential chain). Mutually exclusive with `credential_key` and `auth`.
    #[serde(default)]
    pub aws_auth: Option<nono_proxy::config::AwsAuthConfig>,

    /// SPIFFE/SPIRE Workload API auth. Mutually exclusive with `credential_key`, `auth`, and `aws_auth`.
    #[serde(default)]
    pub spiffe: Option<nono_proxy::config::SpiffeAuthConfig>,

    /// Optional per-route request-rate limit (RouteRateLimiter).
    ///
    /// Caps the rate of L7 requests forwarded to this credential's upstream to
    /// contain a runaway or compromised agent. Applies only to L7-visible
    /// traffic (reverse-proxy routes and TLS-intercepted CONNECT); it has no
    /// effect on an opaque CONNECT tunnel.
    #[serde(default)]
    pub rate_limit: Option<nono_proxy::config::RouteRateLimitConfig>,
}

/// Host-side source that materializes a proxy credential for `cmd://<name>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialCaptureEntry {
    /// Command and arguments. The first element is resolved by the supervisor
    /// before execution; no shell is used.
    #[serde(default)]
    pub command: Vec<String>,
    /// External provider subprocess using the typed nono credential-provider
    /// protocol. Mutually exclusive with `command`.
    #[serde(default)]
    pub provider: Option<CredentialCaptureProvider>,
    /// Maximum command runtime in seconds.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// In-memory cache TTL in seconds. `0` disables caching.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    /// In-memory cache TTL in seconds. `0` disables caching. Preferred name
    /// for new profiles; `ttl_secs` remains accepted for compatibility.
    #[serde(default)]
    pub cache_ttl_secs: Option<u64>,
    /// Optional regular expression used to derive the cache scope from the
    /// request path. The first capture group is used when present.
    #[serde(default)]
    pub cache_path_regex: Option<String>,
    /// Capture command stdin mode. Defaults to `null`.
    #[serde(default)]
    pub stdin: CredentialCaptureStdinMode,
    /// Capture command output mode. Defaults to text.
    #[serde(default)]
    pub output: CredentialCaptureOutput,
    /// Explicit interactive affordances for browser-backed auth flows.
    #[serde(default)]
    pub interaction: Option<CredentialCaptureInteraction>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialCaptureProvider {
    /// Provider executable and arguments. The first element is resolved by the
    /// supervisor before execution; no shell is used.
    pub command: Vec<String>,
    /// Provider-specific configuration sent to the provider in request JSON.
    #[serde(default)]
    pub config: serde_json::Value,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialCaptureStdinMode {
    #[default]
    Null,
    RequestJson,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CredentialCaptureOutput {
    Format(CredentialCaptureOutputFormat),
    Config(CredentialCaptureOutputConfig),
}

impl Default for CredentialCaptureOutput {
    fn default() -> Self {
        Self::Format(CredentialCaptureOutputFormat::Text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialCaptureOutputFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialCaptureOutputConfig {
    pub format: CredentialCaptureOutputFormat,
    #[serde(default)]
    pub allow_headers: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialCaptureInteraction {
    /// Allow the capture command to write prompts to the terminal via inherited stderr.
    #[serde(default)]
    pub stdio: bool,
    /// Allow the capture command to read from the terminal via inherited stdin.
    /// Only set this when the helper genuinely needs to prompt the user for input.
    /// Defaults to false; stdin is `/dev/null` unless explicitly enabled.
    #[serde(default)]
    pub stdin: bool,
    #[serde(default)]
    pub open_urls: Option<OpenUrlConfig>,
    #[serde(default)]
    pub allow_launch_services: bool,
}

fn default_inject_header() -> String {
    "Authorization".to_string()
}

/// Validate a credential key.
///
/// Accepts either:
/// - A bare keyring account name (alphanumeric + underscores only)
/// - A 1Password `op://` URI (validated by `nono::keystore::validate_op_uri`)
/// - A Bitwarden `bw://` URI (validated by `nono::keystore::validate_bw_uri`)
/// - An Apple Passwords `apple-password://` URI
/// - A `keyring://service/account` URI (validated by `nono::keystore::validate_keyring_uri`)
/// - A `file://` URI pointing to an absolute path (validated by `nono::keystore::validate_file_uri`)
/// - A `cmd://name` URI backed by a `credential_capture` entry (validated by `nono::keystore::validate_cmd_uri`)
/// - An `env://` URI referencing a host environment variable (validated by `nono::keystore::validate_env_uri`)
fn validate_credential_key(context_name: &str, key: &str) -> Result<()> {
    if key.is_empty() {
        return Err(NonoError::ProfileParse(format!(
            "credential_key for custom credential '{}' cannot be empty",
            context_name
        )));
    }

    if nono::keystore::is_op_uri(key) {
        // Validate as 1Password URI
        nono::keystore::validate_op_uri(key).map_err(|e| {
            NonoError::ProfileParse(format!(
                "invalid 1Password URI for custom credential '{}': {}",
                context_name, e
            ))
        })
    } else if nono::keystore::is_bw_uri(key) {
        nono::keystore::validate_bw_uri(key).map_err(|e| {
            NonoError::ProfileParse(format!(
                "invalid Bitwarden URI for custom credential '{}': {}",
                context_name, e
            ))
        })
    } else if nono::keystore::is_apple_password_uri(key) {
        nono::keystore::validate_apple_password_uri(key).map_err(|e| {
            NonoError::ProfileParse(format!(
                "invalid Apple Passwords URI for custom credential '{}': {}",
                context_name, e
            ))
        })
    } else if nono::keystore::is_keyring_uri(key) {
        nono::keystore::validate_keyring_uri(key).map_err(|e| {
            NonoError::ProfileParse(format!(
                "invalid keyring URI for custom credential '{}': {}",
                context_name, e
            ))
        })
    } else if nono::keystore::is_file_uri(key) {
        nono::keystore::validate_file_uri(key).map_err(|e| {
            NonoError::ProfileParse(format!(
                "invalid file:// URI for custom credential '{}': {}",
                context_name, e
            ))
        })
    } else if nono::keystore::is_cmd_uri(key) {
        nono::keystore::validate_cmd_uri(key).map_err(|e| {
            NonoError::ProfileParse(format!(
                "invalid cmd:// URI for custom credential '{}': {}",
                context_name, e
            ))
        })
    } else if nono::keystore::is_env_uri(key) {
        nono::keystore::validate_env_uri(key).map_err(|e| {
            NonoError::ProfileParse(format!(
                "invalid env:// URI for custom credential '{}': {}",
                context_name, e
            ))
        })
    } else {
        // Validate as keyring account name (alphanumeric + underscore)
        if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(NonoError::ProfileParse(format!(
                "credential_key '{}' for custom credential '{}' must contain only \
                 alphanumeric characters and underscores (or use op:// / bw:// / \
                 apple-password:// / keyring:// / file:// / env:// / cmd:// URI)",
                key, context_name
            )));
        }
        Ok(())
    }
}

/// Env var names nono sets itself; a formatted phantom must not overwrite them.
fn is_reserved_phantom_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("NONO_")
        || matches!(
            upper.as_str(),
            "HTTP_PROXY" | "HTTPS_PROXY" | "NO_PROXY" | "ALL_PROXY" | "NODE_USE_ENV_PROXY"
        )
        || upper.ends_with("_BASE_URL")
}

/// Validate `phantom_format`: template shape, compatible auth mode, and a
/// phantom env var that does not collide with nono's own.
fn validate_phantom_format(name: &str, cred: &CustomCredentialDef) -> Result<()> {
    let Some(ref fmt) = cred.phantom_format else {
        return Ok(());
    };
    nono_proxy::token::PhantomTemplate::parse_route(fmt).map_err(|e| {
        NonoError::ProfileParse(format!(
            "custom credential '{name}': invalid phantom_format: {e}"
        ))
    })?;
    if cred.credential_key.is_none() && cred.auth.is_none() {
        return Err(NonoError::ProfileParse(format!(
            "custom credential '{name}': 'phantom_format' requires 'credential_key' or 'auth' \
             (not valid with 'aws_auth' or 'redeem_phantoms' alone)"
        )));
    }
    let env_name = match (&cred.env_var, &cred.credential_key) {
        (Some(ev), _) => Some(ev.clone()),
        (None, Some(key)) if !key.contains("://") => Some(key.to_uppercase()),
        // Matches the proxy's derivation for OAuth2 jwt-bearer assertion routes.
        (None, None)
            if cred
                .auth
                .as_ref()
                .is_some_and(|a| a.client_assertion.is_some()) =>
        {
            Some(format!("{}_API_KEY", name.to_uppercase()))
        }
        _ => None,
    };
    let Some(ev) = env_name else {
        return Err(NonoError::ProfileParse(format!(
            "custom credential '{name}': 'phantom_format' needs an explicit 'env_var'"
        )));
    };
    if is_reserved_phantom_env_var(&ev) {
        return Err(NonoError::ProfileParse(format!(
            "custom credential '{name}': 'phantom_format' cannot target reserved env var '{ev}'"
        )));
    }
    Ok(())
}

/// Validate a custom credential definition for security issues.
///
/// Checks:
/// - `credential_key` must be alphanumeric + underscores only, or a valid
///   `op://` / `bw://` / `apple-password://` / `keyring://` / `file://` / `env://`
///   / `cmd://` URI
/// - `upstream` must be HTTPS (or HTTP for loopback only)
/// - Mode-specific validation:
///   - `header`: inject_header must be valid HTTP token; effective format (see field doc) must not contain CR/LF
///   - `url_path`: path_pattern required, no CRLF in patterns
///   - `query_param`: query_param_name required, valid query param name
///   - `basic_auth`: no additional required fields
fn validate_custom_credential(name: &str, cred: &CustomCredentialDef) -> Result<()> {
    // Mutual exclusion: aws_auth is incompatible with credential_key and auth.
    if cred.aws_auth.is_some() && (cred.credential_key.is_some() || cred.auth.is_some()) {
        return Err(NonoError::ProfileParse(format!(
            "custom credential '{}' has 'aws_auth' set together with 'credential_key' or 'auth'; \
             aws_auth is mutually exclusive with both — remove the other auth field",
            name
        )));
    }

    // Mutual exclusion: credential_key and auth cannot both be set
    if cred.credential_key.is_some() && cred.auth.is_some() {
        return Err(NonoError::ProfileParse(format!(
            "custom credential '{}' has both 'credential_key' and 'auth' set; \
             these are mutually exclusive — use one or the other",
            name
        )));
    }

    // Mutual exclusion: spiffe is incompatible with credential_key, auth (oauth2), and aws_auth.
    if cred.spiffe.is_some()
        && (cred.credential_key.is_some() || cred.auth.is_some() || cred.aws_auth.is_some())
    {
        return Err(NonoError::ProfileParse(format!(
            "custom credential '{}' has 'spiffe' set together with 'credential_key', 'auth' \
             (oauth2), or 'aws_auth'; spiffe is mutually exclusive with all other auth fields",
            name
        )));
    }

    // aws_auth/spiffe branch to dedicated handlers that never run the
    // phantom-resolution loop, so redeem_phantoms would be silently ignored.
    if !cred.redeem_phantoms.is_empty() && (cred.aws_auth.is_some() || cred.spiffe.is_some()) {
        return Err(NonoError::ProfileParse(format!(
            "custom credential '{}' sets 'redeem_phantoms' together with 'aws_auth' or \
             'spiffe'; those use dedicated intercept handlers that do not resolve caller phantoms, \
             so redeem_phantoms could not be honored — remove one",
            name
        )));
    }

    // At least one auth mechanism must be set
    if cred.credential_key.is_none()
        && cred.auth.is_none()
        && cred.aws_auth.is_none()
        && cred.spiffe.is_none()
        && cred.redeem_phantoms.is_empty()
    {
        return Err(NonoError::ProfileParse(format!(
            "custom credential '{}' must have either 'credential_key', 'auth', 'aws_auth', \
             'spiffe', or 'redeem_phantoms' set",
            name
        )));
    }

    for cred_name in &cred.redeem_phantoms {
        if cred_name.is_empty()
            || !cred_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
        {
            return Err(NonoError::ProfileParse(format!(
                "custom credential '{}' has an invalid 'redeem_phantoms' entry '{}'; \
                 names must be non-empty and contain only [A-Za-z0-9._+-]",
                name, cred_name
            )));
        }
    }

    // Validate inject_header for SPIFFE routes (credential_key has its own validate_header_mode()).
    if let Some(nono_proxy::config::SpiffeAuthConfig::Jwt {
        ref inject_header, ..
    }) = cred.spiffe
    {
        validate_header_name(name, inject_header)?;
    }

    // Validate OAuth2 auth if present
    if let Some(ref auth) = cred.auth {
        validate_oauth2_auth(name, auth)?;
    }

    // Validate aws_auth if present
    if let Some(ref aws) = cred.aws_auth {
        validate_aws_auth(name, aws)?;
        nono_proxy::aws::endpoints::validate_aws_upstream(&cred.upstream, aws)
            .map_err(|e| NonoError::ProfileParse(format!("custom credential '{}': {}", name, e)))?;
    }

    if let Some(ref policy) = cred.endpoint_policy {
        validate_endpoint_policy_operations(
            &format!("custom credential '{name}'"),
            policy,
            &cred.upstream,
            cred.aws_auth.is_some(),
        )?;
    }

    // Validate credential_key if present
    if let Some(ref key) = cred.credential_key {
        validate_credential_key(name, key)?;

        // URI manager references (except env://) cannot be meaningfully
        // uppercased into an env var name, so env_var is required for them.
        // env:// is exempt: the var name is derived from the URI itself.
        if (nono::keystore::is_op_uri(key)
            || nono::keystore::is_bw_uri(key)
            || nono::keystore::is_apple_password_uri(key)
            || nono::keystore::is_keyring_uri(key)
            || nono::keystore::is_file_uri(key)
            || nono::keystore::is_cmd_uri(key))
            && cred.env_var.is_none()
        {
            return Err(NonoError::ProfileParse(format!(
                "env_var is required for custom credential '{}' when credential_key is a URI \
                 manager reference (op://, bw://, apple-password://, keyring://, file://, or \
                 cmd://); set it to the SDK API key env var name (e.g., \"OPENAI_API_KEY\")",
                name
            )));
        }
    }

    // Validate env_var format if specified
    if let Some(ref ev) = cred.env_var {
        if ev.is_empty() {
            return Err(NonoError::ProfileParse(format!(
                "env_var for custom credential '{}' cannot be empty",
                name
            )));
        }
        if !ev.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(NonoError::ProfileParse(format!(
                "env_var '{}' for custom credential '{}' must contain only \
                 alphanumeric characters and underscores",
                ev, name
            )));
        }
    }

    validate_phantom_format(name, cred)?;

    // Validate upstream URL (HTTPS required, HTTP only for loopback)
    validate_upstream_url(&cred.upstream, name)?;

    // Mode-specific validation (only applies to credential_key-based routes,
    // not OAuth2 routes which always inject as Bearer header)
    if cred.credential_key.is_some() {
        match cred.inject_mode {
            InjectMode::Header => {
                validate_header_mode(name, cred)?;
            }
            InjectMode::UrlPath => {
                validate_url_path_mode(name, cred)?;
            }
            InjectMode::QueryParam => {
                validate_query_param_mode(name, cred)?;
            }
            InjectMode::FormParam => {
                validate_form_param_mode(name, cred)?;
            }
            InjectMode::BasicAuth => {
                // No additional required fields for basic_auth mode
                // Credential value is expected to be "username:password" format
            }
        }
    }

    validate_proxy_override(name, cred)?;

    Ok(())
}

fn validate_proxy_override(name: &str, cred: &CustomCredentialDef) -> Result<()> {
    let Some(proxy) = cred.proxy.as_ref() else {
        return Ok(());
    };

    let mode = proxy.inject_mode.as_ref().unwrap_or(&cred.inject_mode);

    match mode {
        InjectMode::Header | InjectMode::BasicAuth => {
            let header = proxy
                .inject_header
                .as_deref()
                .unwrap_or(cred.inject_header.as_str());
            if header.is_empty() {
                return Err(NonoError::ProfileParse(format!(
                    "proxy.inject_header for custom credential '{}' cannot be empty",
                    name
                )));
            }
            if !nono_proxy::config::is_http_header_token(header) {
                return Err(NonoError::ProfileParse(format!(
                    "proxy.inject_header '{}' for custom credential '{}' contains invalid characters; \
                     header names must be valid HTTP tokens (alphanumeric and !#$%&'*+-.^_`|~)",
                    header, name
                )));
            }

            if *mode == InjectMode::Header {
                let parent_resolved = nono_proxy::config::resolved_credential_format(
                    cred.inject_header.as_str(),
                    cred.credential_format.as_deref(),
                );
                let format = proxy
                    .credential_format
                    .as_deref()
                    .unwrap_or(parent_resolved.as_str());
                if format.contains('\r') || format.contains('\n') {
                    return Err(NonoError::ProfileParse(format!(
                        "proxy.credential_format for custom credential '{}' contains invalid CRLF characters; \
                         this could enable header injection attacks",
                        name
                    )));
                }
            }
        }
        InjectMode::UrlPath => {
            let pattern = proxy
                .path_pattern
                .as_deref()
                .or(cred.path_pattern.as_deref())
                .ok_or_else(|| {
                    NonoError::ProfileParse(format!(
                        "proxy.path_pattern is required for custom credential '{}' when effective inject_mode is 'url_path'",
                        name
                    ))
                })?;
            if !pattern.contains("{}") {
                return Err(NonoError::ProfileParse(format!(
                    "proxy.path_pattern '{}' for custom credential '{}' must contain {{}} placeholder",
                    pattern, name
                )));
            }
            if pattern.contains('\r') || pattern.contains('\n') {
                return Err(NonoError::ProfileParse(format!(
                    "proxy.path_pattern for custom credential '{}' contains invalid CRLF characters",
                    name
                )));
            }

            if let Some(replacement) = proxy
                .path_replacement
                .as_deref()
                .or(cred.path_replacement.as_deref())
            {
                if !replacement.contains("{}") {
                    return Err(NonoError::ProfileParse(format!(
                        "proxy.path_replacement '{}' for custom credential '{}' must contain {{}} placeholder",
                        replacement, name
                    )));
                }
                if replacement.contains('\r') || replacement.contains('\n') {
                    return Err(NonoError::ProfileParse(format!(
                        "proxy.path_replacement for custom credential '{}' contains invalid CRLF characters",
                        name
                    )));
                }
            }
        }
        InjectMode::QueryParam => {
            let param_name = proxy
                .query_param_name
                .as_deref()
                .or(cred.query_param_name.as_deref())
                .ok_or_else(|| {
                    NonoError::ProfileParse(format!(
                        "proxy.query_param_name is required for custom credential '{}' when effective inject_mode is 'query_param'",
                        name
                    ))
                })?;

            if param_name.is_empty() {
                return Err(NonoError::ProfileParse(format!(
                    "proxy.query_param_name for custom credential '{}' cannot be empty",
                    name
                )));
            }
            if !param_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(NonoError::ProfileParse(format!(
                    "proxy.query_param_name '{}' for custom credential '{}' must contain only \
                     alphanumeric characters, underscores, and hyphens",
                    param_name, name
                )));
            }
        }
        InjectMode::FormParam => {
            let param_name = proxy
                .form_param_name
                .as_deref()
                .or(cred.form_param_name.as_deref())
                .ok_or_else(|| {
                    NonoError::ProfileParse(format!(
                        "proxy.form_param_name is required for custom credential '{}' when effective inject_mode is 'form_param'",
                        name
                    ))
                })?;

            if param_name.is_empty() {
                return Err(NonoError::ProfileParse(format!(
                    "proxy.form_param_name for custom credential '{}' cannot be empty",
                    name
                )));
            }
            if !param_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(NonoError::ProfileParse(format!(
                    "proxy.form_param_name '{}' for custom credential '{}' must contain only \
                     alphanumeric characters, underscores, and hyphens",
                    param_name, name
                )));
            }
        }
    }

    Ok(())
}

/// Validate OAuth2 client_credentials auth configuration.
///
/// Checks:
/// - `token_url` must be HTTPS (or HTTP for loopback addresses)
/// - `client_id` must not be empty
/// - `client_secret` must not be empty and must be a credential reference
///   (env://, file://, op://, bw://, apple-password://) or plain value
/// - `extra_params` must not repeat a parameter nono sets
fn validate_oauth2_auth(name: &str, auth: &OAuth2Config) -> Result<()> {
    // Validate token_url — same rules as upstream URL (HTTPS or loopback HTTP)
    validate_upstream_url(&auth.token_url, &format!("{}/auth.token_url", name))?;
    nono_proxy::config::validate_oauth2_extra_params(&auth.extra_params)
        .map_err(|e| NonoError::ProfileParse(format!("custom credential '{}': {}", name, e)))?;

    // When using client_assertion, client_id/client_secret are not required,
    // but the assertion config itself must have valid fields.
    if let Some(ref assertion) = auth.client_assertion {
        if !auth.client_id.is_empty() || !auth.client_secret.is_empty() {
            return Err(NonoError::ProfileParse(format!(
                "auth.client_assertion for custom credential '{}' is mutually exclusive with client_id/client_secret",
                name
            )));
        }
        match assertion {
            nono_proxy::config::ClientAssertionConfig::SpiffeJwt {
                workload_api_socket,
                audience,
                ..
            } => {
                if workload_api_socket.is_empty() {
                    return Err(NonoError::ProfileParse(format!(
                        "auth.client_assertion.workload_api_socket for custom credential '{}' cannot be empty",
                        name
                    )));
                }
                if audience.is_empty() {
                    return Err(NonoError::ProfileParse(format!(
                        "auth.client_assertion.audience for custom credential '{}' cannot be empty",
                        name
                    )));
                }
            }
        }
    } else {
        if auth.client_id.is_empty() {
            return Err(NonoError::ProfileParse(format!(
                "auth.client_id for custom credential '{}' cannot be empty",
                name
            )));
        }
        if auth.client_secret.is_empty() {
            return Err(NonoError::ProfileParse(format!(
                "auth.client_secret for custom credential '{}' cannot be empty",
                name
            )));
        }
    }

    Ok(())
}

/// `operations` rules need `aws_auth` or an AWS upstream and must use the
/// restricted glob charset. Warns when a default-allow policy has no
/// deny/approve rule that matches `Unknown`, since an unidentifiable request
/// would then be allowed.
fn validate_endpoint_policy_operations(
    subject: &str,
    policy: &nono_proxy::config::EndpointPolicyConfig,
    upstream: &str,
    has_aws_auth: bool,
) -> Result<()> {
    let mut has_operations = false;
    for rule in policy
        .deny
        .iter()
        .chain(&policy.approve)
        .chain(&policy.allow)
    {
        let Some(ops) = &rule.operations else {
            continue;
        };
        has_operations = true;
        nono_proxy::aws::endpoints::validate_operations_upstream(upstream, has_aws_auth)
            .map_err(|e| NonoError::ProfileParse(format!("{subject}: {e}")))?;
        nono_proxy::config::compile_operation_globs(ops)
            .map_err(|e| NonoError::ProfileParse(format!("{subject}: {e}")))?;
    }
    if has_operations
        && policy.default.decision == nono_proxy::config::EndpointPolicyDecision::Allow
    {
        let unknown_restricted = policy
            .deny
            .iter()
            .chain(&policy.approve)
            .filter_map(|r| r.operations.as_ref())
            .any(|ops| nono_proxy::config::operations_match_unknown(ops));
        if !unknown_restricted {
            tracing::warn!(
                "{} uses default: allow with operations rules but nothing \
                 denies or approves the 'Unknown' operation; requests whose operation cannot \
                 be determined will be allowed. Prefer default: deny with allow rules.",
                subject
            );
        }
    }
    Ok(())
}

/// Validate AWS SigV4 signing configuration subfields.
///
/// - `profile`: non-empty, no whitespace (whitespace breaks the AWS INI config
///   parser; see aws/aws-cli#2806). Mixed case is allowed — profile names are
///   case-sensitive.
/// - `region` / `service`: non-empty, lowercase, no whitespace. The SigV4
///   credential scope requires lowercase region and service codes.
fn validate_aws_auth(name: &str, aws: &nono_proxy::config::AwsAuthConfig) -> Result<()> {
    if let Some(ref profile) = aws.profile
        && (profile.is_empty() || profile.contains(char::is_whitespace))
    {
        return Err(NonoError::ProfileParse(format!(
            "aws_auth.profile for custom credential '{}' must be a non-empty string \
             with no whitespace; omit the field to use the default credential chain",
            name
        )));
    }

    if let Some(ref profiles) = aws.profiles {
        if aws.profile.is_some() {
            return Err(NonoError::ProfileParse(format!(
                "custom credential '{}' cannot set both aws_auth.profile and \
                 aws_auth.profiles; list every allowed profile in profiles",
                name
            )));
        }
        nono_proxy::config::validate_aws_auth_profiles(profiles)
            .map_err(|e| NonoError::ProfileParse(format!("custom credential '{}': {}", name, e)))?;
    }

    if let Some(ref region) = aws.region
        && (region.is_empty()
            || region.contains(char::is_whitespace)
            || region.chars().any(|c| c.is_uppercase()))
    {
        return Err(NonoError::ProfileParse(format!(
            "aws_auth.region for custom credential '{}' must be a non-empty, \
             lowercase string with no whitespace (e.g., \"us-east-1\")",
            name
        )));
    }

    if let Some(ref service) = aws.service
        && (service.is_empty()
            || service.contains(char::is_whitespace)
            || service.chars().any(|c| c.is_uppercase()))
    {
        return Err(NonoError::ProfileParse(format!(
            "aws_auth.service for custom credential '{}' must be a non-empty, \
             lowercase string with no whitespace (e.g., \"bedrock\", \"s3\")",
            name
        )));
    }

    Ok(())
}

/// Validate header injection mode fields.
/// Validate a single header name: non-empty, valid HTTP token characters only.
fn validate_header_name(cred_name: &str, header: &str) -> Result<()> {
    if header.is_empty() {
        return Err(NonoError::ProfileParse(format!(
            "inject_header for custom credential '{}' cannot be empty",
            cred_name
        )));
    }
    if !nono_proxy::config::is_http_header_token(header) {
        return Err(NonoError::ProfileParse(format!(
            "inject_header '{}' for custom credential '{}' contains invalid characters; \
             header names must be valid HTTP tokens (alphanumeric and !#$%&'*+-.^_`|~)",
            header, cred_name
        )));
    }
    Ok(())
}

fn validate_header_mode(name: &str, cred: &CustomCredentialDef) -> Result<()> {
    // Validate inject_header
    if cred.inject_header.is_empty() {
        return Err(NonoError::ProfileParse(format!(
            "inject_header for custom credential '{}' cannot be empty",
            name
        )));
    }
    if !nono_proxy::config::is_http_header_token(&cred.inject_header) {
        return Err(NonoError::ProfileParse(format!(
            "inject_header '{}' for custom credential '{}' contains invalid characters; \
             header names must be valid HTTP tokens (alphanumeric and !#$%&'*+-.^_`|~)",
            cred.inject_header, name
        )));
    }

    // Validate effective credential_format (no CRLF injection)
    let effective_format = nono_proxy::config::resolved_credential_format(
        cred.inject_header.as_str(),
        cred.credential_format.as_deref(),
    );
    if effective_format.contains('\r') || effective_format.contains('\n') {
        return Err(NonoError::ProfileParse(format!(
            "credential_format for custom credential '{}' contains invalid CRLF characters; \
             this could enable header injection attacks",
            name
        )));
    }

    Ok(())
}

/// Validate URL path injection mode fields.
fn validate_url_path_mode(name: &str, cred: &CustomCredentialDef) -> Result<()> {
    // path_pattern is required for url_path mode
    let pattern = cred.path_pattern.as_ref().ok_or_else(|| {
        NonoError::ProfileParse(format!(
            "path_pattern is required for custom credential '{}' with inject_mode 'url_path'",
            name
        ))
    })?;

    // Pattern must contain {} placeholder
    if !pattern.contains("{}") {
        return Err(NonoError::ProfileParse(format!(
            "path_pattern '{}' for custom credential '{}' must contain {{}} placeholder for the token",
            pattern, name
        )));
    }

    // No CRLF in pattern
    if pattern.contains('\r') || pattern.contains('\n') {
        return Err(NonoError::ProfileParse(format!(
            "path_pattern for custom credential '{}' contains invalid CRLF characters",
            name
        )));
    }

    // Validate path_replacement if specified
    if let Some(replacement) = &cred.path_replacement {
        if !replacement.contains("{}") {
            return Err(NonoError::ProfileParse(format!(
                "path_replacement '{}' for custom credential '{}' must contain {{}} placeholder",
                replacement, name
            )));
        }
        if replacement.contains('\r') || replacement.contains('\n') {
            return Err(NonoError::ProfileParse(format!(
                "path_replacement for custom credential '{}' contains invalid CRLF characters",
                name
            )));
        }
    }

    Ok(())
}

/// Validate query parameter injection mode fields.
fn validate_query_param_mode(name: &str, cred: &CustomCredentialDef) -> Result<()> {
    // query_param_name is required for query_param mode
    let param_name = cred.query_param_name.as_ref().ok_or_else(|| {
        NonoError::ProfileParse(format!(
            "query_param_name is required for custom credential '{}' with inject_mode 'query_param'",
            name
        ))
    })?;

    // Validate query param name (alphanumeric + underscore + hyphen)
    if param_name.is_empty() {
        return Err(NonoError::ProfileParse(format!(
            "query_param_name for custom credential '{}' cannot be empty",
            name
        )));
    }
    if !param_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(NonoError::ProfileParse(format!(
            "query_param_name '{}' for custom credential '{}' must contain only \
             alphanumeric characters, underscores, and hyphens",
            param_name, name
        )));
    }

    Ok(())
}

/// Validate form body parameter injection mode fields.
fn validate_form_param_mode(name: &str, cred: &CustomCredentialDef) -> Result<()> {
    let param_name = cred.form_param_name.as_ref().ok_or_else(|| {
        NonoError::ProfileParse(format!(
            "form_param_name is required for custom credential '{}' with inject_mode 'form_param'",
            name
        ))
    })?;

    if param_name.is_empty() {
        return Err(NonoError::ProfileParse(format!(
            "form_param_name for custom credential '{}' cannot be empty",
            name
        )));
    }
    if !param_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(NonoError::ProfileParse(format!(
            "form_param_name '{}' for custom credential '{}' must contain only \
             alphanumeric characters, underscores, and hyphens",
            param_name, name
        )));
    }

    Ok(())
}

/// Validate an upstream URL for security.
///
/// HTTP is only allowed for loopback addresses:
/// - `localhost` (hostname)
/// - `127.0.0.0/8` (IPv4 loopback range)
/// - `::1` (IPv6 loopback)
/// - `0.0.0.0` (unspecified IPv4, binds to all interfaces)
/// - `::` (unspecified IPv6)
fn validate_upstream_url(url: &str, service_name: &str) -> Result<()> {
    let parsed = url::Url::parse(url).map_err(|e| {
        NonoError::ProfileParse(format!(
            "Invalid upstream URL for custom credential '{}': {}",
            service_name, e
        ))
    })?;

    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            // For IPv6 addresses, url::Url returns the address in host()
            // but host_str() may include brackets. We need to handle both cases.
            let is_loopback = match parsed.host() {
                Some(url::Host::Ipv4(ip)) => ip.is_loopback() || ip.is_unspecified(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback() || ip.is_unspecified(),
                Some(url::Host::Domain(domain)) => domain == "localhost",
                None => false,
            };

            if is_loopback {
                Ok(())
            } else {
                Err(NonoError::ProfileParse(format!(
                    "Upstream URL for custom credential '{}' must use HTTPS \
                     (HTTP only allowed for loopback addresses): {}",
                    service_name, url
                )))
            }
        }
        scheme => Err(NonoError::ProfileParse(format!(
            "Upstream URL for custom credential '{}' must use HTTPS, got scheme '{}': {}",
            service_name, scheme, url
        ))),
    }
}

/// Validate all custom credentials in a profile.
fn validate_profile_custom_credentials(profile: &Profile) -> Result<()> {
    for (name, cred) in &profile.network.custom_credentials {
        validate_custom_credential(name, cred)?;
    }
    Ok(())
}

/// Map capability-manifest `credentials[]` into the CLI activation list and
/// custom route map used by the reverse proxy.
///
/// Every entry's name is added to the activation list. Entries whose names are
/// **not** built-in network-policy services are converted into
/// [`CustomCredentialDef`] (the inverse of `profile show --format manifest`)
/// and validated with the same rules as profile `custom_credentials`.
///
/// Built-in names keep embedded network-policy routes — inline
/// upstream/source fields on those entries are ignored so built-in behavior is
/// unchanged.
#[must_use = "manifest credential mapping result must be handled"]
pub(crate) fn credentials_from_manifest(
    credentials: &[nono::manifest::Credential],
    builtin_credential_names: &HashSet<String>,
) -> Result<(Vec<String>, HashMap<String, CustomCredentialDef>)> {
    let mut names = Vec::with_capacity(credentials.len());
    let mut custom = HashMap::new();

    for cred in credentials {
        let name = cred.name.as_str().to_string();
        if names.iter().any(|existing| existing == &name) {
            return Err(NonoError::ConfigParse(format!(
                "duplicate credential name '{name}' in manifest credentials[]"
            )));
        }
        names.push(name.clone());

        if builtin_credential_names.contains(&name) {
            continue;
        }

        let custom_def = custom_credential_from_manifest_entry(cred);
        validate_custom_credential(&name, &custom_def)?;
        custom.insert(name, custom_def);
    }

    Ok((names, custom))
}

/// Convert one manifest credential entry into a profile-side custom route.
///
/// Manifest credentials always carry a static `source` (OAuth2 / aws_auth /
/// spiffe are not representable in the capability-manifest schema yet).
fn custom_credential_from_manifest_entry(cred: &nono::manifest::Credential) -> CustomCredentialDef {
    let (
        inject_mode,
        inject_header,
        credential_format,
        path_pattern,
        path_replacement,
        query_param_name,
        form_param_name,
    ) = match &cred.inject {
        Some(inject) => {
            let inject_mode = match inject.mode {
                nono::manifest::InjectMode::Header => InjectMode::Header,
                nono::manifest::InjectMode::UrlPath => InjectMode::UrlPath,
                nono::manifest::InjectMode::QueryParam => InjectMode::QueryParam,
                nono::manifest::InjectMode::FormParam => InjectMode::FormParam,
                nono::manifest::InjectMode::BasicAuth => InjectMode::BasicAuth,
            };
            (
                inject_mode,
                inject.header.clone(),
                Some(inject.format.clone()),
                inject.path_pattern.clone(),
                inject.path_replacement.clone(),
                inject.query_param_name.clone(),
                inject.form_param_name.clone(),
            )
        }
        None => (
            InjectMode::Header,
            default_inject_header(),
            None,
            None,
            None,
            None,
            None,
        ),
    };

    let endpoint_rules = cred
        .endpoint_rules
        .iter()
        .map(|rule| nono_proxy::config::EndpointRule {
            method: rule.method.as_str().to_string(),
            path: rule.path.as_str().into(),
        })
        .collect();

    CustomCredentialDef {
        upstream: cred.upstream.as_str().to_string(),
        credential_key: Some(cred.source.as_str().to_string()),
        redeem_phantoms: Vec::new(),
        auth: None,
        inject_mode,
        inject_header,
        credential_format,
        path_pattern,
        path_replacement,
        query_param_name,
        form_param_name,
        proxy: None,
        env_var: cred
            .env_var
            .as_ref()
            .map(|value| value.as_str().to_string()),
        phantom_format: None,
        endpoint_rules,
        endpoint_policy: None,
        tls_ca: None,
        tls_client_cert: None,
        tls_client_key: None,
        aws_auth: None,
        spiffe: None,
        rate_limit: None,
    }
}

#[must_use = "network.no_proxy validation result must be handled"]
fn validate_profile_no_proxy(profile: &Profile) -> Result<()> {
    for entry in &profile.network.no_proxy {
        nono_proxy::config::validate_no_proxy_entry(entry).map_err(|err| match err {
            nono_proxy::ProxyError::Config(message) => NonoError::ProfileParse(format!(
                "network.no_proxy entry '{entry}' is invalid: {message}"
            )),
            other => NonoError::ProfileParse(format!(
                "network.no_proxy entry '{entry}' is invalid: {other}"
            )),
        })?;
    }

    validate_no_proxy_allow_domain_conflicts(
        &profile.network.no_proxy,
        &profile.network.allow_domain,
    )
}

/// Reject out-of-range `diagnostics.network_denial_audit` values at load time,
/// so a bad profile fails fast instead of at launch.
fn validate_profile_network_denial_audit(profile: &Profile) -> Result<()> {
    NetworkDenialAuditLimits::resolve(profile.diagnostics.network_denial_audit, None, None)
        .map(|_| ())
}

/// Validate `environment.allow_vars`/`deny_vars` and
/// `diagnostics.redaction.extra_env_vars` glob patterns.
fn validate_profile_env_var_patterns(profile: &Profile) -> Result<()> {
    let redaction_vars = &profile.diagnostics.redaction.extra_env_vars;
    if !redaction_vars.is_empty()
        && let Some(err) = crate::exec_strategy::validate_env_var_patterns(
            redaction_vars,
            "diagnostics.redaction.extra_env_vars",
        )
    {
        return Err(NonoError::ProfileParse(err));
    }
    let Some(env_config) = profile.environment.as_ref() else {
        return Ok(());
    };
    if let Some(allow_vars) = env_config.allow_vars.as_ref()
        && let Some(err) = crate::exec_strategy::validate_env_var_patterns(allow_vars, "allow_vars")
    {
        return Err(NonoError::ProfileParse(err));
    }
    if !env_config.deny_vars.is_empty()
        && let Some(err) =
            crate::exec_strategy::validate_env_var_patterns(&env_config.deny_vars, "deny_vars")
    {
        return Err(NonoError::ProfileParse(err));
    }
    Ok(())
}

/// Validate `network.allow_domain`/`deny_domain` hostname patterns, and
/// `operations` rules in `allow_domain` endpoint policies.
fn validate_profile_domain_patterns(profile: &Profile) -> Result<()> {
    for entry in &profile.network.allow_domain {
        nono::net_filter::validate_host_pattern(entry.domain()).map_err(|err| {
            NonoError::ProfileParse(format!("network.allow_domain entry invalid: {err}"))
        })?;
        if let AllowDomainEntry::WithEndpoints {
            domain,
            endpoint_policy: Some(policy),
            ..
        } = entry
        {
            validate_endpoint_policy_operations(
                &format!("network.allow_domain entry '{domain}'"),
                &policy.to_proxy(),
                &format!("https://{domain}"),
                false,
            )?;
        }
    }
    for pattern in &profile.network.deny_domain {
        nono::net_filter::validate_host_pattern(pattern).map_err(|err| {
            NonoError::ProfileParse(format!("network.deny_domain entry invalid: {err}"))
        })?;
    }
    Ok(())
}

#[must_use = "network.no_proxy allow_domain conflict validation result must be handled"]
pub(crate) fn validate_no_proxy_allow_domain_conflicts(
    no_proxy: &[String],
    allow_domain: &[AllowDomainEntry],
) -> Result<()> {
    for allow_entry in allow_domain {
        let domain = allow_entry.domain();
        for no_proxy_entry in no_proxy {
            if nono_proxy::config::no_proxy_entry_overlaps_host_pattern(no_proxy_entry, domain) {
                return Err(NonoError::ProfileParse(format!(
                    "network.no_proxy entry '{no_proxy_entry}' conflicts with \
                     network.allow_domain entry '{domain}': allow_domain traffic must \
                     go through the proxy allowlist/L7 route, not bypass it"
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_open_url_config(config: &OpenUrlConfig) -> Result<()> {
    for origin in &config.allow_origins {
        if origin.trim().is_empty() || origin.contains('\0') {
            return Err(NonoError::ProfileParse(
                "open_urls.allow_origins entries must be non-empty and must not contain NUL"
                    .to_string(),
            ));
        }
        let parsed = url::Url::parse(origin).map_err(|e| {
            NonoError::ProfileParse(format!(
                "open_urls.allow_origins entry '{origin}' is not a valid URL origin: {e}"
            ))
        })?;
        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            return Err(NonoError::ProfileParse(format!(
                "open_urls.allow_origins entry '{origin}' must use http or https"
            )));
        }
        if parsed.host_str().is_none() {
            return Err(NonoError::ProfileParse(format!(
                "open_urls.allow_origins entry '{origin}' must include a host"
            )));
        }
    }
    Ok(())
}

fn validate_credential_capture_entries(profile: &Profile) -> Result<()> {
    for (name, entry) in &profile.credential_capture {
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(NonoError::ProfileParse(format!(
                "credential_capture entry '{name}' must contain only alphanumeric characters and underscores"
            )));
        }
        let has_command = !entry.command.is_empty();
        let has_provider = entry.provider.is_some();
        if has_command == has_provider {
            return Err(NonoError::ProfileParse(format!(
                "credential_capture entry '{name}' must include exactly one of 'command' or 'provider'"
            )));
        }
        for part in &entry.command {
            if part.is_empty() || part.contains('\0') {
                return Err(NonoError::ProfileParse(format!(
                    "credential_capture entry '{name}' contains an empty or NUL-bearing command argument"
                )));
            }
        }
        if let Some(provider) = &entry.provider {
            if provider.command.is_empty() {
                return Err(NonoError::ProfileParse(format!(
                    "credential_capture entry '{name}' provider.command must not be empty"
                )));
            }
            for part in &provider.command {
                if part.is_empty() || part.contains('\0') {
                    return Err(NonoError::ProfileParse(format!(
                        "credential_capture entry '{name}' provider.command contains an empty or NUL-bearing argument"
                    )));
                }
            }
            if !provider.config.is_null() && !provider.config.is_object() {
                return Err(NonoError::ProfileParse(format!(
                    "credential_capture entry '{name}' provider.config must be a JSON object"
                )));
            }
        }
        if matches!(entry.timeout_secs, Some(0)) {
            return Err(NonoError::ProfileParse(format!(
                "credential_capture entry '{name}' timeout_secs must be greater than zero"
            )));
        }
        if entry.timeout_secs.is_some_and(|secs| secs > 300) {
            return Err(NonoError::ProfileParse(format!(
                "credential_capture entry '{name}' timeout_secs must be <= 300"
            )));
        }
        if entry.ttl_secs.is_some_and(|secs| secs > 3600) {
            return Err(NonoError::ProfileParse(format!(
                "credential_capture entry '{name}' ttl_secs must be <= 3600"
            )));
        }
        if entry.cache_ttl_secs.is_some_and(|secs| secs > 3600) {
            return Err(NonoError::ProfileParse(format!(
                "credential_capture entry '{name}' cache_ttl_secs must be <= 3600"
            )));
        }
        if entry.ttl_secs.is_some()
            && entry.cache_ttl_secs.is_some()
            && entry.ttl_secs != entry.cache_ttl_secs
        {
            return Err(NonoError::ProfileParse(format!(
                "credential_capture entry '{name}' must not set conflicting ttl_secs and cache_ttl_secs values"
            )));
        }
        if let Some(pattern) = &entry.cache_path_regex {
            if pattern.is_empty() || pattern.contains('\0') {
                return Err(NonoError::ProfileParse(format!(
                    "credential_capture entry '{name}' cache_path_regex must be non-empty and must not contain NUL"
                )));
            }
            regex::Regex::new(pattern).map_err(|err| {
                NonoError::ProfileParse(format!(
                    "credential_capture entry '{name}' cache_path_regex is invalid: {err}"
                ))
            })?;
        }
        let output_format = match &entry.output {
            CredentialCaptureOutput::Format(format) => *format,
            CredentialCaptureOutput::Config(config) => {
                if config.format != CredentialCaptureOutputFormat::Json {
                    return Err(NonoError::ProfileParse(format!(
                        "credential_capture entry '{name}' output object form is only supported with format json"
                    )));
                }
                if config.format == CredentialCaptureOutputFormat::Json
                    && config.allow_headers.is_empty()
                {
                    return Err(NonoError::ProfileParse(format!(
                        "credential_capture entry '{name}' output.allow_headers must be non-empty when output.format is json"
                    )));
                }
                for header in &config.allow_headers {
                    if !is_safe_capture_header_name(header) {
                        return Err(NonoError::ProfileParse(format!(
                            "credential_capture entry '{name}' output.allow_headers contains invalid or forbidden HTTP header name '{header}'"
                        )));
                    }
                }
                config.format
            }
        };
        if output_format == CredentialCaptureOutputFormat::Json
            && matches!(entry.output, CredentialCaptureOutput::Format(_))
        {
            return Err(NonoError::ProfileParse(format!(
                "credential_capture entry '{name}' output json must use object form with allow_headers"
            )));
        }
        if let Some(interaction) = &entry.interaction
            && let Some(open_urls) = &interaction.open_urls
        {
            validate_open_url_config(open_urls)?;
        }
    }

    Ok(())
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

fn validate_credential_capture_references(profile: &Profile) -> Result<()> {
    for (route_name, cred) in &profile.network.custom_credentials {
        let Some(key) = cred.credential_key.as_deref() else {
            continue;
        };
        if !nono::keystore::is_cmd_uri(key) {
            continue;
        }
        let name = key.strip_prefix("cmd://").unwrap_or("");
        let Some(entry) = profile.credential_capture.get(name) else {
            return Err(NonoError::ProfileParse(format!(
                "custom credential '{route_name}' references '{key}' but credential_capture.{name} is not defined"
            )));
        };
        if credential_capture_entry_output_format(entry) == CredentialCaptureOutputFormat::Json
            && !matches!(cred.inject_mode, InjectMode::Header | InjectMode::BasicAuth)
        {
            return Err(NonoError::ProfileParse(format!(
                "custom credential '{route_name}' uses credential_capture.{name} JSON output, which is only supported with header-style injection"
            )));
        }
    }

    Ok(())
}

fn credential_capture_entry_output_format(
    entry: &CredentialCaptureEntry,
) -> CredentialCaptureOutputFormat {
    match &entry.output {
        CredentialCaptureOutput::Format(format) => *format,
        CredentialCaptureOutput::Config(config) => config.format,
    }
}

fn validate_credential_capture_resolved(profile: &Profile) -> Result<()> {
    validate_credential_capture_entries(profile)?;
    validate_credential_capture_references(profile)
}

fn validate_profile_tls_intercept(profile: &Profile) -> Result<()> {
    let Some(tls) = &profile.network.tls_intercept else {
        return Ok(());
    };
    if let Some(value) = &tls.ca_validity {
        parse_tls_duration("network.tls_intercept.ca_validity", value)?;
    }
    if let Some(value) = &tls.leaf_validity {
        parse_tls_duration("network.tls_intercept.leaf_validity", value)?;
    }
    for env_var in &tls.ca_env_vars {
        nono::validate_destination_env_var(env_var).map_err(|err| {
            NonoError::ProfileParse(format!(
                "invalid network.tls_intercept.ca_env_vars entry '{env_var}': {err}"
            ))
        })?;
    }
    Ok(())
}

pub(crate) fn parse_tls_duration(field: &str, value: &str) -> Result<std::time::Duration> {
    let value = value.trim();
    if value.is_empty() {
        return Err(NonoError::ProfileParse(format!(
            "{field} must not be empty"
        )));
    }
    let (number, multiplier) = match value.as_bytes().last().copied() {
        Some(b's') => (&value[..value.len() - 1], 1_u64),
        Some(b'm') => (&value[..value.len() - 1], 60_u64),
        Some(b'h') => (&value[..value.len() - 1], 60 * 60),
        Some(b'd') => (&value[..value.len() - 1], 24 * 60 * 60),
        Some(byte) if byte.is_ascii_digit() => (value, 1_u64),
        _ => {
            return Err(NonoError::ProfileParse(format!(
                "{field} must be a positive duration like 30s, 15m, 24h, or 1d"
            )));
        }
    };
    let amount = number.parse::<u64>().map_err(|_| {
        NonoError::ProfileParse(format!(
            "{field} must be a positive duration like 30s, 15m, 24h, or 1d"
        ))
    })?;
    if amount == 0 {
        return Err(NonoError::ProfileParse(format!(
            "{field} must be greater than zero"
        )));
    }
    let secs = amount
        .checked_mul(multiplier)
        .ok_or_else(|| NonoError::ProfileParse(format!("{field} is too large: {value}")))?;
    Ok(std::time::Duration::from_secs(secs))
}

/// Validate env_credentials keys in a profile.
///
/// Keys can be keyring account names, `op://` URIs, `bw://` URIs,
/// `apple-password://` URIs, `keyring://` URIs, `env://` URIs, or `file://` URIs.
/// Keyring account names are validated at load time by the keyring crate itself,
/// but URI entries need structural validation upfront.
fn validate_env_credential_keys(profile: &Profile) -> Result<()> {
    for (key, value) in &profile.env_credentials.mappings {
        if nono::keystore::is_op_uri(key) {
            nono::keystore::validate_op_uri(key).map_err(|e| {
                NonoError::ProfileParse(format!("invalid 1Password URI in env_credentials: {}", e))
            })?;
        } else if nono::keystore::is_bw_uri(key) {
            nono::keystore::validate_bw_uri(key).map_err(|e| {
                NonoError::ProfileParse(format!("invalid Bitwarden URI in env_credentials: {}", e))
            })?;
        } else if nono::keystore::is_apple_password_uri(key) {
            nono::keystore::validate_apple_password_uri(key).map_err(|e| {
                NonoError::ProfileParse(format!(
                    "invalid Apple Passwords URI in env_credentials: {}",
                    e
                ))
            })?;
        } else if nono::keystore::is_keyring_uri(key) {
            nono::keystore::validate_keyring_uri(key).map_err(|e| {
                NonoError::ProfileParse(format!("invalid keyring URI in env_credentials: {}", e))
            })?;
        } else if nono::keystore::is_env_uri(key) {
            nono::keystore::validate_env_uri(key).map_err(|e| {
                NonoError::ProfileParse(format!("invalid env:// URI in env_credentials: {}", e))
            })?;
        } else if nono::keystore::is_file_uri(key) {
            nono::keystore::validate_file_uri(key).map_err(|e| {
                NonoError::ProfileParse(format!("invalid file:// URI in env_credentials: {}", e))
            })?;
        }
        // Validate destination env var name against dangerous blocklist
        nono::validate_destination_env_var(value).map_err(|e| {
            NonoError::ProfileParse(format!(
                "invalid destination env var '{value}' in env_credentials: {e}"
            ))
        })?;
    }
    Ok(())
}

/// Three-state value used for inheritable profile fields.
///
/// - `Inherit`: field was absent in the child profile, so keep the base value
/// - `Clear`: field was explicitly set to `null`, so remove the base value
/// - `Set(T)`: field was provided with a concrete override value
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum InheritableValue<T> {
    #[default]
    Inherit,
    Clear,
    Set(T),
}

impl<T> InheritableValue<T> {
    fn merge(self, base: Self) -> Self {
        match self {
            Self::Inherit => base,
            Self::Clear => Self::Clear,
            Self::Set(value) => Self::Set(value),
        }
    }

    pub fn as_ref(&self) -> Option<&T> {
        match self {
            Self::Set(value) => Some(value),
            Self::Inherit | Self::Clear => None,
        }
    }

    /// Returns `true` if this value is `Inherit` (absent in the source JSON).
    ///
    /// Used with `#[serde(skip_serializing_if)]` to omit inherited fields
    /// from serialized output, preserving the distinction between absent
    /// (inherit) and explicit null (clear).
    pub fn is_inherit(&self) -> bool {
        matches!(self, Self::Inherit)
    }
}

impl<T> Serialize for InheritableValue<T>
where
    T: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Set(value) => value.serialize(serializer),
            Self::Clear => serializer.serialize_none(),
            // Inherit should be skipped via skip_serializing_if.
            // If serialize is called anyway, emit null as a safe fallback.
            Self::Inherit => serializer.serialize_none(),
        }
    }
}

impl<'de, T> Deserialize<'de> for InheritableValue<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match Option::<T>::deserialize(deserializer)? {
            Some(value) => Ok(Self::Set(value)),
            None => Ok(Self::Clear),
        }
    }
}

/// An entry in the `allow_domain` array.
///
/// Can be either a plain hostname string (backward compatible, CONNECT tunnel)
/// or an object with a domain and endpoint rules (requires TLS interception
/// for L7 method+path filtering).
///
/// Unknown keys are rejected, so a misspelled `endpoint_policy` cannot turn
/// the entry into an unrestricted domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    untagged,
    deny_unknown_fields,
    expecting = "a domain string, or an object with `domain` and optionally one of `endpoints` or `endpoint_policy` (no other keys)"
)]
pub enum AllowDomainEntry {
    /// Plain hostname — allowed via CONNECT tunnel without L7 inspection.
    Plain(String),
    /// Domain with endpoint restrictions — requires TLS interception.
    /// When `endpoints` is non-empty, only matching method+path combinations
    /// are allowed (default-deny).
    WithEndpoints {
        domain: String,
        /// Allow-list shorthand: matching requests are allowed, everything
        /// else is denied. Mutually exclusive with `endpoint_policy`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        endpoints: Vec<nono_proxy::config::EndpointRule>,
        /// Explicit `allow`/`deny`/`approve` policy, the same shape credential
        /// routes use. Mutually exclusive with `endpoints`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoint_policy: Option<AllowDomainEndpointPolicy>,
    },
}

/// `endpoint_policy` on an `allow_domain` entry. The same shape as a credential
/// route's policy, except that an omitted `default` stays unset so profile
/// inheritance can tell it apart from an explicit one; it means `deny` when
/// the policy is enforced.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowDomainEndpointPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<nono_proxy::config::EndpointPolicyDefault>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<nono_proxy::config::EndpointPolicyRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approve: Vec<nono_proxy::config::EndpointPolicyRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<nono_proxy::config::EndpointPolicyRule>,
}

impl AllowDomainEndpointPolicy {
    /// The policy the proxy enforces.
    #[must_use]
    pub fn to_proxy(&self) -> nono_proxy::config::EndpointPolicyConfig {
        nono_proxy::config::EndpointPolicyConfig {
            default: self.default.clone().unwrap_or_default(),
            deny: self.deny.clone(),
            approve: self.approve.clone(),
            allow: self.allow.clone(),
        }
    }
}

impl From<nono_proxy::config::EndpointPolicyConfig> for AllowDomainEndpointPolicy {
    fn from(policy: nono_proxy::config::EndpointPolicyConfig) -> Self {
        Self {
            default: Some(policy.default),
            deny: policy.deny,
            approve: policy.approve,
            allow: policy.allow,
        }
    }
}

impl AllowDomainEntry {
    /// Extract the domain/hostname regardless of variant.
    pub fn domain(&self) -> &str {
        match self {
            Self::Plain(s) => s,
            Self::WithEndpoints { domain, .. } => domain,
        }
    }

    /// `true` when the entry restricts method+path and so needs TLS
    /// interception.
    pub fn has_endpoint_restrictions(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::WithEndpoints {
                endpoints,
                endpoint_policy,
                ..
            } => {
                !endpoints.is_empty()
                    || endpoint_policy
                        .as_ref()
                        .is_some_and(|policy| !policy.to_proxy().allows_all_without_l7())
            }
        }
    }
}

/// Network configuration in a profile
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Block network access (network allowed by default; true = blocked).
    /// Canonical profile key: `block`.
    #[serde(default)]
    pub block: bool,
    /// Allow HTTP/2 to upstream servers via ALPN negotiation.
    /// When `false` (default), the proxy negotiates HTTP/1.1 with keep-alive
    /// connection pooling. Equivalent to the `--allow-http2` CLI flag.
    #[serde(default)]
    pub allow_http2: bool,
    /// Network proxy profile name (from network-policy.json).
    /// When set, outbound traffic is filtered through the proxy.
    ///
    /// `null` explicitly clears an inherited profile value, while an absent
    /// field inherits the base profile's value.
    #[serde(default, skip_serializing_if = "InheritableValue::is_inherit")]
    pub network_profile: InheritableValue<String>,
    /// Additional domains to allow through the proxy (on top of profile hosts).
    /// Entries can be plain hostname strings or objects with endpoint rules.
    #[serde(default, rename = "allow_domain")]
    pub allow_domain: Vec<AllowDomainEntry>,
    /// Domains to deny through the proxy regardless of the allowlist.
    /// Supports the same wildcard syntax as `allow_domain` (e.g. `*.ads.example.com`).
    #[serde(default)]
    pub deny_domain: Vec<String>,
    /// Credential services to enable via reverse proxy.
    ///
    /// When `None` (absent from profile), inherits parent credentials during merge.
    /// When `Some([])` (explicitly set to empty array), overrides parent to disable
    /// all inherited credential routes.
    #[serde(
        default,
        rename = "credentials",
        skip_serializing_if = "Option::is_none"
    )]
    pub credentials: Option<Vec<String>>,
    /// Localhost TCP IPC (`--open-port`). **`0`**: macOS only, means `localhost:*` outbound.
    #[serde(default, rename = "open_port")]
    pub open_port: Vec<u16>,
    /// Inclusive port ranges for bidirectional localhost TCP IPC (connect + bind).
    /// Multiple ranges are supported. Example: `[[3000, 3010], [8000, 8100]]`.
    /// Each port becomes an individual rule — larger ranges take longer to apply at startup.
    /// macOS enforces a combined limit of 16,384 unique ports across all ranges (2¹⁴);
    /// Linux has no such restriction. Overlapping ranges are merged before applying rules.
    #[serde(default)]
    pub open_port_range: Vec<[u16; 2]>,
    /// TCP ports the sandboxed child may listen on.
    /// Equivalent to `--listen-port` CLI flag.
    #[serde(default)]
    pub listen_port: Vec<u16>,
    /// Inclusive port ranges for TCP listen (bind only). Same platform behaviour as
    /// `open_port_range` for the bind side; no outbound connect rules are added.
    /// Overlapping ranges are merged before applying rules.
    #[serde(default)]
    pub listen_port_range: Vec<[u16; 2]>,
    /// Outbound TCP connect ports (allowlist). Linux Landlock V4+ only.
    /// Equivalent to `--allow-connect-port` CLI flag.
    #[serde(default)]
    pub connect_port: Vec<u16>,
    /// Additional client-side proxy bypass entries for generated
    /// NO_PROXY/no_proxy in proxy mode.
    ///
    /// Entries are host patterns only: single-label local aliases, IP
    /// literals, `*.example.com` wildcard suffixes, or `.example.com` suffix
    /// patterns. Bare multi-label domains, full URLs, credentials, schemes,
    /// ports, paths, and catch-all `*` are rejected at load time.
    #[serde(default)]
    pub no_proxy: Vec<String>,
    /// Custom credential definitions for services not in network-policy.json.
    /// Keys are service names (used with `--credential`), values define
    /// how to route and inject credentials for that service.
    #[serde(default)]
    pub custom_credentials: HashMap<String, CustomCredentialDef>,
    /// TLS interception controls for L7 proxy routes.
    #[serde(default)]
    pub tls_intercept: Option<TlsInterceptConfig>,
    /// Upstream proxy address (host:port) for enterprise proxy passthrough.
    #[serde(default, rename = "upstream_proxy")]
    pub upstream_proxy: Option<String>,
    /// Hosts to bypass the upstream proxy and route directly.
    #[serde(default, rename = "upstream_bypass")]
    pub upstream_bypass: Vec<String>,
    /// Where runtime host-approval prompts are sent when a CONNECT target is not
    /// on the allowlist.
    ///
    /// A named backend here (e.g. `terminal`, `webhook`, or a `chain`)
    /// answers the prompt; an approved host is tunnelled, a denied one gets a
    /// 403. For `run`, `shell`, and standalone `proxy`, a non-empty map
    /// activates the proxy even with an empty allowlist, provided
    /// `network.block` is false or omitted and `--block-net` is absent. The
    /// empty allowlist then requires approval rather than allowing all hosts. Both hard-block forms conflict with
    /// configured approval backends and are rejected; approvals cannot lift
    /// a block. `--allow-net` clears these profile approval settings. Explicit host denies and metadata /
    /// link-local SSRF protection cannot be overridden by approval.
    /// Empty (default) keeps the existing static-policy behavior: a not-allowed
    /// host is denied immediately with no prompt. Uses the same
    /// [`ApprovalBackendConfig`] shape as `security.approval_backends`.
    /// Session-scoped "Always allow"/"Always deny" answers suppress re-prompting
    /// for the rest of the session.
    #[serde(default)]
    pub approval_backends: BTreeMap<String, ApprovalBackendConfig>,
    /// Which entry in `approval_backends` answers host-approval prompts by
    /// default. `None` (default) means no prompt unless `approval_backends` is
    /// set, in which case a default must be resolvable (we fail rather than
    /// guess).
    #[serde(default)]
    pub approval_defaults: Option<ApprovalDefaultsConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsInterceptConfig {
    #[serde(default)]
    pub ca_lifecycle: TlsCaLifecycle,
    #[serde(default)]
    pub ca_validity: Option<String>,
    #[serde(default)]
    pub leaf_validity: Option<String>,
    #[serde(default)]
    pub ca_env_vars: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsCaLifecycle {
    #[default]
    Session,
    Trusted,
}

impl NetworkConfig {
    pub fn resolved_network_profile(&self) -> Option<&str> {
        self.network_profile.as_ref().map(String::as_str)
    }

    /// Returns the resolved credentials list, defaulting to empty if unset.
    pub fn resolved_credentials(&self) -> &[String] {
        self.credentials.as_deref().unwrap_or(&[])
    }
}

/// Secrets configuration in a profile
///
/// Maps keystore account names to environment variable names.
/// Secrets are loaded from the system keystore (macOS Keychain / Linux Secret Service)
/// under the service name "nono".
#[derive(Debug, Clone, Default, Serialize)]
pub struct SecretsConfig {
    /// Map of keystore account name -> environment variable name
    /// Example: { "openai_api_key" = "OPENAI_API_KEY" }
    #[serde(flatten)]
    pub mappings: HashMap<String, String>,
}

impl<'de> Deserialize<'de> for SecretsConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = HashMap::<String, serde_json::Value>::deserialize(deserializer)?;
        let mut mappings = HashMap::with_capacity(raw.len());
        for (key, value) in raw {
            match value {
                serde_json::Value::String(env_var) => {
                    mappings.insert(key, env_var);
                }
                serde_json::Value::Object(mut object) => {
                    let env_var = object
                        .remove("env_var")
                        .and_then(|value| value.as_str().map(str::to_string))
                        .ok_or_else(|| {
                            serde::de::Error::custom(
                                "conditional credential entry is missing string 'env_var'",
                            )
                        })?;
                    let when = match object.remove("when") {
                        Some(when_value) => Some(
                            crate::platform::When::deserialize(when_value)
                                .map_err(serde::de::Error::custom)?,
                        ),
                        None => None,
                    };
                    if !object.is_empty() {
                        let keys = object.keys().cloned().collect::<Vec<_>>().join(", ");
                        return Err(serde::de::Error::custom(format!(
                            "conditional credential entry has unknown field(s): {keys}"
                        )));
                    }
                    if crate::platform::when_matches_current(when.as_ref())
                        .map_err(serde::de::Error::custom)?
                    {
                        mappings.insert(key, env_var);
                    }
                }
                _ => {
                    return Err(serde::de::Error::custom(
                        "credential entry must be a string or object with 'env_var'",
                    ));
                }
            }
        }
        Ok(Self { mappings })
    }
}

/// Hook configuration for an agent
///
/// Defines hooks that nono will install for the target application.
/// For example, Claude Code hooks are installed to ~/.claude/hooks/
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookConfig {
    /// Event that triggers the hook (e.g., "PostToolUseFailure")
    pub event: String,
    /// Regex pattern to match tool names (e.g., "Read|Write|Edit|Bash")
    pub matcher: String,
    /// Script filename from data/hooks/ to install
    pub script: String,
}

/// Hooks configuration in a profile
///
/// Maps target application names to their hook configurations.
/// Example: [hooks.claude-code] for Claude Code hooks
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HooksConfig {
    /// Map of target application -> hook configuration
    #[serde(flatten)]
    pub hooks: HashMap<String, HookConfig>,
}

/// A single session lifecycle hook configuration.
///
/// Defines a script to execute before or after the sandboxed session.
/// Scripts run with the user's full host privileges.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionHook {
    /// Path to the hook script.
    /// Supports the same `$WORKDIR`/`$HOME`/`$TMPDIR`/XDG/etc. variable
    /// expansion as other profile paths (see `expand_vars`); the expanded
    /// result must be an absolute path. Must be an executable regular file.
    /// Expanded and validated at execution time.
    pub script: PathBuf,

    /// Optional timeout in seconds.
    /// If set, the hook is killed after this duration.
    /// If absent, no timeout is enforced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,

    /// Internal state to track which pack (from a registry) the session hook originated
    /// If set, the value is namespace/pack
    /// If absent, the key was set by a local (non-registry based) pack
    /// This needs to be tracked per-hook, because a profile extending another profile can override
    /// a key. The originating source pack is used to track provenance and $PACK_DIR substitution
    #[serde(skip)]
    pub(crate) source_pack: Option<PackageRef>,
}

/// Session lifecycle hooks for a profile.
///
/// `before`: executed in the parent process before the sandboxed child is forked.
///           Has host privileges. Can export env vars via NONO_ENV_FILE.
///
/// `after`: executed in the parent process after the sandboxed child exits.
///          Has host privileges. Cleanup only.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionHooks {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<SessionHook>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<SessionHook>,
}

/// Working directory access level for profiles
///
/// Controls whether and how the current working directory is automatically
/// shared with the sandboxed process. This is profile-driven so each
/// application can declare its own CWD requirements.
/// Signal isolation mode as specified in a profile.
///
/// Maps to `nono::SignalMode` when building the `CapabilitySet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSignalMode {
    /// Signals restricted to the current process only
    Isolated,
    /// Signals allowed to child processes in the same sandbox only
    AllowSameSandbox,
    /// Signals allowed to any process
    AllowAll,
}

impl From<ProfileSignalMode> for nono::SignalMode {
    fn from(val: ProfileSignalMode) -> Self {
        match val {
            ProfileSignalMode::Isolated => nono::SignalMode::Isolated,
            ProfileSignalMode::AllowSameSandbox => nono::SignalMode::AllowSameSandbox,
            ProfileSignalMode::AllowAll => nono::SignalMode::AllowAll,
        }
    }
}

/// Process inspection mode as specified in a profile.
///
/// Maps to `nono::ProcessInfoMode` when building the `CapabilitySet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileProcessInfoMode {
    /// Inspection restricted to self only (default)
    Isolated,
    /// Inspection allowed for same-sandbox children
    AllowSameSandbox,
    /// Inspection allowed for any process
    AllowAll,
}

impl From<ProfileProcessInfoMode> for nono::ProcessInfoMode {
    fn from(val: ProfileProcessInfoMode) -> Self {
        match val {
            ProfileProcessInfoMode::Isolated => nono::ProcessInfoMode::Isolated,
            ProfileProcessInfoMode::AllowSameSandbox => nono::ProcessInfoMode::AllowSameSandbox,
            ProfileProcessInfoMode::AllowAll => nono::ProcessInfoMode::AllowAll,
        }
    }
}

/// IPC mode as specified in a profile.
///
/// Maps to `nono::IpcMode` when building the `CapabilitySet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileIpcMode {
    /// POSIX shared memory only (default). Semaphores denied.
    SharedMemoryOnly,
    /// Full POSIX IPC: shared memory + semaphores.
    Full,
}

impl From<ProfileIpcMode> for nono::IpcMode {
    fn from(val: ProfileIpcMode) -> Self {
        match val {
            ProfileIpcMode::SharedMemoryOnly => nono::IpcMode::SharedMemoryOnly,
            ProfileIpcMode::Full => nono::IpcMode::Full,
        }
    }
}

/// WSL2 proxy fallback policy.
///
/// Controls what happens when `NetworkMode::ProxyOnly` is requested on WSL2
/// where the seccomp-notify fallback cannot be used (EBUSY). On native Linux
/// (including pre-V4 kernels), the seccomp fallback enforces proxy-only
/// networking. On WSL2, that enforcement is unavailable.
///
/// Default: `Error` — refuse to run rather than silently losing enforcement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Wsl2ProxyPolicy {
    /// Refuse to run if ProxyOnly cannot be kernel-enforced on WSL2.
    /// This is the secure default.
    #[default]
    Error,
    /// Allow degraded execution: credential proxy runs and env vars are
    /// injected, but the child is NOT prevented from bypassing the proxy
    /// and opening arbitrary outbound connections directly.
    /// Use only when credential injection is more important than network
    /// lockdown (e.g., development workflows where the agent is trusted).
    InsecureProxy,
}

/// Linux pathname AF_UNIX seccomp mediation mode.
///
/// When set to `pathname`, pathname Unix socket `connect(2)` and `bind(2)`
/// calls are mediated by the supervisor and must match explicit
/// `filesystem.unix_socket*` grants. The default `off` mode preserves
/// compatibility: filesystem grants may still make pathname sockets reachable
/// on Landlock V4+.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinuxAfUnixMediation {
    /// Do not install the V4+ AF_UNIX-only seccomp mediation filter.
    #[default]
    Off,
    /// Mediate pathname AF_UNIX sockets through explicit socket grants.
    Pathname,
}

impl LinuxAfUnixMediation {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    #[must_use]
    pub fn is_pathname(self) -> bool {
        matches!(self, LinuxAfUnixMediation::Pathname)
    }
}

/// Diagnostic output controls.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticsConfig {
    /// Non-filesystem sandbox operations to suppress from diagnostic footers.
    ///
    /// This does not grant access and does not change sandbox enforcement. It
    /// only hides recurring non-actionable system-service diagnostics, such as
    /// `forbidden-exec-sugid`, from post-run output.
    #[serde(default)]
    pub suppress_system_services: Vec<String>,

    /// Extra redaction applied to diagnostic and audit output.
    #[serde(default)]
    pub redaction: RedactionConfig,

    /// Budget for recording denied network syscalls individually.
    #[serde(default)]
    pub network_denial_audit: NetworkDenialAuditConfig,
}

/// Default sustained rate of individually recorded network denials.
pub const NETWORK_DENIAL_AUDIT_DEFAULT_RATE: u32 = 20;
/// Default burst of individually recorded network denials.
pub const NETWORK_DENIAL_AUDIT_DEFAULT_BURST: u32 = 50;
/// Hard ceiling on the sustained rate. Bounds worst-case memory growth from
/// a denial flood, whatever a profile or flag asks for.
pub const NETWORK_DENIAL_AUDIT_MAX_RATE: u32 = 1_000;
/// Hard ceiling on the burst, for the same reason.
pub const NETWORK_DENIAL_AUDIT_MAX_BURST: u32 = 10_000;

/// Profile-supplied budget for individually recording denied network syscalls.
///
/// This is output hygiene, not enforcement: a denied syscall is always denied,
/// and an allowed one never consumes budget. The budget only bounds how many
/// denials are written individually to the audit trail and diagnostics.
/// Denials beyond it are counted and reported in one summary audit event, so
/// suppression is never silent. Unset fields use the defaults; set fields must
/// be between 1 and the ceilings above.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkDenialAuditConfig {
    /// Sustained number of denials recorded individually per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_per_sec: Option<u32>,
    /// Number of denials that may be recorded individually in one burst.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<u32>,
}

/// Validated, resolved network-denial audit budget.
///
/// Only consumed by the Linux seccomp supervisor; other platforms still
/// parse and validate it so a profile behaves the same everywhere.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkDenialAuditLimits {
    pub rate_per_sec: u32,
    pub burst: u32,
}

impl Default for NetworkDenialAuditLimits {
    fn default() -> Self {
        Self {
            rate_per_sec: NETWORK_DENIAL_AUDIT_DEFAULT_RATE,
            burst: NETWORK_DENIAL_AUDIT_DEFAULT_BURST,
        }
    }
}

/// Where a candidate value came from, so errors can name it.
enum DenialAuditSource {
    Cli(&'static str),
    Profile(&'static str),
}

fn check_denial_audit_value(value: u32, max: u32, source: DenialAuditSource) -> Result<u32> {
    if (1..=max).contains(&value) {
        return Ok(value);
    }
    match source {
        DenialAuditSource::Cli(flag) => Err(NonoError::ConfigParse(format!(
            "{flag} must be between 1 and {max}, got {value}"
        ))),
        DenialAuditSource::Profile(key) => Err(NonoError::ProfileParse(format!(
            "{key} must be between 1 and {max}, got {value}"
        ))),
    }
}

impl NetworkDenialAuditLimits {
    /// Resolve the budget. Precedence is CLI flag, then profile, then the
    /// default. Every explicitly set value is validated, wherever it came from.
    pub fn resolve(
        profile: NetworkDenialAuditConfig,
        cli_rate: Option<u32>,
        cli_burst: Option<u32>,
    ) -> Result<Self> {
        let rate_per_sec = match (cli_rate, profile.rate_per_sec) {
            (Some(v), _) => check_denial_audit_value(
                v,
                NETWORK_DENIAL_AUDIT_MAX_RATE,
                DenialAuditSource::Cli("--network-denial-audit-rate"),
            )?,
            (None, Some(v)) => check_denial_audit_value(
                v,
                NETWORK_DENIAL_AUDIT_MAX_RATE,
                DenialAuditSource::Profile("diagnostics.network_denial_audit.rate_per_sec"),
            )?,
            (None, None) => NETWORK_DENIAL_AUDIT_DEFAULT_RATE,
        };
        let burst = match (cli_burst, profile.burst) {
            (Some(v), _) => check_denial_audit_value(
                v,
                NETWORK_DENIAL_AUDIT_MAX_BURST,
                DenialAuditSource::Cli("--network-denial-audit-burst"),
            )?,
            (None, Some(v)) => check_denial_audit_value(
                v,
                NETWORK_DENIAL_AUDIT_MAX_BURST,
                DenialAuditSource::Profile("diagnostics.network_denial_audit.burst"),
            )?,
            (None, None) => NETWORK_DENIAL_AUDIT_DEFAULT_BURST,
        };
        Ok(Self {
            rate_per_sec,
            burst,
        })
    }
}

/// Profile-supplied additions to the output redaction policy.
///
/// This is output hygiene, not enforcement: it changes what nono writes into
/// diagnostics and audit records, and never what the sandboxed child can
/// read. Entries are add-only — a profile can widen redaction but cannot
/// stop a secure default from being redacted. Removing a default still
/// requires `[redaction].unsafe_redaction_overrides` in user config.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionConfig {
    /// Environment variable name patterns whose values are replaced with
    /// `[REDACTED]` in diagnostics and audit records.
    ///
    /// Uses the same glob syntax as `environment.deny_vars` (`"DEPLOY_TOKEN"`,
    /// `"ACME_*"`, `"*_SECRET"`) and is matched case-insensitively against the
    /// whole variable name. Inherited additively through `extends`.
    ///
    /// Sharing the grammar with `deny_vars` does not mean sharing entries:
    /// only an exact `deny_vars` name is derived as a redaction, so a wildcard
    /// deny whose matches should also be scrubbed belongs here as well.
    #[serde(default)]
    pub extra_env_vars: Vec<String>,
}

/// Which sandboxing mechanism nono should install on Linux.
///
/// Defaults to `auto`, which layers a static seccomp network baseline under
/// Landlock for restricted network policies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LinuxSandboxPolicy {
    /// Landlock plus a static seccomp baseline for restricted networking, with
    /// automatic seccomp fallback when the kernel ABI lacks network support
    /// (< V4). This is the default.
    #[default]
    Auto,
    /// Landlock only. Returns an error at startup if the kernel cannot
    /// satisfy network restrictions via Landlock alone.
    ///
    /// Never installs a seccomp-notify listener. Since Landlock's TCP rules
    /// filter by port only, `NetworkMode::ProxyOnly` under this policy cannot
    /// restrict the child to 127.0.0.1:<port> — any host on that port is
    /// reachable. Use `Auto` for real destination-host enforcement.
    Landlock,
    /// TCP network egress enforcement is managed externally (iptables,
    /// cgroups, systemd, etc.). nono still installs filesystem/process
    /// sandboxing and skips only its own TCP network lockdown.
    External,
}

/// Linux-specific profile controls.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxConfig {
    /// Opt-in pathname AF_UNIX mediation mode.
    #[serde(default)]
    pub af_unix_mediation: Option<LinuxAfUnixMediation>,
    /// Which sandboxing mechanism to use. Defaults to `auto`.
    #[serde(default)]
    pub sandbox_policy: Option<LinuxSandboxPolicy>,
    /// Opt-in namespace isolation (NEP-0004). Every field defaults off.
    #[serde(default, skip_serializing_if = "LinuxIsolateConfig::is_empty")]
    pub isolate: LinuxIsolateConfig,
}

/// Opt-in Linux namespace isolation (NEP-0004).
///
/// Every field defaults off and is permanently opt-in. Boolean fields merge by
/// logical OR across profile layers and the CLI, like `network.block`: any
/// layer can turn a namespace on, and no layer can turn one off.
/// `extra_masks` merges by deduplicated append, so no layer can remove a mask.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxIsolateConfig {
    /// New user + network namespace containing only loopback. Egress is
    /// possible only through the session proxy bridge.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub network: bool,
    /// Allow TCP bind and connect on any port inside the isolated network
    /// namespace's own loopback. Requires `network`. Egress stays proxy-only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub loopback: bool,
    /// New IPC namespace (SysV IPC and POSIX message queues).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipc: bool,
    /// New UTS namespace (hostname and domain name).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uts: bool,
    /// New mount namespace with nono's default masks over host IPC endpoints
    /// (`$XDG_RUNTIME_DIR`, the D-Bus system bus, container runtime sockets)
    /// and a private, per-session `/tmp`. Granted paths are re-bound through
    /// the masks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mounts: bool,
    /// Additional paths to mask. Additive only: no layer can remove a default
    /// or inherited mask. Requires `mounts`. Paths support variable expansion.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_masks: Vec<String>,
}

impl LinuxIsolateConfig {
    /// Whether no namespace is requested.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.network
            && !self.loopback
            && !self.ipc
            && !self.uts
            && !self.mounts
            && self.extra_masks.is_empty()
    }

    /// OR-merge: the result requests every namespace either side requests,
    /// and every mask either side lists.
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        Self {
            network: self.network || other.network,
            loopback: self.loopback || other.loopback,
            ipc: self.ipc || other.ipc,
            uts: self.uts || other.uts,
            mounts: self.mounts || other.mounts,
            extra_masks: dedup_append(&self.extra_masks, &other.extra_masks),
        }
    }

    /// Short names of the requested namespaces, for diagnostics.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn labels(&self) -> Vec<&'static str> {
        [
            (self.network, "net"),
            (self.loopback, "loopback"),
            (self.ipc, "ipc"),
            (self.uts, "uts"),
            (self.mounts, "mounts"),
        ]
        .into_iter()
        .filter_map(|(on, label)| on.then_some(label))
        .collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkdirAccess {
    /// No automatic CWD access
    #[default]
    None,
    /// Read-only access to CWD
    Read,
    /// Write-only access to CWD
    Write,
    /// Full read+write access to CWD
    ReadWrite,
}

/// Working directory configuration in a profile
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkdirConfig {
    /// Access level for the current working directory
    #[serde(default)]
    pub access: WorkdirAccess,
}

/// Security configuration — process-level isolation knobs.
///
/// Policy group membership lives in `Profile.groups.include` (written by
/// `merge_implicit_default_groups` at load time). Command allowlists live
/// in `Profile.commands.allow`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Authenticate named IPC callers against the owning nono session.
    /// Opt-in; requires SO_PEERPIDFD on Linux (kernel 6.5+).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_socket_auth: Option<bool>,
    /// Signal isolation mode. Controls whether the sandboxed process can signal
    /// other processes. When `None`, inherits from the base profile during merge
    /// (defaults to `Isolated` if no base sets it).
    #[serde(default)]
    pub signal_mode: Option<ProfileSignalMode>,
    /// Process inspection mode. Controls whether the sandboxed process can read
    /// process info (ps, proc_pidinfo) for other processes. When `None`, defaults
    /// to `Isolated`.
    #[serde(default)]
    pub process_info_mode: Option<ProfileProcessInfoMode>,
    /// IPC mode. Controls whether the sandboxed process can use POSIX semaphores
    /// (needed for multiprocessing). When `None`, defaults to `SharedMemoryOnly`.
    #[serde(default)]
    pub ipc_mode: Option<ProfileIpcMode>,
    /// Enable runtime capability elevation via seccomp-notify (Linux).
    /// When true, the supervisor intercepts file opens and can grant access
    /// to paths not in the initial capability set. When false (default),
    /// the sandbox is static — no seccomp interception, no PTY mux, no prompts.
    #[serde(default)]
    pub capability_elevation: Option<bool>,
    /// Where supervised-mode file/capability approval prompts are sent.
    ///
    /// A named backend here (e.g. a `webhook`) answers the prompts instead of
    /// the terminal. This is kept separate from `command_policies` on purpose:
    /// setting it does NOT activate the command-mediation runtime. Empty (default)
    /// keeps the interactive terminal prompt. Uses the same
    /// [`ApprovalBackendConfig`] shape as `command_policies.approval_backends`.
    #[serde(default)]
    pub approval_backends: BTreeMap<String, ApprovalBackendConfig>,
    /// Which entry in `approval_backends` to use by default. `backend` names it.
    /// `None` (default) means no override: the terminal prompt is used unless
    /// `approval_backends` is set, in which case a default must be resolvable
    /// (we fail rather than guess).
    #[serde(default)]
    pub approval_defaults: Option<ApprovalDefaultsConfig>,
    /// WSL2 proxy fallback policy. Controls behavior when ProxyOnly network
    /// mode cannot be kernel-enforced on WSL2 (seccomp notify returns EBUSY).
    /// Default: `error` — refuse to run. Set to `insecure_proxy` to allow
    /// degraded execution where the credential proxy runs but the child is
    /// not prevented from bypassing it.
    #[serde(default)]
    pub wsl2_proxy_policy: Option<Wsl2ProxyPolicy>,
}

/// Rollback snapshot configuration in a profile
///
/// Controls which files are excluded from rollback snapshots. Patterns are
/// matched against path components (exact match) or, if they contain `/`,
/// as substrings of the full path. Glob patterns are matched against
/// the filename (last path component).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackConfig {
    /// Patterns to exclude from rollback snapshots.
    /// Added on top of the CLI's base exclusion list.
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    /// Glob patterns to exclude from rollback snapshots.
    /// Matched against the filename using standard glob syntax.
    #[serde(default)]
    pub exclude_globs: Vec<String>,
}

/// Whether session recordings capture what is typed into the session.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SessionRecordingInput {
    On,
    Off,
}

/// Session terminal recording (NEP-0010 §7).
///
/// Every field can only raise recording when profiles are merged: a child
/// profile can turn recording on, make it required, capture input, raise the
/// size limit or add a destination, but never undo what a base profile set.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionRecordingConfig {
    /// Record the session's terminal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Stop the session rather than run it unrecorded. Implies `enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    /// Capture input (`on`) or only mark that input happened (`off`).
    /// Defaults to `on` for terminal sessions and `off` for pipe sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<SessionRecordingInput>,
    /// Uncompressed size at which the recording stops.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Extra copy of the finished recording, plus a chunk manifest, written
    /// outside the sandbox. Relative paths resolve against the launch
    /// directory. Implies `enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Upload chunks to a receiver as they close. Implies `enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<SessionRecordingDelivery>,
}

/// Where and how recording chunks are delivered (NEP-0010 §6.1).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionRecordingDelivery {
    /// `platform`: the platform this host is enrolled with.
    pub receiver: String,
    /// Fail the session when chunks cannot be delivered by session end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    /// How long session end waits for undelivered chunks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flush_timeout_secs: Option<u64>,
}

/// The only receiver supported so far.
pub const RECORDING_RECEIVER_PLATFORM: &str = "platform";
/// Upper bound for `delivery.flush_timeout_secs`.
pub const RECORDING_MAX_FLUSH_TIMEOUT_SECS: u64 = 600;

impl SessionRecordingDelivery {
    fn merge(base: Option<Self>, child: Option<Self>) -> Option<Self> {
        match (base, child) {
            (None, None) => None,
            (Some(only), None) | (None, Some(only)) => Some(only),
            // The base receiver stays; the child can make it required or
            // wait longer, never less.
            (Some(base), Some(child)) => Some(Self {
                receiver: base.receiver,
                required: if base.required == Some(true) || child.required == Some(true) {
                    Some(true)
                } else {
                    child.required.or(base.required)
                },
                flush_timeout_secs: match (base.flush_timeout_secs, child.flush_timeout_secs) {
                    (Some(base), Some(child)) => Some(base.max(child)),
                    (base, child) => child.or(base),
                },
            }),
        }
    }
}

impl SessionRecordingConfig {
    /// Whether this block turns recording on.
    pub fn is_enabled(&self) -> bool {
        self.enabled == Some(true)
            || self.required == Some(true)
            || self.file.is_some()
            || self.delivery.is_some()
    }

    /// Merge a child block onto a base block. Settings can only be raised.
    pub fn merge(base: Option<Self>, child: Option<Self>) -> Option<Self> {
        let (base, child) = match (base, child) {
            (None, None) => return None,
            (Some(only), None) | (None, Some(only)) => return Some(only),
            (Some(base), Some(child)) => (base, child),
        };
        let raise = |base: Option<bool>, child: Option<bool>| {
            if base == Some(true) || child == Some(true) {
                Some(true)
            } else {
                child.or(base)
            }
        };
        let input = match (base.input, child.input) {
            (Some(SessionRecordingInput::On), _) | (_, Some(SessionRecordingInput::On)) => {
                Some(SessionRecordingInput::On)
            }
            (base, child) => child.or(base),
        };
        Some(Self {
            enabled: raise(base.enabled, child.enabled),
            required: raise(base.required, child.required),
            input,
            max_bytes: match (base.max_bytes, child.max_bytes) {
                (Some(base), Some(child)) => Some(base.max(child)),
                (base, child) => child.or(base),
            },
            // A base profile's destination cannot be replaced.
            file: base.file.or(child.file),
            delivery: SessionRecordingDelivery::merge(base.delivery, child.delivery),
        })
    }

    fn validate(&self) -> Result<()> {
        let invalid = |reason: &str| {
            Err(NonoError::ProfileParse(format!(
                "invalid session_recording: {reason}"
            )))
        };
        if self.enabled == Some(false) && self.required == Some(true) {
            return invalid("`required: true` cannot be combined with `enabled: false`");
        }
        if self.enabled == Some(false) && self.file.is_some() {
            return invalid("`file` cannot be combined with `enabled: false`");
        }
        if self.max_bytes == Some(0) {
            return invalid("`max_bytes` must be greater than zero");
        }
        if self
            .file
            .as_deref()
            .is_some_and(|file| file.trim().is_empty())
        {
            return invalid("`file` must not be empty");
        }
        if let Some(delivery) = self.delivery.as_ref() {
            if self.enabled == Some(false) {
                return invalid("`delivery` cannot be combined with `enabled: false`");
            }
            if delivery.receiver != RECORDING_RECEIVER_PLATFORM {
                return invalid(
                    "`delivery.receiver` must be \"platform\" (the platform this host is enrolled with)",
                );
            }
            if delivery
                .flush_timeout_secs
                .is_some_and(|secs| secs == 0 || secs > RECORDING_MAX_FLUSH_TIMEOUT_SECS)
            {
                return invalid("`delivery.flush_timeout_secs` must be between 1 and 600");
            }
        }
        Ok(())
    }
}

fn validate_profile_session_recording(profile: &Profile) -> Result<()> {
    match profile.session_recording.as_ref() {
        Some(recording) => recording.validate(),
        None => Ok(()),
    }
}

/// Controls which environment variables are passed to the sandboxed process.
///
/// By default, all environment variables are inherited from the parent process.
/// When `allow_vars` is set, only the listed variables (and nono-injected
/// credentials) are passed through. Supports exact names (`"PATH"`) and
/// prefix patterns (`"AWS_*"`).
///
/// Precedence (highest to lowest):
/// 1. Hardcoded `is_dangerous_env_var` — always stripped, cannot be re-allowed.
/// 2. `deny_vars` — stripped even if matched by `allow_vars`.
/// 3. `allow_vars` — if non-empty, only matching vars pass; if empty, all (except 1+2) pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentConfig {
    /// Allow-list of environment variable names passed to the sandboxed process.
    ///
    /// Supports exact names (`"PATH"`), and glob patterns where `*` may appear
    /// anywhere in the name (`"AWS_*"`, `"*_TOKEN"`, `"*SECRET*"`). A bare `"*"`
    /// matches everything.
    ///
    /// - Absent (field not written in JSON): no filter, all variables pass through.
    /// - `[]` (explicitly empty): blocks all inherited variables; only nono-injected
    ///   credentials reach the child.
    /// - Non-empty: only matching variables pass through.
    ///
    /// Nono-injected credentials always bypass this list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_vars: Option<Vec<String>>,

    /// Deny-list of environment variable names stripped from the sandboxed process.
    ///
    /// Supports the same glob syntax as `allow_vars` (`"GH_TOKEN"`, `"GITHUB_*"`,
    /// `"*_TOKEN"`, `"*SECRET*"`). Denied vars are stripped even if they also
    /// match `allow_vars`. Use this to strip specific secrets while keeping
    /// everything else inherited.
    #[serde(default)]
    pub deny_vars: Vec<String>,

    /// When true, `allow_vars`/`deny_vars` patterns are matched against
    /// variable names case-insensitively (so `*token*` also matches
    /// `JENKINS_TOKEN`, `jenkins_token`, and `Jenkins_Token`).
    #[serde(default)]
    pub case_insensitive_vars: bool,

    /// Static environment variables injected into the sandboxed process.
    ///
    /// Maps variable names to values, set after allow/deny filtering and before
    /// credential injection (so injected credentials win on conflict). Values
    /// support the same expansion as profile paths (`$HOME`, `~`, `$WORKDIR`,
    /// `$TMPDIR`, `$XDG_*`, `$NONO_CONFIG`, `$NONO_PACKAGES`).
    ///
    /// `PATH` and any `NONO_*` key are reserved and rejected at parse time.
    /// Unlike inherited host variables, keys here are NOT subject to the
    /// dangerous-variable blocklist: setting one explicitly is a deliberate,
    /// auditable operator decision.
    #[serde(default)]
    pub set_vars: std::collections::HashMap<String, String>,
}

/// Configuration for supervisor-delegated URL opening.
///
/// Controls which URLs the sandboxed child can request the supervisor to
/// open in the user's browser. Used for OAuth2 login flows and similar
/// operations where the sandboxed process cannot launch a browser directly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenUrlConfig {
    /// Allowed URL origins (scheme + host, e.g., "https://console.anthropic.com").
    /// The supervisor validates each URL open request against this list.
    /// An empty list means no URLs are allowed.
    #[serde(default, deserialize_with = "deserialize_conditional_origin_vec")]
    pub allow_origins: Vec<String>,
    /// Allow opening http://localhost and http://127.0.0.1 URLs (for OAuth2 callbacks).
    #[serde(default)]
    pub allow_localhost: bool,
}

/// Deserialize the `extends` field from either a single string or an array of strings.
///
/// Accepts:
/// - `"extends": "base"` → `Some(vec!["base"])`
/// - `"extends": ["a", "b"]` → `Some(vec!["a", "b"])`
/// - absent / null → `None`
fn deserialize_extends<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ExtendsValue {
        Single(String),
        Multiple(Vec<String>),
    }

    let value: Option<ExtendsValue> = Option::deserialize(deserializer)?;
    Ok(match value {
        Some(ExtendsValue::Single(s)) => Some(vec![s]),
        Some(ExtendsValue::Multiple(v)) => {
            if v.is_empty() {
                None
            } else {
                Some(v)
            }
        }
        None => None,
    })
}

fn deserialize_command_policies<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<CommandPoliciesConfig>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    let Some(value) = value else {
        return Err(D::Error::custom(
            "command_policies cannot be null; omit the field or use an empty object",
        ));
    };

    CommandPoliciesConfig::deserialize(value)
        .map(Some)
        .map_err(D::Error::custom)
}

/// A complete profile definition
#[derive(Debug, Clone, Default, Serialize)]
pub struct Profile {
    /// Optional base profile(s) to inherit from (by name).
    /// Accepts either a single string `"extends": "base"` or an array
    /// `"extends": ["base-a", "base-b"]`. Multiple bases are merged
    /// left-to-right before the child overrides.
    #[serde(default, deserialize_with = "deserialize_extends")]
    pub extends: Option<Vec<String>>,
    #[serde(default)]
    pub meta: ProfileMeta,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub groups: GroupsConfig,
    #[serde(default)]
    pub commands: CommandsConfig,
    #[serde(default)]
    pub filesystem: FilesystemConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub diagnostics: DiagnosticsConfig,
    #[serde(default)]
    pub linux: LinuxConfig,
    #[serde(default)]
    pub env_credentials: SecretsConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<EnvironmentConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_policies: Option<CommandPoliciesConfig>,
    #[serde(default)]
    pub credential_capture: HashMap<String, CredentialCaptureEntry>,
    #[serde(default)]
    pub credential_providers: HashMap<String, CredentialProviderDef>,
    #[serde(default)]
    pub credential_routes: Vec<CredentialRouteDef>,
    #[serde(default)]
    pub workdir: WorkdirConfig,
    #[serde(default)]
    pub hooks: HooksConfig,
    /// Session lifecycle hooks (before/after sandbox).
    /// Runs outside the sandbox with host privileges.
    /// `before` can export env vars via NONO_ENV_FILE.
    #[serde(default)]
    pub session_hooks: SessionHooks,
    #[serde(default)]
    pub rollback: RollbackConfig,
    /// Session terminal recording (NEP-0010). `None` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_recording: Option<SessionRecordingConfig>,
    /// Show the pending remote approval view in PTY sessions. Defaults to true
    /// after inheritance is resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_approval_view: Option<bool>,
    /// Supervisor-delegated URL opening (e.g., for OAuth2 login flows).
    /// When `None` (absent from JSON), inherits from the base profile.
    /// When `Some`, replaces the base profile's config entirely, allowing
    /// derived profiles to narrow permissions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_urls: Option<OpenUrlConfig>,
    /// Opt-in gate for temporary direct LaunchServices opens on macOS.
    /// Must be paired with the CLI flag `--allow-launch-services`.
    /// When `None`, inherits from the base profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_launch_services: Option<bool>,
    /// Opt-in gate for GPU access (Metal/IOKit on macOS, render nodes on Linux).
    /// Must be paired with the CLI flag `--allow-gpu`.
    /// When `None`, inherits from the base profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_gpu: Option<bool>,
    /// Opt-in to allow parent-of-protected-root grants on macOS.
    /// When `true` (and on macOS), `--allow ~` is permitted because Seatbelt deny
    /// rules protect `~/.nono`. Ignored on Linux. Default is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_parent_of_protected: Option<bool>,
    /// Directory names to skip during trust scanning and rollback preflight.
    /// Treated like built-in heavy directories (for example `target`).
    #[serde(default)]
    pub skipdirs: Vec<String>,
    /// Pack dependencies verified at launch before sandbox is applied.
    /// Each entry is a `<namespace>/<name>` reference to an installed pack.
    #[serde(default)]
    pub packs: Vec<String>,
    /// Binary path or command name to run when no trailing `-- <command>` is given.
    /// Resolved via `PATH` lookup or canonicalized if absolute. Only honoured
    /// for user-authored profiles (ignored for pack and built-in profiles).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    /// Extra arguments appended to the child command at launch.
    /// Supports variable expansion (e.g. `$NONO_PACKAGES`).
    #[serde(default)]
    pub command_args: Vec<String>,
    /// Raw macOS-only Seatbelt S-expression rules applied verbatim to the sandbox policy.
    ///
    /// Expert escape hatch for capability gaps. Each entry must be a valid Seatbelt
    /// S-expression such as `(allow iokit-open)`. Rules are validated at load time
    /// and rejected if malformed. Ignored on Linux. Prominently surfaced in
    /// `nono profile show` output when present so it is obvious a profile uses
    /// raw platform rules.
    ///
    /// This field is intentionally named `unsafe_*` — it bypasses nono's capability
    /// model. If a rule pattern becomes common, prefer promoting it to a typed
    /// first-class capability.
    #[serde(default)]
    pub unsafe_macos_seatbelt_rules: Vec<String>,
    /// Per-OS profile patches merged after `extends` resolution.
    ///
    /// Only the entry matching the current platform is applied; others are ignored.
    /// The override block supports all profile fields except `extends` and
    /// `platform_overrides` — nesting either is a parse error.
    /// Merge semantics are identical to `extends`: deny-lists union, scalar fields
    /// are child-wins, lists are dedup-appended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_overrides: Option<PlatformOverrides>,
}

/// Per-OS patches for [`Profile::platform_overrides`].
///
/// Unrecognised keys are rejected. Nesting `extends` or `platform_overrides`
/// inside an override block is a parse error.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos: Option<Box<PlatformOverride>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<Box<PlatformOverride>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<Box<PlatformOverride>>,
}

impl PlatformOverrides {
    fn for_current_platform(self) -> Option<Box<PlatformOverride>> {
        match crate::platform::current().os {
            crate::platform::Os::Macos => self.macos,
            crate::platform::Os::Linux => self.linux,
            crate::platform::Os::Windows => self.windows,
            crate::platform::Os::Unknown(_) => None,
        }
    }
}

/// A partial profile fragment used inside [`PlatformOverrides`].
///
/// Identical to [`Profile`] but rejects `extends` and `platform_overrides`
/// during deserialization to prevent a second inheritance system from forming
/// inside an override block.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PlatformOverride(pub Profile);

impl<'de> Deserialize<'de> for PlatformOverride {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let profile = Profile::deserialize(deserializer)?;
        if profile.extends.is_some() {
            return Err(serde::de::Error::custom(
                "`extends` is not allowed inside `platform_overrides`",
            ));
        }
        if profile.platform_overrides.is_some() {
            return Err(serde::de::Error::custom(
                "`platform_overrides` cannot be nested",
            ));
        }
        Ok(Self(profile))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileDeserialize {
    /// Optional JSON Schema URI for editor tooling. Parsed and ignored.
    #[serde(rename = "$schema", default)]
    _schema: Option<String>,
    #[serde(default, deserialize_with = "deserialize_extends")]
    extends: Option<Vec<String>>,
    #[serde(default)]
    meta: ProfileMeta,
    #[serde(default)]
    security: SecurityConfig,
    #[serde(default)]
    groups: GroupsConfig,
    #[serde(default)]
    commands: CommandsConfig,
    #[serde(default)]
    filesystem: FilesystemConfig,
    #[serde(default)]
    network: NetworkConfig,
    #[serde(default)]
    diagnostics: DiagnosticsConfig,
    #[serde(default)]
    linux: LinuxConfig,
    #[serde(default)]
    env_credentials: SecretsConfig,
    #[serde(default)]
    environment: Option<EnvironmentConfig>,
    #[serde(default, deserialize_with = "deserialize_command_policies")]
    command_policies: Option<CommandPoliciesConfig>,
    #[serde(default)]
    credential_capture: HashMap<String, CredentialCaptureEntry>,
    #[serde(default)]
    credential_providers: HashMap<String, CredentialProviderDef>,
    #[serde(default)]
    credential_routes: Vec<CredentialRouteDef>,
    #[serde(default)]
    workdir: WorkdirConfig,
    #[serde(default)]
    hooks: HooksConfig,
    #[serde(default)]
    session_hooks: SessionHooks,
    #[serde(default)]
    rollback: RollbackConfig,
    #[serde(default)]
    session_recording: Option<SessionRecordingConfig>,
    #[serde(default)]
    show_approval_view: Option<bool>,
    #[serde(default)]
    open_urls: Option<OpenUrlConfig>,
    #[serde(default)]
    allow_launch_services: Option<bool>,
    #[serde(default)]
    allow_gpu: Option<bool>,
    allow_parent_of_protected: Option<bool>,
    #[serde(default)]
    skipdirs: Vec<String>,
    #[serde(default)]
    packs: Vec<String>,
    #[serde(default)]
    binary: Option<String>,
    #[serde(default)]
    command_args: Vec<String>,
    #[serde(default)]
    unsafe_macos_seatbelt_rules: Vec<String>,
    #[serde(default)]
    platform_overrides: Option<PlatformOverrides>,
}

impl From<ProfileDeserialize> for Profile {
    fn from(raw: ProfileDeserialize) -> Self {
        Self {
            extends: raw.extends,
            meta: raw.meta,
            security: raw.security,
            groups: raw.groups,
            commands: raw.commands,
            filesystem: raw.filesystem,
            network: raw.network,
            diagnostics: raw.diagnostics,
            linux: raw.linux,
            env_credentials: raw.env_credentials,
            environment: raw.environment,
            command_policies: raw.command_policies,
            credential_capture: raw.credential_capture,
            credential_providers: raw.credential_providers,
            credential_routes: raw.credential_routes,
            workdir: raw.workdir,
            hooks: raw.hooks,
            session_hooks: raw.session_hooks,
            rollback: raw.rollback,
            session_recording: raw.session_recording,
            show_approval_view: raw.show_approval_view,
            open_urls: raw.open_urls,
            allow_launch_services: raw.allow_launch_services,
            allow_gpu: raw.allow_gpu,
            allow_parent_of_protected: raw.allow_parent_of_protected,
            skipdirs: raw.skipdirs,
            packs: raw.packs,
            binary: raw.binary,
            command_args: raw.command_args,
            unsafe_macos_seatbelt_rules: raw.unsafe_macos_seatbelt_rules,
            platform_overrides: raw.platform_overrides,
        }
    }
}

impl<'de> Deserialize<'de> for Profile {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = ProfileDeserialize::deserialize(deserializer)?;
        Ok(raw.into())
    }
}

/// Check whether a profile name is loaded from a user file rather than the built-in set.
///
/// Returns `true` when a user profile file exists at `$XDG_CONFIG_HOME/nono/profiles/<name>.json`,
/// which means the user has overridden or shadowed any built-in profile of the same name.
pub fn is_user_override(name: &str) -> bool {
    if !is_valid_profile_name(name) {
        return false;
    }
    resolve_user_profile_path(name)
        .map(|p| p.exists())
        .unwrap_or(false)
}

/// Load a profile's raw (unresolved) extends target names.
///
/// Returns `Some(base_names)` if the profile declares `extends`, `None` otherwise.
/// This reads the raw profile definition before inheritance resolution clears the field.
pub fn load_profile_extends(name_or_path: &str) -> Option<Vec<String>> {
    // This is a metadata-only preview parse: the caller is asking for the
    // `extends` field, not the full resolved profile. The caller almost
    // always follows up with a real `load_profile` call (see e.g.
    // `cmd_show`, `cmd_list`, `print_profile_line`, `prepare_sandbox`),
    // and that real load is the one whose deprecation warnings should
    // reach the user. Without suppression we'd emit each warning twice
    // for the same file. Drains still run, populating canonical state;
    // only stderr emission and counter increments are suppressed.
    let _suppress = crate::deprecation_warnings::WarningSuppressionGuard::begin();

    // Direct file path
    if is_file_path_ref(name_or_path) {
        return parse_profile_file(Path::new(name_or_path))
            .ok()
            .and_then(|p| p.extends);
    }

    // Registry refs are not valid bare profile names, so resolve them from the
    // pack store before the name check below rejects them.
    if is_registry_ref(name_or_path) {
        return find_installed_package_profile(name_or_path)
            .and_then(|(profile_path, _)| parse_profile_file(&profile_path).ok())
            .and_then(|p| p.extends);
    }

    if !is_valid_profile_name(name_or_path) {
        return None;
    }

    // User profile
    if let Ok(profile_path) = resolve_user_profile_path(name_or_path)
        && profile_path.exists()
    {
        return parse_profile_file(&profile_path)
            .ok()
            .and_then(|p| p.extends);
    }

    // Built-in profile
    if let Ok(policy) = crate::policy::load_embedded_policy()
        && let Some(def) = policy.profiles.get(name_or_path)
    {
        return def.extends.as_ref().map(|s| vec![s.clone()]);
    }

    None
}

/// Load a profile by name or file path
///
/// Explicit filesystem paths load a file, fully-qualified names load a package,
/// and bare names load a user or built-in profile.
///
/// Bare-name precedence:
/// 1. `$XDG_CONFIG_HOME/nono/profiles/<name>.json`
/// 2. Built-in profiles compiled into the binary
///
/// Packages are never selected by a bare name. A missing fully-qualified
/// package may offer to install that exact package from the registry.
pub fn load_profile(name_or_path: &str) -> Result<Profile> {
    load_profile_impl(name_or_path, &[])
}

/// Load a profile by name or file path, injecting additional CLI-selected bases.
///
/// Non-empty `cli_extends` behaves as if those base names were prepended to the
/// selected profile's raw `extends` list before inheritance resolution. Bases
/// still resolve through the normal profile resolver, so cycle checks, sibling
/// lookup, pack provenance, migration prompts, and validation remain shared
/// with JSON-authored inheritance.
pub fn load_profile_with_extends(name_or_path: &str, cli_extends: &[String]) -> Result<Profile> {
    load_profile_impl(name_or_path, cli_extends)
}

fn load_profile_impl(name_or_path: &str, cli_extends: &[String]) -> Result<Profile> {
    with_missing_package_prompt(true, || {
        if let Some(profile) = load_profile_inner(name_or_path, cli_extends)? {
            return Ok(profile);
        }
        Err(NonoError::ProfileNotFound(name_or_path.to_string()))
    })
}

/// Load without an assignment or an auto-pull prompt.
#[cfg(test)]
pub fn load_profile_no_migrate(name_or_path: &str) -> Result<Profile> {
    with_missing_package_prompt(false, || {
        if let Some(profile) = load_profile_inner(name_or_path, &[])? {
            return Ok(profile);
        }
        Err(NonoError::ProfileNotFound(name_or_path.to_string()))
    })
}

// Per-call flag controlling whether a missing fully-qualified package profile
// may offer to install that exact package from the registry. Inspection
// commands disable it so read-only operations never install anything.
thread_local! {
    static PROMPT_ON_MISSING_PACKAGE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

fn with_missing_package_prompt<R>(enable: bool, f: impl FnOnce() -> R) -> R {
    let prev = PROMPT_ON_MISSING_PACKAGE.with(|c| c.replace(enable));
    let result = f();
    PROMPT_ON_MISSING_PACKAGE.with(|c| c.set(prev));
    result
}

#[inline]
fn missing_package_prompt_enabled() -> bool {
    PROMPT_ON_MISSING_PACKAGE.with(std::cell::Cell::get)
}

/// Resolve explicit paths, fully-qualified packages, and bare profile names.
/// Bare names resolve only from the user profile directory and built-ins.
/// Returns `Ok(Some(profile))` on a hit, `Ok(None)` if all sources miss,
/// and `Err(_)` on validation/IO failures. Shared between `load_profile`
/// (which then runs the migration prompt) and `load_profile_no_migrate`
/// (which surfaces a not-found error directly).
fn load_profile_inner(name_or_path: &str, cli_extends: &[String]) -> Result<Option<Profile>> {
    resolve_named_profile(name_or_path, cli_extends, &mut load_base_profile_raw)?
        .map(finalize_profile)
        .transpose()
}

fn resolve_named_profile<F>(
    name_or_path: &str,
    cli_extends: &[String],
    loader: &mut F,
) -> Result<Option<Profile>>
where
    F: FnMut(&str, Option<&Path>, Option<&Path>) -> Result<ResolvedBase> + ?Sized,
{
    let Some(source) = load_profile_source(name_or_path)? else {
        return Ok(None);
    };
    let mut profile = resolve_profile_source(source, cli_extends, loader)?;
    if is_registry_ref(name_or_path) {
        resolve_store_pack_session_hooks(&mut profile, name_or_path)?;
    }
    Ok(Some(profile))
}

/// Load the selected source without inheritance or finalization. Keep source
/// identity and package provenance shared by local and platform-layered loads.
fn load_profile_source(name_or_path: &str) -> Result<Option<ResolvedBase>> {
    // A reserved platform base named on its own reads as a profile that only
    // extends it. Inspection then resolves it through the verified advisory
    // assignment, and any other load reports why it cannot, rather than
    // treating the name as a missing file.
    if let Some(selector) = platform_base_selector(name_or_path) {
        selector?;
        let profile = Profile {
            extends: Some(vec![name_or_path.to_string()]),
            ..Profile::default()
        };
        return Ok(Some(ResolvedBase::Global(profile)));
    }
    if is_registry_ref(name_or_path) {
        return load_base_profile_raw(name_or_path, None, None).map(Some);
    }
    if is_file_path_ref(name_or_path) {
        let (profile, path) = parse_file_backed_profile(Path::new(name_or_path))?;
        return Ok(Some(ResolvedBase::Sibling(profile, path)));
    }
    if !is_valid_profile_name(name_or_path) {
        return Err(NonoError::ProfileParse(format!(
            "Invalid profile name '{}': must be alphanumeric with hyphens only",
            name_or_path
        )));
    }
    let profile_path = resolve_user_profile_path(name_or_path)?;
    if profile_path.exists() {
        tracing::info!("Loading user profile from: {}", profile_path.display());
        let (profile, path) = parse_file_backed_profile(&profile_path)?;
        return Ok(Some(ResolvedBase::Sibling(profile, path)));
    }
    let policy = crate::policy::load_embedded_policy()?;
    if let Some(def) = policy.profiles.get(name_or_path) {
        tracing::info!("Using built-in profile: {}", name_or_path);
        return Ok(Some(ResolvedBase::Global(def.to_raw_profile())));
    }
    Ok(None)
}

/// Resolve the public profile for one exact installed package.
///
/// The package identity is always `<namespace>/<name>`, and its public profile
/// is the profile artifact whose `install_as` equals the package name. Other
/// profile artifacts are package-local siblings used by `extends`.
pub(crate) fn find_installed_package_profile(name: &str) -> Option<(PathBuf, String)> {
    if !is_registry_ref(name) {
        return None;
    }
    let pkg = crate::package::parse_package_ref(name).ok()?;
    if pkg.version.is_some() {
        return None;
    }
    let pack_path = crate::package::package_install_dir(&pkg.namespace, &pkg.name).ok()?;
    if !pack_path.is_dir() {
        return None;
    }
    let manifest_str = std::fs::read_to_string(pack_path.join("package.json")).ok()?;
    let manifest: crate::package::PackageManifest = serde_json::from_str(&manifest_str).ok()?;
    if manifest.name != pkg.name {
        return None;
    }
    let artifact = manifest.public_profile_artifact()?;
    let profile_file = pack_path
        .join("profiles")
        .join(format!("{}.json", artifact.install_as.as_deref()?));
    profile_file.is_file().then(|| (profile_file, pkg.key()))
}

/// Returns true if the string looks like a registry package reference
/// (`namespace/name` or `namespace/name@version`) rather than a filesystem path.
pub(crate) fn is_registry_ref(s: &str) -> bool {
    // Strip optional @version suffix for the path check
    let path_part = s.split_once('@').map_or(s, |(p, _)| p);
    let parts: Vec<&str> = path_part.split('/').collect();
    parts.len() == 2
        && !s.starts_with('.')
        && !s.starts_with('~')
        && !s.starts_with('/')
        && !s.ends_with(".json")
        && !s.ends_with(".jsonc")
        && parts.iter().all(|p| !p.is_empty())
}

/// Returns true if the profile name looks like a direct filesystem path
/// (contains path separators or has a recognized profile file extension)
/// rather than a simple profile name or registry reference.
pub(crate) fn is_file_path_ref(s: &str) -> bool {
    !is_registry_ref(s) && (s.contains('/') || s.ends_with(".json") || s.ends_with(".jsonc"))
}

/// Stamp store provenance onto a profile's session hooks, and expand $PACK_DIR vars
/// This function adds provenance data for the session_hooks, so that as any profiles are extended,
/// the origination of the session hook can be traced back to the registry pack that added it
/// Additionally, if the hook path starts with $PACK_DIR, the prefix is replaced with the full path to the file
fn resolve_store_pack_session_hooks(profile: &mut Profile, pack_key: &str) -> Result<()> {
    let pack_ref = crate::package::parse_package_ref(pack_key)?;
    let install_dir = crate::package::package_install_dir(&pack_ref.namespace, &pack_ref.name)?;
    stamp_store_pack_session_hooks(profile, &pack_ref, &install_dir);
    Ok(())
}

fn stamp_store_pack_session_hooks(
    profile: &mut Profile,
    pack_ref: &PackageRef,
    install_dir: &Path,
) {
    for hook in [
        &mut profile.session_hooks.before,
        &mut profile.session_hooks.after,
    ]
    .into_iter()
    .flatten()
    {
        if hook.source_pack.is_none() {
            hook.source_pack = Some(pack_ref.clone());
            if let Ok(rest) = hook.script.strip_prefix("$PACK_DIR") {
                hook.script = install_dir.join(rest);
            }
        }
    }
    if let Some(overrides) = &mut profile.platform_overrides {
        for item in [
            &mut overrides.macos,
            &mut overrides.linux,
            &mut overrides.windows,
        ]
        .into_iter()
        .flatten()
        {
            stamp_store_pack_session_hooks(&mut item.0, pack_ref, install_dir);
        }
    }
}

fn ensure_pack_profile_available(name: &str) -> Result<PathBuf> {
    let package_ref = crate::package::parse_package_ref(name)?;
    if package_ref.version.is_some() {
        return Err(NonoError::ProfileParse(format!(
            "profile package references cannot include a version: '{name}'"
        )));
    }

    if let Some((profile_path, _)) = find_installed_package_profile(name) {
        return Ok(profile_path);
    }
    if !missing_package_prompt_enabled() {
        return Err(NonoError::ProfileNotFound(package_ref.key()));
    }

    match crate::migration::check_and_pull_package(&package_ref)? {
        crate::migration::MigrationOutcome::Migrated => find_installed_package_profile(name)
            .map(|(path, _)| path)
            .ok_or_else(|| {
                NonoError::ProfileParse(format!(
                    "package '{}' installed without a public profile named '{}'",
                    package_ref.key(),
                    package_ref.name
                ))
            }),
        crate::migration::MigrationOutcome::Skipped => Err(NonoError::Cancelled(format!(
            "install of '{}' declined",
            package_ref.key()
        ))),
        crate::migration::MigrationOutcome::NotApplicable => {
            Err(NonoError::ProfileNotFound(package_ref.key()))
        }
    }
}

/// Load a profile from a direct file path.
///
/// The path must exist and point to a valid JSON profile file.
/// Base groups are merged automatically.
#[cfg(test)]
pub fn load_profile_from_path(path: &Path) -> Result<Profile> {
    finalize_profile(load_from_file(path, &[])?)
}

/// Load a raw profile from a direct file path without resolving inheritance.
pub(crate) fn load_raw_profile_from_path(path: &Path) -> Result<Profile> {
    if !path.exists() {
        return Err(NonoError::ProfileRead {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "profile file not found"),
        });
    }

    tracing::info!("Loading raw profile from path: {}", path.display());
    parse_profile_file(path)
}

/// Resolve inheritance and apply implicit default-group merging for a raw profile.
pub(crate) fn finalize_profile(profile: Profile) -> Result<Profile> {
    finalize_profile_with_policy(profile, &crate::policy::load_embedded_policy()?)
}

#[allow(deprecated)]
pub(crate) fn finalize_profile_with_policy(
    mut profile: Profile,
    policy: &crate::policy::Policy,
) -> Result<Profile> {
    profile = apply_platform_overrides(profile)?;
    // apply_platform_overrides merges platform-specific custom_credentials,
    // env_credentials, and environment.set_vars into the profile, so those
    // merged values must be re-validated here — parse_profile_bytes only
    // validated the pre-merge, top-level values.
    validate_profile_custom_credentials(&profile)?;
    validate_env_credential_keys(&profile)?;
    if let Some(env_config) = profile.environment.as_ref()
        && !env_config.set_vars.is_empty()
        && let Some(err) = crate::exec_strategy::validate_set_vars(&env_config.set_vars)
    {
        return Err(NonoError::ProfileParse(err));
    }
    validate_profile_env_var_patterns(&profile)?;
    validate_profile_network_denial_audit(&profile)?;
    validate_profile_session_recording(&profile)?;
    validate_profile_domain_patterns(&profile)?;
    merge_implicit_default_groups(&mut profile, policy)?;
    // Re-run after extends/platform overrides: base and child profiles can
    // independently add no_proxy and allow_domain entries that only conflict
    // once the final effective profile has been assembled.
    validate_profile_no_proxy(&profile)?;
    validate_credential_capture_resolved(&profile)?;
    validate_credential_provider_resolved(&profile)?;
    validate_profile_tls_intercept(&profile)?;
    validate_command_policies(
        profile.command_policies.as_ref(),
        CommandPolicyValidationScope::Resolved,
    )
    .into_result()?;
    validate_legacy_blocked_command_interactions(
        profile.command_policies.as_ref(),
        &profile.commands.deny,
        &profile.commands.allow,
    )
    .into_result()?;
    // Validate the profile `security.approval_backends` surface on the merged,
    // effective profile — same static checks command_policies gets, so a
    // malformed supervised-approval backend fails at load rather than at
    // supervised-launch build time.
    crate::command_policy::validate_security_approval_backends(
        &profile.security.approval_backends,
        profile.security.approval_defaults.as_ref(),
    )?;
    // Same static checks for the network host-approval backend surface, so a
    // malformed `network.approval_backends` fails at load rather than at proxy
    // launch. The validator is section-agnostic (backend map + defaults).
    crate::command_policy::validate_security_approval_backends(
        &profile.network.approval_backends,
        profile.network.approval_defaults.as_ref(),
    )?;
    Ok(profile)
}

/// Resolve inheritance and apply implicit default-group merging for a raw profile.
pub(crate) fn resolve_and_finalize_profile(profile: Profile) -> Result<Profile> {
    finalize_profile(resolve_extends(profile, &mut Vec::new(), 0, None, None)?)
}

/// Get the implicit default groups for a finalized profile.
///
/// The built-in `default` profile is now the canonical source of implicit
/// groups. The `default` profile itself does not inherit any additional groups.
fn implicit_default_groups(
    profile: &Profile,
    policy: &crate::policy::Policy,
) -> Result<Vec<String>> {
    if profile.meta.name == "default" {
        return Ok(Vec::new());
    }

    let default = policy
        .profiles
        .get("default")
        .ok_or_else(|| NonoError::ProfileNotFound("default".to_string()))?;
    let default = finalize_profile_with_policy(default.to_raw_profile(), policy)?;
    Ok(default.groups.include)
}

/// Merge the implicit default profile groups into a finalized profile.
///
/// User profiles loaded from file only declare their own groups in
/// `groups.include`. Built-in profiles also resolve through the same raw
/// profile pipeline before implicit default groups are merged.
/// This function applies:
/// `((implicit_default_groups + profile.groups.include) - profile.groups.exclude)`.
///
/// This means exclusions win even if the same group is also added explicitly in
/// `groups.include`.
fn merge_implicit_default_groups(
    profile: &mut Profile,
    policy: &crate::policy::Policy,
) -> Result<()> {
    let exclusions = &profile.groups.exclude;
    crate::policy::validate_group_exclusions(policy, exclusions)?;

    let mut merged = implicit_default_groups(profile, policy)?;
    // Append profile-specific groups (avoiding duplicates)
    let mut seen: std::collections::HashSet<String> = merged.iter().cloned().collect();
    for g in &profile.groups.include {
        if seen.insert(g.clone()) {
            merged.push(g.clone());
        }
    }
    if !exclusions.is_empty() {
        let exclude_set: std::collections::HashSet<&String> = exclusions.iter().collect();
        merged.retain(|g| !exclude_set.contains(g));
    }
    profile.groups.include = merged;
    Ok(())
}

/// Parse a profile JSON file without resolving inheritance.
///
/// Returns the raw deserialized `Profile` with `extends` still set.
/// Used during inheritance resolution to load base profiles without
/// triggering infinite recursion.
fn parse_profile_file(path: &Path) -> Result<Profile> {
    let content = fs::read(path).map_err(|e| NonoError::ProfileRead {
        path: path.to_path_buf(),
        source: e,
    })?;
    parse_profile_bytes(&content)
}

/// Canonicalize and parse a file-backed profile as a single source identity.
///
/// Inheritance context must come from the same resolved path that is read. In
/// particular, reading through a symlink while retaining its lexical parent
/// would make transitive `extends` resolution depend on the link location.
fn parse_file_backed_profile(path: &Path) -> Result<(Profile, PathBuf)> {
    let source_path = path.canonicalize().map_err(|e| NonoError::ProfileRead {
        path: path.to_path_buf(),
        source: e,
    })?;
    let profile = parse_profile_file(&source_path)?;
    Ok((profile, source_path))
}

#[allow(deprecated)]
pub(crate) fn parse_profile_bytes(content: &[u8]) -> Result<Profile> {
    let text = std::str::from_utf8(content)
        .map_err(|e| NonoError::ProfileParse(format!("invalid UTF-8: {e}")))?;

    let profile: Profile = crate::jsonc::parse(text).map_err(NonoError::ProfileParse)?;

    // Validate raw no_proxy entries for direct parse/profile-edit UX. Finalize
    // re-validates after inheritance and platform overrides have been applied.
    validate_profile_no_proxy(&profile)?;

    // Validate custom credentials for security issues
    validate_profile_custom_credentials(&profile)?;
    validate_credential_capture_entries(&profile)?;
    validate_credential_provider_entries(&profile)?;
    validate_profile_tls_intercept(&profile)?;

    // Validate env_credentials keys (URI entries need structural validation)
    validate_env_credential_keys(&profile)?;

    // Validate environment.set_vars keys (reserved/invalid keys are fatal)
    if let Some(env_config) = profile.environment.as_ref()
        && !env_config.set_vars.is_empty()
        && let Some(err) = crate::exec_strategy::validate_set_vars(&env_config.set_vars)
    {
        return Err(NonoError::ProfileParse(err));
    }
    validate_profile_env_var_patterns(&profile)?;
    validate_profile_network_denial_audit(&profile)?;
    validate_profile_session_recording(&profile)?;
    validate_profile_domain_patterns(&profile)?;

    validate_command_policies(
        profile.command_policies.as_ref(),
        CommandPolicyValidationScope::Syntax,
    )
    .into_result()?;
    validate_legacy_blocked_command_interactions(
        profile.command_policies.as_ref(),
        &profile.commands.deny,
        &profile.commands.allow,
    )
    .into_result()?;

    Ok(profile)
}

/// Load a profile from a JSON file, resolving inheritance. The parent
/// directory is passed as context so `extends` can resolve sibling profiles.
///
/// Exception: files under `profile-drafts/` do **not** use the drafts directory
/// as sibling context. Draft sibling lookup can shadow a same-named user/pack
/// base and make `show`/`validate` disagree with post-`promote` resolution
/// (#1565). Drafts resolve `extends` the same way as `resolve_and_finalize_profile`
/// (user profiles → packs → builtins).
#[cfg(test)]
fn load_from_file(path: &Path, cli_extends: &[String]) -> Result<Profile> {
    let (profile, source_path) = parse_file_backed_profile(path)?;
    resolve_profile_source(
        ResolvedBase::Sibling(profile, source_path),
        cli_extends,
        &mut load_base_profile_raw,
    )
}

fn resolve_profile_source<F>(
    source: ResolvedBase,
    cli_extends: &[String],
    loader: &mut F,
) -> Result<Profile>
where
    F: FnMut(&str, Option<&Path>, Option<&Path>) -> Result<ResolvedBase> + ?Sized,
{
    let (mut profile, source_path) = match source {
        ResolvedBase::Sibling(profile, path) => (profile, Some(path)),
        ResolvedBase::Global(profile) => (profile, None),
    };
    prepend_cli_extends(&mut profile, cli_extends);
    let context_dir = source_path
        .as_deref()
        .filter(|path| !is_under_user_profile_draft_dir(path))
        .and_then(Path::parent);
    resolve_extends_with(
        profile,
        &mut Vec::new(),
        0,
        context_dir,
        source_path.as_deref(),
        loader,
    )
}

fn prepend_cli_extends(profile: &mut Profile, cli_extends: &[String]) {
    if cli_extends.is_empty() {
        return;
    }
    let mut extends = Vec::with_capacity(
        cli_extends
            .len()
            .saturating_add(profile.extends.as_ref().map_or(0, Vec::len)),
    );
    extends.extend(cli_extends.iter().cloned());
    if let Some(existing) = profile.extends.take() {
        extends.extend(existing);
    }
    profile.extends = Some(extends);
}

// ============================================================================
// Profile inheritance (extends)
// ============================================================================

/// Maximum depth for profile inheritance chains.
const MAX_INHERITANCE_DEPTH: usize = 10;

/// Resolve the `extends` chain for a profile.
///
/// If the profile declares `extends` (one or more base names), each base is
/// loaded and resolved recursively, then they are fold-merged left-to-right.
/// The accumulated base is finally merged with the child. When `context_dir`
/// is set, sibling `<name>.json` files are checked first so project-local
/// profiles can reference each other by name. `source_file` is the path of
/// the file whose extends are being resolved so sibling lookup can skip
/// self-references (e.g. `.nono/codex.json` extending `"codex"` should not
/// resolve to itself). The `visited` vec tracks profile names already in the
/// chain to detect circular dependencies.
///
/// Shared transitive bases are handled naturally: `visited` tracks only the
/// current ancestor chain (push before recurse, pop after). When two siblings
/// share a transitive base, it is resolved once per sibling; because
/// `merge_profiles` is idempotent, the result is correct. Only true cycles
/// (a profile extending one of its own ancestors) are rejected.
fn resolve_extends(
    child: Profile,
    visited: &mut Vec<String>,
    depth: usize,
    context_dir: Option<&Path>,
    source_file: Option<&Path>,
) -> Result<Profile> {
    resolve_extends_with(
        child,
        visited,
        depth,
        context_dir,
        source_file,
        &mut load_base_profile_raw,
    )
}

fn resolve_extends_with<F>(
    child: Profile,
    visited: &mut Vec<String>,
    depth: usize,
    context_dir: Option<&Path>,
    source_file: Option<&Path>,
    loader: &mut F,
) -> Result<Profile>
where
    F: FnMut(&str, Option<&Path>, Option<&Path>) -> Result<ResolvedBase> + ?Sized,
{
    let base_names = match child.extends {
        Some(ref names) => names.clone(),
        None => return Ok(child),
    };

    if depth >= MAX_INHERITANCE_DEPTH {
        return Err(NonoError::ProfileInheritance(format!(
            "inheritance chain too deep (max {}): {}",
            MAX_INHERITANCE_DEPTH,
            visited.join(" -> ")
        )));
    }

    // Resolve each base and fold-merge them left-to-right
    let mut accumulated_base: Option<Profile> = None;
    for base_name in &base_names {
        if visited.contains(base_name) {
            return Err(NonoError::ProfileInheritance(format!(
                "circular dependency detected: {} -> {}",
                visited.join(" -> "),
                base_name
            )));
        }

        visited.push(base_name.clone());

        let resolved = loader(base_name, context_dir, source_file)?;
        let resolved_base = match resolved {
            ResolvedBase::Sibling(base, source_path) => resolve_extends_with(
                base,
                visited,
                depth + 1,
                source_path.parent(),
                Some(&source_path),
                loader,
            )?,
            ResolvedBase::Global(base) => {
                resolve_extends_with(base, visited, depth + 1, None, None, loader)?
            }
        };
        // Pop to restore the stack to the pre-base state. On the error path
        // above (? propagation), visited is abandoned so the missing pop is harmless.
        visited.pop();
        let mut resolved_base = resolved_base;
        drop_inherited_recording_file(&mut resolved_base);

        accumulated_base = Some(match accumulated_base {
            Some(acc) => merge_profiles(acc, resolved_base),
            None => resolved_base,
        });
    }

    match accumulated_base {
        Some(base) => Ok(merge_profiles(base, child)),
        None => Ok(child),
    }
}

/// Distinguishes where a base profile was resolved from so `resolve_extends`
/// can propagate the canonical source directory only for sibling-resolved
/// profiles. Global sources clear the context to prevent project-local files
/// from hijacking built-in inheritance chains.
enum ResolvedBase {
    Sibling(Profile, PathBuf),
    Global(Profile),
}

/// Reserved `extends` name for the verified platform-assigned profile. The `@`
/// prefix is reserved for future built-in extenders. An assignment may also
/// offer alternatives, each named `@platform/<selector>`.
pub(crate) const PLATFORM_ASSIGNED_BASE: &str = "@platform";

/// Spell a reserved platform base for diagnostics.
pub(crate) fn platform_base_name(selector: Option<&str>) -> String {
    match selector {
        Some(selector) => format!("{PLATFORM_ASSIGNED_BASE}/{selector}"),
        None => PLATFORM_ASSIGNED_BASE.to_string(),
    }
}

/// Parse a reserved platform base.
///
/// `None` when `name` is not one; `Some(Ok(None))` for the assignment default
/// `@platform`; `Some(Ok(Some(selector)))` for the alternative the assignment
/// offers under that selector; `Some(Err(..))` for a malformed selector.
///
/// The parse is anchored on the exact `@platform` prefix rather than on
/// "contains a slash", so package references such as `acme/assets` are
/// untouched and `@platformish` stays an unknown reserved base.
pub(crate) fn platform_base_selector(name: &str) -> Option<Result<Option<&str>>> {
    let (base, selector) = match name.split_once('/') {
        Some((base, selector)) => (base, Some(selector)),
        None => (name, None),
    };
    if base != PLATFORM_ASSIGNED_BASE {
        return None;
    }
    let shown = || crate::terminal_approval::sanitize_for_terminal(name);
    Some(match selector {
        None => Ok(None),
        Some(selector) if crate::platform_policy::protocol::valid_selector(selector) => {
            Ok(Some(selector))
        }
        // A published profile pins a platform parent as `@platform/<name>:r<N>`,
        // so the same shape is easy to reach for here. A local profile selects
        // an offer instead, and the assignment owns that offer's revision.
        Some(selector)
            if selector.split_once(':').is_some_and(|(offer, _)| {
                crate::platform_policy::protocol::valid_selector(offer)
            }) =>
        {
            let offer = selector
                .split_once(':')
                .map_or(selector, |(offer, _)| offer);
            Err(NonoError::ProfileInheritance(format!(
                "'{}' pins a revision, but the platform assignment sets the revision of \
                 each profile it offers. Use \"@platform/{offer}\"",
                shown()
            )))
        }
        Some(_) => Err(NonoError::ProfileInheritance(format!(
            "invalid platform profile selector in '{}'; a selector is 1-63 characters of \
             lowercase letters, digits, '.', '_' or '-', starting with a letter or digit",
            shown()
        ))),
    })
}

/// The reserved platform bases an inheritance graph reaches.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PlatformBases {
    /// `@platform`, the assignment's own profile, is reached.
    pub default: bool,
    /// Selectors reached as `@platform/<selector>`.
    pub selectors: std::collections::BTreeSet<String>,
    /// The first malformed `@platform/...` base reached, if any.
    pub invalid: Option<String>,
}

impl PlatformBases {
    pub(crate) fn is_empty(&self) -> bool {
        !self.default && self.selectors.is_empty()
    }

    /// Refuse a malformed platform base up front. Left to the profile load,
    /// it would fail only after startup had refreshed and printed a policy
    /// summary for a launch that was never going to run.
    pub(crate) fn validate(&self) -> Result<()> {
        match self.invalid.as_deref().and_then(platform_base_selector) {
            Some(Err(error)) => Err(error),
            _ => Ok(()),
        }
    }

    fn insert(&mut self, selector: Option<&str>) {
        match selector {
            Some(selector) => {
                self.selectors.insert(selector.to_owned());
            }
            None => self.default = true,
        }
    }
}

/// Bind an inheritance graph to exactly one reserved platform base. The
/// delivered group policy, including groups marked `required`, comes from the
/// selected bundle, so a graph that mixes the assignment default with an
/// alternative, or two alternatives, has no single delivered policy; it fails
/// closed instead of silently keeping whichever base resolved last.
fn record_platform_base(
    used: &mut Option<(Option<String>, crate::policy::Policy)>,
    selector: Option<&str>,
    policy: &crate::policy::Policy,
) -> Result<()> {
    match used {
        Some((previous, _)) if previous.as_deref() != selector => {
            Err(NonoError::ProfileInheritance(format!(
                "a local layer resolves one platform base; '{}' and '{}' cannot be combined",
                platform_base_name(previous.as_deref()),
                platform_base_name(selector)
            )))
        }
        Some(_) => Ok(()),
        None => {
            *used = Some((selector.map(str::to_owned), policy.clone()));
            Ok(())
        }
    }
}

fn platform_base_loader(
    mut load_assigned: impl FnMut(Option<&str>) -> Result<Profile>,
) -> impl FnMut(&str, Option<&Path>, Option<&Path>) -> Result<ResolvedBase> {
    move |name, context, source| match platform_base_selector(name) {
        Some(selector) => load_assigned(selector?).map(ResolvedBase::Global),
        None => load_base_profile_raw(name, context, source),
    }
}

/// Inspect the normal inheritance graph without installing packages. Errors are
/// left to the launch loader; this preview only selects platform-layered
/// loading and names the alternatives a refresh has to request. Running it
/// before the refresh costs one stub-loader walk and no network.
pub(crate) fn extends_platform_assigned(
    name_or_path: &str,
    cli_extends: &[String],
) -> PlatformBases {
    let found = std::cell::RefCell::new(PlatformBases::default());
    let note = |name: &str| match platform_base_selector(name) {
        Some(Ok(selector)) => found.borrow_mut().insert(selector),
        Some(Err(_)) => {
            found
                .borrow_mut()
                .invalid
                .get_or_insert_with(|| name.to_owned());
        }
        None => {}
    };
    // A CLI base counts even when the selected profile cannot be read at all.
    for base in cli_extends {
        note(base);
    }
    let _suppress = crate::deprecation_warnings::WarningSuppressionGuard::begin();
    let inspect_base = |base: &ResolvedBase| {
        let profile = match base {
            ResolvedBase::Sibling(profile, _) | ResolvedBase::Global(profile) => profile,
        };
        for base in profile.extends.iter().flatten() {
            note(base);
        }
    };
    let _ = with_missing_package_prompt(false, || -> Result<()> {
        if let Some(source) = load_profile_source(name_or_path)? {
            inspect_base(&source);
            let mut load = platform_base_loader(|selector| {
                found.borrow_mut().insert(selector);
                Ok(Profile::default())
            });
            resolve_profile_source(source, cli_extends, &mut |name, context, path| {
                // A missing base must not hide another branch that uses a platform base.
                // The actual managed load reports the error without offering a pull.
                let base = load(name, context, path)
                    .unwrap_or_else(|_| ResolvedBase::Global(Profile::default()));
                inspect_base(&base);
                Ok(base)
            })?;
        }
        Ok(())
    });
    found.into_inner()
}

/// Load a local profile whose `extends` may name a reserved platform base,
/// resolved through `assigned` for the duration of this call only. Returns the
/// layered profile with the policy that governs it, and the selector it
/// resolved, where `None` is the assignment's own profile.
pub(crate) fn load_profile_over_assigned(
    name_or_path: &str,
    cli_extends: &[String],
    mut assigned: impl FnMut(Option<&str>) -> Result<bundle::ManagedProfile>,
) -> Result<(bundle::ManagedProfile, Option<String>)> {
    // A managed session never installs packages, so no auto-pull prompt.
    with_missing_package_prompt(false, || {
        let source = load_profile_source(name_or_path)?
            .ok_or_else(|| NonoError::ProfileNotFound(name_or_path.to_string()))?;
        let mut used = None;
        let profile = resolve_profile_source(
            source,
            cli_extends,
            &mut platform_base_loader(|selector| {
                let bundle::ManagedProfile { profile, policy } = assigned(selector)?;
                record_platform_base(&mut used, selector, &policy)?;
                Ok(profile)
            }),
        )?;
        let Some((selector, policy)) = used else {
            return Err(NonoError::ProfileInheritance(format!(
                "profile no longer extends '{PLATFORM_ASSIGNED_BASE}'; retry startup"
            )));
        };
        Ok((finalize_platform_layer(profile, &policy)?, selector))
    })
    .map_err(|error| match error {
        NonoError::ProfileNotFound(key) if is_registry_ref(&key) => NonoError::ActionRequired(
            format!("local pack '{key}' is not installed with a profile; install it with: nono pull {key}"),
        ),
        error => error,
    })
}

fn finalize_platform_layer(
    profile: Profile,
    policy: &crate::policy::Policy,
) -> Result<bundle::ManagedProfile> {
    let profile = apply_platform_overrides(profile)?;
    let policy = crate::policy::advisory_policy(policy, &profile.packs)?;
    let mut profile = finalize_profile_with_policy(profile, &policy)?;
    // The verified bundle was stripped before merging. Only session hooks
    // attributed to an installed local pack are enabled for Advisory layers.
    profile.hooks = HooksConfig::default();
    for hook in [
        &mut profile.session_hooks.before,
        &mut profile.session_hooks.after,
    ] {
        if hook.as_ref().is_some_and(|hook| hook.source_pack.is_none()) {
            *hook = None;
        }
    }
    Ok(bundle::ManagedProfile { profile, policy })
}

/// Load a base profile by name WITHOUT applying implicit default-group merging.
///
/// Checks sibling profiles first. Fully-qualified names resolve one exact
/// package; bare names then resolve from user profiles and built-ins. Package
/// profiles therefore keep local sibling inheritance without exposing their
/// internal profiles as global short names.
fn load_base_profile_raw(
    name: &str,
    context_dir: Option<&Path>,
    source_file: Option<&Path>,
) -> Result<ResolvedBase> {
    if name.starts_with('@') {
        // `@` names are a reserved namespace for built-in extenders, never files,
        // siblings or packs. Only `@platform` and `@platform/<selector>` exist
        // today; anything else fails closed. This guard runs before the
        // registry-reference branch, so the parse is anchored on the exact
        // `@platform` prefix and never on a name merely containing a slash.
        return Err(match platform_base_selector(name) {
            Some(Ok(_)) => NonoError::ProfileInheritance(format!(
                "'{name}' requires advisory mode and a fresh verified platform assignment"
            )),
            Some(Err(error)) => error,
            None => NonoError::ProfileInheritance(format!(
                "unknown reserved base '{name}'; only '{PLATFORM_ASSIGNED_BASE}' and \
                 '{PLATFORM_ASSIGNED_BASE}/<selector>' are reserved bases"
            )),
        });
    }
    if !is_valid_profile_name(name) && !is_registry_ref(name) {
        return Err(NonoError::ProfileInheritance(format!(
            "invalid base profile name '{}'",
            name
        )));
    }

    // 0. Sibling in the same directory as the child profile, `.jsonc` first
    //    like user profiles. Skip the source file itself to avoid
    //    self-references (e.g. `.nono/codex.json` extending "codex").
    if let Some(dir) = context_dir {
        for ext in ["jsonc", "json"] {
            let sibling_path = dir.join(format!("{name}.{ext}"));
            if !sibling_path.is_file() {
                continue;
            }
            let (profile, source_path) = parse_file_backed_profile(&sibling_path)?;
            let is_self = source_file.is_some_and(|src| source_path == src);
            if !is_self {
                tracing::debug!(
                    "Resolved '{}' from sibling: {}",
                    name,
                    source_path.display()
                );
                return Ok(ResolvedBase::Sibling(profile, source_path));
            }
        }
    }

    // A cross-package base must be fully qualified. Return it with its source
    // path so that package-local transitive bases continue resolving as
    // siblings of that package profile.
    if is_registry_ref(name) {
        let profile_path = ensure_pack_profile_available(name)?;
        let (mut profile, source_path) = parse_file_backed_profile(&profile_path)?;
        let package_ref = crate::package::parse_package_ref(name)?;
        let pack_key = package_ref.key();
        resolve_store_pack_session_hooks(&mut profile, &pack_key)?;
        if !profile.packs.contains(&pack_key) {
            profile.packs.push(pack_key);
        }
        return Ok(ResolvedBase::Sibling(profile, source_path));
    }

    // 1. User profiles take precedence.
    let profile_path = resolve_user_profile_path(name)?;
    if profile_path.exists() {
        let (profile, source_path) = parse_file_backed_profile(&profile_path)?;
        return Ok(ResolvedBase::Sibling(profile, source_path));
    }

    // 2. Built-in profile from embedded policy.
    let policy = crate::policy::load_embedded_policy()?;
    if let Some(def) = policy.profiles.get(name) {
        return Ok(ResolvedBase::Global(def.to_raw_profile()));
    }

    Err(NonoError::ProfileInheritance(format!(
        "base profile '{}' not found",
        name
    )))
}

/// `session_recording.file` makes the unsandboxed supervisor create a file
/// on the host, so it is honoured only from the profile selected for the
/// session, which `sandbox_prepare` further limits to user-authored profiles.
/// A base reached through `extends` may be a package or built-in profile,
/// so its destination, including any in its `platform_overrides`, is
/// dropped before it is merged. Recording that the destination turned on
/// stays on.
fn drop_inherited_recording_file(base: &mut Profile) {
    fn strip(recording: Option<&mut SessionRecordingConfig>) {
        if let Some(recording) = recording
            && recording.file.is_some()
        {
            let enabled = recording.is_enabled();
            recording.file = None;
            if enabled {
                recording.enabled = Some(true);
            }
        }
    }
    strip(base.session_recording.as_mut());
    if let Some(overrides) = base.platform_overrides.as_mut() {
        for platform in [
            overrides.macos.as_mut(),
            overrides.linux.as_mut(),
            overrides.windows.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            strip(platform.0.session_recording.as_mut());
        }
    }
}

/// Merge a resolved base profile with a child profile.
///
/// The child's values take precedence for scalar fields. Collection fields
/// are appended and deduplicated. The `extends` field is consumed (set to `None`).
#[allow(deprecated)] // reads/writes commands.{allow,deny} (deprecated v0.33.0)
/// Extract the current platform's override block and merge it into `profile`.
///
/// Called once during `finalize_profile`, after `extends` is fully resolved.
/// The override is treated as a child in `merge_profiles` so deny-lists union
/// and security modes are child-wins — an override can only tighten, not loosen.
fn apply_platform_overrides(mut profile: Profile) -> Result<Profile> {
    let Some(mut override_profile) = profile
        .platform_overrides
        .take()
        .and_then(|po| po.for_current_platform())
        .map(|o| o.0)
    else {
        return Ok(profile);
    };
    // Overrides don't carry meaningful meta; propagate the profile's own so
    // merge_profiles' child-wins rule doesn't blank it out.
    override_profile.meta = profile.meta.clone();
    Ok(merge_profiles(profile, override_profile))
}

/// Must preserve a base's overrides, not just a leaf's — `merge_profiles`
/// previously nulled this field unconditionally, so any override on a base
/// profile was silently lost. Same-OS conflicts deep-merge via
/// `merge_platform_override_slot` rather than one side replacing the other,
/// so a child override touching one field can't wipe out unrelated fields
/// the base's override for that OS set.
fn merge_platform_overrides(
    base: Option<PlatformOverrides>,
    child: Option<PlatformOverrides>,
) -> Option<PlatformOverrides> {
    match (base, child) {
        (None, None) => None,
        (Some(b), None) => Some(b),
        (None, Some(c)) => Some(c),
        (Some(b), Some(c)) => Some(PlatformOverrides {
            macos: merge_platform_override_slot(b.macos, c.macos),
            linux: merge_platform_override_slot(b.linux, c.linux),
            windows: merge_platform_override_slot(b.windows, c.windows),
        }),
    }
}

/// Uses `merge_profiles` itself so a same-OS override composes with the same
/// child-wins/dedup-append/deny-union rules as everything else in a profile.
fn merge_platform_override_slot(
    base: Option<Box<PlatformOverride>>,
    child: Option<Box<PlatformOverride>>,
) -> Option<Box<PlatformOverride>> {
    match (base, child) {
        (None, None) => None,
        (Some(b), None) => Some(b),
        (None, Some(c)) => Some(c),
        (Some(b), Some(c)) => Some(Box::new(PlatformOverride(merge_profiles(b.0, c.0)))),
    }
}

#[allow(deprecated)] // reads/writes commands.{allow,deny} (deprecated v0.33.0)
fn merge_profiles(base: Profile, child: Profile) -> Profile {
    Profile {
        extends: None,
        platform_overrides: merge_platform_overrides(
            base.platform_overrides,
            child.platform_overrides,
        ),
        meta: child.meta,
        security: SecurityConfig {
            session_socket_auth: child
                .security
                .session_socket_auth
                .or(base.security.session_socket_auth),
            signal_mode: child.security.signal_mode.or(base.security.signal_mode),
            process_info_mode: child
                .security
                .process_info_mode
                .or(base.security.process_info_mode),
            ipc_mode: child.security.ipc_mode.or(base.security.ipc_mode),
            capability_elevation: child
                .security
                .capability_elevation
                .or(base.security.capability_elevation),
            approval_backends: {
                // Child overrides base by backend name, matching the child-wins
                // key semantics used for `set_vars`/`credential_providers`.
                let mut merged = base.security.approval_backends;
                merged.extend(child.security.approval_backends);
                merged
            },
            approval_defaults: child
                .security
                .approval_defaults
                .or(base.security.approval_defaults),
            wsl2_proxy_policy: child
                .security
                .wsl2_proxy_policy
                .or(base.security.wsl2_proxy_policy),
        },
        groups: GroupsConfig {
            include: dedup_append(&base.groups.include, &child.groups.include),
            exclude: dedup_append(&base.groups.exclude, &child.groups.exclude),
        },
        commands: CommandsConfig {
            allow: dedup_append(&base.commands.allow, &child.commands.allow),
            deny: dedup_append(&base.commands.deny, &child.commands.deny),
        },
        filesystem: FilesystemConfig {
            allow: dedup_append(&base.filesystem.allow, &child.filesystem.allow),
            read: dedup_append(&base.filesystem.read, &child.filesystem.read),
            write: dedup_append(&base.filesystem.write, &child.filesystem.write),
            allow_file: dedup_append(&base.filesystem.allow_file, &child.filesystem.allow_file),
            read_file: dedup_append(&base.filesystem.read_file, &child.filesystem.read_file),
            write_file: dedup_append(&base.filesystem.write_file, &child.filesystem.write_file),
            unix_socket: dedup_append(&base.filesystem.unix_socket, &child.filesystem.unix_socket),
            unix_socket_bind: dedup_append(
                &base.filesystem.unix_socket_bind,
                &child.filesystem.unix_socket_bind,
            ),
            unix_socket_dir: dedup_append(
                &base.filesystem.unix_socket_dir,
                &child.filesystem.unix_socket_dir,
            ),
            unix_socket_dir_bind: dedup_append(
                &base.filesystem.unix_socket_dir_bind,
                &child.filesystem.unix_socket_dir_bind,
            ),
            unix_socket_subtree: dedup_append(
                &base.filesystem.unix_socket_subtree,
                &child.filesystem.unix_socket_subtree,
            ),
            unix_socket_subtree_bind: dedup_append(
                &base.filesystem.unix_socket_subtree_bind,
                &child.filesystem.unix_socket_subtree_bind,
            ),
            deny: dedup_append(&base.filesystem.deny, &child.filesystem.deny),
            bypass_protection: dedup_append(
                &base.filesystem.bypass_protection,
                &child.filesystem.bypass_protection,
            ),
            suppress_save_prompt: dedup_append(
                &base.filesystem.suppress_save_prompt,
                &child.filesystem.suppress_save_prompt,
            ),
        },
        network: NetworkConfig {
            block: base.network.block || child.network.block,
            allow_http2: base.network.allow_http2 || child.network.allow_http2,
            network_profile: child
                .network
                .network_profile
                .merge(base.network.network_profile),
            allow_domain: merge_allow_domain(
                &base.network.allow_domain,
                &child.network.allow_domain,
            ),
            deny_domain: dedup_append(&base.network.deny_domain, &child.network.deny_domain),
            open_port: dedup_append(&base.network.open_port, &child.network.open_port),
            open_port_range: dedup_append(
                &base.network.open_port_range,
                &child.network.open_port_range,
            ),
            listen_port: dedup_append(&base.network.listen_port, &child.network.listen_port),
            listen_port_range: dedup_append(
                &base.network.listen_port_range,
                &child.network.listen_port_range,
            ),
            connect_port: dedup_append(&base.network.connect_port, &child.network.connect_port),
            no_proxy: dedup_append(&base.network.no_proxy, &child.network.no_proxy),
            // Child `Some([])` overrides parent credentials to empty (disables proxy).
            // Child `None` inherits parent credentials. Child `Some([...])` merges with parent.
            credentials: match child.network.credentials {
                Some(ref child_creds) => {
                    if child_creds.is_empty() {
                        // Explicitly empty — override parent, disable inherited credentials
                        Some(Vec::new())
                    } else {
                        // Child has credentials — merge with parent
                        Some(dedup_append(
                            base.network.credentials.as_deref().unwrap_or(&[]),
                            child_creds,
                        ))
                    }
                }
                None => base.network.credentials,
            },
            custom_credentials: {
                let mut merged = base.network.custom_credentials;
                merged.extend(child.network.custom_credentials);
                merged
            },
            tls_intercept: child.network.tls_intercept.or(base.network.tls_intercept),
            // Child overrides base upstream proxy; if child has None, inherit base
            upstream_proxy: child.network.upstream_proxy.or(base.network.upstream_proxy),
            upstream_bypass: dedup_append(
                &base.network.upstream_bypass,
                &child.network.upstream_bypass,
            ),
            approval_backends: {
                // Child overrides base by backend name, matching the child-wins
                // key semantics used for `security.approval_backends`.
                let mut merged = base.network.approval_backends;
                merged.extend(child.network.approval_backends);
                merged
            },
            approval_defaults: child
                .network
                .approval_defaults
                .or(base.network.approval_defaults),
        },
        linux: LinuxConfig {
            af_unix_mediation: child
                .linux
                .af_unix_mediation
                .or(base.linux.af_unix_mediation),
            sandbox_policy: child.linux.sandbox_policy.or(base.linux.sandbox_policy),
            // OR-merge: an extending profile can add isolation, never remove it.
            isolate: base.linux.isolate.clone().merge(child.linux.isolate),
        },
        diagnostics: DiagnosticsConfig {
            redaction: RedactionConfig {
                extra_env_vars: dedup_append(
                    &base.diagnostics.redaction.extra_env_vars,
                    &child.diagnostics.redaction.extra_env_vars,
                ),
            },
            suppress_system_services: dedup_append(
                &base.diagnostics.suppress_system_services,
                &child.diagnostics.suppress_system_services,
            ),
            network_denial_audit: NetworkDenialAuditConfig {
                rate_per_sec: child
                    .diagnostics
                    .network_denial_audit
                    .rate_per_sec
                    .or(base.diagnostics.network_denial_audit.rate_per_sec),
                burst: child
                    .diagnostics
                    .network_denial_audit
                    .burst
                    .or(base.diagnostics.network_denial_audit.burst),
            },
        },
        env_credentials: SecretsConfig {
            mappings: {
                // Child overrides base by destination env var (matches `set_vars`
                // semantics). `HashMap::extend` only replaces an entry when the
                // account name (the map key) matches, so two different accounts
                // targeting the SAME env var would both survive and race
                // non-deterministically at load time (`keystore::load_secrets`
                // iterates the map in random per-process order, and the env is
                // assembled last-write-wins). Drop any base entry whose
                // destination a child overrides before extending.
                let child_destinations: std::collections::HashSet<String> =
                    child.env_credentials.mappings.values().cloned().collect();
                let mut merged = base.env_credentials.mappings;
                merged.retain(|_account, dest| !child_destinations.contains(dest));
                merged.extend(child.env_credentials.mappings);
                merged
            },
        },
        environment: match (&base.environment, &child.environment) {
            (None, None) => None,
            (Some(base_env), None) => Some(base_env.clone()),
            (None, Some(child_env)) => Some(child_env.clone()),
            (Some(base_env), Some(child_env)) => Some(EnvironmentConfig {
                allow_vars: match (&base_env.allow_vars, &child_env.allow_vars) {
                    (_, None) => base_env.allow_vars.clone(),
                    (None, Some(child)) => Some(child.clone()),
                    (Some(base), Some(child)) => Some(dedup_append(base, child)),
                },
                deny_vars: dedup_append(&base_env.deny_vars, &child_env.deny_vars),
                // Sticky: once a base profile opts into case-insensitive
                // matching, a child cannot silently reintroduce a
                // case-sensitive bypass by omitting the flag.
                case_insensitive_vars: base_env.case_insensitive_vars
                    || child_env.case_insensitive_vars,
                set_vars: {
                    let mut merged = base_env.set_vars.clone();
                    merged.extend(child_env.set_vars.clone());
                    merged
                },
            }),
        },
        command_policies: merge_command_policies(&base.command_policies, &child.command_policies),
        credential_capture: {
            let mut merged = base.credential_capture;
            merged.extend(child.credential_capture);
            merged
        },
        credential_providers: {
            let mut merged = base.credential_providers;
            merged.extend(child.credential_providers);
            merged
        },
        credential_routes: {
            let mut merged = base.credential_routes;
            merged.extend(child.credential_routes);
            merged
        },
        // NOTE: WorkdirAccess::None serves as both "not specified" and "explicitly no access".
        // A child cannot override a base's workdir grant to None. This is a v1 limitation;
        // fixing it requires wrapping in Option<WorkdirAccess> and updating all consumers.
        workdir: if child.workdir.access != WorkdirAccess::None {
            child.workdir
        } else {
            base.workdir
        },
        hooks: HooksConfig {
            hooks: {
                let mut merged = base.hooks.hooks;
                merged.extend(child.hooks.hooks);
                merged
            },
        },
        session_hooks: SessionHooks {
            before: child.session_hooks.before.or(base.session_hooks.before),
            after: child.session_hooks.after.or(base.session_hooks.after),
        },
        rollback: RollbackConfig {
            exclude_patterns: dedup_append(
                &base.rollback.exclude_patterns,
                &child.rollback.exclude_patterns,
            ),
            exclude_globs: dedup_append(
                &base.rollback.exclude_globs,
                &child.rollback.exclude_globs,
            ),
        },
        session_recording: SessionRecordingConfig::merge(
            base.session_recording,
            child.session_recording,
        ),
        show_approval_view: child.show_approval_view.or(base.show_approval_view),
        open_urls: match child.open_urls {
            Some(child_urls) => Some(child_urls),
            None => base.open_urls,
        },
        allow_launch_services: child.allow_launch_services.or(base.allow_launch_services),
        allow_gpu: child.allow_gpu.or(base.allow_gpu),
        allow_parent_of_protected: child
            .allow_parent_of_protected
            .or(base.allow_parent_of_protected),
        skipdirs: dedup_append(&base.skipdirs, &child.skipdirs),
        packs: dedup_append(&base.packs, &child.packs),
        binary: child.binary.or(base.binary),
        command_args: dedup_append(&base.command_args, &child.command_args),
        unsafe_macos_seatbelt_rules: dedup_append(
            &base.unsafe_macos_seatbelt_rules,
            &child.unsafe_macos_seatbelt_rules,
        ),
    }
}

fn merge_command_policies(
    base: &Option<CommandPoliciesConfig>,
    child: &Option<CommandPoliciesConfig>,
) -> Option<CommandPoliciesConfig> {
    match (base, child) {
        (None, None) => None,
        (Some(base), None) => Some(base.clone()),
        (None, Some(child)) => Some(child.clone()),
        (Some(base), Some(child)) => Some(base.merge_child(child)),
    }
}

/// Append child items after base items, deduplicating while preserving order.
pub(crate) fn dedup_append<T: Eq + std::hash::Hash + Clone>(base: &[T], child: &[T]) -> Vec<T> {
    let mut seen = std::collections::HashSet::with_capacity(base.len() + child.len());
    let mut result = Vec::with_capacity(base.len() + child.len());
    for item in base.iter().chain(child.iter()) {
        if seen.insert(item) {
            result.push(item.clone());
        }
    }
    result
}

/// Merge `allow_domain` entries from base and child profiles, or any list in
/// which a domain may appear more than once (a profile plus `--allow-domain`).
///
/// For the same domain, endpoint rules are **appended** (later rules added to
/// earlier ones). A plain entry upgraded with endpoints from the other side
/// becomes `WithEndpoints`. Once either side has an `endpoint_policy`, the
/// `endpoints` allow-lists join its `allow` rules, and an `endpoints` list
/// stands for an explicit `default: deny`. A later explicit `default` replaces
/// an earlier one; an omitted `default` inherits.
/// Order: first-seen domain order.
///
/// An entry that sets both `endpoints` and `endpoint_policy` is invalid and is
/// kept as written, unmerged, so `partition_allow_domain` still rejects it.
pub(crate) fn merge_allow_domain(
    base: &[AllowDomainEntry],
    child: &[AllowDomainEntry],
) -> Vec<AllowDomainEntry> {
    let mut invalid: Vec<AllowDomainEntry> = Vec::new();
    let mut domains: Vec<String> = Vec::new();
    let mut rules: HashMap<String, Vec<nono_proxy::config::EndpointRule>> = HashMap::new();
    let mut policies: HashMap<String, AllowDomainEndpointPolicy> = HashMap::new();

    for entry in base.iter().chain(child.iter()) {
        let (domain, endpoints, policy) = match entry {
            AllowDomainEntry::Plain(d) => (d.clone(), &[][..], None),
            AllowDomainEntry::WithEndpoints {
                domain,
                endpoints,
                endpoint_policy,
            } => {
                if !endpoints.is_empty() && endpoint_policy.is_some() {
                    invalid.push(entry.clone());
                    continue;
                }
                (
                    domain.clone(),
                    endpoints.as_slice(),
                    endpoint_policy.as_ref(),
                )
            }
        };
        if !domains.contains(&domain) {
            domains.push(domain.clone());
        }
        if let Some(policy) = policy {
            match policies.entry(domain.clone()) {
                std::collections::hash_map::Entry::Occupied(mut merged) => {
                    let merged = merged.get_mut();
                    if policy.default.is_some() {
                        merged.default = policy.default.clone();
                    }
                    merged.deny.extend_from_slice(&policy.deny);
                    merged.approve.extend_from_slice(&policy.approve);
                    merged.allow.extend_from_slice(&policy.allow);
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    // An earlier `endpoints` allow-list already denied
                    // everything else; the policy inherits that default.
                    let mut policy = policy.clone();
                    if policy.default.is_none()
                        && rules.get(&domain).is_some_and(|rules| !rules.is_empty())
                    {
                        policy.default = Some(nono_proxy::config::EndpointPolicyDefault::default());
                    }
                    slot.insert(policy);
                }
            }
        } else if !endpoints.is_empty()
            && let Some(merged) = policies.get_mut(&domain)
        {
            // A later `endpoints` allow-list denies everything it does not
            // list, as it would on its own.
            merged.default = Some(nono_proxy::config::EndpointPolicyDefault::default());
        }
        rules
            .entry(domain)
            .or_default()
            .extend_from_slice(endpoints);
    }

    let mut merged: Vec<AllowDomainEntry> = domains
        .into_iter()
        .map(|domain| {
            let endpoints = rules.remove(&domain).unwrap_or_default();
            if let Some(mut policy) = policies.remove(&domain) {
                policy.allow.extend(endpoints.into_iter().map(|rule| {
                    nono_proxy::config::EndpointPolicyRule {
                        method: rule.method,
                        path: rule.path,
                        backend: None,
                        reason: None,
                        timeout_secs: None,
                        operations: None,
                    }
                }));
                AllowDomainEntry::WithEndpoints {
                    domain,
                    endpoints: Vec::new(),
                    endpoint_policy: Some(policy),
                }
            } else if endpoints.is_empty() {
                AllowDomainEntry::Plain(domain)
            } else {
                AllowDomainEntry::WithEndpoints {
                    domain,
                    endpoints,
                    endpoint_policy: None,
                }
            }
        })
        .collect();
    merged.extend(invalid);
    merged
}

/// Get the path to a user profile (default `.json` extension, used for writes).
pub(crate) fn get_user_profile_path(name: &str) -> Result<PathBuf> {
    Ok(user_profile_dir()?.join(format!("{}.json", name)))
}

/// Resolve an existing user profile, preferring `.jsonc` over `.json`.
///
/// Returns the path to the first file that exists, checking `.jsonc` first.
/// Falls back to the default `.json` path if neither exists (for callers
/// that check `.exists()` themselves).
pub(crate) fn resolve_user_profile_path(name: &str) -> Result<PathBuf> {
    let dir = user_profile_dir()?;
    let jsonc_path = dir.join(format!("{name}.jsonc"));
    if jsonc_path.exists() {
        return Ok(jsonc_path);
    }
    Ok(dir.join(format!("{name}.json")))
}

pub(crate) fn user_profile_dir() -> Result<PathBuf> {
    Ok(crate::package::nono_config_dir()?.join("profiles"))
}

/// Display hint for `$XDG_CONFIG_HOME/nono` when runtime resolution fails.
pub const NONO_CONFIG_DIR_HINT: &str = "$XDG_CONFIG_HOME/nono (default ~/.config/nono)";

/// Resolved user profile directory for user-facing output.
#[must_use]
pub fn display_user_profiles_dir() -> String {
    user_profile_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| format!("{NONO_CONFIG_DIR_HINT}/profiles"))
}

/// Resolved user trust-policy path for user-facing output.
#[must_use]
pub fn display_trust_policy_path() -> String {
    crate::package::nono_config_dir()
        .map(|p| p.join("trust-policy.json").display().to_string())
        .unwrap_or_else(|_| format!("{NONO_CONFIG_DIR_HINT}/trust-policy.json"))
}

pub(crate) fn user_profile_draft_dir() -> Result<PathBuf> {
    Ok(crate::package::nono_config_dir()?.join("profile-drafts"))
}

/// True when `path` is inside the user profile-drafts directory.
///
/// `path` must already be canonical. The only caller, `load_from_file`,
/// passes the path returned by `parse_file_backed_profile`.
/// Uses [`Path::starts_with`] (not string prefix matching) so lookalike
/// paths such as `profile-drafts-evil/` cannot match.
pub(crate) fn is_under_user_profile_draft_dir(path: &Path) -> bool {
    let Ok(drafts) = user_profile_draft_dir() else {
        return false;
    };
    let Ok(drafts_canon) = drafts.canonicalize() else {
        // Drafts dir missing or unreadable → nothing can be under it.
        return false;
    };
    path.starts_with(&drafts_canon)
}

pub(crate) fn get_user_profile_draft_path(name: &str) -> Result<PathBuf> {
    Ok(user_profile_draft_dir()?.join(format!("{}.json", name)))
}

pub(crate) fn get_user_profile_draft_base_path(name: &str) -> Result<PathBuf> {
    Ok(user_profile_draft_dir()?.join(format!("{}.base", name)))
}

/// Resolve the user config directory with secure validation.
///
/// Security behavior:
/// - If `XDG_CONFIG_HOME` is set, it must be absolute.
/// - If absolute, we canonicalize it to avoid path confusion through symlinks.
/// - If invalid (relative or cannot be canonicalized), we fall back to `$HOME/.config`.
pub(crate) fn resolve_user_config_dir() -> Result<PathBuf> {
    if let Ok(raw) = std::env::var("XDG_CONFIG_HOME") {
        let path = PathBuf::from(&raw);
        if path.is_absolute() {
            match path.canonicalize() {
                Ok(canonical) => return Ok(canonical),
                Err(e) => {
                    tracing::warn!(
                        "Ignoring invalid XDG_CONFIG_HOME='{}' (canonicalize failed: {}), falling back to $HOME/.config",
                        raw,
                        e
                    );
                }
            }
        } else {
            tracing::warn!(
                "Ignoring invalid XDG_CONFIG_HOME='{}' (must be absolute), falling back to $HOME/.config",
                raw
            );
        }
    }

    // Fallback: use HOME/.config. Canonicalize HOME when possible, but do not
    // fail hard if HOME currently points to a non-existent path.
    let home = home_dir()?;
    let home_base = match home.canonicalize() {
        Ok(canonical) => canonical,
        Err(e) => {
            tracing::warn!(
                "Failed to canonicalize HOME='{}' ({}), using raw HOME path for fallback",
                home.display(),
                e
            );
            home
        }
    };
    Ok(home_base.join(".config"))
}

/// Get home directory path using xdg-home
fn home_dir() -> Result<PathBuf> {
    xdg_home::home_dir().ok_or(NonoError::HomeNotFound)
}

/// Validate profile name (alphanumeric + hyphen only, no path traversal)
pub(crate) fn is_valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// Expand environment variables in a path string
///
/// Supported variables:
/// - $WORKDIR: Working directory (--workdir or cwd)
/// - $HOME: User's home directory
/// - $XDG_CONFIG_HOME: XDG config directory
/// - $NONO_CONFIG: nono config root (`$XDG_CONFIG_HOME/nono`)
/// - $XDG_DATA_HOME: XDG data directory
/// - $XDG_STATE_HOME: XDG state directory
/// - $XDG_CACHE_HOME: XDG cache directory
/// - $XDG_RUNTIME_DIR: XDG runtime directory (no default; left unexpanded when unset)
/// - $TMPDIR: System temporary directory
/// - $UID: Current user ID
///
/// If $HOME cannot be determined and the path uses $HOME or XDG variables,
/// the unexpanded variable is left in place (which will cause the path to not exist).
pub fn expand_vars(path: &str, workdir: &Path) -> Result<PathBuf> {
    use crate::config;

    let home = config::validated_home()?;

    // Expand ~/... to $HOME/... before other substitutions
    let path = if let Some(rest) = path.strip_prefix("~/") {
        format!("{}/{}", home, rest)
    } else if path == "~" {
        home.clone()
    } else {
        path.to_string()
    };

    let expanded = path.replace("$WORKDIR", &workdir.to_string_lossy());

    // Expand $TMPDIR and $UID
    let tmpdir = config::validated_tmpdir()?;
    let uid = nix::unistd::getuid().to_string();
    let expanded = expanded
        .replace("$TMPDIR", tmpdir.trim_end_matches('/'))
        .replace("$UID", &uid);

    let xdg_config = std::env::var("XDG_CONFIG_HOME")
        .unwrap_or_else(|_| format!("{}", PathBuf::from(&home).join(".config").display()));
    let xdg_data = std::env::var("XDG_DATA_HOME").unwrap_or_else(|_| {
        format!(
            "{}",
            PathBuf::from(&home).join(".local").join("share").display()
        )
    });
    let xdg_state = std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| {
        format!(
            "{}",
            PathBuf::from(&home).join(".local").join("state").display()
        )
    });
    let xdg_cache = std::env::var("XDG_CACHE_HOME")
        .unwrap_or_else(|_| format!("{}", PathBuf::from(&home).join(".cache").display()));

    // $XDG_RUNTIME_DIR has no default per the XDG Base Directory spec.
    // When unset, leave the variable unexpanded so the path won't resolve.
    let xdg_runtime = std::env::var("XDG_RUNTIME_DIR").ok();

    // Validate XDG paths are absolute
    let mut xdg_vars: Vec<(&str, &str)> = vec![
        ("XDG_CONFIG_HOME", &xdg_config),
        ("XDG_DATA_HOME", &xdg_data),
        ("XDG_STATE_HOME", &xdg_state),
        ("XDG_CACHE_HOME", &xdg_cache),
    ];
    if let Some(ref rt) = xdg_runtime {
        xdg_vars.push(("XDG_RUNTIME_DIR", rt));
    }
    for (var, val) in &xdg_vars {
        if !Path::new(val).is_absolute() {
            return Err(NonoError::EnvVarValidation {
                var: var.to_string(),
                reason: format!("must be an absolute path, got: {}", val),
            });
        }
    }

    let mut expanded = expanded
        .replace("$HOME", &home)
        .replace("$XDG_CONFIG_HOME", &xdg_config)
        .replace("$XDG_STATE_HOME", &xdg_state)
        .replace("$XDG_CACHE_HOME", &xdg_cache)
        .replace("$XDG_DATA_HOME", &xdg_data);

    // Only expand $XDG_RUNTIME_DIR when set; leave literal otherwise
    if let Some(ref rt) = xdg_runtime {
        expanded = expanded.replace("$XDG_RUNTIME_DIR", rt);
    }

    // Expand $NONO_CONFIG / $NONO_PACKAGES to resolved nono config paths
    if expanded.contains("$NONO_CONFIG") {
        let config_dir = crate::package::nono_config_dir()?;
        expanded = expanded.replace("$NONO_CONFIG", &config_dir.to_string_lossy());
    }
    if expanded.contains("$NONO_PACKAGES") {
        let packages_dir = crate::package::package_store_dir()?;
        expanded = expanded.replace("$NONO_PACKAGES", &packages_dir.to_string_lossy());
    }

    Ok(PathBuf::from(expanded))
}

/// List available profiles (built-in + user)
pub fn list_profiles() -> Vec<String> {
    let mut profiles = builtin::list_builtin();

    // Add user profiles (if home directory is available)
    if let Ok(dir) = user_profile_dir()
        && dir.exists()
        && let Ok(entries) = fs::read_dir(dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            let is_profile_ext = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext == "json" || ext == "jsonc");
            if is_profile_ext && let Some(name) = path.file_stem() {
                let name_str = name.to_string_lossy().to_string();
                if !profiles.contains(&name_str) {
                    profiles.push(name_str);
                }
            }
        }
    }

    // Installed package profiles are always shown by fully-qualified name.
    for (name, _pack_ref) in list_pack_store_profiles() {
        if !profiles.contains(&name) {
            profiles.push(name);
        }
    }

    profiles.sort();
    profiles
}

/// List installed packages that expose a public profile. Both tuple fields are
/// the fully-qualified package name; the shape is retained for callers that
/// also need the owning package key.
#[must_use]
pub fn list_pack_store_profiles() -> Vec<(String, String)> {
    let store = match crate::package::package_store_dir() {
        Ok(s) if s.exists() => s,
        _ => return Vec::new(),
    };
    let mut out: Vec<(String, String)> = Vec::new();
    let Ok(ns_entries) = fs::read_dir(&store) else {
        return out;
    };
    for ns_entry in ns_entries.flatten() {
        let ns_path = ns_entry.path();
        if !ns_path.is_dir() {
            continue;
        }
        let Ok(pack_entries) = fs::read_dir(&ns_path) else {
            continue;
        };
        for pack_entry in pack_entries.flatten() {
            let pack_path = pack_entry.path();
            if !pack_path.is_dir() {
                continue;
            }
            let pack_ref = format!(
                "{}/{}",
                ns_entry.file_name().to_string_lossy(),
                pack_entry.file_name().to_string_lossy()
            );
            if find_installed_package_profile(&pack_ref).is_some() {
                out.push((pack_ref.clone(), pack_ref));
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[allow(deprecated)] // tests assert against commands.{allow,deny} (deprecated v0.33.0)
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn env_credentials_child_overrides_base_by_destination_env_var() {
        // Regression for https://github.com/nolabs-ai/nono/issues/1532: a child
        // account and a base account targeting the SAME env var must not both
        // survive the merge (they would race non-deterministically in
        // keystore::load_secrets). The child must win, matching `set_vars`.
        let base = Profile {
            env_credentials: SecretsConfig {
                mappings: [
                    ("base_account".to_string(), "MY_TOKEN".to_string()),
                    ("other".to_string(), "OTHER_VAR".to_string()),
                ]
                .into_iter()
                .collect(),
            },
            ..Default::default()
        };
        let child = Profile {
            env_credentials: SecretsConfig {
                mappings: [("child_account".to_string(), "MY_TOKEN".to_string())]
                    .into_iter()
                    .collect(),
            },
            ..Default::default()
        };

        let merged = merge_profiles(base, child);

        // Child wins for the colliding destination; base's entry is dropped.
        assert_eq!(
            merged.env_credentials.mappings.get("child_account"),
            Some(&"MY_TOKEN".to_string()),
        );
        assert!(!merged.env_credentials.mappings.contains_key("base_account"));
        // Unrelated base entry is preserved.
        assert_eq!(
            merged.env_credentials.mappings.get("other"),
            Some(&"OTHER_VAR".to_string()),
        );
        assert_eq!(merged.env_credentials.mappings.len(), 2);
    }

    #[test]
    fn env_credentials_child_extends_base_without_collision() {
        // No destination collision -> child entry is added, base entry kept.
        let base = Profile {
            env_credentials: SecretsConfig {
                mappings: [("a".to_string(), "VAR_A".to_string())]
                    .into_iter()
                    .collect(),
            },
            ..Default::default()
        };
        let child = Profile {
            env_credentials: SecretsConfig {
                mappings: [("b".to_string(), "VAR_B".to_string())]
                    .into_iter()
                    .collect(),
            },
            ..Default::default()
        };

        let merged = merge_profiles(base, child);
        assert_eq!(merged.env_credentials.mappings.len(), 2);
        assert_eq!(
            merged.env_credentials.mappings.get("a"),
            Some(&"VAR_A".to_string())
        );
        assert_eq!(
            merged.env_credentials.mappings.get("b"),
            Some(&"VAR_B".to_string())
        );
    }

    #[test]
    fn test_groups_config_deserializes() {
        let json = r#"{
            "meta": {"name": "t"},
            "groups": {"include": ["node_runtime"], "exclude": ["dangerous_commands"]}
        }"#;
        let profile: Profile = serde_json::from_str(json).expect("parse");
        assert_eq!(profile.groups.include, vec!["node_runtime"]);
        assert_eq!(profile.groups.exclude, vec!["dangerous_commands"]);
    }

    #[test]
    fn test_commands_config_deserializes() {
        let json = r#"{
            "meta": {"name": "t"},
            "commands": {"allow": ["pip"], "deny": ["docker"]}
        }"#;
        let profile: Profile = serde_json::from_str(json).expect("parse");
        assert_eq!(profile.commands.allow, vec!["pip"]);
        assert_eq!(profile.commands.deny, vec!["docker"]);
    }

    #[test]
    fn test_network_tls_intercept_deserializes() {
        let json = br#"{
            "meta": {"name": "t"},
            "network": {
                "tls_intercept": {
                    "ca_lifecycle": "trusted",
                    "ca_validity": "24h",
                    "leaf_validity": "15m"
                }
            }
        }"#;
        let profile = parse_profile_bytes(json).expect("parse");
        let tls = profile
            .network
            .tls_intercept
            .expect("tls_intercept should parse");
        assert_eq!(tls.ca_lifecycle, TlsCaLifecycle::Trusted);
        assert_eq!(tls.ca_validity.as_deref(), Some("24h"));
        assert_eq!(tls.leaf_validity.as_deref(), Some("15m"));
        assert_eq!(
            parse_tls_duration("test", tls.leaf_validity.as_deref().unwrap_or_default()).unwrap(),
            std::time::Duration::from_secs(15 * 60)
        );
    }

    #[test]
    fn test_network_tls_intercept_rejects_invalid_duration() {
        let json = br#"{
            "meta": {"name": "t"},
            "network": {
                "tls_intercept": {
                    "ca_validity": "forever"
                }
            }
        }"#;
        let err = parse_profile_bytes(json).expect_err("invalid duration should fail");
        assert!(
            err.to_string()
                .contains("network.tls_intercept.ca_validity"),
            "{err}"
        );
    }

    // Note: in-process unit tests covering the drain (legacy → canonical)
    // live in `crates/nono-cli/tests/legacy_drain_unit_tests.rs` so the
    // legacy JSON literals stay confined to a path the lint-docs script
    // explicitly allows. The serde_json parse path exercised there is the
    // same one used here.

    #[test]
    fn test_filesystem_config_deny_and_bypass_protection() {
        let json = r#"{
            "meta": {"name": "t"},
            "filesystem": {
                "deny": ["/blocked"],
                "bypass_protection": ["$HOME/.docker"],
                "suppress_save_prompt": ["$HOME/.copilot/settings.json"]
            }
        }"#;
        let profile: Profile = serde_json::from_str(json).expect("parse");
        assert_eq!(profile.filesystem.deny, vec!["/blocked"]);
        assert_eq!(profile.filesystem.bypass_protection, vec!["$HOME/.docker"]);
        assert_eq!(
            profile.filesystem.suppress_save_prompt,
            vec!["$HOME/.copilot/settings.json"]
        );
    }

    #[test]
    fn test_valid_profile_names() {
        assert!(is_valid_profile_name("claude-code"));
        assert!(is_valid_profile_name("linux-host-compat"));
        assert!(is_valid_profile_name("my-app-2"));
        assert!(!is_valid_profile_name(""));
        assert!(!is_valid_profile_name("-invalid"));
        assert!(!is_valid_profile_name("invalid-"));
        assert!(!is_valid_profile_name("../escape"));
        assert!(!is_valid_profile_name("path/traversal"));
    }

    #[test]
    fn test_expand_vars() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let _env = crate::test_env::EnvVarGuard::set_all(&[("HOME", "/home/user")]);

        let workdir = PathBuf::from("/projects/myapp");

        let expanded = expand_vars("$WORKDIR/src", &workdir).expect("valid env");
        assert_eq!(expanded, PathBuf::from("/projects/myapp/src"));

        let expanded = expand_vars("$HOME/.config", &workdir).expect("valid env");
        assert_eq!(expanded, PathBuf::from("/home/user/.config"));
    }

    #[test]
    fn test_expand_vars_xdg_state_home() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        // $XDG_STATE_HOME must be expanded so that profiles and deny rules
        // can reference it portably. Without this, users cannot write
        // add_deny_access: ["$XDG_STATE_HOME"] and the variable is treated
        // as a literal string that matches nothing.
        let _env = crate::test_env::EnvVarGuard::set_all(&[
            ("HOME", "/home/user"),
            ("XDG_STATE_HOME", "/custom/state"),
        ]);

        let workdir = PathBuf::from("/projects/myapp");
        let expanded = expand_vars("$XDG_STATE_HOME/history", &workdir).expect("valid env");
        assert_eq!(expanded, PathBuf::from("/custom/state/history"));

        // Fallback when env var is unset
        _env.remove("XDG_STATE_HOME");
        let expanded = expand_vars("$XDG_STATE_HOME/history", &workdir).expect("valid env");
        assert_eq!(expanded, PathBuf::from("/home/user/.local/state/history"));
    }

    #[test]
    fn test_expand_vars_xdg_config_home() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let _env = crate::test_env::EnvVarGuard::set_all(&[
            ("HOME", "/home/user"),
            ("XDG_CONFIG_HOME", "/custom/config"),
        ]);

        let workdir = PathBuf::from("/projects/myapp");
        let expanded = expand_vars("$XDG_CONFIG_HOME/nono/profiles", &workdir).expect("valid env");
        assert_eq!(expanded, PathBuf::from("/custom/config/nono/profiles"));

        _env.remove("XDG_CONFIG_HOME");
        let expanded = expand_vars("$XDG_CONFIG_HOME/nono/profiles", &workdir).expect("valid env");
        assert_eq!(expanded, PathBuf::from("/home/user/.config/nono/profiles"));
    }

    #[test]
    fn test_expand_vars_nono_config() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        let config_home = tmp.path().join("config");
        std::fs::create_dir_all(&config_home).expect("create config home");
        let config_home_str = config_home.to_string_lossy().to_string();
        let _env = crate::test_env::EnvVarGuard::set_all(&[
            ("HOME", "/home/user"),
            ("XDG_CONFIG_HOME", &config_home_str),
        ]);

        let workdir = PathBuf::from("/projects/myapp");
        let expanded = expand_vars("$NONO_CONFIG/profiles", &workdir).expect("valid env");
        assert_eq!(
            nono::try_canonicalize(&expanded),
            nono::try_canonicalize(&config_home.join("nono").join("profiles"))
        );
    }

    #[test]
    fn test_expand_vars_xdg_cache_home() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let _env = crate::test_env::EnvVarGuard::set_all(&[
            ("HOME", "/home/user"),
            ("XDG_CACHE_HOME", "/custom/cache"),
        ]);

        let workdir = PathBuf::from("/projects/myapp");
        let expanded = expand_vars("$XDG_CACHE_HOME/pip", &workdir).expect("valid env");
        assert_eq!(expanded, PathBuf::from("/custom/cache/pip"));

        // Fallback when env var is unset
        _env.remove("XDG_CACHE_HOME");
        let expanded = expand_vars("$XDG_CACHE_HOME/pip", &workdir).expect("valid env");
        assert_eq!(expanded, PathBuf::from("/home/user/.cache/pip"));
    }

    #[test]
    fn test_expand_vars_xdg_runtime_dir() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let _env = crate::test_env::EnvVarGuard::set_all(&[("XDG_RUNTIME_DIR", "/run/user/1000")]);

        let workdir = PathBuf::from("/projects/myapp");
        let expanded = expand_vars("$XDG_RUNTIME_DIR/pulse", &workdir).expect("valid env");
        assert_eq!(expanded, PathBuf::from("/run/user/1000/pulse"));

        // When unset, $XDG_RUNTIME_DIR has no default per the spec — the
        // variable should be left unexpanded so the path won't resolve.
        _env.remove("XDG_RUNTIME_DIR");
        let expanded = expand_vars("$XDG_RUNTIME_DIR/pulse", &workdir).expect("valid env");
        assert_eq!(
            expanded,
            PathBuf::from("$XDG_RUNTIME_DIR/pulse"),
            "unset XDG_RUNTIME_DIR should leave variable unexpanded"
        );
    }

    #[test]
    fn test_resolve_user_config_dir_uses_valid_absolute_xdg() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let tmp = tempdir().expect("tmpdir");
        let _env = crate::test_env::EnvVarGuard::set_all(&[(
            "XDG_CONFIG_HOME",
            tmp.path().to_str().expect("tmp path"),
        )]);
        let resolved = resolve_user_config_dir().expect("resolve user config dir");
        assert_eq!(
            resolved,
            tmp.path().canonicalize().expect("canonicalize tmp")
        );
    }

    #[test]
    fn test_resolve_user_config_dir_falls_back_on_relative_xdg() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let expected_home = home_dir().expect("home dir");
        let _env = crate::test_env::EnvVarGuard::set_all(&[("XDG_CONFIG_HOME", "relative/path")]);

        let resolved = resolve_user_config_dir().expect("resolve with fallback");
        assert_eq!(resolved, expected_home.join(".config"));
    }

    #[test]
    fn test_load_builtin_profile() {
        let profile = load_profile("linux-host-compat").expect("Failed to load profile");
        assert_eq!(profile.meta.name, "linux-host-compat");
        assert!(!profile.network.block); // network allowed by default
    }

    #[test]
    fn test_load_nonexistent_profile() {
        let result = load_profile("nonexistent-profile-12345");
        assert!(matches!(result, Err(NonoError::ProfileNotFound(_))));
    }

    #[test]
    fn test_load_profile_from_file_path() {
        let dir = tempdir().expect("tmpdir");
        let profile_path = dir.path().join("custom.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "custom-test" },
                "groups": { "include": ["node_runtime"] },
                "network": { "block": true }
            }"#,
        )
        .expect("write profile");

        let profile =
            load_profile(profile_path.to_str().expect("valid utf8")).expect("load from path");
        assert_eq!(profile.meta.name, "custom-test");
        assert!(profile.network.block);
        // implicit default profile groups should be merged in
        assert!(
            profile
                .groups
                .include
                .contains(&"deny_credentials".to_string())
        );
        assert!(profile.groups.include.contains(&"node_runtime".to_string()));
    }

    /// Regression for https://github.com/nolabs-ai/nono/issues/1565:
    /// a draft sibling must not shadow a same-named user profile base.
    #[test]
    fn draft_extends_skips_draft_sibling_shadow_of_user_base() {
        with_config_env(|config_dir| {
            let profiles = config_dir.join("nono").join("profiles");
            let drafts = config_dir.join("nono").join("profile-drafts");
            std::fs::create_dir_all(&profiles).expect("profiles dir");
            std::fs::create_dir_all(&drafts).expect("drafts dir");

            std::fs::write(
                profiles.join("base-grants.json"),
                r#"{
                    "meta": { "name": "base-grants" },
                    "filesystem": {
                        "read": ["/tmp/gh-nono", "/tmp/nono-ssh", "/tmp/agent.sock", "/tmp/extra"]
                    }
                }"#,
            )
            .expect("write user base");
            // Incomplete draft sibling with the same name as the intended base.
            std::fs::write(
                drafts.join("base-grants.json"),
                r#"{
                    "meta": { "name": "base-grants" }
                }"#,
            )
            .expect("write draft sibling");

            let draft_path = drafts.join("claude-harness-config.json");
            std::fs::write(
                &draft_path,
                r#"{
                    "extends": "base-grants",
                    "meta": { "name": "claude-harness-config" },
                    "filesystem": { "read": ["/tmp/child-only"] }
                }"#,
            )
            .expect("write draft child");

            let from_draft = load_profile_from_path(&draft_path).expect("load draft");
            assert!(
                from_draft
                    .filesystem
                    .read
                    .iter()
                    .any(|p| p.contains("gh-nono")),
                "draft must resolve the user-profile base, not the empty draft sibling; got {:?}",
                from_draft.filesystem.read
            );
            assert!(
                from_draft
                    .filesystem
                    .read
                    .iter()
                    .any(|p| p.contains("child-only")),
                "child grants must still merge"
            );
        });
    }

    /// Draft-only extends targets (no user/pack/builtin) must fail closed
    /// rather than silently resolving via draft siblings (#1565).
    #[test]
    fn draft_extends_draft_only_base_fails_closed() {
        with_config_env(|config_dir| {
            let drafts = config_dir.join("nono").join("profile-drafts");
            std::fs::create_dir_all(&drafts).expect("drafts dir");
            std::fs::write(
                drafts.join("draft-only-base.json"),
                r#"{
                    "meta": { "name": "draft-only-base" },
                    "filesystem": { "read": ["/tmp/should-not-merge"] }
                }"#,
            )
            .expect("write draft-only base");
            let draft_path = drafts.join("child.json");
            std::fs::write(
                &draft_path,
                r#"{
                    "extends": "draft-only-base",
                    "meta": { "name": "child" }
                }"#,
            )
            .expect("write draft child");

            let err =
                load_profile_from_path(&draft_path).expect_err("must not resolve draft sibling");
            assert!(
                matches!(err, NonoError::ProfileInheritance(_)),
                "expected inheritance error, got {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("draft-only-base") && msg.contains("not found"),
                "error should name the missing base: {msg}"
            );
        });
    }

    #[test]
    fn is_under_user_profile_draft_dir_matches_canonical_path() {
        with_config_env(|config_dir| {
            let drafts = config_dir.join("nono").join("profile-drafts");
            std::fs::create_dir_all(&drafts).expect("drafts dir");
            let file = drafts.join("child.json");
            std::fs::write(&file, "{}").expect("write");
            let canon = file.canonicalize().expect("canonicalize");
            assert!(
                is_under_user_profile_draft_dir(&canon),
                "canonical draft path must match"
            );
        });
    }

    #[test]
    fn is_under_user_profile_draft_dir_rejects_relative_path() {
        with_config_env(|config_dir| {
            let drafts = config_dir.join("nono").join("profile-drafts");
            std::fs::create_dir_all(&drafts).expect("drafts dir");
            std::fs::write(drafts.join("child.json"), "{}").expect("write");
            let relative = Path::new("profile-drafts").join("child.json");
            assert!(
                !is_under_user_profile_draft_dir(&relative),
                "relative path must not match; callers canonicalize first"
            );
        });
    }

    #[test]
    fn draft_loaded_via_lexical_path_still_skips_sibling_context() {
        with_config_env(|config_dir| {
            let drafts = config_dir.join("nono").join("profile-drafts");
            std::fs::create_dir_all(drafts.join("nested")).expect("drafts dir");
            std::fs::write(
                drafts.join("draft-only-base.json"),
                r#"{
                    "meta": { "name": "draft-only-base" },
                    "filesystem": { "read": ["/tmp/should-not-merge"] }
                }"#,
            )
            .expect("write draft-only base");
            std::fs::write(
                drafts.join("child.json"),
                r#"{
                    "extends": "draft-only-base",
                    "meta": { "name": "child" }
                }"#,
            )
            .expect("write draft child");

            // `..` is not canonical; parse_file_backed_profile canonicalizes
            // before draft-dir detection, so sibling lookup must stay skipped.
            let lexical = drafts.join("nested").join("..").join("child.json");
            let err = load_profile_from_path(&lexical).expect_err("must not resolve draft sibling");
            assert!(
                matches!(err, NonoError::ProfileInheritance(_)),
                "expected inheritance error, got {err:?}"
            );
        });
    }

    #[test]
    fn test_load_profile_from_nonexistent_path() {
        let result = load_profile("/tmp/does-not-exist-nono-test.json");
        assert!(result.is_err());
    }

    #[test]
    fn test_load_profile_with_extends_prepends_cli_bases()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let dir = tempdir()?;
        let config_dir = dir.path().canonicalize()?;
        let config_dir_string = config_dir.to_string_lossy().into_owned();
        let profiles_dir = config_dir.join("nono").join("profiles");
        std::fs::create_dir_all(&profiles_dir)?;
        let _env = crate::test_env::EnvVarGuard::set_all(&[(
            "XDG_CONFIG_HOME",
            config_dir_string.as_str(),
        )]);

        std::fs::write(
            profiles_dir.join("cli-a.json"),
            r#"{ "meta": { "name": "cli-a" }, "filesystem": { "read": ["/tmp/cli-a"] } }"#,
        )?;
        std::fs::write(
            profiles_dir.join("cli-b.json"),
            r#"{ "meta": { "name": "cli-b" }, "filesystem": { "read": ["/tmp/cli-b"] } }"#,
        )?;
        std::fs::write(
            profiles_dir.join("json-base.json"),
            r#"{ "meta": { "name": "json-base" }, "filesystem": { "read": ["/tmp/json-base"] } }"#,
        )?;
        std::fs::write(
            profiles_dir.join("child.json"),
            r#"{
                "extends": "json-base",
                "meta": { "name": "child" },
                "filesystem": { "read": ["/tmp/child"] }
            }"#,
        )?;

        let profile =
            load_profile_with_extends("child", &["cli-a".to_string(), "cli-b".to_string()])?;

        assert_eq!(
            profile.filesystem.read,
            vec![
                "/tmp/cli-a".to_string(),
                "/tmp/cli-b".to_string(),
                "/tmp/json-base".to_string(),
                "/tmp/child".to_string(),
            ]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_cli_extends_preserves_global_file_source_context()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let dir = tempdir()?;
        let config_dir = dir.path().join("config");
        let profiles_dir = config_dir.join("nono").join("profiles");
        let referent_dir = dir.path().join("referent");
        let selected_dir = dir.path().join("selected");
        std::fs::create_dir_all(&profiles_dir)?;
        std::fs::create_dir_all(&referent_dir)?;
        std::fs::create_dir_all(&selected_dir)?;
        let config_dir_string = config_dir.to_string_lossy().into_owned();
        let _env = crate::test_env::EnvVarGuard::set_all(&[(
            "XDG_CONFIG_HOME",
            config_dir_string.as_str(),
        )]);

        std::fs::write(
            referent_dir.join("referent-base.json"),
            r#"{
                "meta": { "name": "referent-base" },
                "filesystem": { "read": ["/tmp/referent-base"] }
            }"#,
        )?;
        std::fs::write(
            referent_dir.join("linked-parent.json"),
            r#"{
                "extends": "referent-base",
                "meta": { "name": "linked-parent" }
            }"#,
        )?;
        std::os::unix::fs::symlink(
            referent_dir.join("linked-parent.json"),
            profiles_dir.join("linked-parent.json"),
        )?;
        std::fs::write(
            profiles_dir.join("user-layer.json"),
            r#"{
                "extends": "linked-parent",
                "meta": { "name": "user-layer" },
                "filesystem": { "read": ["/tmp/user-layer"] }
            }"#,
        )?;
        let selected_path = selected_dir.join("selected.json");
        std::fs::write(
            &selected_path,
            r#"{
                "meta": { "name": "selected" },
                "filesystem": { "read": ["/tmp/selected"] }
            }"#,
        )?;

        let profile = load_profile_with_extends(
            selected_path
                .to_str()
                .ok_or("selected path is not valid UTF-8")?,
            &["user-layer".to_string()],
        )?;

        assert_eq!(
            profile.filesystem.read,
            vec![
                "/tmp/referent-base".to_string(),
                "/tmp/user-layer".to_string(),
                "/tmp/selected".to_string(),
            ]
        );
        Ok(())
    }

    #[test]
    fn test_load_profile_with_extends_deduplicates_duplicate_base()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let dir = tempdir()?;
        let config_dir = dir.path().canonicalize()?;
        let config_dir_string = config_dir.to_string_lossy().into_owned();
        let profiles_dir = config_dir.join("nono").join("profiles");
        std::fs::create_dir_all(&profiles_dir)?;
        let _env = crate::test_env::EnvVarGuard::set_all(&[(
            "XDG_CONFIG_HOME",
            config_dir_string.as_str(),
        )]);

        std::fs::write(
            profiles_dir.join("base.json"),
            r#"{ "meta": { "name": "base" }, "filesystem": { "read": ["/tmp/base"] } }"#,
        )?;
        std::fs::write(
            profiles_dir.join("child.json"),
            r#"{ "extends": "base", "meta": { "name": "child" } }"#,
        )?;

        let profile = load_profile_with_extends("child", &["base".to_string()])?;

        assert_eq!(profile.filesystem.read, vec!["/tmp/base".to_string()]);
        Ok(())
    }

    #[test]
    fn local_layer_extends_assigned_profile_and_fails_closed_without_one()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let dir = tempdir()?;
        let config_dir = dir.path().canonicalize()?;
        let config_dir_string = config_dir.to_string_lossy().into_owned();
        let profiles_dir = config_dir.join("nono").join("profiles");
        std::fs::create_dir_all(&profiles_dir)?;
        let _env = crate::test_env::EnvVarGuard::set_all(&[
            ("XDG_CONFIG_HOME", config_dir_string.as_str()),
            ("NONO_NO_MIGRATE", "0"),
            ("NONO_AUTO_MIGRATE", "0"),
        ]);
        std::fs::write(
            profiles_dir.join("thin.json"),
            r#"{ "extends": "@platform", "meta": { "name": "thin" }, "filesystem": { "read": ["/tmp/local"] } }"#,
        )?;
        assert_eq!(
            extends_platform_assigned("thin", &[]),
            PlatformBases {
                default: true,
                ..Default::default()
            }
        );
        assert!(extends_platform_assigned("default", &[]).is_empty());

        // A named alternative is a reserved base; a bogus `@` name is not, and
        // the two must not share an error. Nothing else asserts these strings.
        std::fs::write(
            profiles_dir.join("named.json"),
            r#"{ "extends": ["@platform/codex-cli", "@platform/codex-cli"], "meta": { "name": "named" } }"#,
        )?;
        assert_eq!(
            extends_platform_assigned("named", &[]),
            PlatformBases {
                selectors: ["codex-cli".to_string()].into(),
                ..Default::default()
            }
        );
        assert_eq!(
            extends_platform_assigned("thin", &["@platform/pi".to_string()]),
            PlatformBases {
                default: true,
                selectors: ["pi".to_string()].into(),
                ..Default::default()
            }
        );
        // `ResolvedBase` is not `Debug`, so match rather than `expect_err`.
        let message = |name: &str| match load_base_profile_raw(name, None, None) {
            Ok(_) => panic!("'{name}' must not resolve to a profile"),
            Err(error) => error.to_string(),
        };
        assert!(message("@other").contains("unknown reserved base"));
        assert!(message("@platformish").contains("unknown reserved base"));
        assert!(message("@platform").contains("requires advisory mode"));
        // As a top-level `--profile` with no platform policy to resolve it, a
        // reserved base gives that reason rather than a missing-file error.
        let direct = load_profile_with_extends("@platform/codex-cli", &[])
            .expect_err("no platform policy here");
        assert!(
            direct.to_string().contains("requires advisory mode"),
            "{direct}"
        );
        assert!(message("@platform/codex-cli").contains("requires advisory mode"));
        assert!(message("@platform/codex-cli").contains("@platform/codex-cli"));
        for invalid in [
            "@platform/",
            "@platform/Codex",
            "@platform/a/b",
            "@platform/-x",
        ] {
            assert!(
                message(invalid).contains("invalid platform profile selector"),
                "{invalid}"
            );
        }

        // A revision suffix is the published-profile parent form. It gets its
        // own answer, and the preview walk reports it so startup can refuse
        // it before refreshing or printing anything.
        let pinned = message("@platform/developer-opencode:r2");
        assert!(pinned.contains("pins a revision"), "{pinned}");
        assert!(
            pinned.contains("\"@platform/developer-opencode\""),
            "{pinned}"
        );
        assert!(message("@platform/Codex:r2").contains("invalid platform profile selector"));
        std::fs::write(
            profiles_dir.join("pinned.json"),
            r#"{ "extends": ["@platform/developer-opencode:r2"], "meta": { "name": "pinned" } }"#,
        )?;
        let bases = extends_platform_assigned("pinned", &[]);
        assert!(bases.is_empty());
        assert_eq!(
            bases.invalid.as_deref(),
            Some("@platform/developer-opencode:r2")
        );
        assert!(
            bases
                .validate()
                .is_err_and(|e| e.to_string().contains("pins a revision"))
        );
        assert!(extends_platform_assigned("named", &[]).validate().is_ok());
        assert!(platform_base_selector("acme/assets").is_none());
        assert!(platform_base_selector("@platformish").is_none());

        // No assigned profile installed: fail closed, never fall back.
        assert!(load_profile_with_extends("thin", &[]).is_err());

        let assigned: Profile = serde_json::from_str(
            r#"{ "meta": { "name": "assigned" }, "groups":{"include":["tenant-required"]}, "filesystem": { "read": ["/tmp/assigned"] } }"#,
        )?;
        let policy = crate::policy::delivered_policy(&std::collections::BTreeMap::from([(
            "tenant-required".into(),
            serde_json::json!({"description":"required protection", "required":true}),
        )]))?;
        let base = |selector: Option<&str>| {
            let mut profile = assigned.clone();
            if let Some(selector) = selector {
                profile
                    .filesystem
                    .read
                    .push(format!("/tmp/selected/{selector}"));
            }
            Ok(bundle::ManagedProfile {
                profile,
                policy: policy.clone(),
            })
        };
        let (merged, selector) = load_profile_over_assigned("thin", &[], base)?;
        let merged = merged.profile;
        assert_eq!(selector, None);
        assert!(
            merged
                .filesystem
                .read
                .contains(&"/tmp/assigned".to_string())
        );
        assert!(merged.filesystem.read.contains(&"/tmp/local".to_string()));
        assert!(
            merged
                .groups
                .include
                .contains(&"tenant-required".to_string())
        );
        assert!(load_profile_over_assigned("default", &[], base).is_err());

        // A named alternative layers the same way and reports its selector.
        let (named, selector) = load_profile_over_assigned("named", &[], base)?;
        assert_eq!(selector.as_deref(), Some("codex-cli"));
        assert!(
            named
                .profile
                .filesystem
                .read
                .contains(&"/tmp/selected/codex-cli".to_string())
        );

        // One graph, one delivered policy: mixing bases fails closed.
        std::fs::write(
            profiles_dir.join("mixed.json"),
            r#"{ "extends": ["@platform", "@platform/codex-cli"], "meta": { "name": "mixed" } }"#,
        )?;
        let mixed = load_profile_over_assigned("mixed", &[], base)
            .expect_err("mixed bases")
            .to_string();
        assert!(mixed.contains("one platform base"), "{mixed}");

        std::fs::write(
            profiles_dir.join("first.json"),
            r#"{"meta":{"name":"first"},"binary":"/bin/first"}"#,
        )?;
        std::fs::write(
            profiles_dir.join("last.json"),
            r#"{"meta":{"name":"last"},"binary":"/bin/last"}"#,
        )?;
        std::fs::write(
            profiles_dir.join("project.json"),
            r#"{"extends":["first","thin","last"],"meta":{"name":"project"}}"#,
        )?;
        assert!(extends_platform_assigned("project", &[]).default);
        let merged = load_profile_over_assigned("project", &[], base)?.0.profile;
        assert_eq!(merged.binary.as_deref(), Some("/bin/last"));
        assert!(
            merged
                .filesystem
                .read
                .contains(&"/tmp/assigned".to_string())
        );
        assert!(merged.filesystem.read.contains(&"/tmp/local".to_string()));
        assert!(extends_platform_assigned("last", &["thin".into()]).default);
        let merged =
            load_profile_over_assigned("last", &["@platform".into(), "first".into()], base)?
                .0
                .profile;
        assert_eq!(merged.binary.as_deref(), Some("/bin/last"));
        assert!(
            merged
                .filesystem
                .read
                .contains(&"/tmp/assigned".to_string())
        );

        // Exclusions inherited from a local base obey the delivered group's
        // required flag, even when the local policy has no such group.
        std::fs::write(
            profiles_dir.join("first.json"),
            r#"{"groups":{"exclude":["tenant-required"]}}"#,
        )?;
        let error = load_profile_over_assigned("project", &[], base)
            .expect_err("cannot exclude a platform-required group");
        assert!(error.to_string().contains("Cannot exclude required groups"));
        assert!(error.to_string().contains("tenant-required"));

        // The base does not leak into later loads.
        assert!(load_profile_with_extends("thin", &[]).is_err());
        Ok(())
    }

    #[test]
    fn test_load_profile_with_extends_missing_base_fails_closed()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let dir = tempdir()?;
        let config_dir = dir.path().canonicalize()?;
        let config_dir_string = config_dir.to_string_lossy().into_owned();
        let profiles_dir = config_dir.join("nono").join("profiles");
        std::fs::create_dir_all(&profiles_dir)?;
        let _env = crate::test_env::EnvVarGuard::set_all(&[
            ("XDG_CONFIG_HOME", config_dir_string.as_str()),
            ("NONO_NO_MIGRATE", "0"),
            ("NONO_AUTO_MIGRATE", "0"),
        ]);

        std::fs::write(
            profiles_dir.join("child.json"),
            r#"{ "meta": { "name": "child" } }"#,
        )?;

        let result = load_profile_with_extends("child", &["missing-base".to_string()]);
        assert!(matches!(result, Err(NonoError::ProfileInheritance(_))));
        Ok(())
    }

    #[test]
    fn test_load_profile_with_extends_circular_base_fails_closed()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let dir = tempdir()?;
        let config_dir = dir.path().canonicalize()?;
        let config_dir_string = config_dir.to_string_lossy().into_owned();
        let profiles_dir = config_dir.join("nono").join("profiles");
        std::fs::create_dir_all(&profiles_dir)?;
        let _env = crate::test_env::EnvVarGuard::set_all(&[(
            "XDG_CONFIG_HOME",
            config_dir_string.as_str(),
        )]);

        std::fs::write(
            profiles_dir.join("base-a.json"),
            r#"{ "extends": "base-b", "meta": { "name": "base-a" } }"#,
        )?;
        std::fs::write(
            profiles_dir.join("base-b.json"),
            r#"{ "extends": "base-a", "meta": { "name": "base-b" } }"#,
        )?;
        std::fs::write(
            profiles_dir.join("child.json"),
            r#"{ "meta": { "name": "child" } }"#,
        )?;

        let result = load_profile_with_extends("child", &["base-a".to_string()]);
        assert!(matches!(result, Err(NonoError::ProfileInheritance(_))));
        Ok(())
    }

    #[test]
    fn test_list_profiles() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let dir = tempdir().expect("tmpdir");
        let canonical = dir.path().canonicalize().expect("canonicalize tmpdir");
        let canonical_str = canonical.to_str().expect("tmpdir is valid UTF-8");
        let _env = crate::test_env::EnvVarGuard::set_all(&[("XDG_CONFIG_HOME", canonical_str)]);

        crate::test_env::write_fake_pack(
            &canonical,
            "acme",
            "widget",
            "widget",
            r#"{"meta":{"name":"widget"}}"#,
            &[],
            None,
        );

        let profiles = list_profiles();
        assert!(profiles.contains(&"linux-host-compat".to_string()));
        assert!(profiles.contains(&"acme/widget".to_string()));
        assert!(!profiles.contains(&"widget".to_string()));
        // These profiles were removed from built-ins; they ship via registry packs:
        //   claude-code / claude → nolabs-ai/claude   (formerly always-further/claude, removed v0.43.0)
        //   codex               → nolabs-ai/codex    (formerly always-further/codex, removed v0.43.0)
        //   opencode            → nolabs-ai/opencode (v2; removed)
        //   opencode-v1         → nolabs-ai/opencode-v1
        //   openclaw            → nolabs-ai/openclaw (removed v0.71.0)
        //   swival              → jedisct1/swival   (removed v0.71.0; official namespace of Swival's creator)
        assert!(!profiles.contains(&"claude-code".to_string()));
        assert!(!profiles.contains(&"codex".to_string()));
        assert!(!profiles.contains(&"opencode".to_string()));
        assert!(!profiles.contains(&"openclaw".to_string()));
        assert!(!profiles.contains(&"swival".to_string()));
    }

    #[test]
    fn test_env_credentials_config_parsing() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "env_credentials": {
                "openai_api_key": "OPENAI_API_KEY",
                "anthropic_api_key": "ANTHROPIC_API_KEY"
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert_eq!(profile.env_credentials.mappings.len(), 2);
        assert_eq!(
            profile
                .env_credentials
                .mappings
                .get("openai_api_key")
                .map(|s| s.as_str()),
            Some("OPENAI_API_KEY")
        );
        assert_eq!(
            profile
                .env_credentials
                .mappings
                .get("anthropic_api_key")
                .map(|s| s.as_str()),
            Some("ANTHROPIC_API_KEY")
        );
    }

    #[test]
    fn test_environment_config_default() {
        let json_str = r#"{
            "meta": { "name": "test-profile" }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert!(profile.environment.is_none());
    }

    #[test]
    fn test_environment_config_with_allow_vars() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "environment": {
                "allow_vars": ["PATH", "HOME", "AWS_*"]
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert_eq!(
            profile
                .environment
                .as_ref()
                .expect("environment")
                .allow_vars,
            Some(vec![
                "PATH".to_string(),
                "HOME".to_string(),
                "AWS_*".to_string()
            ])
        );
    }

    #[test]
    fn test_environment_config_deny_unknown_fields() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "environment": {
                "allow_vars": ["PATH"],
                "unknown_field": true
            }
        }"#;

        let result = serde_json::from_str::<Profile>(json_str);
        assert!(result.is_err());
    }

    #[test]
    fn test_environment_config_empty_allow_vars() {
        // Explicitly [] in JSON → Some([]) → filter active, blocks all inherited vars
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "environment": {
                "allow_vars": []
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        let env_config = profile
            .environment
            .as_ref()
            .expect("environment should be Some");
        assert_eq!(env_config.allow_vars, Some(vec![]));
    }

    #[test]
    fn test_environment_config_absent_allow_vars() {
        // allow_vars not written in JSON → None → no filter
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "environment": {
                "deny_vars": ["GH_TOKEN"]
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        let env_config = profile
            .environment
            .as_ref()
            .expect("environment should be Some");
        assert_eq!(env_config.allow_vars, None);
    }

    #[test]
    fn test_environment_config_with_deny_vars() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "environment": {
                "deny_vars": ["GH_TOKEN", "GITHUB_*", "ANTHROPIC_API_KEY"]
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        let env_config = profile
            .environment
            .as_ref()
            .expect("environment should be Some");
        assert_eq!(
            env_config.deny_vars,
            vec!["GH_TOKEN", "GITHUB_*", "ANTHROPIC_API_KEY"]
        );
        assert_eq!(env_config.allow_vars, None);
    }

    #[test]
    fn test_environment_config_allow_and_deny_vars_together() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "environment": {
                "allow_vars": ["PATH", "HOME", "AWS_*"],
                "deny_vars": ["AWS_SECRET_ACCESS_KEY"]
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        let env_config = profile
            .environment
            .as_ref()
            .expect("environment should be Some");
        assert_eq!(
            env_config.allow_vars,
            Some(vec![
                "PATH".to_string(),
                "HOME".to_string(),
                "AWS_*".to_string()
            ])
        );
        assert_eq!(env_config.deny_vars, vec!["AWS_SECRET_ACCESS_KEY"]);
    }

    #[test]
    fn test_environment_config_deny_vars_merge() {
        // Merging two profiles with deny_vars concatenates them
        let base = Profile {
            environment: Some(EnvironmentConfig {
                allow_vars: None,
                deny_vars: vec!["GH_TOKEN".into()],
                case_insensitive_vars: false,
                set_vars: Default::default(),
            }),
            ..Default::default()
        };
        let child = Profile {
            environment: Some(EnvironmentConfig {
                allow_vars: None,
                deny_vars: vec!["ANTHROPIC_API_KEY".into()],
                case_insensitive_vars: false,
                set_vars: Default::default(),
            }),
            ..Default::default()
        };
        let merged = merge_profiles(base, child);
        let env_config = merged
            .environment
            .expect("merged environment should be Some");
        assert_eq!(env_config.deny_vars, vec!["GH_TOKEN", "ANTHROPIC_API_KEY"]);
    }

    #[test]
    fn test_environment_config_deny_vars_merge_deduplicates() {
        let base = Profile {
            environment: Some(EnvironmentConfig {
                allow_vars: None,
                deny_vars: vec!["GH_TOKEN".into(), "ANTHROPIC_API_KEY".into()],
                case_insensitive_vars: false,
                set_vars: Default::default(),
            }),
            ..Default::default()
        };
        let child = Profile {
            environment: Some(EnvironmentConfig {
                allow_vars: None,
                deny_vars: vec!["ANTHROPIC_API_KEY".into()],
                case_insensitive_vars: false,
                set_vars: Default::default(),
            }),
            ..Default::default()
        };
        let merged = merge_profiles(base, child);
        let env_config = merged
            .environment
            .expect("merged environment should be Some");
        assert_eq!(env_config.deny_vars, vec!["GH_TOKEN", "ANTHROPIC_API_KEY"]);
    }

    #[test]
    fn test_validate_env_credentials_accepts_apple_password_uri() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "env_credentials": {
                "apple-password://github.com/alice@example.com": "GITHUB_PASSWORD"
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert!(validate_env_credential_keys(&profile).is_ok());
    }

    #[test]
    fn test_validate_env_credentials_rejects_invalid_apple_password_uri() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "env_credentials": {
                "apple-password://github.com": "GITHUB_PASSWORD"
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        let err = validate_env_credential_keys(&profile).expect_err("should reject");
        assert!(err.to_string().contains("Apple Passwords URI"));
    }

    #[test]
    fn test_validate_env_credentials_accepts_bw_uri() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "env_credentials": {
                "bw://my-api-key": "MY_SECRET",
                "bw://my-item/password": "MY_PASS"
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert!(validate_env_credential_keys(&profile).is_ok());
    }

    #[test]
    fn test_validate_env_credentials_rejects_invalid_bw_uri() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "env_credentials": {
                "bw://": "MY_SECRET"
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        let err = validate_env_credential_keys(&profile).expect_err("should reject");
        assert!(err.to_string().contains("Bitwarden URI"));
    }

    #[test]
    fn test_validate_env_credentials_accepts_keyring_uri() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "env_credentials": {
                "keyring://gh:github.com/alice": "GH_TOKEN"
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert!(validate_env_credential_keys(&profile).is_ok());
    }

    #[test]
    fn test_validate_env_credentials_accepts_keyring_uri_with_decode() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "env_credentials": {
                "keyring://gh:github.com/alice?decode=go-keyring": "GH_TOKEN"
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert!(validate_env_credential_keys(&profile).is_ok());
    }

    #[test]
    fn test_validate_env_credentials_rejects_invalid_keyring_uri() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "env_credentials": {
                "keyring://gh:github.com": "GH_TOKEN"
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        let err = validate_env_credential_keys(&profile).expect_err("should reject");
        assert!(err.to_string().contains("keyring URI"));
    }

    #[test]
    fn test_empty_env_credentials_config() {
        let json_str = r#"{ "meta": { "name": "test-profile" } }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert!(profile.env_credentials.mappings.is_empty());
    }

    #[test]
    fn test_merge_implicit_default_groups_into_user_profile() {
        let mut profile = Profile {
            groups: GroupsConfig {
                include: vec!["node_runtime".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        merge_implicit_default_groups(
            &mut profile,
            &crate::policy::load_embedded_policy().expect("policy"),
        )
        .expect("merge should succeed");

        // Should contain base groups
        assert!(
            profile
                .groups
                .include
                .contains(&"deny_credentials".to_string()),
            "Expected base group 'deny_credentials'"
        );
        assert!(
            profile
                .groups
                .include
                .contains(&"system_read_macos".to_string())
                || profile
                    .groups
                    .include
                    .contains(&"system_read_linux_core".to_string()),
            "Expected platform system_read group"
        );

        // Should still contain the profile's own group
        assert!(
            profile.groups.include.contains(&"node_runtime".to_string()),
            "Expected profile group 'node_runtime'"
        );

        // No duplicates
        let unique: std::collections::HashSet<_> = profile.groups.include.iter().collect();
        assert_eq!(
            unique.len(),
            profile.groups.include.len(),
            "Groups should have no duplicates"
        );
    }

    #[test]
    fn test_merge_implicit_default_groups_respects_policy_exclude_groups() {
        let mut profile = Profile {
            groups: GroupsConfig {
                include: vec!["node_runtime".to_string()],
                exclude: vec!["dangerous_commands".to_string()],
            },
            ..Default::default()
        };

        merge_implicit_default_groups(
            &mut profile,
            &crate::policy::load_embedded_policy().expect("policy"),
        )
        .expect("merge should succeed");

        assert!(
            !profile
                .groups
                .include
                .contains(&"dangerous_commands".to_string()),
            "excluded group 'dangerous_commands' should be removed"
        );
    }

    #[test]
    fn test_load_profile_extends_default_respects_excluded_groups() {
        let dir = tempdir().expect("tmpdir");
        let profile_path = dir.path().join("no-dangerous-commands.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "no-dangerous-commands", "version": "1.0.0" },
                "extends": "default",
                "groups": {
                    "exclude": [
                        "dangerous_commands",
                        "dangerous_commands_linux",
                        "dangerous_commands_macos"
                    ]
                },
                "workdir": { "access": "readwrite" }
            }"#,
        )
        .expect("write profile");

        let profile = load_profile_from_path(&profile_path).expect("load profile");

        assert!(
            !profile
                .groups
                .include
                .contains(&"dangerous_commands".to_string()),
            "excluded dangerous_commands should not be present in finalized groups"
        );
        assert!(
            !profile
                .groups
                .include
                .contains(&"dangerous_commands_macos".to_string()),
            "excluded dangerous_commands_macos should not be present in finalized groups"
        );
    }

    #[test]
    fn test_workdir_config_readwrite() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "workdir": { "access": "readwrite" }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert_eq!(profile.workdir.access, WorkdirAccess::ReadWrite);
    }

    #[test]
    fn test_workdir_config_read() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "workdir": { "access": "read" }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert_eq!(profile.workdir.access, WorkdirAccess::Read);
    }

    #[test]
    fn test_workdir_config_none() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "workdir": { "access": "none" }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert_eq!(profile.workdir.access, WorkdirAccess::None);
    }

    #[test]
    fn test_workdir_config_default() {
        let json_str = r#"{ "meta": { "name": "test-profile" } }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert_eq!(profile.workdir.access, WorkdirAccess::None);
    }

    // ============================================================================
    // Custom credential validation integration tests
    //
    // These test the full validation chain including:
    // - inject_header (token validation)
    // - credential_format (CRLF injection prevention)
    // - credential_key (alphanumeric + underscore)
    // - upstream URL (HTTPS required, HTTP only for loopback)
    // ============================================================================

    fn header_cred_builder() -> CustomCredentialDef {
        CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("api_key".to_string()),
            auth: None,
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        }
    }

    #[test]
    fn test_validate_phantom_format() {
        let with = |fmt: &str| CustomCredentialDef {
            phantom_format: Some(fmt.to_string()),
            ..header_cred_builder()
        };
        assert!(validate_custom_credential("t", &with("ghp_{}")).is_ok());
        for bad in ["{}", "Bearer {}", "a/{}", "nono_{}", "noplaceholder"] {
            assert!(
                validate_custom_credential("t", &with(bad)).is_err(),
                "{bad}"
            );
        }

        // Requires a session-phantom credential source.
        let mut no_source = with("ghp_{}");
        no_source.credential_key = None;
        no_source.redeem_phantoms = vec!["x".to_string()];
        assert!(validate_custom_credential("t", &no_source).is_err());

        // Reserved env vars, explicit or derived from the credential key.
        for name in ["NONO_PROXY_TOKEN", "HTTPS_PROXY", "OPENAI_BASE_URL"] {
            let mut c = with("ghp_{}");
            c.env_var = Some(name.to_string());
            assert!(validate_custom_credential("t", &c).is_err(), "{name}");
        }
        let mut derived = with("ghp_{}");
        derived.credential_key = Some("https_proxy".to_string());
        assert!(validate_custom_credential("t", &derived).is_err());

        // A URI credential key cannot derive an env var name.
        let mut uri = with("ghp_{}");
        uri.credential_key = Some("op://v/i/f".to_string());
        assert!(validate_custom_credential("t", &uri).is_err());
        uri.env_var = Some("GH_TOKEN".to_string());
        assert!(validate_custom_credential("t", &uri).is_ok());
    }

    #[test]
    fn test_phantom_format_deserializes_and_rejects_unknown_format_key() {
        let ok: CustomCredentialDef = serde_json::from_str(
            r#"{"upstream":"https://a.example.com","credential_key":"k","phantom_format":"ghp_{}"}"#,
        )
        .unwrap();
        assert_eq!(ok.phantom_format.as_deref(), Some("ghp_{}"));
        let err = serde_json::from_str::<CustomCredentialDef>(
            r#"{"upstream":"https://a.example.com","credential_key":"k","format":"ghp_{}"}"#,
        );
        assert!(err.is_err());
    }

    #[test]
    fn test_validate_custom_credential_valid() {
        let cred = header_cred_builder();
        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    /// Issue #1690: manifest credentials with inline routes must become
    /// custom_credentials entries that resolve_credentials accepts.
    #[test]
    fn test_credentials_from_manifest_maps_inline_custom_route() {
        let json = r#"{
            "version": "0.1.0",
            "credentials": [{
                "name": "my_api",
                "upstream": "http://127.0.0.1:6335",
                "source": "file:///tmp/my_api.token",
                "env_var": "MY_API_PHANTOM",
                "inject": {
                    "mode": "header",
                    "header": "Authorization",
                    "format": "Bearer {}"
                }
            }]
        }"#;
        let manifest =
            nono::manifest::CapabilityManifest::from_json(json).expect("manifest should parse");
        manifest.validate().expect("manifest should validate");

        let builtin = HashSet::new();
        let (names, custom) =
            credentials_from_manifest(&manifest.credentials, &builtin).expect("map credentials");

        assert_eq!(names, vec!["my_api".to_string()]);
        let route = custom.get("my_api").expect("custom route present");
        assert_eq!(route.upstream, "http://127.0.0.1:6335");
        assert_eq!(
            route.credential_key.as_deref(),
            Some("file:///tmp/my_api.token")
        );
        assert_eq!(route.env_var.as_deref(), Some("MY_API_PHANTOM"));
        assert_eq!(route.inject_mode, InjectMode::Header);
        assert_eq!(route.inject_header, "Authorization");
        assert_eq!(route.credential_format.as_deref(), Some("Bearer {}"));
        // Manifest Credential has no redeem_phantoms field; do not invent names.
        assert!(route.redeem_phantoms.is_empty());

        // End-to-end: resolve_credentials must accept the mapped route.
        let net_policy = crate::network_policy::load_network_policy(
            crate::config::embedded::embedded_network_policy_json(),
        )
        .expect("load network policy");
        let routes = crate::network_policy::resolve_credentials(&net_policy, &names, &custom)
            .expect("custom route should resolve");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, "my_api");
        assert_eq!(routes[0].upstream, "http://127.0.0.1:6335");
    }

    /// Built-in service names stay name-only; inline fields do not override
    /// the embedded network-policy route.
    #[test]
    fn test_credentials_from_manifest_builtin_name_not_custom() {
        let json = r#"{
            "version": "0.1.0",
            "credentials": [{
                "name": "openai",
                "upstream": "https://example.invalid/override",
                "source": "env://OPENAI_API_KEY"
            }]
        }"#;
        let manifest =
            nono::manifest::CapabilityManifest::from_json(json).expect("manifest should parse");

        let builtin: HashSet<String> = ["openai".to_string()].into_iter().collect();
        let (names, custom) =
            credentials_from_manifest(&manifest.credentials, &builtin).expect("map credentials");

        assert_eq!(names, vec!["openai".to_string()]);
        assert!(
            custom.is_empty(),
            "built-in names must not create custom_credentials overrides"
        );

        let net_policy = crate::network_policy::load_network_policy(
            crate::config::embedded::embedded_network_policy_json(),
        )
        .expect("load network policy");
        let routes = crate::network_policy::resolve_credentials(&net_policy, &names, &custom)
            .expect("built-in openai should resolve from network policy");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, "openai");
        assert_ne!(
            routes[0].upstream, "https://example.invalid/override",
            "built-in route must come from network policy, not manifest override"
        );
    }

    /// Fail closed: non-loopback HTTP upstream is rejected with a clear error.
    #[test]
    fn test_credentials_from_manifest_rejects_illegal_upstream() {
        let json = r#"{
            "version": "0.1.0",
            "credentials": [{
                "name": "bad_api",
                "upstream": "http://api.example.com",
                "source": "env://BAD_TOKEN"
            }]
        }"#;
        let manifest =
            nono::manifest::CapabilityManifest::from_json(json).expect("manifest should parse");

        let err = credentials_from_manifest(&manifest.credentials, &HashSet::new())
            .expect_err("non-loopback HTTP upstream must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("HTTPS") || msg.contains("http"),
            "error should mention HTTPS/http requirement, got: {msg}"
        );
    }

    #[test]
    fn test_credentials_from_manifest_rejects_duplicate_names() {
        let json = r#"{
            "version": "0.1.0",
            "credentials": [
                {
                    "name": "dup",
                    "upstream": "https://a.example.com",
                    "source": "env://A"
                },
                {
                    "name": "dup",
                    "upstream": "https://b.example.com",
                    "source": "env://B"
                }
            ]
        }"#;
        let manifest =
            nono::manifest::CapabilityManifest::from_json(json).expect("manifest should parse");

        let err = credentials_from_manifest(&manifest.credentials, &HashSet::new())
            .expect_err("duplicate credential names must be rejected");
        assert!(
            err.to_string().contains("duplicate credential name"),
            "error should mention duplicate name, got: {err}"
        );
    }

    #[test]
    fn test_validate_custom_credential_http_loopback_allowed() {
        let mut cred = header_cred_builder();
        cred.upstream = "http://127.0.0.1:8080/api".to_string();
        cred.credential_key = Some("local_key".to_string());
        assert!(validate_custom_credential("local", &cred).is_ok());
    }

    #[test]
    fn test_validate_custom_credential_http_remote_rejected() {
        let mut cred = header_cred_builder();
        cred.upstream = "http://api.example.com".to_string();
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("HTTP to remote should be rejected");
        assert!(err.to_string().contains("HTTPS"));
    }

    #[test]
    fn test_validate_custom_credential_invalid_header_rejected() {
        let mut cred = header_cred_builder();
        cred.inject_header = "X-Header\r\nEvil: injected".to_string();
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("CRLF in header should be rejected");
        assert!(err.to_string().contains("invalid characters"));
    }

    #[test]
    fn test_validate_custom_credential_invalid_format_rejected() {
        let mut cred = header_cred_builder();
        cred.credential_format = Some("Bearer {}\r\nEvil: header".to_string());
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("CRLF in format should be rejected");
        assert!(err.to_string().contains("CRLF"));
    }

    #[test]
    fn test_validate_custom_credential_invalid_key_rejected() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("api-key".to_string()); // hyphens not allowed
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("hyphen in key should be rejected");
        assert!(err.to_string().contains("alphanumeric"));
    }

    #[test]
    fn test_validate_custom_credential_empty_header_rejected() {
        let mut cred = header_cred_builder();
        cred.inject_header = "".to_string();
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("empty header should be rejected");
        assert!(err.to_string().contains("cannot be empty"));
    }

    #[test]
    fn test_validate_custom_credential_header_with_space_rejected() {
        let mut cred = header_cred_builder();
        cred.inject_header = "X Header".to_string();
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("space in header should be rejected");
        assert!(err.to_string().contains("invalid characters"));
    }

    #[test]
    fn test_validate_custom_credential_header_with_colon_rejected() {
        let mut cred = header_cred_builder();
        cred.inject_header = "X-Header:".to_string();
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("colon in header should be rejected");
        assert!(err.to_string().contains("invalid characters"));
    }

    #[test]
    fn test_validate_custom_credential_valid_special_header_chars() {
        let mut cred = header_cred_builder();
        cred.inject_header = "X-Header!".to_string(); // ! is valid tchar
        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    #[test]
    fn test_validate_custom_credential_format_with_cr_rejected() {
        let mut cred = header_cred_builder();
        cred.credential_format = Some("Bearer {}\rEvil: header".to_string());
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("CR in format should be rejected");
        assert!(err.to_string().contains("CRLF"));
    }

    #[test]
    fn test_validate_custom_credential_format_with_lf_rejected() {
        let mut cred = header_cred_builder();
        cred.credential_format = Some("Bearer {}\nEvil: header".to_string());
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("LF in format should be rejected");
        assert!(err.to_string().contains("CRLF"));
    }

    #[test]
    fn test_validate_custom_credential_various_valid_formats() {
        for format in ["Bearer {}", "Token {}", "{}", "Basic {}", "ApiKey={}"] {
            let mut cred = header_cred_builder();
            cred.credential_format = Some(format.to_string());
            assert!(
                validate_custom_credential("test", &cred).is_ok(),
                "Expected format '{}' to be valid",
                format
            );
        }
    }

    #[test]
    fn test_validate_custom_credential_http_localhost_allowed() {
        let mut cred = header_cred_builder();
        cred.upstream = "http://localhost:3000/api".to_string();
        cred.credential_key = Some("local_key".to_string());
        assert!(validate_custom_credential("local", &cred).is_ok());
    }

    #[test]
    fn test_validate_custom_credential_http_ipv6_loopback_allowed() {
        let mut cred = header_cred_builder();
        cred.upstream = "http://[::1]:8080/api".to_string();
        cred.credential_key = Some("local_key".to_string());
        assert!(validate_custom_credential("local", &cred).is_ok());
    }

    #[test]
    fn test_validate_custom_credential_http_0_0_0_0_allowed() {
        let mut cred = header_cred_builder();
        cred.upstream = "http://0.0.0.0:3000/api".to_string();
        cred.credential_key = Some("local_key".to_string());
        assert!(validate_custom_credential("local", &cred).is_ok());
    }

    #[test]
    fn test_validate_custom_credential_spiffe_only_valid() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "http://127.0.0.1:8080".to_string(),
            credential_key: None,
            auth: None,
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: None,
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: Some(nono_proxy::config::SpiffeAuthConfig::Jwt {
                workload_api_socket: "/run/spire/agent/api.sock".to_string(),
                audience: vec!["test-audience".to_string()],
                inject_header: "Authorization".to_string(),
                credential_format: None,
                svid_hint: None,
            }),
            rate_limit: None,
        };
        assert!(validate_custom_credential("testapi", &cred).is_ok());
    }

    #[test]
    fn test_validate_redeem_phantoms_composes_with_credential_key() {
        // A route may both inject a managed credential (credential_key) and
        // resolve caller-presented phantoms (redeem_phantoms): the managed
        // value goes into inject_header, caller phantoms resolve on other headers.
        let mut cred = header_cred_builder();
        cred.redeem_phantoms = vec!["partner-token".to_string()];
        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    /// `redeem_phantoms` alone satisfies the at-least-one-auth-mechanism rule.
    #[test]
    fn test_validate_redeem_phantoms_alone_is_sufficient_auth() {
        let mut cred = header_cred_builder();
        cred.credential_key = None;
        cred.redeem_phantoms = vec!["partner-token".to_string()];
        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    #[test]
    fn test_validate_redeem_phantoms_with_aws_auth_rejected() {
        let mut cred = header_cred_builder();
        cred.credential_key = None;
        cred.redeem_phantoms = vec!["partner-token".to_string()];
        cred.aws_auth = Some(nono_proxy::config::AwsAuthConfig::default());
        let err = validate_custom_credential("test", &cred)
            .expect_err("redeem_phantoms + aws_auth must be rejected");
        assert!(err.to_string().contains("redeem_phantoms"));
    }

    fn ops_policy(ops: &[&str]) -> nono_proxy::config::EndpointPolicyConfig {
        nono_proxy::config::EndpointPolicyConfig {
            allow: vec![nono_proxy::config::EndpointPolicyRule {
                method: "POST".to_string(),
                path: "/".into(),
                backend: None,
                reason: None,
                timeout_secs: None,
                operations: Some(ops.iter().map(|s| s.to_string()).collect()),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn test_validate_operations_requires_aws_auth() {
        let mut cred = header_cred_builder();
        cred.endpoint_policy = Some(ops_policy(&["Describe*"]));
        let err = validate_custom_credential("test", &cred)
            .expect_err("operations without aws_auth must be rejected");
        assert!(err.to_string().contains("aws_auth"));

        cred.credential_key = None;
        cred.aws_auth = Some(nono_proxy::config::AwsAuthConfig::default());
        validate_custom_credential("test", &cred).expect("operations with aws_auth is valid");
    }

    #[test]
    fn test_validate_operations_allowed_on_aws_upstream_without_aws_auth() {
        let mut cred = header_cred_builder();
        cred.upstream = "https://ssm.us-east-1.amazonaws.com".to_string();
        cred.endpoint_policy = Some(ops_policy(&["Describe*"]));
        validate_custom_credential("test", &cred)
            .expect("operations on an AWS upstream are valid without aws_auth");
    }

    #[test]
    fn test_validate_operations_rejects_bad_patterns() {
        let mut cred = header_cred_builder();
        cred.credential_key = None;
        cred.aws_auth = Some(nono_proxy::config::AwsAuthConfig::default());
        for bad in [vec![], vec!["Get[A]"], vec!["a.b"], vec!["{A,B}"]] {
            cred.endpoint_policy = Some(ops_policy(&bad));
            assert!(
                validate_custom_credential("test", &cred).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn test_validate_redeem_phantoms_rejects_empty_name() {
        let mut cred = header_cred_builder();
        cred.credential_key = None;
        cred.redeem_phantoms = vec!["".to_string()];
        let err = validate_custom_credential("test", &cred)
            .expect_err("empty redeem_phantoms name must be rejected");
        assert!(err.to_string().contains("redeem_phantoms"));
    }

    #[test]
    fn test_validate_redeem_phantoms_with_spiffe_rejected() {
        // spiffe branches to its own intercept handler that never resolves
        // caller phantoms, so redeem_phantoms could not be honored — reject.
        let mut cred = header_cred_builder();
        cred.credential_key = None;
        cred.redeem_phantoms = vec!["partner-token".to_string()];
        cred.spiffe = Some(nono_proxy::config::SpiffeAuthConfig::Jwt {
            workload_api_socket: "/run/spire/agent/api.sock".to_string(),
            audience: vec!["test-audience".to_string()],
            inject_header: "Authorization".to_string(),
            credential_format: None,
            svid_hint: None,
        });
        let err = validate_custom_credential("test", &cred)
            .expect_err("redeem_phantoms + spiffe must be rejected");
        assert!(err.to_string().contains("redeem_phantoms"));
    }

    #[test]
    fn test_validate_custom_credential_spiffe_with_credential_key_rejected() {
        let mut cred = header_cred_builder();
        cred.spiffe = Some(nono_proxy::config::SpiffeAuthConfig::Jwt {
            workload_api_socket: "/run/spire/agent/api.sock".to_string(),
            audience: vec!["test-audience".to_string()],
            inject_header: "Authorization".to_string(),
            credential_format: None,
            svid_hint: None,
        });
        let result = validate_custom_credential("test", &cred);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("spiffe is mutually exclusive")
        );
    }

    // ============================================================================
    // Injection Mode Validation Tests
    // ============================================================================

    #[test]
    fn test_validate_url_path_mode_valid() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.telegram.org".to_string(),
            credential_key: Some("telegram_token".to_string()),
            auth: None,
            inject_mode: InjectMode::UrlPath,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: Some("/bot{}/".to_string()),
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        assert!(validate_custom_credential("telegram", &cred).is_ok());
    }

    #[test]
    fn test_validate_url_path_mode_missing_pattern() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.telegram.org".to_string(),
            credential_key: Some("telegram_token".to_string()),
            auth: None,
            inject_mode: InjectMode::UrlPath,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None, // Missing required field
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        let result = validate_custom_credential("telegram", &cred);
        let err = result.expect_err("missing path_pattern should be rejected");
        assert!(err.to_string().contains("path_pattern is required"));
    }

    #[test]
    fn test_validate_url_path_mode_pattern_without_placeholder() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.telegram.org".to_string(),
            credential_key: Some("telegram_token".to_string()),
            auth: None,
            inject_mode: InjectMode::UrlPath,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: Some("/bot/token/".to_string()), // No {} placeholder
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        let result = validate_custom_credential("telegram", &cred);
        let err = result.expect_err("pattern without {} should be rejected");
        assert!(err.to_string().contains("{}"));
    }

    #[test]
    fn test_validate_url_path_mode_with_replacement() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.telegram.org".to_string(),
            credential_key: Some("telegram_token".to_string()),
            auth: None,
            inject_mode: InjectMode::UrlPath,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: Some("/bot{}/".to_string()),
            path_replacement: Some("/v2/bot{}/".to_string()),
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        assert!(validate_custom_credential("telegram", &cred).is_ok());
    }

    #[test]
    fn test_validate_url_path_mode_replacement_without_placeholder() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.telegram.org".to_string(),
            credential_key: Some("telegram_token".to_string()),
            auth: None,
            inject_mode: InjectMode::UrlPath,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: Some("/bot{}/".to_string()),
            path_replacement: Some("/v2/bot/fixed/".to_string()), // No {} placeholder
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        let result = validate_custom_credential("telegram", &cred);
        let err = result.expect_err("replacement without {} should be rejected");
        assert!(err.to_string().contains("{}"));
    }

    #[test]
    fn test_validate_query_param_mode_valid() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://maps.googleapis.com".to_string(),
            credential_key: Some("google_maps_key".to_string()),
            auth: None,
            inject_mode: InjectMode::QueryParam,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: Some("key".to_string()),
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        assert!(validate_custom_credential("google_maps", &cred).is_ok());
    }

    #[test]
    fn test_validate_query_param_mode_missing_param_name() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://maps.googleapis.com".to_string(),
            credential_key: Some("google_maps_key".to_string()),
            auth: None,
            inject_mode: InjectMode::QueryParam,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None, // Missing required field
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        let result = validate_custom_credential("google_maps", &cred);
        let err = result.expect_err("missing query_param_name should be rejected");
        assert!(err.to_string().contains("query_param_name is required"));
    }

    #[test]
    fn test_validate_query_param_mode_empty_param_name() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://maps.googleapis.com".to_string(),
            credential_key: Some("google_maps_key".to_string()),
            auth: None,
            inject_mode: InjectMode::QueryParam,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: Some("".to_string()), // Empty
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        let result = validate_custom_credential("google_maps", &cred);
        let err = result.expect_err("empty query_param_name should be rejected");
        assert!(err.to_string().contains("cannot be empty"));
    }

    #[test]
    fn test_validate_form_param_mode_valid_and_invalid() {
        let mut cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("example_api_secret".to_string()),
            auth: None,
            inject_mode: InjectMode::FormParam,
            inject_header: "Authorization".to_string(),
            credential_format: None,
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: Some("api_secret".to_string()),
            proxy: None,
            env_var: Some("EXAMPLE_API_SECRET".to_string()),
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        assert!(validate_custom_credential("example_api", &cred).is_ok());

        cred.form_param_name = None;
        let err = validate_custom_credential("example_api", &cred)
            .expect_err("missing form_param_name should be rejected");
        assert!(err.to_string().contains("form_param_name is required"));

        cred.form_param_name = Some("bad name!".to_string());
        let err = validate_custom_credential("example_api", &cred)
            .expect_err("invalid form_param_name should be rejected");
        assert!(err.to_string().contains("must contain only"));
    }

    #[test]
    fn test_validate_basic_auth_mode_valid() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("example_basic_auth".to_string()),
            auth: None,
            inject_mode: InjectMode::BasicAuth,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        // BasicAuth mode doesn't require additional fields
        // Credential value is expected to be "username:password" format
        assert!(validate_custom_credential("example", &cred).is_ok());
    }

    #[test]
    fn test_validate_proxy_override_query_param_requires_name() {
        let mut cred = header_cred_builder();
        cred.proxy = Some(nono_proxy::config::ProxyInjectConfig {
            inject_mode: Some(InjectMode::QueryParam),
            inject_header: None,
            credential_format: None,
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
        });

        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("proxy query_param_name should be required");
        assert!(
            err.to_string()
                .contains("proxy.query_param_name is required")
        );
    }

    #[test]
    fn test_validate_proxy_override_query_param_with_fallback_name() {
        let mut cred = header_cred_builder();
        cred.query_param_name = Some("api_key".to_string());
        cred.proxy = Some(nono_proxy::config::ProxyInjectConfig {
            inject_mode: Some(InjectMode::QueryParam),
            inject_header: None,
            credential_format: None,
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
        });

        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    #[test]
    fn test_validate_proxy_override_url_path_with_fallback_pattern() {
        let mut cred = header_cred_builder();
        cred.path_pattern = Some("/bot/{}/".to_string());
        cred.proxy = Some(nono_proxy::config::ProxyInjectConfig {
            inject_mode: Some(InjectMode::UrlPath),
            inject_header: None,
            credential_format: None,
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
        });

        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    // ============================================================================
    // env_var validation tests
    // ============================================================================

    #[test]
    fn test_validate_env_var_with_op_uri_requires_env_var() {
        // When credential_key is a URI manager ref, env_var must be set because
        // uppercasing the URI produces a nonsensical env var name.
        let mut cred = header_cred_builder();
        cred.credential_key = Some("op://Development/OpenAI/credential".to_string());
        cred.env_var = None;
        let result = validate_custom_credential("openai", &cred);
        let err = result.expect_err("op:// URI without env_var should be rejected");
        assert!(err.to_string().contains("env_var is required"));
    }

    #[test]
    fn test_validate_env_var_with_op_uri_and_env_var_ok() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("op://Development/OpenAI/credential".to_string());
        cred.env_var = Some("OPENAI_API_KEY".to_string());
        assert!(validate_custom_credential("openai", &cred).is_ok());
    }

    #[test]
    fn test_validate_env_var_with_bw_uri_requires_env_var() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("bw://my-api-key".to_string());
        cred.env_var = None;
        let result = validate_custom_credential("openai", &cred);
        let err = result.expect_err("bw:// URI without env_var should be rejected");
        assert!(err.to_string().contains("env_var is required"));
    }

    #[test]
    fn test_validate_env_var_with_bw_uri_and_env_var_ok() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("bw://my-api-key".to_string());
        cred.env_var = Some("OPENAI_API_KEY".to_string());
        assert!(validate_custom_credential("openai", &cred).is_ok());
    }

    #[test]
    fn test_validate_env_var_with_bw_uri_field_and_env_var_ok() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("bw://my-item/password".to_string());
        cred.env_var = Some("OPENAI_API_KEY".to_string());
        assert!(validate_custom_credential("openai", &cred).is_ok());
    }

    #[test]
    fn test_validate_credential_key_rejects_invalid_bw_uri() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("bw://".to_string());
        cred.env_var = Some("MY_VAR".to_string());
        let err = validate_custom_credential("openai", &cred)
            .expect_err("empty bw:// item ID should be rejected");
        assert!(
            err.to_string().contains("Bitwarden URI"),
            "expected Bitwarden-specific error, got: {}",
            err
        );
    }

    #[test]
    fn test_validate_env_var_with_apple_password_uri_requires_env_var() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("apple-password://github.com/alice@example.com".to_string());
        cred.env_var = None;
        let result = validate_custom_credential("github", &cred);
        let err = result.expect_err("apple-password URI without env_var should be rejected");
        assert!(err.to_string().contains("env_var is required"));
    }

    #[test]
    fn test_validate_env_var_with_apple_password_uri_and_env_var_ok() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("apple-password://github.com/alice@example.com".to_string());
        cred.env_var = Some("GITHUB_PASSWORD".to_string());
        assert!(validate_custom_credential("github", &cred).is_ok());
    }

    #[test]
    fn test_validate_env_var_empty_rejected() {
        let mut cred = header_cred_builder();
        cred.env_var = Some("".to_string());
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("empty env_var should be rejected");
        assert!(err.to_string().contains("cannot be empty"));
    }

    #[test]
    fn test_validate_env_var_invalid_chars_rejected() {
        let mut cred = header_cred_builder();
        cred.env_var = Some("OPEN-AI_KEY".to_string()); // hyphens not allowed
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("env_var with hyphens should be rejected");
        assert!(err.to_string().contains("alphanumeric"));
    }

    #[test]
    fn test_validate_env_var_optional_for_keyring_keys() {
        // When credential_key is a plain keyring name, env_var is optional
        // (backward compat: falls back to cred_key.to_uppercase())
        let mut cred = header_cred_builder();
        cred.env_var = None;
        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    #[test]
    fn test_validate_env_var_with_keyring_key_ok() {
        // Explicit env_var with a keyring key is allowed (overrides default)
        let mut cred = header_cred_builder();
        cred.env_var = Some("MY_CUSTOM_VAR".to_string());
        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    // ============================================================================
    // OAuth2 auth validation tests
    // ============================================================================

    fn oauth2_cred_builder() -> CustomCredentialDef {
        CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.example.com".to_string(),
            credential_key: None,
            auth: Some(OAuth2Config {
                token_url: "https://auth.example.com/oauth/token".to_string(),
                client_id: "my-client".to_string(),
                client_secret: "env://CLIENT_SECRET".to_string(),
                scope: "read write".to_string(),
                client_assertion: None,
                extra_params: Default::default(),
            }),
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        }
    }

    #[test]
    fn test_validate_oauth2_auth_valid() {
        let cred = oauth2_cred_builder();
        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    #[test]
    fn test_validate_oauth2_auth_and_credential_key_mutually_exclusive() {
        let mut cred = oauth2_cred_builder();
        cred.credential_key = Some("some_key".to_string());
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("both auth and credential_key should be rejected");
        assert!(err.to_string().contains("mutually exclusive"));
    }

    #[test]
    fn test_validate_oauth2_neither_auth_nor_credential_key_rejected() {
        let mut cred = oauth2_cred_builder();
        cred.credential_key = None;
        cred.auth = None;
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("neither auth nor credential_key should be rejected");
        assert!(err.to_string().contains("must have either"));
    }

    #[test]
    fn test_validate_oauth2_token_url_http_remote_rejected() {
        let mut cred = oauth2_cred_builder();
        cred.auth = Some(OAuth2Config {
            token_url: "http://auth.remote.com/oauth/token".to_string(),
            client_id: "my-client".to_string(),
            client_secret: "env://SECRET".to_string(),
            scope: String::new(),
            client_assertion: None,
            extra_params: Default::default(),
        });
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("HTTP to remote token_url should be rejected");
        assert!(err.to_string().contains("HTTPS"));
    }

    #[test]
    fn test_validate_oauth2_token_url_http_localhost_allowed() {
        let mut cred = oauth2_cred_builder();
        cred.auth = Some(OAuth2Config {
            token_url: "http://localhost:8080/oauth/token".to_string(),
            client_id: "my-client".to_string(),
            client_secret: "env://SECRET".to_string(),
            scope: String::new(),
            client_assertion: None,
            extra_params: Default::default(),
        });
        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    #[test]
    fn test_validate_oauth2_empty_client_id_rejected() {
        let mut cred = oauth2_cred_builder();
        cred.auth = Some(OAuth2Config {
            token_url: "https://auth.example.com/oauth/token".to_string(),
            client_id: "".to_string(),
            client_secret: "env://SECRET".to_string(),
            scope: String::new(),
            client_assertion: None,
            extra_params: Default::default(),
        });
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("empty client_id should be rejected");
        assert!(err.to_string().contains("client_id"));
        assert!(err.to_string().contains("cannot be empty"));
    }

    #[test]
    fn test_validate_oauth2_empty_client_secret_rejected() {
        let mut cred = oauth2_cred_builder();
        cred.auth = Some(OAuth2Config {
            token_url: "https://auth.example.com/oauth/token".to_string(),
            client_id: "my-client".to_string(),
            client_secret: "".to_string(),
            scope: String::new(),
            client_assertion: None,
            extra_params: Default::default(),
        });
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("empty client_secret should be rejected");
        assert!(err.to_string().contains("client_secret"));
        assert!(err.to_string().contains("cannot be empty"));
    }

    #[test]
    fn test_validate_oauth2_client_assertion_valid() {
        let mut cred = oauth2_cred_builder();
        cred.auth = Some(OAuth2Config {
            token_url: "https://auth.example.com/oauth/token".to_string(),
            client_id: String::new(),
            client_secret: String::new(),
            scope: String::new(),
            client_assertion: Some(nono_proxy::config::ClientAssertionConfig::SpiffeJwt {
                workload_api_socket: "/run/spire/sockets/agent.sock".to_string(),
                audience: vec!["auth.example.com".to_string()],
                svid_hint: None,
            }),
            extra_params: Default::default(),
        });
        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    #[test]
    fn test_validate_oauth2_client_assertion_and_client_id_mutually_exclusive() {
        let mut cred = oauth2_cred_builder();
        cred.auth = Some(OAuth2Config {
            token_url: "https://auth.example.com/oauth/token".to_string(),
            client_id: "my-client".to_string(),
            client_secret: String::new(),
            scope: String::new(),
            client_assertion: Some(nono_proxy::config::ClientAssertionConfig::SpiffeJwt {
                workload_api_socket: "/run/spire/sockets/agent.sock".to_string(),
                audience: vec!["auth.example.com".to_string()],
                svid_hint: None,
            }),
            extra_params: Default::default(),
        });
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("client_id with client_assertion should be rejected");
        assert!(err.to_string().contains("mutually exclusive"));
    }

    #[test]
    fn test_validate_oauth2_client_assertion_and_client_secret_mutually_exclusive() {
        let mut cred = oauth2_cred_builder();
        cred.auth = Some(OAuth2Config {
            token_url: "https://auth.example.com/oauth/token".to_string(),
            client_id: String::new(),
            client_secret: "env://CLIENT_SECRET".to_string(),
            scope: String::new(),
            client_assertion: Some(nono_proxy::config::ClientAssertionConfig::SpiffeJwt {
                workload_api_socket: "/run/spire/sockets/agent.sock".to_string(),
                audience: vec!["auth.example.com".to_string()],
                svid_hint: None,
            }),
            extra_params: Default::default(),
        });
        let result = validate_custom_credential("test", &cred);
        let err = result.expect_err("client_secret with client_assertion should be rejected");
        assert!(err.to_string().contains("mutually exclusive"));
    }

    #[test]
    fn test_validate_oauth2_extra_params_reserved_key_rejected() {
        let mut cred = oauth2_cred_builder();
        cred.auth = Some(OAuth2Config {
            token_url: "https://auth.example.com/oauth/token".to_string(),
            client_id: "my-client".to_string(),
            client_secret: "env://SECRET".to_string(),
            scope: String::new(),
            client_assertion: None,
            extra_params: [("client_secret".to_string(), "other".to_string())].into(),
        });
        let err = validate_custom_credential("test", &cred)
            .expect_err("reserved extra_params key should be rejected");
        assert!(err.to_string().contains("client_secret"));
    }

    #[test]
    fn test_validate_oauth2_extra_params_extension_allowed() {
        let mut cred = oauth2_cred_builder();
        cred.auth = Some(OAuth2Config {
            token_url: "https://auth.example.com/oauth/token".to_string(),
            client_id: "my-client".to_string(),
            client_secret: "env://SECRET".to_string(),
            scope: String::new(),
            client_assertion: None,
            extra_params: [(
                "audience".to_string(),
                "https://tenant.example.com/api/v2/".to_string(),
            )]
            .into(),
        });
        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    #[test]
    fn test_validate_oauth2_scope_optional() {
        let mut cred = oauth2_cred_builder();
        cred.auth = Some(OAuth2Config {
            token_url: "https://auth.example.com/oauth/token".to_string(),
            client_id: "my-client".to_string(),
            client_secret: "env://SECRET".to_string(),
            scope: String::new(),
            client_assertion: None,
            extra_params: Default::default(),
        });
        assert!(validate_custom_credential("test", &cred).is_ok());
    }

    #[test]
    fn test_parse_profile_with_oauth2_auth() {
        let json = r#"{
            "meta": { "name": "oauth2-test" },
            "network": {
                "custom_credentials": {
                    "my_api": {
                        "upstream": "https://api.example.com",
                        "auth": {
                            "token_url": "https://auth.example.com/oauth/token",
                            "client_id": "my-client",
                            "client_secret": "env://CLIENT_SECRET",
                            "scope": "api.read"
                        }
                    }
                }
            }
        }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("oauth2-test.json");
        std::fs::write(&path, json).expect("write profile");
        let profile = load_profile_from_path(&path).expect("parse profile");
        let cred = &profile.network.custom_credentials["my_api"];
        assert!(cred.credential_key.is_none());
        assert!(cred.auth.is_some());
        let auth = cred.auth.as_ref().unwrap();
        assert_eq!(auth.token_url, "https://auth.example.com/oauth/token");
        assert_eq!(auth.client_id, "my-client");
        assert_eq!(auth.client_secret, "env://CLIENT_SECRET");
        assert_eq!(auth.scope, "api.read");
    }

    #[test]
    fn test_parse_profile_with_rate_limit() {
        let json = r#"{
            "meta": { "name": "rate-limit-test" },
            "network": {
                "custom_credentials": {
                    "my_api": {
                        "upstream": "https://api.example.com",
                        "credential_key": "env://MY_API_KEY",
                        "rate_limit": {
                            "requests_per_minute": 120,
                            "burst": 10,
                            "max_delay_secs": 3
                        }
                    }
                }
            }
        }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("rate-limit-test.json");
        std::fs::write(&path, json).expect("write profile");
        let profile = load_profile_from_path(&path).expect("parse profile");
        let cred = &profile.network.custom_credentials["my_api"];
        let rl = cred.rate_limit.as_ref().expect("rate_limit should be set");
        assert_eq!(rl.requests_per_minute, 120);
        assert_eq!(rl.burst, 10);
        assert_eq!(rl.max_delay_secs, 3);
    }

    #[test]
    fn test_parse_profile_rate_limit_defaults() {
        let json = r#"{
            "meta": { "name": "rate-limit-defaults" },
            "network": {
                "custom_credentials": {
                    "my_api": {
                        "upstream": "https://api.example.com",
                        "credential_key": "env://MY_API_KEY",
                        "rate_limit": { "requests_per_minute": 60 }
                    }
                }
            }
        }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("rate-limit-defaults.json");
        std::fs::write(&path, json).expect("write profile");
        let profile = load_profile_from_path(&path).expect("parse profile");
        let cred = &profile.network.custom_credentials["my_api"];
        let rl = cred.rate_limit.as_ref().expect("rate_limit should be set");
        assert_eq!(rl.requests_per_minute, 60);
        assert_eq!(rl.burst, 5, "burst should default to 5");
        assert_eq!(rl.max_delay_secs, 5, "max_delay_secs should default to 5");
    }

    #[test]
    fn test_parse_profile_with_oauth2_auth_and_credential_key_rejected() {
        let json = r#"{
            "meta": { "name": "invalid-test" },
            "network": {
                "custom_credentials": {
                    "my_api": {
                        "upstream": "https://api.example.com",
                        "credential_key": "some_key",
                        "auth": {
                            "token_url": "https://auth.example.com/oauth/token",
                            "client_id": "my-client",
                            "client_secret": "env://CLIENT_SECRET"
                        }
                    }
                }
            }
        }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("invalid-test.json");
        std::fs::write(&path, json).expect("write profile");
        let result = load_profile_from_path(&path);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("mutually exclusive"));
    }

    #[test]
    fn test_security_config_allowed_commands_defaults_empty() {
        let json = r#"{
            "meta": { "name": "no-cmds" },
            "filesystem": { "allow": ["/tmp"] }
        }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("no-cmds.json");
        std::fs::write(&path, json).expect("write profile");
        let profile = load_profile_from_path(&path).expect("parse profile");
        assert!(profile.commands.allow.is_empty());
    }
    // ============================================================================
    // Profile inheritance (extends) tests
    // ============================================================================

    /// Helper: build a minimal Profile for merge testing.
    fn base_profile() -> Profile {
        Profile {
            extends: None,
            groups: GroupsConfig {
                include: vec!["base_group".to_string()],
                exclude: vec!["base_excluded".to_string()],
            },
            commands: CommandsConfig::default(),
            meta: ProfileMeta {
                name: "base".to_string(),
                version: "1.0".to_string(),
                description: Some("Base profile".to_string()),
                author: None,
            },
            security: SecurityConfig::default(),
            filesystem: FilesystemConfig {
                allow: vec!["/base/rw".to_string()],
                read: vec!["/base/read".to_string(), "/base/policy-read".to_string()],
                write: vec![],
                allow_file: vec![],
                read_file: vec!["/base/file.txt".to_string()],
                write_file: vec![],
                unix_socket: vec![],
                unix_socket_bind: vec![],
                unix_socket_dir: vec![],
                unix_socket_dir_bind: vec![],
                unix_socket_subtree: vec![],
                unix_socket_subtree_bind: vec![],
                deny: vec!["/base/policy-deny".to_string()],
                bypass_protection: vec!["/base/override-deny".to_string()],
                suppress_save_prompt: vec!["/base/no-prompt".to_string()],
            },
            network: NetworkConfig {
                block: false,
                allow_http2: false,
                network_profile: InheritableValue::Set("base-net".to_string()),
                allow_domain: vec![AllowDomainEntry::Plain("base.example.com".to_string())],
                deny_domain: vec![],
                open_port: vec![3000],
                open_port_range: vec![],
                listen_port: vec![4000],
                listen_port_range: vec![],
                connect_port: vec![],
                no_proxy: vec!["base.local".to_string()],
                credentials: Some(vec!["base_cred".to_string()]),
                custom_credentials: HashMap::new(),
                tls_intercept: None,
                upstream_proxy: None,
                upstream_bypass: Vec::new(),
                approval_backends: BTreeMap::new(),
                approval_defaults: None,
            },
            diagnostics: DiagnosticsConfig::default(),
            linux: LinuxConfig::default(),
            env_credentials: SecretsConfig {
                mappings: {
                    let mut m = HashMap::new();
                    m.insert("base_key".to_string(), "BASE_VAR".to_string());
                    m
                },
            },
            environment: None,
            command_policies: None,
            credential_capture: HashMap::new(),
            credential_providers: HashMap::new(),
            credential_routes: Vec::new(),
            workdir: WorkdirConfig {
                access: WorkdirAccess::ReadWrite,
            },
            hooks: HooksConfig {
                hooks: HashMap::new(),
            },
            session_hooks: SessionHooks::default(),
            rollback: RollbackConfig {
                exclude_patterns: vec!["node_modules".to_string()],
                exclude_globs: vec!["*.pyc".to_string()],
            },
            session_recording: None,
            show_approval_view: None,
            open_urls: Some(OpenUrlConfig {
                allow_origins: vec!["https://base.example.com".to_string()],
                allow_localhost: false,
            }),
            allow_launch_services: Some(false),
            allow_gpu: Some(false),
            allow_parent_of_protected: None,
            skipdirs: vec!["vendor".to_string()],
            packs: vec![],
            binary: None,
            command_args: vec![],
            unsafe_macos_seatbelt_rules: vec![],
            platform_overrides: None,
        }
    }

    fn child_profile() -> Profile {
        Profile {
            extends: Some(vec!["base".to_string()]),
            groups: GroupsConfig {
                include: vec!["child_group".to_string()],
                exclude: vec!["child_excluded".to_string()],
            },
            commands: CommandsConfig::default(),
            meta: ProfileMeta {
                name: "child".to_string(),
                version: "2.0".to_string(),
                description: Some("Child profile".to_string()),
                author: None,
            },
            security: SecurityConfig::default(),
            filesystem: FilesystemConfig {
                allow: vec!["/child/rw".to_string(), "/child/policy-rw".to_string()],
                read: vec![],
                write: vec!["/child/policy-write".to_string()],
                allow_file: vec![],
                read_file: vec![],
                write_file: vec![],
                unix_socket: vec![],
                unix_socket_bind: vec![],
                unix_socket_dir: vec![],
                unix_socket_dir_bind: vec![],
                unix_socket_subtree: vec![],
                unix_socket_subtree_bind: vec![],
                deny: vec!["/child/policy-deny".to_string()],
                bypass_protection: vec!["/child/override-deny".to_string()],
                suppress_save_prompt: vec!["/child/no-prompt".to_string()],
            },
            network: NetworkConfig {
                block: false,
                allow_http2: false,
                network_profile: InheritableValue::Inherit,
                allow_domain: vec![AllowDomainEntry::Plain("child.example.com".to_string())],
                deny_domain: vec![],
                open_port: vec![3000, 5000],
                open_port_range: vec![],
                listen_port: vec![4000, 6000],
                listen_port_range: vec![],
                connect_port: vec![],
                no_proxy: vec!["base.local".to_string(), "child.local".to_string()],
                credentials: None,
                custom_credentials: HashMap::new(),
                tls_intercept: None,
                upstream_proxy: None,
                upstream_bypass: Vec::new(),
                approval_backends: BTreeMap::new(),
                approval_defaults: None,
            },
            diagnostics: DiagnosticsConfig::default(),
            linux: LinuxConfig::default(),
            env_credentials: SecretsConfig {
                mappings: {
                    let mut m = HashMap::new();
                    m.insert("child_key".to_string(), "CHILD_VAR".to_string());
                    m
                },
            },
            environment: None,
            command_policies: None,
            credential_capture: HashMap::new(),
            credential_providers: HashMap::new(),
            credential_routes: Vec::new(),
            workdir: WorkdirConfig {
                access: WorkdirAccess::None,
            },
            hooks: HooksConfig {
                hooks: HashMap::new(),
            },
            session_hooks: SessionHooks::default(),
            rollback: RollbackConfig {
                exclude_patterns: vec![],
                exclude_globs: vec![],
            },
            session_recording: None,
            show_approval_view: None,
            open_urls: Some(OpenUrlConfig {
                allow_origins: vec!["https://child.example.com".to_string()],
                allow_localhost: true,
            }),
            allow_launch_services: Some(true),
            allow_gpu: Some(true),
            allow_parent_of_protected: Some(true),
            skipdirs: vec!["dist".to_string()],
            packs: vec![],
            binary: None,
            command_args: vec![],
            unsafe_macos_seatbelt_rules: vec![],
            platform_overrides: None,
        }
    }

    // --- merge_profiles unit tests ---

    #[test]
    fn test_merge_profiles_inherits_and_overrides_approval_view() {
        let hidden = r#"{"show_approval_view": false}"#;
        let shown = r#"{"show_approval_view": true}"#;
        for (base, child, expected) in [
            ("{}", "{}", None),
            (hidden, "{}", Some(false)),
            (hidden, shown, Some(true)),
            (shown, hidden, Some(false)),
        ] {
            let base = serde_json::from_str(base).expect("base profile");
            let child = serde_json::from_str(child).expect("child profile");
            assert_eq!(merge_profiles(base, child).show_approval_view, expected);
        }
    }

    #[test]
    fn test_merge_profiles_appends_filesystem_paths() {
        let merged = merge_profiles(base_profile(), child_profile());
        assert!(merged.filesystem.allow.contains(&"/base/rw".to_string()));
        assert!(merged.filesystem.allow.contains(&"/child/rw".to_string()));
        assert!(merged.filesystem.read.contains(&"/base/read".to_string()));
        assert!(
            merged
                .filesystem
                .read_file
                .contains(&"/base/file.txt".to_string())
        );
    }

    #[test]
    fn test_merge_profiles_deduplicates_open_port() {
        let merged = merge_profiles(base_profile(), child_profile());
        // base has [3000], child has [3000, 5000] — merged should dedup to [3000, 5000]
        assert_eq!(merged.network.open_port, vec![3000, 5000]);
    }

    #[test]
    fn test_merge_profiles_deduplicates_no_proxy() {
        let merged = merge_profiles(base_profile(), child_profile());
        assert_eq!(
            merged.network.no_proxy,
            vec!["base.local".to_string(), "child.local".to_string()]
        );
    }

    #[test]
    fn test_profile_parses_linux_af_unix_mediation() {
        let json = r#"{
            "meta": {"name": "linux-ipc", "version": "1.0"},
            "linux": {"af_unix_mediation": "pathname"}
        }"#;
        let profile: Profile = serde_json::from_str(json).expect("parse profile");
        assert_eq!(
            profile.linux.af_unix_mediation,
            Some(LinuxAfUnixMediation::Pathname)
        );
    }

    #[test]
    fn test_merge_profiles_inherits_linux_af_unix_mediation() {
        let mut base = base_profile();
        base.linux.af_unix_mediation = Some(LinuxAfUnixMediation::Pathname);
        let merged = merge_profiles(base, child_profile());
        assert_eq!(
            merged.linux.af_unix_mediation,
            Some(LinuxAfUnixMediation::Pathname)
        );
    }

    #[test]
    fn test_profile_parses_linux_isolate() {
        let profile: Profile = serde_json::from_str(
            r#"{"meta":{"name":"iso"},"linux":{"isolate":{"network":true,"uts":true}}}"#,
        )
        .expect("parse");
        assert_eq!(
            profile.linux.isolate,
            LinuxIsolateConfig {
                network: true,
                ipc: false,
                uts: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_profile_rejects_unknown_isolate_fields() {
        // An unknown field must not let a profile believe it is isolated.
        let result = serde_json::from_str::<Profile>(
            r#"{"meta":{"name":"iso"},"linux":{"isolate":{"pid":true}}}"#,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_profile_parses_and_merges_isolate_mounts() {
        let base: Profile = serde_json::from_str(
            r#"{"meta":{"name":"base"},"linux":{"isolate":{"mounts":true,"extra_masks":["/opt/a.sock","/opt/b.sock"]}}}"#,
        )
        .expect("parse");
        assert!(base.linux.isolate.mounts);
        #[cfg(target_os = "linux")]
        assert_eq!(base.linux.isolate.labels(), vec!["mounts"]);
        let child: Profile = serde_json::from_str(
            r#"{"meta":{"name":"child"},"linux":{"isolate":{"mounts":false,"extra_masks":["/opt/b.sock","/opt/c.sock"]}}}"#,
        )
        .expect("parse");
        let merged = merge_profiles(base, child);
        assert!(merged.linux.isolate.mounts, "child cannot drop mounts");
        assert_eq!(
            merged.linux.isolate.extra_masks,
            vec!["/opt/a.sock", "/opt/b.sock", "/opt/c.sock"],
            "extra_masks is a deduplicated append; no layer removes a mask"
        );
    }

    #[test]
    fn test_merge_profiles_isolate_is_or_merged() {
        let mut base = base_profile();
        base.linux.isolate.network = true;
        let mut child = child_profile();
        child.linux.isolate.ipc = true;
        let merged = merge_profiles(base, child);
        assert!(
            merged.linux.isolate.network,
            "child cannot drop base isolation"
        );
        assert!(merged.linux.isolate.ipc, "child can add isolation");
        assert!(!merged.linux.isolate.uts);
    }

    #[test]
    fn test_profile_parses_and_merges_isolate_loopback() {
        let profile: Profile = serde_json::from_str(
            r#"{"meta":{"name":"iso"},"linux":{"isolate":{"network":true,"loopback":true}}}"#,
        )
        .expect("parse");
        assert!(profile.linux.isolate.loopback);
        #[cfg(target_os = "linux")]
        assert_eq!(profile.linux.isolate.labels(), vec!["net", "loopback"]);

        let mut base = base_profile();
        base.linux.isolate.loopback = true;
        let child: Profile = serde_json::from_str(
            r#"{"meta":{"name":"child"},"linux":{"isolate":{"loopback":false}}}"#,
        )
        .expect("parse");
        assert!(merge_profiles(base, child).linux.isolate.loopback);
    }

    #[test]
    fn test_merge_profiles_explicit_false_cannot_remove_isolation() {
        let mut base = base_profile();
        base.linux.isolate.network = true;
        let child: Profile = serde_json::from_str(
            r#"{"meta":{"name":"child"},"linux":{"isolate":{"network":false}}}"#,
        )
        .expect("parse");
        let merged = merge_profiles(base, child);
        assert!(merged.linux.isolate.network);
    }

    #[test]
    fn test_merge_profiles_appends_security_groups() {
        let merged = merge_profiles(base_profile(), child_profile());
        assert!(merged.groups.include.contains(&"base_group".to_string()));
        assert!(merged.groups.include.contains(&"child_group".to_string()));
    }

    #[test]
    fn test_merge_profiles_unions_security_approval_backends() {
        let mut base = base_profile();
        base.security.approval_backends.insert(
            "terminal-gate".to_string(),
            ApprovalBackendConfig {
                backend_type: crate::command_policy::ApprovalBackendType::Terminal,
                url: None,
                timeout_secs: None,
                mode: None,
                backends: Vec::new(),
                auth: None,
            },
        );
        base.security.approval_defaults = Some(ApprovalDefaultsConfig {
            backend: Some("terminal-gate".to_string()),
            timeout_secs: None,
        });

        let mut child = child_profile();
        child.security.approval_backends.insert(
            "webhook-gate".to_string(),
            ApprovalBackendConfig {
                backend_type: crate::command_policy::ApprovalBackendType::Webhook,
                url: Some("https://approval.example".to_string()),
                timeout_secs: Some(30),
                mode: None,
                backends: Vec::new(),
                auth: None,
            },
        );

        let merged = merge_profiles(base, child);
        // Both backends survive the union; child adds without dropping base.
        assert!(
            merged
                .security
                .approval_backends
                .contains_key("terminal-gate")
        );
        assert!(
            merged
                .security
                .approval_backends
                .contains_key("webhook-gate")
        );
        // Child has no defaults, so base's default is inherited (child.or(base)).
        assert_eq!(
            merged
                .security
                .approval_defaults
                .and_then(|d| d.backend)
                .as_deref(),
            Some("terminal-gate")
        );
    }

    #[test]
    fn test_merge_profiles_unions_network_approval_backends() {
        let mut base = base_profile();
        base.network.approval_backends.insert(
            "terminal-gate".to_string(),
            ApprovalBackendConfig {
                backend_type: crate::command_policy::ApprovalBackendType::Terminal,
                url: None,
                timeout_secs: None,
                mode: None,
                backends: Vec::new(),
                auth: None,
            },
        );
        base.network.approval_defaults = Some(ApprovalDefaultsConfig {
            backend: Some("terminal-gate".to_string()),
            timeout_secs: None,
        });

        let mut child = child_profile();
        child.network.approval_backends.insert(
            "webhook-gate".to_string(),
            ApprovalBackendConfig {
                backend_type: crate::command_policy::ApprovalBackendType::Webhook,
                url: Some("https://approval.example".to_string()),
                timeout_secs: Some(30),
                mode: None,
                backends: Vec::new(),
                auth: None,
            },
        );

        let merged = merge_profiles(base, child);
        // Both backends survive the union; child adds without dropping base.
        assert!(
            merged
                .network
                .approval_backends
                .contains_key("terminal-gate")
        );
        assert!(
            merged
                .network
                .approval_backends
                .contains_key("webhook-gate")
        );
        // Child has no network defaults, so base's default is inherited.
        assert_eq!(
            merged
                .network
                .approval_defaults
                .and_then(|d| d.backend)
                .as_deref(),
            Some("terminal-gate")
        );
    }

    #[test]
    fn test_merge_profiles_child_network_approval_defaults_win() {
        let mut base = base_profile();
        base.network.approval_defaults = Some(ApprovalDefaultsConfig {
            backend: Some("base-default".to_string()),
            timeout_secs: None,
        });
        let mut child = child_profile();
        child.network.approval_defaults = Some(ApprovalDefaultsConfig {
            backend: Some("child-default".to_string()),
            timeout_secs: None,
        });

        let merged = merge_profiles(base, child);
        assert_eq!(
            merged
                .network
                .approval_defaults
                .and_then(|d| d.backend)
                .as_deref(),
            Some("child-default")
        );
    }

    #[test]
    fn test_merge_profiles_child_approval_defaults_win() {
        let mut base = base_profile();
        base.security.approval_defaults = Some(ApprovalDefaultsConfig {
            backend: Some("base-default".to_string()),
            timeout_secs: None,
        });
        let mut child = child_profile();
        child.security.approval_defaults = Some(ApprovalDefaultsConfig {
            backend: Some("child-default".to_string()),
            timeout_secs: None,
        });

        let merged = merge_profiles(base, child);
        assert_eq!(
            merged
                .security
                .approval_defaults
                .and_then(|d| d.backend)
                .as_deref(),
            Some("child-default")
        );
    }

    #[test]
    fn test_merge_profiles_deduplicates_vecs() {
        let mut base = base_profile();
        let mut child = child_profile();
        // Both have the same group
        base.groups.include = vec!["shared_group".to_string(), "base_only".to_string()];
        child.groups.include = vec!["shared_group".to_string(), "child_only".to_string()];

        let merged = merge_profiles(base, child);
        assert_eq!(
            merged.groups.include,
            vec![
                "shared_group".to_string(),
                "base_only".to_string(),
                "child_only".to_string()
            ]
        );
    }

    #[test]
    fn test_merge_profiles_replaces_meta() {
        let merged = merge_profiles(base_profile(), child_profile());
        assert_eq!(merged.meta.name, "child");
        assert_eq!(merged.meta.version, "2.0");
    }

    // ============================================================================
    // session_hooks: type-level + merge semantics
    // ============================================================================

    #[test]
    fn test_session_hook_deserializes() {
        let json = r#"{
            "meta": { "name": "p" },
            "session_hooks": {
                "before": { "script": "/usr/local/bin/setup.sh", "timeout_secs": 10 },
                "after":  { "script": "/usr/local/bin/cleanup.sh" }
            }
        }"#;
        let profile: Profile = serde_json::from_str(json).expect("parse session_hooks profile");
        let before = profile
            .session_hooks
            .before
            .as_ref()
            .expect("before is set");
        assert_eq!(before.script, PathBuf::from("/usr/local/bin/setup.sh"));
        assert_eq!(before.timeout_secs, Some(10));
        let after = profile.session_hooks.after.as_ref().expect("after is set");
        assert_eq!(after.script, PathBuf::from("/usr/local/bin/cleanup.sh"));
        assert_eq!(after.timeout_secs, None);
    }

    #[test]
    fn test_session_hook_optional_timeout_omitted() {
        let json = r#"{
            "meta": { "name": "p" },
            "session_hooks": { "before": { "script": "/x/y.sh" } }
        }"#;
        let profile: Profile = serde_json::from_str(json).expect("parse profile");
        assert_eq!(profile.session_hooks.before.unwrap().timeout_secs, None);
    }

    #[test]
    fn test_session_hook_rejects_unknown_field() {
        let json = r#"{
            "meta": { "name": "p" },
            "session_hooks": {
                "before": {
                    "script": "/x/y.sh",
                    "args": ["--foo"]
                }
            }
        }"#;
        let result = serde_json::from_str::<Profile>(json);
        assert!(
            result.is_err(),
            "SessionHook should reject unknown fields, got: {:?}",
            result.ok()
        );
    }

    #[test]
    fn test_session_hooks_rejects_unknown_field() {
        // Catches typos like "befor" or "after_run".
        let json = r#"{
            "meta": { "name": "p" },
            "session_hooks": { "befor": { "script": "/x/y.sh" } }
        }"#;
        let result = serde_json::from_str::<Profile>(json);
        assert!(
            result.is_err(),
            "SessionHooks must reject unknown fields, got: {:?}",
            result.ok()
        );
    }

    #[test]
    fn test_merge_profiles_session_hooks_child_overrides_per_field() {
        let mut base = base_profile();
        base.session_hooks = SessionHooks {
            before: Some(SessionHook {
                script: PathBuf::from("/base/before.sh"),
                timeout_secs: Some(5),
                source_pack: None,
            }),
            after: Some(SessionHook {
                script: PathBuf::from("/base/after.sh"),
                timeout_secs: None,
                source_pack: None,
            }),
        };
        let mut child = child_profile();
        child.session_hooks = SessionHooks {
            before: Some(SessionHook {
                script: PathBuf::from("/child/before.sh"),
                timeout_secs: None,
                source_pack: None,
            }),
            after: None,
        };

        let merged = merge_profiles(base, child);
        let merged_before = merged.session_hooks.before.expect("before present");
        assert_eq!(merged_before.script, PathBuf::from("/child/before.sh"));
        assert_eq!(merged_before.timeout_secs, None);
        let merged_after = merged
            .session_hooks
            .after
            .expect("after preserved from base");
        assert_eq!(merged_after.script, PathBuf::from("/base/after.sh"));
    }

    #[test]
    fn test_merge_profiles_session_hooks_child_inherits_when_absent() {
        let mut base = base_profile();
        base.session_hooks = SessionHooks {
            before: Some(SessionHook {
                script: PathBuf::from("/base/before.sh"),
                timeout_secs: Some(7),
                source_pack: None,
            }),
            after: None,
        };
        let merged = merge_profiles(base, child_profile());
        let before = merged.session_hooks.before.expect("inherited from base");
        assert_eq!(before.script, PathBuf::from("/base/before.sh"));
        assert_eq!(before.timeout_secs, Some(7));
        assert!(merged.session_hooks.after.is_none());
    }

    #[test]
    fn test_merge_profiles_merges_custom_credentials() {
        let mut base = base_profile();
        base.network.custom_credentials.insert(
            "svc_a".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://a.example.com".to_string(),
                credential_key: Some("key_a".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                form_param_name: None,
                proxy: None,
                env_var: None,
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

        let mut child = child_profile();
        child.network.custom_credentials.insert(
            "svc_b".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://b.example.com".to_string(),
                credential_key: Some("key_b".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Token {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                form_param_name: None,
                proxy: None,
                env_var: None,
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

        let merged = merge_profiles(base, child);
        assert!(merged.network.custom_credentials.contains_key("svc_a"));
        assert!(merged.network.custom_credentials.contains_key("svc_b"));
    }

    #[test]
    fn test_merge_profiles_network_profile_override() {
        let base = base_profile(); // has network_profile = Set("base-net")
        let child = child_profile(); // has network_profile = Inherit

        // Child Inherit -> inherit base
        let merged = merge_profiles(base.clone(), child);
        assert_eq!(merged.network.resolved_network_profile(), Some("base-net"));

        // Child has explicit value -> override
        let mut overriding_child = child_profile();
        overriding_child.network.network_profile = InheritableValue::Set("child-net".to_string());
        let merged = merge_profiles(base, overriding_child);
        assert_eq!(merged.network.resolved_network_profile(), Some("child-net"));
    }

    #[test]
    fn test_merge_profiles_network_profile_null_clears_base() {
        let base = base_profile();
        let mut child = child_profile();
        child.network.network_profile = InheritableValue::Clear;

        let merged = merge_profiles(base, child);
        assert_eq!(merged.network.resolved_network_profile(), None);
    }

    #[test]
    fn test_merge_profiles_inherits_network_block() {
        let mut base = base_profile();
        base.network.block = true;
        let child = child_profile(); // block = false

        let merged = merge_profiles(base, child);
        assert!(merged.network.block, "base block=true must be inherited");
    }

    #[test]
    fn test_merge_profiles_network_approvals_cannot_clear_inherited_block() {
        let mut base = base_profile();
        base.network.block = true;
        let mut child = child_profile();
        child.network.approval_backends.insert(
            "terminal".to_string(),
            serde_json::from_str(r#"{"type":"terminal"}"#).expect("terminal backend"),
        );
        let merged = merge_profiles(base, child);
        assert!(
            merged.network.block,
            "approval config cannot loosen an inherited hard block"
        );
        assert!(merged.network.approval_backends.contains_key("terminal"));
        // Launch validation rejects this combination instead of starting an
        // approval proxy that could override the inherited network block.
    }

    #[test]
    fn test_merge_profiles_workdir_inherit_from_base() {
        let base = base_profile(); // ReadWrite
        let child = child_profile(); // None (not specified)

        let merged = merge_profiles(base, child);
        assert_eq!(merged.workdir.access, WorkdirAccess::ReadWrite);
    }

    #[test]
    fn test_merge_profiles_workdir_override() {
        let base = base_profile(); // ReadWrite
        let mut child = child_profile();
        child.workdir.access = WorkdirAccess::Read;

        let merged = merge_profiles(base, child);
        assert_eq!(merged.workdir.access, WorkdirAccess::Read);
    }

    #[test]
    fn test_merge_profiles_merges_hooks() {
        let mut base = base_profile();
        base.hooks.hooks.insert(
            "claude-code".to_string(),
            HookConfig {
                event: "PostToolUseFailure".to_string(),
                matcher: "Bash".to_string(),
                script: "base-hook.sh".to_string(),
            },
        );

        let mut child = child_profile();
        child.hooks.hooks.insert(
            "opencode".to_string(),
            HookConfig {
                event: "PreToolUse".to_string(),
                matcher: "Write".to_string(),
                script: "child-hook.sh".to_string(),
            },
        );

        let merged = merge_profiles(base, child);
        assert!(merged.hooks.hooks.contains_key("claude-code"));
        assert!(merged.hooks.hooks.contains_key("opencode"));

        // Same-key collision: child wins
        let mut base2 = base_profile();
        base2.hooks.hooks.insert(
            "claude-code".to_string(),
            HookConfig {
                event: "PostToolUseFailure".to_string(),
                matcher: "Bash".to_string(),
                script: "base-hook.sh".to_string(),
            },
        );

        let mut child2 = child_profile();
        child2.hooks.hooks.insert(
            "claude-code".to_string(),
            HookConfig {
                event: "PreToolUse".to_string(),
                matcher: "Read".to_string(),
                script: "child-hook.sh".to_string(),
            },
        );

        let merged2 = merge_profiles(base2, child2);
        let hook = &merged2.hooks.hooks["claude-code"];
        assert_eq!(
            hook.script, "child-hook.sh",
            "child should win on collision"
        );
        assert_eq!(hook.event, "PreToolUse");
    }

    #[test]
    fn test_merge_profiles_custom_credentials_child_wins_on_collision() {
        let mut base = base_profile();
        base.network.custom_credentials.insert(
            "svc_shared".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://base.example.com".to_string(),
                credential_key: Some("key_base".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                form_param_name: None,
                proxy: None,
                env_var: None,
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

        let mut child = child_profile();
        child.network.custom_credentials.insert(
            "svc_shared".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://child.example.com".to_string(),
                credential_key: Some("key_child".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Token {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                form_param_name: None,
                proxy: None,
                env_var: None,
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

        let merged = merge_profiles(base, child);
        let cred = &merged.network.custom_credentials["svc_shared"];
        assert_eq!(
            cred.upstream, "https://child.example.com",
            "child should win on same-key collision"
        );
        assert_eq!(cred.credential_key, Some("key_child".to_string()));
    }

    // --- Loading pipeline tests ---

    #[test]
    fn test_extends_builtin_profile() {
        let dir = tempdir().expect("tmpdir");
        let profile_path = dir.path().join("ext.json");
        std::fs::write(
            &profile_path,
            r#"{
                "extends": "linux-host-compat",
                "meta": { "name": "ext-test" },
                "filesystem": { "allow": ["/tmp/ext-test"] }
            }"#,
        )
        .expect("write profile");

        let profile = match load_from_file(&profile_path, &[]) {
            Ok(profile) => profile,
            Err(err) => panic!("load extended profile: {err}"),
        };
        assert_eq!(profile.meta.name, "ext-test");
        // Should inherit linux-host-compat's groups (non-empty)
        assert!(
            !profile.groups.include.is_empty(),
            "Expected inherited groups from linux-host-compat, got: {:?}",
            profile.groups.include
        );
        assert!(
            profile
                .filesystem
                .allow
                .contains(&"/tmp/ext-test".to_string())
        );
        // extends should be consumed
        assert!(profile.extends.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn test_transitive_extends_uses_symlinked_parent_referent()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let profiles_dir = dir.path().join("profiles");
        let referent_dir = dir.path().join("referent");
        std::fs::create_dir_all(&profiles_dir)?;
        std::fs::create_dir_all(&referent_dir)?;

        std::fs::write(
            referent_dir.join("base.json"),
            r#"{ "meta": { "name": "base" }, "filesystem": { "read": ["/referent-base"] } }"#,
        )?;
        std::fs::write(
            referent_dir.join("parent.json"),
            r#"{ "extends": "base", "meta": { "name": "parent" } }"#,
        )?;
        std::fs::write(
            profiles_dir.join("base.json"),
            r#"{ "meta": { "name": "decoy" }, "filesystem": { "read": ["/link-base"] } }"#,
        )?;
        std::fs::write(
            profiles_dir.join("child.json"),
            r#"{ "extends": "parent", "meta": { "name": "child" } }"#,
        )?;
        std::os::unix::fs::symlink(
            referent_dir.join("parent.json"),
            profiles_dir.join("parent.json"),
        )?;

        let profile = load_from_file(&profiles_dir.join("child.json"), &[])?;

        assert_eq!(profile.filesystem.read, vec!["/referent-base"]);
        Ok(())
    }

    #[test]
    fn test_extends_user_profile() {
        // Test user-to-user file-based inheritance by parsing two temp files
        // and running resolve_extends + merge_profiles — the same pipeline
        // that load_from_file uses. We avoid setting XDG_CONFIG_HOME because
        // env::set_var is process-global and races with parallel tests.
        let dir = tempdir().expect("tmpdir");

        // Write base profile (no extends)
        let base_path = dir.path().join("base.json");
        std::fs::write(
            &base_path,
            r#"{
                "meta": { "name": "base-user" },
                "filesystem": { "allow": ["/base/path"], "read": ["/base/read"] },
                "network": { "block": true }
            }"#,
        )
        .expect("write base");

        // Write child profile (no extends in file — we set it after parsing)
        let child_path = dir.path().join("child.json");
        std::fs::write(
            &child_path,
            r#"{
                "meta": { "name": "child-user" },
                "filesystem": { "allow": ["/child/path"] }
            }"#,
        )
        .expect("write child");

        // Simulate the load_from_file pipeline: parse both, then merge
        let base = parse_profile_file(&base_path).expect("parse base");
        let child = parse_profile_file(&child_path).expect("parse child");
        let merged = merge_profiles(base, child);

        assert_eq!(merged.meta.name, "child-user");
        assert!(merged.filesystem.allow.contains(&"/base/path".to_string()));
        assert!(merged.filesystem.allow.contains(&"/child/path".to_string()));
        assert!(merged.filesystem.read.contains(&"/base/read".to_string()));
        assert!(merged.network.block, "base block=true must be inherited");
        assert!(merged.extends.is_none());
    }

    #[test]
    fn test_extends_chain_three_levels() {
        // Test A -> B -> linux-host-compat (built-in)
        let dir = tempdir().expect("tmpdir");

        // B extends linux-host-compat
        let b_path = dir.path().join("b.json");
        std::fs::write(
            &b_path,
            r#"{
                "extends": "linux-host-compat",
                "meta": { "name": "b-profile" },
                "filesystem": { "allow": ["/b/path"] }
            }"#,
        )
        .expect("write b");

        // A extends B via direct file load (since B is a temp file,
        // we test the resolve_extends logic directly)
        let b_profile = parse_profile_file(&b_path).expect("parse b");
        let a_profile = Profile {
            extends: None, // We'll manually chain
            meta: ProfileMeta {
                name: "a-profile".to_string(),
                ..Default::default()
            },
            filesystem: FilesystemConfig {
                allow: vec!["/a/path".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        // Resolve B first
        let resolved_b =
            resolve_extends(b_profile, &mut Vec::new(), 0, None, None).expect("resolve b");
        // Then merge A on top
        let merged = merge_profiles(resolved_b, a_profile);

        assert_eq!(merged.meta.name, "a-profile");
        assert!(merged.filesystem.allow.contains(&"/a/path".to_string()));
        assert!(merged.filesystem.allow.contains(&"/b/path".to_string()));
    }

    #[test]
    fn test_extends_missing_base_error() {
        let profile = Profile {
            extends: Some(vec!["nonexistent-profile-xyz".to_string()]),
            ..Default::default()
        };

        let result = resolve_extends(profile, &mut Vec::new(), 0, None, None);
        assert!(result.is_err());
        let err = result.expect_err("missing base should error");
        assert!(
            err.to_string().contains("not found"),
            "Error should mention 'not found': {}",
            err
        );
    }

    #[test]
    fn test_extends_circular_dependency_error() {
        // Simulate: visited already has "b", and we try to extend "b" again
        let profile = Profile {
            extends: Some(vec!["b".to_string()]),
            ..Default::default()
        };

        let mut visited = vec!["a".to_string(), "b".to_string()];
        let result = resolve_extends(profile, &mut visited, 2, None, None);
        assert!(result.is_err());
        let err = result.expect_err("circular dep should error");
        assert!(
            err.to_string().contains("circular"),
            "Error should mention 'circular': {}",
            err
        );
    }

    #[test]
    fn test_extends_self_reference_error() {
        let profile = Profile {
            extends: Some(vec!["self-ref".to_string()]),
            ..Default::default()
        };

        let mut visited = vec!["self-ref".to_string()];
        let result = resolve_extends(profile, &mut visited, 1, None, None);
        assert!(result.is_err());
        let err = result.expect_err("self-reference should error");
        assert!(
            err.to_string().contains("circular"),
            "Error should mention 'circular': {}",
            err
        );
    }

    #[test]
    fn test_extends_depth_limit_error() {
        let profile = Profile {
            extends: Some(vec!["deep".to_string()]),
            ..Default::default()
        };

        let visited: Vec<String> = (0..MAX_INHERITANCE_DEPTH)
            .map(|i| format!("level-{}", i))
            .collect();
        let result = resolve_extends(
            profile,
            &mut visited.clone(),
            MAX_INHERITANCE_DEPTH,
            None,
            None,
        );
        assert!(result.is_err());
        let err = result.expect_err("depth limit should error");
        assert!(
            err.to_string().contains("too deep"),
            "Error should mention 'too deep': {}",
            err
        );
    }

    #[test]
    fn test_extends_empty_child_inherits_all() {
        let base = base_profile();
        let empty_child = Profile {
            extends: Some(vec!["base".to_string()]),
            ..Default::default()
        };

        let merged = merge_profiles(base.clone(), empty_child);
        // Should inherit all base filesystem paths
        assert_eq!(merged.filesystem.allow, base.filesystem.allow);
        assert_eq!(merged.filesystem.read, base.filesystem.read);
        assert_eq!(merged.filesystem.read_file, base.filesystem.read_file);
        // Should inherit base security groups
        assert_eq!(merged.groups.include, base.groups.include);
        // Should inherit base workdir
        assert_eq!(merged.workdir.access, base.workdir.access);
        // Should inherit base network settings
        assert_eq!(
            merged.network.resolved_network_profile(),
            base.network.resolved_network_profile()
        );
        assert_eq!(merged.network.allow_domain, base.network.allow_domain);
        // Should inherit rollback config
        assert_eq!(
            merged.rollback.exclude_patterns,
            base.rollback.exclude_patterns
        );
        assert_eq!(merged.rollback.exclude_globs, base.rollback.exclude_globs);
    }

    #[test]
    fn test_dedup_append_preserves_order() {
        let base = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let child = vec!["b".to_string(), "d".to_string(), "a".to_string()];
        let result = dedup_append(&base, &child);
        assert_eq!(
            result,
            vec![
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
                "d".to_string()
            ]
        );
    }

    #[test]
    fn test_dedup_append_empty_vecs() {
        let empty: Vec<String> = vec![];
        assert!(dedup_append(&empty, &empty).is_empty());

        let items = vec!["x".to_string()];
        assert_eq!(dedup_append(&empty, &items), items);
        assert_eq!(dedup_append(&items, &empty), items);
    }

    #[test]
    fn test_merge_profiles_env_credentials_child_wins() {
        let mut base = base_profile();
        base.env_credentials
            .mappings
            .insert("shared_key".to_string(), "BASE_VALUE".to_string());

        let mut child = child_profile();
        child
            .env_credentials
            .mappings
            .insert("shared_key".to_string(), "CHILD_VALUE".to_string());

        let merged = merge_profiles(base, child);
        assert_eq!(
            merged
                .env_credentials
                .mappings
                .get("shared_key")
                .map(|s| s.as_str()),
            Some("CHILD_VALUE"),
            "child should win for same key"
        );
        assert!(merged.env_credentials.mappings.contains_key("base_key"));
        assert!(merged.env_credentials.mappings.contains_key("child_key"));
    }

    #[test]
    fn test_merge_profiles_extends_consumed() {
        let child = child_profile(); // has extends = Some(vec!["base"])
        let merged = merge_profiles(base_profile(), child);
        assert!(
            merged.extends.is_none(),
            "extends should be consumed after merge"
        );
    }

    #[test]
    fn test_merge_profiles_open_urls_child_replaces_base() {
        // When child has open_urls, it replaces base entirely
        let merged = merge_profiles(base_profile(), child_profile());
        let urls = merged.open_urls.expect("should have open_urls");
        assert_eq!(urls.allow_origins, vec!["https://child.example.com"]);
        assert!(
            !urls
                .allow_origins
                .contains(&"https://base.example.com".to_string())
        );
        assert!(urls.allow_localhost);
    }

    #[test]
    fn test_merge_profiles_open_urls_child_absent_inherits_base() {
        // When child has no open_urls, base is inherited
        let mut child = child_profile();
        child.open_urls = None;
        let merged = merge_profiles(base_profile(), child);
        let urls = merged.open_urls.expect("should inherit base open_urls");
        assert_eq!(urls.allow_origins, vec!["https://base.example.com"]);
        assert!(!urls.allow_localhost);
    }

    #[test]
    fn test_merge_profiles_open_urls_child_narrows() {
        // A derived profile can restrict to fewer origins than base
        let mut child = child_profile();
        child.open_urls = Some(OpenUrlConfig {
            allow_origins: vec![],
            allow_localhost: false,
        });
        let merged = merge_profiles(base_profile(), child);
        let urls = merged.open_urls.expect("should have open_urls");
        assert!(urls.allow_origins.is_empty());
        assert!(!urls.allow_localhost);
    }

    #[test]
    fn test_merge_profiles_allow_launch_services_child_overrides_base() {
        let merged = merge_profiles(base_profile(), child_profile());
        assert_eq!(merged.allow_launch_services, Some(true));

        let mut child = child_profile();
        child.allow_launch_services = Some(false);
        let merged = merge_profiles(base_profile(), child);
        assert_eq!(merged.allow_launch_services, Some(false));
    }

    #[test]
    fn test_merge_profiles_allow_gpu() {
        // 1. Child inherits from base when child's value is None.
        let mut child = child_profile();
        child.allow_gpu = None;
        let merged = merge_profiles(base_profile(), child);
        assert_eq!(
            merged.allow_gpu,
            Some(false),
            "Child should inherit allow_gpu from base"
        );

        // 2. Child overrides base when child has a value.
        let merged = merge_profiles(base_profile(), child_profile());
        assert_eq!(
            merged.allow_gpu,
            Some(true),
            "Child should override base allow_gpu"
        );

        // 3. Child's value is used when base has no value.
        let mut base = base_profile();
        base.allow_gpu = None;
        let merged = merge_profiles(base, child_profile());
        assert_eq!(
            merged.allow_gpu,
            Some(true),
            "Child value should be used when base is None"
        );
    }

    #[test]
    fn test_merge_profiles_allow_parent_of_protected_child_overrides_base() {
        let merged = merge_profiles(base_profile(), child_profile());
        assert_eq!(merged.allow_parent_of_protected, Some(true));

        let mut child = child_profile();
        child.allow_parent_of_protected = Some(false);
        let merged = merge_profiles(base_profile(), child);
        assert_eq!(merged.allow_parent_of_protected, Some(false));
    }

    #[test]
    fn test_merge_profiles_merges_policy_patches() {
        let merged = merge_profiles(base_profile(), child_profile());
        // Canonical equivalents of the old `policy.*` patch fields.
        assert!(merged.groups.exclude.contains(&"base_excluded".to_string()));
        assert!(
            merged
                .groups
                .exclude
                .contains(&"child_excluded".to_string())
        );
        assert!(
            merged
                .filesystem
                .read
                .contains(&"/base/policy-read".to_string())
        );
        assert!(
            merged
                .filesystem
                .write
                .contains(&"/child/policy-write".to_string())
        );
        assert!(
            merged
                .filesystem
                .allow
                .contains(&"/child/policy-rw".to_string())
        );
        assert!(
            merged
                .filesystem
                .deny
                .contains(&"/base/policy-deny".to_string())
        );
        assert!(
            merged
                .filesystem
                .deny
                .contains(&"/child/policy-deny".to_string())
        );
        assert!(
            merged
                .filesystem
                .bypass_protection
                .contains(&"/base/override-deny".to_string())
        );
        assert!(
            merged
                .filesystem
                .bypass_protection
                .contains(&"/child/override-deny".to_string())
        );
        assert!(
            merged
                .filesystem
                .suppress_save_prompt
                .contains(&"/base/no-prompt".to_string())
        );
        assert!(
            merged
                .filesystem
                .suppress_save_prompt
                .contains(&"/child/no-prompt".to_string())
        );
    }

    #[test]
    fn test_merge_profiles_credentials_none_inherits_base() {
        let base = base_profile(); // credentials: Some(["base_cred"])
        let child = child_profile(); // credentials: None
        let merged = merge_profiles(base, child);
        // None child inherits base credentials
        assert_eq!(
            merged.network.resolved_credentials(),
            &["base_cred".to_string()]
        );
    }

    #[test]
    fn test_merge_profiles_credentials_empty_overrides_base() {
        let base = base_profile(); // credentials: Some(["base_cred"])
        let mut child = child_profile();
        child.network.credentials = Some(Vec::new()); // Explicitly empty
        let merged = merge_profiles(base, child);
        // Some([]) overrides base — no credentials
        assert!(merged.network.resolved_credentials().is_empty());
        assert_eq!(merged.network.credentials, Some(Vec::new()));
    }

    #[test]
    fn test_merge_profiles_credentials_some_merges_with_base() {
        let base = base_profile(); // credentials: Some(["base_cred"])
        let mut child = child_profile();
        child.network.credentials = Some(vec!["child_cred".to_string()]);
        let merged = merge_profiles(base, child);
        // Some([...]) merges with base
        let creds = merged.network.resolved_credentials();
        assert!(creds.contains(&"base_cred".to_string()));
        assert!(creds.contains(&"child_cred".to_string()));
    }

    #[test]
    fn test_merge_profiles_diagnostics_redaction_env_vars_append() {
        let mut base = base_profile();
        base.diagnostics.redaction.extra_env_vars =
            vec!["ACME_API_KEY".to_string(), "ACME_*".to_string()];
        let mut child = child_profile();
        child.diagnostics.redaction.extra_env_vars =
            vec!["ACME_*".to_string(), "WIDGET_TOKEN".to_string()];

        let merged = merge_profiles(base, child);

        assert_eq!(
            merged.diagnostics.redaction.extra_env_vars,
            vec![
                "ACME_API_KEY".to_string(),
                "ACME_*".to_string(),
                "WIDGET_TOKEN".to_string(),
            ],
            "a child profile widens the inherited redaction list, never replaces it"
        );
    }

    #[test]
    fn test_diagnostics_redaction_rejects_empty_pattern() {
        let mut profile = base_profile();
        profile.diagnostics.redaction.extra_env_vars = vec![String::new()];

        let err = validate_profile_env_var_patterns(&profile)
            .expect_err("an empty pattern must be rejected, not silently ignored");

        assert!(
            err.to_string()
                .contains("diagnostics.redaction.extra_env_vars"),
            "error should name the offending field, got: {err}"
        );
    }

    #[test]
    fn test_diagnostics_redaction_rejects_whitespace_only_pattern() {
        let mut profile = base_profile();
        profile.diagnostics.redaction.extra_env_vars = vec!["  ".to_string()];

        let err = validate_profile_env_var_patterns(&profile).expect_err(
            "a whitespace-only pattern trims away to no rule and must be rejected here",
        );

        assert!(
            err.to_string()
                .contains("diagnostics.redaction.extra_env_vars"),
            "error should name the offending field, got: {err}"
        );
    }

    #[test]
    fn test_diagnostics_redaction_accepts_globs_and_exact_names() {
        let mut profile = base_profile();
        profile.diagnostics.redaction.extra_env_vars = vec![
            "ACME_API_KEY".to_string(),
            "ACME_*".to_string(),
            "*_SECRET".to_string(),
        ];

        assert!(validate_profile_env_var_patterns(&profile).is_ok());
    }

    fn denial_audit(rate: Option<u32>, burst: Option<u32>) -> NetworkDenialAuditConfig {
        NetworkDenialAuditConfig {
            rate_per_sec: rate,
            burst,
        }
    }

    #[test]
    fn test_network_denial_audit_defaults_when_unset() {
        let limits =
            NetworkDenialAuditLimits::resolve(NetworkDenialAuditConfig::default(), None, None)
                .expect("defaults resolve");
        assert_eq!(limits, NetworkDenialAuditLimits::default());
        assert_eq!(limits.rate_per_sec, NETWORK_DENIAL_AUDIT_DEFAULT_RATE);
        assert_eq!(limits.burst, NETWORK_DENIAL_AUDIT_DEFAULT_BURST);
    }

    #[test]
    fn test_network_denial_audit_profile_values_are_used() {
        let limits =
            NetworkDenialAuditLimits::resolve(denial_audit(Some(100), Some(500)), None, None)
                .expect("profile values resolve");
        assert_eq!((limits.rate_per_sec, limits.burst), (100, 500));
    }

    #[test]
    fn test_network_denial_audit_cli_overrides_profile_per_field() {
        // CLI sets only the rate; the burst still comes from the profile.
        let limits =
            NetworkDenialAuditLimits::resolve(denial_audit(Some(100), Some(500)), Some(7), None)
                .expect("mixed sources resolve");
        assert_eq!((limits.rate_per_sec, limits.burst), (7, 500));

        // CLI sets only the burst; the rate falls back to the default.
        let limits =
            NetworkDenialAuditLimits::resolve(NetworkDenialAuditConfig::default(), None, Some(9))
                .expect("cli burst over default rate");
        assert_eq!(
            (limits.rate_per_sec, limits.burst),
            (NETWORK_DENIAL_AUDIT_DEFAULT_RATE, 9)
        );
    }

    #[test]
    fn test_network_denial_audit_accepts_ceilings_and_one() {
        let limits = NetworkDenialAuditLimits::resolve(
            denial_audit(
                Some(NETWORK_DENIAL_AUDIT_MAX_RATE),
                Some(NETWORK_DENIAL_AUDIT_MAX_BURST),
            ),
            None,
            None,
        )
        .expect("ceilings are accepted");
        assert_eq!(limits.rate_per_sec, NETWORK_DENIAL_AUDIT_MAX_RATE);
        assert_eq!(limits.burst, NETWORK_DENIAL_AUDIT_MAX_BURST);
        assert!(
            NetworkDenialAuditLimits::resolve(denial_audit(Some(1), Some(1)), None, None).is_ok()
        );
    }

    #[test]
    fn test_network_denial_audit_rejects_zero_and_over_ceiling_from_profile() {
        for cfg in [
            denial_audit(Some(0), None),
            denial_audit(Some(NETWORK_DENIAL_AUDIT_MAX_RATE + 1), None),
            denial_audit(None, Some(0)),
            denial_audit(None, Some(NETWORK_DENIAL_AUDIT_MAX_BURST + 1)),
            denial_audit(Some(u32::MAX), Some(u32::MAX)),
        ] {
            let err = NetworkDenialAuditLimits::resolve(cfg, None, None)
                .expect_err("out-of-range profile value must be rejected");
            assert!(matches!(err, NonoError::ProfileParse(_)), "{err:?}");
            assert!(
                err.to_string()
                    .contains("diagnostics.network_denial_audit."),
                "error must name the profile key: {err}"
            );
        }
    }

    #[test]
    fn test_network_denial_audit_rejects_out_of_range_cli_and_names_flag() {
        let err =
            NetworkDenialAuditLimits::resolve(NetworkDenialAuditConfig::default(), Some(0), None)
                .expect_err("zero rate rejected");
        assert!(matches!(err, NonoError::ConfigParse(_)), "{err:?}");
        assert!(
            err.to_string().contains("--network-denial-audit-rate"),
            "{err}"
        );

        let err = NetworkDenialAuditLimits::resolve(
            NetworkDenialAuditConfig::default(),
            None,
            Some(NETWORK_DENIAL_AUDIT_MAX_BURST + 1),
        )
        .expect_err("over-ceiling burst rejected");
        assert!(
            err.to_string().contains("--network-denial-audit-burst"),
            "{err}"
        );
    }

    #[test]
    fn test_network_denial_audit_invalid_profile_value_is_rejected_even_when_cli_overrides() {
        // A CLI override must not launder a bad profile at load time: the
        // profile is validated on its own when it loads.
        let mut profile = Profile::default();
        profile.diagnostics.network_denial_audit = denial_audit(Some(0), None);
        assert!(validate_profile_network_denial_audit(&profile).is_err());
        profile.diagnostics.network_denial_audit = denial_audit(Some(10), Some(10));
        assert!(validate_profile_network_denial_audit(&profile).is_ok());
    }

    #[test]
    fn test_network_denial_audit_merge_child_overrides_per_field() {
        let mut base = Profile::default();
        base.diagnostics.network_denial_audit = denial_audit(Some(100), Some(500));
        let mut child = Profile::default();
        child.diagnostics.network_denial_audit = denial_audit(None, Some(40));

        let merged = merge_profiles(base, child);
        assert_eq!(
            merged.diagnostics.network_denial_audit,
            denial_audit(Some(100), Some(40)),
            "child burst overrides; unset child rate inherits the base"
        );
    }

    #[test]
    fn test_network_denial_audit_parses_from_json_and_rejects_unknown_key() {
        let profile: Profile = serde_json::from_str(
            r#"{ "diagnostics": { "network_denial_audit": { "rate_per_sec": 60, "burst": 200 } } }"#,
        )
        .expect("network_denial_audit should parse");
        assert_eq!(
            profile.diagnostics.network_denial_audit,
            denial_audit(Some(60), Some(200))
        );

        let parsed: std::result::Result<Profile, _> = serde_json::from_str(
            r#"{ "diagnostics": { "network_denial_audit": { "enforce": false } } }"#,
        );
        assert!(parsed.is_err(), "unknown keys must be rejected");

        let parsed: std::result::Result<Profile, _> = serde_json::from_str(
            r#"{ "diagnostics": { "network_denial_audit": { "burst": -1 } } }"#,
        );
        assert!(parsed.is_err(), "negative values must not parse");
    }

    /// The published schema must agree with the ceilings enforced at runtime.
    #[test]
    fn test_network_denial_audit_schema_bounds_match_constants() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../data/nono-profile.schema.json"))
                .expect("schema is valid JSON");
        let props = &schema["$defs"]["NetworkDenialAuditConfig"]["properties"];
        assert_eq!(props["rate_per_sec"]["minimum"], 1);
        assert_eq!(
            props["rate_per_sec"]["maximum"],
            NETWORK_DENIAL_AUDIT_MAX_RATE
        );
        assert_eq!(props["burst"]["minimum"], 1);
        assert_eq!(props["burst"]["maximum"], NETWORK_DENIAL_AUDIT_MAX_BURST);
    }

    #[test]
    fn test_diagnostics_redaction_parses_from_json() {
        let profile: Profile = serde_json::from_str(
            r#"{
                "diagnostics": {
                    "redaction": { "extra_env_vars": ["ACME_*"] }
                }
            }"#,
        )
        .expect("profile with diagnostics.redaction should parse");

        assert_eq!(
            profile.diagnostics.redaction.extra_env_vars,
            vec!["ACME_*".to_string()]
        );
    }

    #[test]
    fn test_diagnostics_redaction_rejects_unknown_key() {
        let parsed: std::result::Result<Profile, _> = serde_json::from_str(
            r#"{
                "diagnostics": {
                    "redaction": { "allow_unredacted": ["PATH"] }
                }
            }"#,
        );

        assert!(
            parsed.is_err(),
            "diagnostics.redaction must not accept unknown keys; \
             a typo there would silently fail to redact"
        );
    }

    #[test]
    fn test_merge_profiles_diagnostics_suppressions_append() {
        let mut base = base_profile();
        base.diagnostics.suppress_system_services = vec![
            "forbidden-exec-sugid".to_string(),
            "mach-lookup".to_string(),
        ];
        let mut child = child_profile();
        child.diagnostics.suppress_system_services =
            vec!["forbidden-exec-sugid".to_string(), "signal".to_string()];

        let merged = merge_profiles(base, child);

        assert_eq!(
            merged.diagnostics.suppress_system_services,
            vec![
                "forbidden-exec-sugid".to_string(),
                "mach-lookup".to_string(),
                "signal".to_string(),
            ]
        );
    }

    #[test]
    fn test_credentials_deserialization_absent_vs_empty() {
        // Absent field → None (inherit)
        let json = r#"{ "meta": { "name": "no-creds" }, "network": {} }"#;
        let profile: Profile = serde_json::from_str(json).expect("parse");
        assert!(profile.network.credentials.is_none());

        // Explicit empty array → Some([]) (override to empty)
        let json = r#"{ "meta": { "name": "empty-creds" }, "network": { "credentials": [] } }"#;
        let profile: Profile = serde_json::from_str(json).expect("parse");
        assert_eq!(profile.network.credentials, Some(Vec::<String>::new()));

        // With values → Some(["openai"])
        let json =
            r#"{ "meta": { "name": "has-creds" }, "network": { "credentials": ["openai"] } }"#;
        let profile: Profile = serde_json::from_str(json).expect("parse");
        assert_eq!(
            profile.network.credentials,
            Some(vec!["openai".to_string()])
        );
    }

    #[test]
    fn test_extends_field_deserialization() {
        // Single string form
        let json_str = r#"{
            "extends": "claude-code",
            "meta": { "name": "ext-test" }
        }"#;
        let profile: Profile = serde_json::from_str(json_str).expect("parse single");
        assert_eq!(profile.extends, Some(vec!["claude-code".to_string()]));

        // Array form
        let json_str = r#"{
            "extends": ["claude-code", "opencode"],
            "meta": { "name": "ext-multi" }
        }"#;
        let profile: Profile = serde_json::from_str(json_str).expect("parse array");
        assert_eq!(
            profile.extends,
            Some(vec!["claude-code".to_string(), "opencode".to_string()])
        );

        // Absent field
        let json_str = r#"{ "meta": { "name": "no-ext" } }"#;
        let profile: Profile = serde_json::from_str(json_str).expect("parse absent");
        assert!(profile.extends.is_none());

        // Empty array
        let json_str = r#"{ "extends": [], "meta": { "name": "empty-ext" } }"#;
        let profile: Profile = serde_json::from_str(json_str).expect("parse empty array");
        assert!(
            profile.extends.is_none(),
            "empty array should normalize to None"
        );
    }

    #[test]
    fn test_extends_empty_string_in_array_rejected() {
        // An empty string passes deserialization but is caught by load_base_profile_raw
        let profile = Profile {
            extends: Some(vec!["".to_string()]),
            ..Default::default()
        };

        let result = resolve_extends(profile, &mut Vec::new(), 0, None, None);
        assert!(result.is_err());
        let err = result.expect_err("empty string base should error");
        assert!(
            err.to_string().contains("invalid base profile name"),
            "Error should mention invalid name: {}",
            err
        );
    }

    // --- Multiple extends tests ---

    #[test]
    fn test_extends_multiple_bases() {
        // Child extends ["a", "b"] — gets merged groups/filesystem from both
        let base_a = Profile {
            extends: None,
            meta: ProfileMeta {
                name: "a".to_string(),
                ..Default::default()
            },
            groups: GroupsConfig {
                include: vec!["group_a".to_string()],
                ..Default::default()
            },
            filesystem: FilesystemConfig {
                allow: vec!["/a/path".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        let base_b = Profile {
            extends: None,
            meta: ProfileMeta {
                name: "b".to_string(),
                ..Default::default()
            },
            groups: GroupsConfig {
                include: vec!["group_b".to_string()],
                ..Default::default()
            },
            filesystem: FilesystemConfig {
                allow: vec!["/b/path".to_string()],
                read: vec!["/b/read".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        let child = Profile {
            extends: Some(vec!["a".to_string(), "b".to_string()]),
            meta: ProfileMeta {
                name: "child".to_string(),
                ..Default::default()
            },
            filesystem: FilesystemConfig {
                allow: vec!["/child/path".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        // Simulate what resolve_extends does: merge a + b, then merge with child
        let merged_bases = merge_profiles(base_a, base_b);
        let merged = merge_profiles(merged_bases, child);

        assert_eq!(merged.meta.name, "child");
        assert!(merged.filesystem.allow.contains(&"/a/path".to_string()));
        assert!(merged.filesystem.allow.contains(&"/b/path".to_string()));
        assert!(merged.filesystem.allow.contains(&"/child/path".to_string()));
        assert!(merged.filesystem.read.contains(&"/b/read".to_string()));
        assert!(merged.groups.include.contains(&"group_a".to_string()));
        assert!(merged.groups.include.contains(&"group_b".to_string()));
        assert!(merged.extends.is_none());
    }

    #[test]
    fn test_extends_multiple_ordering() {
        // Later bases override earlier for scalar fields (network_profile, workdir)
        let base_a = Profile {
            extends: None,
            network: NetworkConfig {
                network_profile: InheritableValue::Set("net-a".to_string()),
                ..Default::default()
            },
            workdir: WorkdirConfig {
                access: WorkdirAccess::Read,
            },
            ..Default::default()
        };

        let base_b = Profile {
            extends: None,
            network: NetworkConfig {
                network_profile: InheritableValue::Set("net-b".to_string()),
                ..Default::default()
            },
            workdir: WorkdirConfig {
                access: WorkdirAccess::ReadWrite,
            },
            ..Default::default()
        };

        // Merge a then b: b should win for scalars
        let merged = merge_profiles(base_a, base_b);
        assert_eq!(
            merged.network.network_profile,
            InheritableValue::Set("net-b".to_string()),
            "later base should override network_profile"
        );
        assert_eq!(
            merged.workdir.access,
            WorkdirAccess::ReadWrite,
            "later base should override workdir"
        );
    }

    #[test]
    fn test_extends_duplicate_base_deduplicates() {
        // extends: ["linux-host-compat", "linux-host-compat"] — duplicate is silently skipped
        let profile = Profile {
            extends: Some(vec![
                "linux-host-compat".to_string(),
                "linux-host-compat".to_string(),
            ]),
            ..Default::default()
        };

        let result = resolve_extends(profile, &mut Vec::new(), 0, None, None);
        assert!(
            result.is_ok(),
            "duplicate base should be deduplicated, not error: {:?}",
            result
        );
    }

    #[test]
    fn test_extends_multiple_builtin_default() {
        // Test extending a single built-in profile (default) via array syntax
        let dir = tempdir().expect("tmpdir");
        let profile_path = dir.path().join("multi-ext.json");
        std::fs::write(
            &profile_path,
            r#"{
                "extends": ["default"],
                "meta": { "name": "multi-ext-test" },
                "filesystem": { "allow": ["/tmp/multi-ext"] }
            }"#,
        )
        .expect("write profile");

        let profile = match load_from_file(&profile_path, &[]) {
            Ok(profile) => profile,
            Err(err) => panic!("load extended profile: {err}"),
        };
        assert_eq!(profile.meta.name, "multi-ext-test");
        assert!(
            profile
                .filesystem
                .allow
                .contains(&"/tmp/multi-ext".to_string())
        );
        assert!(profile.extends.is_none());
    }

    #[test]
    fn test_extends_multiple_shared_transitive_base_deduplicates() {
        // Two built-in profiles that both extend "default" — shared base is deduplicated
        let dir = tempdir().expect("tmpdir");
        let profile_path = dir.path().join("shared-base.json");
        std::fs::write(
            &profile_path,
            r#"{
                "extends": ["linux-host-compat", "linux-host-compat"],
                "meta": { "name": "shared-base-test" }
            }"#,
        )
        .expect("write profile");

        let result = load_from_file(&profile_path, &[]);
        assert!(
            result.is_ok(),
            "shared transitive base should be deduplicated, not error: {:?}",
            result
        );
        let profile = result.expect("shared base profile");
        assert_eq!(profile.meta.name, "shared-base-test");
    }

    #[test]
    fn test_extends_resolves_sibling_in_same_directory() {
        let dir = tempdir().expect("tmpdir");
        std::fs::write(
            dir.path().join("shared.json"),
            r#"{ "meta": { "name": "shared" }, "filesystem": { "allow": ["/tmp/shared"] } }"#,
        )
        .expect("write");
        let child_path = dir.path().join("child.json");
        std::fs::write(
            &child_path,
            r#"{ "extends": "shared", "meta": { "name": "child" } }"#,
        )
        .expect("write");

        let profile = match load_from_file(&child_path, &[]) {
            Ok(profile) => profile,
            Err(err) => panic!("resolve: {err}"),
        };
        assert_eq!(profile.meta.name, "child");
        assert!(
            profile
                .filesystem
                .allow
                .contains(&"/tmp/shared".to_string())
        );
    }

    #[test]
    fn test_extends_same_name_as_base_skips_self() {
        // A file named "default.json" extending "default" should resolve to
        // the built-in default profile, not itself (which would be circular).
        let dir = tempdir().expect("tmpdir");
        let self_path = dir.path().join("default.json");
        std::fs::write(
            &self_path,
            r#"{ "extends": "default", "meta": { "name": "my-default" }, "filesystem": { "read": ["/tmp/mine"] } }"#,
        )
        .expect("write");

        let profile = match load_from_file(&self_path, &[]) {
            Ok(profile) => profile,
            Err(err) => panic!("should not be circular: {err}"),
        };
        assert_eq!(profile.meta.name, "my-default");
        assert!(
            !profile.groups.include.is_empty(),
            "should inherit default groups"
        );
        assert!(profile.filesystem.read.contains(&"/tmp/mine".to_string()));
    }

    #[test]
    fn test_extends_same_name_still_resolves_other_siblings() {
        // "default.json" extends ["default", "extra"]. "default" should skip
        // self and resolve globally; "extra" should resolve as a sibling.
        let dir = tempdir().expect("tmpdir");
        std::fs::write(
            dir.path().join("extra.json"),
            r#"{ "meta": { "name": "extra" }, "filesystem": { "allow": ["/tmp/extra"] } }"#,
        )
        .expect("write");
        let self_path = dir.path().join("default.json");
        std::fs::write(
            &self_path,
            r#"{ "extends": ["default", "extra"], "meta": { "name": "my-combo" } }"#,
        )
        .expect("write");

        let profile = match load_from_file(&self_path, &[]) {
            Ok(profile) => profile,
            Err(err) => panic!("should resolve both bases: {err}"),
        };
        assert_eq!(profile.meta.name, "my-combo");
        assert!(
            !profile.groups.include.is_empty(),
            "should inherit default groups"
        );
        assert!(profile.filesystem.allow.contains(&"/tmp/extra".to_string()));
    }

    #[test]
    fn test_extends_resolves_jsonc_sibling() {
        let dir = tempdir().expect("tmpdir");
        std::fs::write(
            dir.path().join("shared.jsonc"),
            r#"{
                // comment
                "meta": { "name": "shared" },
                "filesystem": { "allow": ["/tmp/shared"] },
            }"#,
        )
        .expect("write");
        let child_path = dir.path().join("child.json");
        std::fs::write(
            &child_path,
            r#"{ "extends": "shared", "meta": { "name": "child" } }"#,
        )
        .expect("write");

        let profile = match load_from_file(&child_path, &[]) {
            Ok(profile) => profile,
            Err(err) => panic!("resolve: {err}"),
        };
        assert!(
            profile
                .filesystem
                .allow
                .contains(&"/tmp/shared".to_string())
        );
    }

    #[test]
    fn test_extends_jsonc_self_still_resolves_json_sibling() {
        let dir = tempdir().expect("tmpdir");
        std::fs::write(
            dir.path().join("base.json"),
            r#"{ "meta": { "name": "base" }, "filesystem": { "allow": ["/tmp/base"] } }"#,
        )
        .expect("write");
        let self_path = dir.path().join("base.jsonc");
        std::fs::write(
            &self_path,
            r#"{ "extends": "base", "meta": { "name": "my-base" } }"#,
        )
        .expect("write");

        let profile = match load_from_file(&self_path, &[]) {
            Ok(profile) => profile,
            Err(err) => panic!("resolve: {err}"),
        };
        assert!(profile.filesystem.allow.contains(&"/tmp/base".to_string()));
    }

    #[test]
    fn test_profile_file_paths_are_not_registry_refs() {
        for path in ["profiles/foo.json", "profiles/foo.jsonc"] {
            assert!(!is_registry_ref(path), "{path} is not a registry ref");
            assert!(is_file_path_ref(path), "{path} is a file path");
        }
        for pkg in ["acme/claude", "acme/claude@1.0.0"] {
            assert!(is_registry_ref(pkg), "{pkg} is a registry ref");
            assert!(!is_file_path_ref(pkg), "{pkg} is not a file path");
        }
    }

    #[test]
    fn test_network_profile_deserialization_distinguishes_absent_null_and_value() {
        let absent: Profile = serde_json::from_str(r#"{ "meta": { "name": "absent" } }"#)
            .expect("parse absent profile");
        assert_eq!(absent.network.network_profile, InheritableValue::Inherit);

        let cleared: Profile = serde_json::from_str(
            r#"{
                "meta": { "name": "cleared" },
                "network": { "network_profile": null }
            }"#,
        )
        .expect("parse cleared profile");
        assert_eq!(cleared.network.network_profile, InheritableValue::Clear);

        let set: Profile = serde_json::from_str(
            r#"{
                "meta": { "name": "set" },
                "network": { "network_profile": "developer" }
            }"#,
        )
        .expect("parse profile with network profile");
        assert_eq!(
            set.network.network_profile,
            InheritableValue::Set("developer".to_string())
        );
    }

    #[test]
    fn test_top_level_schema_field_allowed_in_profile() {
        let profile: Profile = serde_json::from_str(
            r#"{
                "$schema": "https://nono.sh/schemas/nono-profile.schema.json",
                "meta": { "name": "schema-ok" }
            }"#,
        )
        .expect("top-level $schema must be accepted");

        assert_eq!(profile.meta.name, "schema-ok");
    }

    #[test]
    fn test_command_policies_null_rejected() {
        let result: std::result::Result<Profile, _> = serde_json::from_str(
            r#"{
                "meta": { "name": "null-command-policies" },
                "command_policies": null
            }"#,
        );

        assert!(result.is_err());
        let err = result.expect_err("command_policies null should be rejected");
        assert!(
            err.to_string().contains("command_policies cannot be null"),
            "error should describe null rejection: {err}"
        );
    }

    /// Regression for https://github.com/nolabs-ai/nono/issues/1400.
    ///
    /// The post-run save flow serializes a resolved `Profile` and writes it
    /// to disk. Inheritable `Option` fields whose `None` means "inherit from
    /// base" must be OMITTED from the output, not serialized as `null`.
    /// `command_policies` additionally rejects an explicit `null` on read
    /// (see `test_command_policies_null_rejected`), so serializing `None` as
    /// `null` produced a file that could never be reloaded — the user-visible
    /// "saving throws an error, yet the profile is updated on disk" symptom.
    #[test]
    fn test_inheritable_options_omitted_when_none_and_round_trip() {
        // A default Profile has every inheritable Option set to None.
        let profile = Profile::default();

        let json = serde_json::to_string(&profile).expect("serialize");

        // None of these keys may appear in the serialized form; emitting any
        // of them as `null` either breaks reload (command_policies) or
        // wrongly clears an inherited value (the rest).
        for key in [
            "\"environment\"",
            "\"command_policies\"",
            "\"open_urls\"",
            "\"allow_launch_services\"",
            "\"allow_gpu\"",
            "\"allow_parent_of_protected\"",
            "\"binary\"",
        ] {
            assert!(
                !json.contains(key),
                "serialized Profile should omit {key} when None, got: {json}"
            );
        }

        // The whole point: the saved file must reload successfully.
        let reparsed: Profile = serde_json::from_str(&json).expect("saved profile must round-trip");
        assert_eq!(reparsed.command_policies, None);
        assert_eq!(reparsed.open_urls, None);
    }

    #[test]
    fn test_unknown_fields_rejected_in_profile() {
        // A typo like "add_deny_acces" (missing 's') must be caught at parse
        // time. For a security tool, silently discarding unknown keys means a
        // single typo can void an entire security policy with no feedback.
        let json = r#"{
            "meta": { "name": "typo-test" },
            "policy": {
                "add_deny_acces": ["~/.local/state"]
            }
        }"#;
        let result: std::result::Result<Profile, _> = serde_json::from_str(json);
        assert!(
            result.is_err(),
            "unknown field 'add_deny_acces' must be rejected, not silently ignored"
        );
    }

    #[test]
    fn test_unknown_fields_rejected_in_top_level_profile() {
        // Unknown top-level keys must also be rejected. The body content
        // is irrelevant — the test exercises the top-level
        // `deny_unknown_fields` guard against a misspelled section name.
        let json = r#"{
            "meta": { "name": "top-level-typo" },
            "filesytsem": {
                "allow": ["~/.local/state"]
            }
        }"#;
        let result: std::result::Result<Profile, _> = serde_json::from_str(json);
        assert!(
            result.is_err(),
            "unknown top-level field 'filesytsem' must be rejected, not silently ignored"
        );
    }

    #[test]
    fn test_removed_interactive_field_is_rejected() {
        let json = r#"{
            "meta": { "name": "removed-interactive" },
            "interactive": true
        }"#;
        let result: std::result::Result<Profile, _> = serde_json::from_str(json);
        assert!(
            result.is_err(),
            "removed top-level field 'interactive' must be rejected"
        );
    }

    // Note: legacy `policy` patch deserialization (the full set of
    // `add_allow_*`, `add_deny_*`, `override_deny`, `exclude_groups`)
    // draining into canonical sections is covered by integration tests in
    // `tests/legacy_drain_unit_tests.rs`.

    #[test]
    fn test_network_config_serializes_new_names() {
        let profile: Profile = serde_json::from_str(
            r#"{
                "meta": { "name": "canonical" },
                "network": {
                    "allow_domain": ["api.openai.com"],
                    "credentials": ["openai"],
                    "open_port": [3000],
                    "listen_port": [4000],
                    "no_proxy": ["redis"],
                    "upstream_proxy": "squid.corp:3128",
                    "upstream_bypass": ["internal.corp"]
                }
            }"#,
        )
        .expect("parse profile with canonical names");

        let serialized = serde_json::to_value(&profile).expect("serialize profile");
        let network = serialized["network"].as_object().expect("network object");

        assert!(network.contains_key("allow_domain"));
        assert!(network.contains_key("credentials"));
        assert!(network.contains_key("open_port"));
        assert!(network.contains_key("listen_port"));
        assert!(network.contains_key("no_proxy"));
        assert!(network.contains_key("upstream_proxy"));
        assert!(network.contains_key("upstream_bypass"));
    }

    #[test]
    fn test_network_no_proxy_deserializes_plain_host_patterns() -> Result<()> {
        let profile = parse_profile_bytes(
            br#"{
                "meta": { "name": "no-proxy" },
                "network": {
                    "no_proxy": ["redis", "*.internal.example", ".svc.cluster.local"]
                }
            }"#,
        )?;

        assert_eq!(
            profile.network.no_proxy,
            vec![
                "redis".to_string(),
                "*.internal.example".to_string(),
                ".svc.cluster.local".to_string()
            ]
        );
        Ok(())
    }

    #[test]
    fn test_network_no_proxy_rejects_url_credentials_and_path_entries() {
        for entry in [
            "https://dev.local",
            "user@dev.local",
            "dev.local/path",
            "dev.local?debug=true",
            "dev.local:8080",
            "dev.local",
            "api.openai.com",
            "API.OPENAI.COM",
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
            "*",
        ] {
            let json = format!(
                r#"{{
                    "meta": {{ "name": "bad-no-proxy" }},
                    "network": {{ "no_proxy": ["{entry}"] }}
                }}"#
            );
            let result = parse_profile_bytes(json.as_bytes());
            assert!(
                result.is_err(),
                "network.no_proxy entry {entry:?} should be rejected"
            );
        }
    }

    #[test]
    fn test_network_no_proxy_rejects_allow_domain_overlap() {
        for (allow_domain, no_proxy) in [
            (r#""api.internal.corp""#, ".internal.corp"),
            (r#""redis""#, "redis"),
            (
                r#"{ "domain": "api.github.com", "endpoints": [{ "method": "GET", "path": "/repos/**" }] }"#,
                ".github.com",
            ),
        ] {
            let json = format!(
                r#"{{
                    "meta": {{ "name": "bad-no-proxy-overlap" }},
                    "network": {{
                        "allow_domain": [{allow_domain}],
                        "no_proxy": ["{no_proxy}"]
                    }}
                }}"#
            );
            let result = parse_profile_bytes(json.as_bytes());
            assert!(
                result.is_err(),
                "allow_domain {allow_domain} and no_proxy {no_proxy:?} should conflict"
            );
        }
    }

    #[test]
    fn test_finalize_profile_rejects_inherited_no_proxy_allow_domain_overlap() -> Result<()> {
        let base = parse_profile_bytes(
            br#"{
                "meta": { "name": "base" },
                "network": { "no_proxy": [".internal.corp"] }
            }"#,
        )?;
        let child = parse_profile_bytes(
            br#"{
                "meta": { "name": "child" },
                "network": { "allow_domain": ["api.internal.corp"] }
            }"#,
        )?;

        let merged = merge_profiles(base, child);
        let result = finalize_profile(merged);

        assert!(
            result.is_err(),
            "inherited allow_domain/no_proxy conflicts must fail after profile merge"
        );
        Ok(())
    }

    #[test]
    fn test_allow_domain_deserializes_plain_string() {
        let profile: Profile = serde_json::from_str(
            r#"{
                "meta": { "name": "test" },
                "network": {
                    "allow_domain": ["api.openai.com", "*.googleapis.com"]
                }
            }"#,
        )
        .expect("parse profile with plain allow_domain");

        assert_eq!(
            profile.network.allow_domain,
            vec![
                AllowDomainEntry::Plain("api.openai.com".to_string()),
                AllowDomainEntry::Plain("*.googleapis.com".to_string()),
            ]
        );
    }

    #[test]
    fn test_allow_domain_deserializes_with_endpoints() {
        let profile: Profile = serde_json::from_str(
            r#"{
                "meta": { "name": "test" },
                "network": {
                    "allow_domain": [
                        "api.openai.com",
                        {
                            "domain": "api.github.com",
                            "endpoints": [
                                { "method": "GET", "path": "/repos/my-org/**" },
                                { "method": "POST", "path": "/repos/my-org/*/issues" }
                            ]
                        }
                    ]
                }
            }"#,
        )
        .expect("parse profile with endpoint-restricted domain");

        assert_eq!(profile.network.allow_domain.len(), 2);
        assert_eq!(
            profile.network.allow_domain[0],
            AllowDomainEntry::Plain("api.openai.com".to_string())
        );
        match &profile.network.allow_domain[1] {
            AllowDomainEntry::WithEndpoints {
                domain, endpoints, ..
            } => {
                assert_eq!(domain, "api.github.com");
                assert_eq!(endpoints.len(), 2);
                assert_eq!(endpoints[0].method, "GET");
                assert_eq!(endpoints[0].path, "/repos/my-org/**");
                assert_eq!(endpoints[1].method, "POST");
                assert_eq!(endpoints[1].path, "/repos/my-org/*/issues");
            }
            other => panic!("expected WithEndpoints, got {:?}", other),
        }
    }

    #[test]
    fn test_merge_allow_domain_appends_endpoints_for_same_domain() {
        let base = vec![AllowDomainEntry::WithEndpoints {
            domain: "api.github.com".to_string(),
            endpoint_policy: None,
            endpoints: vec![nono_proxy::config::EndpointRule {
                method: "GET".to_string(),
                path: "/repos/my-org/**".into(),
            }],
        }];
        let child = vec![AllowDomainEntry::WithEndpoints {
            domain: "api.github.com".to_string(),
            endpoint_policy: None,
            endpoints: vec![nono_proxy::config::EndpointRule {
                method: "POST".to_string(),
                path: "/repos/my-org/*/issues".into(),
            }],
        }];

        let merged = merge_allow_domain(&base, &child);

        assert_eq!(merged.len(), 1);
        match &merged[0] {
            AllowDomainEntry::WithEndpoints {
                domain, endpoints, ..
            } => {
                assert_eq!(domain, "api.github.com");
                assert_eq!(endpoints.len(), 2);
                assert_eq!(endpoints[0].method, "GET");
                assert_eq!(endpoints[1].method, "POST");
            }
            other => panic!("expected WithEndpoints, got {:?}", other),
        }
    }

    #[test]
    fn test_merge_allow_domain_plain_plus_endpoints_becomes_with_endpoints() {
        let base = vec![AllowDomainEntry::Plain("api.github.com".to_string())];
        let child = vec![AllowDomainEntry::WithEndpoints {
            domain: "api.github.com".to_string(),
            endpoint_policy: None,
            endpoints: vec![nono_proxy::config::EndpointRule {
                method: "GET".to_string(),
                path: "/repos/**".into(),
            }],
        }];

        let merged = merge_allow_domain(&base, &child);

        assert_eq!(merged.len(), 1);
        match &merged[0] {
            AllowDomainEntry::WithEndpoints {
                domain, endpoints, ..
            } => {
                assert_eq!(domain, "api.github.com");
                assert_eq!(endpoints.len(), 1);
            }
            other => panic!("expected WithEndpoints, got {:?}", other),
        }
    }

    #[test]
    fn test_merge_allow_domain_appends_endpoint_policy_rules() {
        let base: Vec<AllowDomainEntry> = serde_json::from_str(
            r#"[{ "domain": "github.com", "endpoint_policy": {
                "deny": [{ "method": "*", "path": "/*/*/git-receive-pack" }],
                "approve": [{ "method": "*", "path": "/*/*/**" }]
            } }]"#,
        )
        .unwrap();
        let child: Vec<AllowDomainEntry> = serde_json::from_str(
            r#"[
                { "domain": "github.com", "endpoint_policy": {
                    "allow": [{ "method": "GET", "path": "/login" }],
                    "default": { "decision": "deny" }
                } },
                { "domain": "github.com", "endpoints": [{ "method": "GET", "path": "/favicon.ico" }] }
            ]"#,
        )
        .unwrap();

        let merged = merge_allow_domain(&base, &child);

        assert_eq!(merged.len(), 1);
        match &merged[0] {
            AllowDomainEntry::WithEndpoints {
                endpoints,
                endpoint_policy: Some(policy),
                ..
            } => {
                assert!(endpoints.is_empty());
                assert_eq!(policy.deny.len(), 1, "base deny rules must survive");
                assert_eq!(policy.approve.len(), 1);
                let allowed: Vec<&str> = policy.allow.iter().map(|r| r.path.as_str()).collect();
                assert_eq!(allowed, vec!["/login", "/favicon.ico"]);
            }
            other => panic!("expected an endpoint_policy entry, got {other:?}"),
        }
    }

    fn merged_policy(merged: &[AllowDomainEntry]) -> nono_proxy::config::EndpointPolicyConfig {
        match merged {
            [
                AllowDomainEntry::WithEndpoints {
                    endpoint_policy: Some(policy),
                    ..
                },
            ] => policy.to_proxy(),
            other => panic!("expected one endpoint_policy entry, got {other:?}"),
        }
    }

    #[test]
    fn test_merge_allow_domain_omitted_child_default_inherits() {
        use nono_proxy::config::EndpointPolicyDecision;
        let base: Vec<AllowDomainEntry> = serde_json::from_str(
            r#"[{ "domain": "github.com", "endpoint_policy": {
                "default": { "decision": "approve" }
            } }]"#,
        )
        .unwrap();
        let child: Vec<AllowDomainEntry> = serde_json::from_str(
            r#"[{ "domain": "github.com", "endpoint_policy": {
                "allow": [{ "method": "GET", "path": "/login" }]
            } }]"#,
        )
        .unwrap();
        assert_eq!(
            merged_policy(&merge_allow_domain(&base, &child))
                .default
                .decision,
            EndpointPolicyDecision::Approve,
            "a child without default must keep the base's"
        );

        let explicit: Vec<AllowDomainEntry> = serde_json::from_str(
            r#"[{ "domain": "github.com", "endpoint_policy": {
                "default": { "decision": "deny" }
            } }]"#,
        )
        .unwrap();
        assert_eq!(
            merged_policy(&merge_allow_domain(&base, &explicit))
                .default
                .decision,
            EndpointPolicyDecision::Deny
        );
    }

    #[test]
    fn test_merge_allow_domain_endpoints_keep_their_default_deny() {
        use nono_proxy::config::EndpointPolicyDecision;
        let endpoints: Vec<AllowDomainEntry> = serde_json::from_str(
            r#"[{ "domain": "github.com", "endpoints": [{ "method": "*", "path": "/acme/**" }] }]"#,
        )
        .unwrap();
        // A policy that leaves `default` out must not turn the allow-list into
        // allow-everything, in either order.
        let policy: Vec<AllowDomainEntry> = serde_json::from_str(
            r#"[{ "domain": "github.com", "endpoint_policy": {
                "deny": [{ "method": "*", "path": "/*/*/git-receive-pack" }]
            } }]"#,
        )
        .unwrap();
        for merged in [
            merge_allow_domain(&endpoints, &policy),
            merge_allow_domain(&policy, &endpoints),
        ] {
            let merged = merged_policy(&merged);
            assert_eq!(merged.default.decision, EndpointPolicyDecision::Deny);
            assert_eq!(merged.allow.len(), 1);
            assert_eq!(merged.deny.len(), 1);
        }

        // A later allow-list re-imposes default deny over an earlier allow.
        let open: Vec<AllowDomainEntry> = serde_json::from_str(
            r#"[{ "domain": "github.com", "endpoint_policy": {
                "default": { "decision": "allow" }
            } }]"#,
        )
        .unwrap();
        assert_eq!(
            merged_policy(&merge_allow_domain(&open, &endpoints))
                .default
                .decision,
            EndpointPolicyDecision::Deny
        );
    }

    #[test]
    fn test_merge_allow_domain_keeps_entries_with_both_fields_for_rejection() {
        let base: Vec<AllowDomainEntry> = serde_json::from_str(
            r#"[{ "domain": "github.com", "endpoint_policy": {
                "approve": [{ "method": "*", "path": "/**" }]
            } }]"#,
        )
        .unwrap();
        let invalid: Vec<AllowDomainEntry> = serde_json::from_str(
            r#"[{
                "domain": "github.com",
                "endpoints": [{ "method": "*", "path": "/acme/**" }],
                "endpoint_policy": { "allow": [{ "method": "*", "path": "/**" }] }
            }]"#,
        )
        .unwrap();
        let merged = merge_allow_domain(&base, &invalid);
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged[1], invalid[0],
            "the invalid entry must survive as written"
        );
    }

    #[test]
    fn test_allow_domain_policy_entry_serializes_without_empty_endpoints() {
        let entry: AllowDomainEntry = serde_json::from_str(
            r#"{ "domain": "github.com", "endpoint_policy": { "approve": [{ "method": "*", "path": "/**" }] } }"#,
        )
        .unwrap();
        let encoded = serde_json::to_value(&entry).unwrap();
        assert!(encoded.get("endpoints").is_none(), "{encoded}");
        assert!(encoded["endpoint_policy"].get("default").is_none());
        let decoded: AllowDomainEntry = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, entry);
    }

    fn profile_with_allow_domain(entry: &str) -> Profile {
        let mut profile = Profile::default();
        profile.network.allow_domain = vec![serde_json::from_str(entry).unwrap()];
        profile
    }

    #[test]
    fn test_allow_domain_operations_require_aws_domain() {
        let ops = r#""endpoint_policy": { "allow": [{ "method": "POST", "path": "/", "operations": ["Describe*"] }] } }"#;
        for domain in ["ssm.us-east-1.amazonaws.com", "*.amazonaws.com"] {
            let profile = profile_with_allow_domain(&format!(r#"{{ "domain": "{domain}", {ops}"#));
            validate_profile_domain_patterns(&profile).unwrap_or_else(|e| panic!("{domain}: {e}"));
        }
        for domain in ["api.github.com", "evilamazonaws.com"] {
            let profile = profile_with_allow_domain(&format!(r#"{{ "domain": "{domain}", {ops}"#));
            let err = validate_profile_domain_patterns(&profile)
                .expect_err("operations on a non-AWS domain must be rejected");
            assert!(err.to_string().contains("AWS upstream"), "{err}");
        }
    }

    #[test]
    fn test_allow_domain_operations_reject_bad_patterns() {
        let profile = profile_with_allow_domain(
            r#"{ "domain": "ssm.us-east-1.amazonaws.com", "endpoint_policy": { "deny": [{ "method": "POST", "path": "/", "operations": ["Delete[a]"] }] } }"#,
        );
        let err = validate_profile_domain_patterns(&profile)
            .expect_err("operation patterns outside the charset must be rejected");
        assert!(
            err.to_string().contains("ssm.us-east-1.amazonaws.com"),
            "{err}"
        );
    }

    #[test]
    fn test_allow_domain_entry_rejects_unknown_keys() {
        let err = serde_json::from_str::<AllowDomainEntry>(
            r#"{ "domain": "github.com", "endpoint_polcy": { "approve": [] } }"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("no other keys"), "{err}");
        assert!(
            serde_json::from_str::<AllowDomainEntry>(
                r#"{ "domain": "github.com", "endpoint_policy": { "deafult": {} } }"#,
            )
            .is_err()
        );
    }

    #[test]
    fn test_merge_allow_domain_preserves_distinct_domains() {
        let base = vec![AllowDomainEntry::Plain("api.openai.com".to_string())];
        let child = vec![AllowDomainEntry::WithEndpoints {
            domain: "api.github.com".to_string(),
            endpoint_policy: None,
            endpoints: vec![nono_proxy::config::EndpointRule {
                method: "GET".to_string(),
                path: "/repos/**".into(),
            }],
        }];

        let merged = merge_allow_domain(&base, &child);

        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged[0],
            AllowDomainEntry::Plain("api.openai.com".to_string())
        );
        assert!(
            matches!(&merged[1], AllowDomainEntry::WithEndpoints { domain, .. } if domain == "api.github.com")
        );
    }

    #[test]
    fn test_extends_can_clear_inherited_network_profile_with_null() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let profile_path = dir.path().join("mise-netopen.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "mise-netopen" },
                "extends": "mise-dev",
                "network": { "network_profile": null }
            }"#,
        )
        .expect("write profile");

        let profile = load_profile_from_path(&profile_path).expect("load profile");
        assert_eq!(profile.network.resolved_network_profile(), None);
        assert!(profile.network.resolved_credentials().is_empty());
        assert!(profile.network.allow_domain.is_empty());
        // Groups from mise-dev should still be inherited
        assert!(
            profile.groups.include.contains(&"mise_manager".to_string()),
            "expected groups from mise-dev to still be inherited",
        );
    }

    #[test]
    fn test_signal_mode_allow_same_sandbox_deserializes() {
        let json = r#"{
            "meta": { "name": "sig-test" },
            "filesystem": { "allow": ["/tmp"] },
            "security": { "signal_mode": "allow_same_sandbox" }
        }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("sig-test.json");
        std::fs::write(&path, json).expect("write profile");
        let profile = load_profile_from_path(&path).expect("parse profile");
        assert_eq!(
            profile.security.signal_mode,
            Some(ProfileSignalMode::AllowSameSandbox)
        );
    }

    #[test]
    fn test_security_config_process_info_mode_deserializes() {
        let json = r#"{
            "meta": { "name": "ps-test" },
            "filesystem": { "allow": ["/tmp"] },
            "security": { "process_info_mode": "allow_same_sandbox" }
        }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("ps-test.json");
        std::fs::write(&path, json).expect("write profile");
        let profile = load_profile_from_path(&path).expect("parse profile");
        assert_eq!(
            profile.security.process_info_mode,
            Some(ProfileProcessInfoMode::AllowSameSandbox)
        );
    }

    #[test]
    fn test_security_config_process_info_mode_defaults_none() {
        let json = r#"{ "meta": { "name": "no-pim" }, "filesystem": { "allow": ["/tmp"] } }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("no-pim.json");
        std::fs::write(&path, json).expect("write profile");
        let profile = load_profile_from_path(&path).expect("parse profile");
        assert!(profile.security.process_info_mode.is_none());
    }

    #[test]
    fn session_socket_auth_defaults_off_and_inherits_explicit_settings() {
        let unset: Profile = serde_json::from_value(serde_json::json!({})).expect("profile");
        assert_eq!(unset.security.session_socket_auth, None);
        let mut base = base_profile();
        base.security.session_socket_auth = Some(true);
        let merged = merge_profiles(base.clone(), unset);
        assert_eq!(merged.security.session_socket_auth, Some(true));
        let disabled: Profile = serde_json::from_value(serde_json::json!({
            "security": {"session_socket_auth": false}
        }))
        .expect("disabled profile");
        assert_eq!(
            merge_profiles(base, disabled).security.session_socket_auth,
            Some(false)
        );
        assert!(
            serde_json::from_value::<Profile>(serde_json::json!({
                "security": {"session_socket_auth": "true"}
            }))
            .is_err()
        );
    }

    #[test]
    fn test_security_config_process_info_mode_allow_all() {
        let json = r#"{
            "meta": { "name": "pim-alias" },
            "filesystem": { "allow": ["/tmp"] },
            "security": { "process_info_mode": "allow_all" }
        }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("pim-alias.json");
        std::fs::write(&path, json).expect("write profile");
        let profile = load_profile_from_path(&path).expect("parse profile");
        assert_eq!(
            profile.security.process_info_mode,
            Some(ProfileProcessInfoMode::AllowAll)
        );
    }

    #[test]
    fn test_security_config_ipc_mode_full_deserializes() {
        let json = r#"{
            "meta": { "name": "ipc-test" },
            "filesystem": { "allow": ["/tmp"] },
            "security": { "ipc_mode": "full" }
        }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("ipc-test.json");
        std::fs::write(&path, json).expect("write profile");
        let profile = load_profile_from_path(&path).expect("parse profile");
        assert_eq!(profile.security.ipc_mode, Some(ProfileIpcMode::Full));
    }

    #[test]
    fn test_security_config_ipc_mode_defaults_none() {
        let json = r#"{ "meta": { "name": "no-ipc" }, "filesystem": { "allow": ["/tmp"] } }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("no-ipc.json");
        std::fs::write(&path, json).expect("write profile");
        let profile = load_profile_from_path(&path).expect("parse profile");
        assert!(profile.security.ipc_mode.is_none());
    }

    #[test]
    fn test_security_config_ipc_mode_shared_memory_only() {
        let json = r#"{
            "meta": { "name": "ipc-shm" },
            "filesystem": { "allow": ["/tmp"] },
            "security": { "ipc_mode": "shared_memory_only" }
        }"#;
        let dir = tempdir().expect("tmpdir");
        let path = dir.path().join("ipc-shm.json");
        std::fs::write(&path, json).expect("write profile");
        let profile = load_profile_from_path(&path).expect("parse profile");
        assert_eq!(
            profile.security.ipc_mode,
            Some(ProfileIpcMode::SharedMemoryOnly)
        );
    }

    // --- JSON Schema validation tests ---

    #[test]
    fn test_profile_rejects_invalid_command_sha256() {
        let error = parse_profile_bytes(
            br#"{
                "command_policies": {
                    "commands": {
                        "git": { "sha256": "not-a-sha256" }
                    }
                }
            }"#,
        )
        .expect_err("invalid command sha256 must fail profile loading");

        assert!(error.to_string().contains("invalid_command_sha256"));
    }

    /// Helper: validate a JSON string against the embedded profile schema.
    fn validate_against_schema(json_str: &str) -> std::result::Result<(), String> {
        let schema_str = crate::config::embedded::embedded_profile_schema();
        let schema: serde_json::Value =
            serde_json::from_str(schema_str).expect("schema is valid JSON");
        let instance: serde_json::Value =
            serde_json::from_str(json_str).expect("instance is valid JSON");
        let validator = jsonschema::validator_for(&schema).expect("schema compiles");
        let errors: Vec<_> = validator.iter_errors(&instance).collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors
                .iter()
                .map(|e| format!("{} at {}", e, e.instance_path()))
                .collect::<Vec<_>>()
                .join("; "))
        }
    }

    #[test]
    fn test_schema_validates_command_sha256() {
        let json = r#"{
            "command_policies": {
                "commands": {
                    "git": {
                        "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF"
                    }
                }
            }
        }"#;

        validate_against_schema(json).expect("valid command sha256 should pass schema validation");
    }

    #[test]
    fn test_schema_rejects_invalid_command_sha256() {
        let json = r#"{
            "command_policies": {
                "commands": {
                    "git": { "sha256": "not-a-sha256" }
                }
            }
        }"#;

        assert!(validate_against_schema(json).is_err());
    }

    #[test]
    fn test_schema_validates_extends_as_string() {
        let json = r#"{
            "extends": "default",
            "meta": { "name": "str-extends" },
            "filesystem": { "allow": ["/tmp/test"] }
        }"#;
        validate_against_schema(json)
            .expect("extends as a single string should pass schema validation");
    }

    #[test]
    fn test_schema_validates_extends_as_array() {
        let json = r#"{
            "extends": ["default", "claude-code"],
            "meta": { "name": "arr-extends" },
            "filesystem": { "allow": ["/tmp/test"] }
        }"#;
        validate_against_schema(json)
            .expect("extends as an array of strings should pass schema validation");
    }

    #[test]
    fn test_schema_validates_extends_single_element_array() {
        let json = r#"{
            "extends": ["default"],
            "meta": { "name": "single-arr" }
        }"#;
        validate_against_schema(json)
            .expect("extends as single-element array should pass schema validation");
    }

    #[test]
    fn test_schema_rejects_extends_empty_array() {
        let json = r#"{
            "extends": [],
            "meta": { "name": "empty-arr" }
        }"#;
        let result = validate_against_schema(json);
        assert!(
            result.is_err(),
            "empty extends array should fail schema validation"
        );
    }

    #[test]
    fn test_schema_rejects_extends_numeric() {
        let json = r#"{
            "extends": 42,
            "meta": { "name": "bad-extends" }
        }"#;
        let result = validate_against_schema(json);
        assert!(
            result.is_err(),
            "numeric extends should fail schema validation"
        );
    }

    #[test]
    fn test_schema_rejects_extends_array_of_non_strings() {
        let json = r#"{
            "extends": [1, 2],
            "meta": { "name": "bad-arr" }
        }"#;
        let result = validate_against_schema(json);
        assert!(
            result.is_err(),
            "array of ints should fail schema validation"
        );
    }

    #[test]
    fn test_schema_validates_absent_extends() {
        let json = r#"{
            "meta": { "name": "no-extends" },
            "filesystem": { "allow": ["/tmp"] }
        }"#;
        validate_against_schema(json).expect("absent extends should pass schema validation");
    }

    #[test]
    fn test_schema_validates_full_profile() {
        let json = r#"{
            "extends": ["default"],
            "meta": {
                "name": "full-test",
                "version": "1.0.0",
                "description": "A test profile",
                "author": "test"
            },
            "security": {
                "signal_mode": "isolated",
                "capability_elevation": false
            },
            "groups": {
                "include": ["git_config", "node_runtime"],
                "exclude": ["dangerous_commands"]
            },
            "filesystem": {
                "allow": ["/tmp/project"],
                "read": ["/etc", "/opt/data"],
                "allow_file": ["/tmp/config.json"],
                "bypass_protection": ["/etc/hosts"],
                "suppress_save_prompt": ["/tmp/project/.cache/noisy.json"]
            },
            "network": {
                "block": false,
                "network_profile": "anthropic",
                "allow_domain": ["extra.example.com"],
                "open_port": [8080]
            },
            "workdir": { "access": "readwrite" },
            "rollback": {
                "exclude_patterns": ["node_modules"],
                "exclude_globs": ["*.tmp"]
            }
        }"#;
        validate_against_schema(json)
            .expect("full profile with array extends should pass schema validation");
    }

    #[test]
    fn test_schema_validates_tool_sandbox_edge_policy() {
        let json = r#"{
            "meta": {
                "name": "tool-sandbox-edge-test"
            },
            "command_policies": {
                "approval_backends": {
                    "human": {
                        "type": "terminal"
                    }
                },
                "approval_defaults": {
                    "backend": "human",
                    "timeout_secs": 30
                },
                "credentials": {
                    "github-api": {
                        "type": "proxy",
                        "upstream": "https://api.github.com",
                        "credential_key": "env://GH_TOKEN",
                        "env_var": "GH_TOKEN",
                        "inject_header": "Authorization",
                        "credential_format": "Bearer {}"
                    }
                },
                "commands": {
                    "gh": {
                        "from": {
                            "session": {
                                "sandbox": {
                                    "fs_read": ["."],
                                    "credentials": [
                                        {
                                            "name": "github-api",
                                            "endpoint_policy": {
                                                "default": "deny",
                                                "allow": [
                                                    {
                                                        "method": "GET",
                                                        "path": "/repos/nolabs-ai/nono/issues"
                                                    }
                                                ]
                                            }
                                        }
                                    ],
                                    "network": {
                                        "allow_domain": ["api.github.com"]
                                    },
                                    "stdio": {
                                        "stdout": {
                                            "max_bytes": 1048576,
                                            "on_limit": "truncate"
                                        }
                                    }
                                },
                                "invocation_policy": {
                                    "default": "deny",
                                    "approve": [
                                        {
                                            "argv": {
                                                "prefix": ["issue", "comment"]
                                            },
                                            "backend": "human",
                                            "timeout_secs": 10
                                        }
                                    ],
                                    "allow": [
                                        {
                                            "argv": {
                                                "prefix": ["issue", "view"]
                                            },
                                            "env": {
                                                "GH_HOST": {
                                                    "equals": "github.com"
                                                }
                                            },
                                            "reason": "agents may view GitHub issues"
                                        }
                                    ]
                                }
                            }
                        }
                    }
                }
            }
        }"#;
        validate_against_schema(json)
            .expect("documented command-policy edge should pass schema validation");
        serde_json::from_str::<Profile>(json)
            .expect("documented command-policy edge should parse as a profile");
    }

    #[test]
    fn test_schema_and_parse_security_approval_backend() {
        // A supervised-mode approval backend configured under `security`
        // (decoupled from command_policies) parses and passes schema validation.
        let json = r#"{
            "meta": { "name": "webhook-approvals" },
            "security": {
                "approval_backends": {
                    "security-review": {
                        "type": "webhook",
                        "url": "https://approval.example",
                        "timeout_secs": 30
                    }
                },
                "approval_defaults": { "backend": "security-review" }
            }
        }"#;
        validate_against_schema(json)
            .expect("security.approval_backends should pass schema validation");
        let profile = serde_json::from_str::<Profile>(json)
            .expect("security.approval_backends should parse as a profile");
        let backend = profile
            .security
            .approval_backends
            .get("security-review")
            .expect("configured backend should deserialize");
        assert_eq!(
            backend.backend_type,
            crate::command_policy::ApprovalBackendType::Webhook
        );
        assert_eq!(
            profile
                .security
                .approval_defaults
                .and_then(|d| d.backend)
                .as_deref(),
            Some("security-review")
        );
    }

    #[test]
    fn test_schema_validates_builtin_profiles_in_policy_json() {
        // Validate that all built-in profiles in policy.json conform to the schema
        let policy_str = include_str!("../../data/policy.json");
        let policy: serde_json::Value =
            serde_json::from_str(policy_str).expect("policy.json is valid JSON");
        let profiles = policy["profiles"]
            .as_object()
            .expect("profiles is an object");

        for (name, profile_value) in profiles {
            let result = validate_against_schema(
                &serde_json::to_string(profile_value).expect("re-serialize"),
            );
            assert!(
                result.is_ok(),
                "built-in profile '{}' should conform to schema: {}",
                name,
                result.expect_err("already checked is_ok")
            );
        }
    }

    // ============================================================================
    // keyring:// credential key validation tests
    //
    // Regression coverage for issue #1759: the docs advertise `keyring://` for
    // custom credentials, but `validate_credential_key` had no branch for it,
    // so the key fell through to the bare-account-name rule and was rejected.
    // Structural validation is delegated to `nono::keystore::validate_keyring_uri`.
    // ============================================================================

    #[test]
    fn test_validate_custom_credential_keyring_uri_accepted() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("keyring://my_service/my_account".to_string());
        cred.env_var = Some("EXAMPLE_TOKEN".to_string());
        assert!(
            validate_custom_credential("krtest", &cred).is_ok(),
            "keyring:// URI with env_var should be accepted"
        );
    }

    #[test]
    fn test_validate_custom_credential_keyring_uri_with_decode_accepted() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("keyring://gh:github.com/alice?decode=go-keyring".to_string());
        cred.env_var = Some("GH_TOKEN".to_string());
        assert!(
            validate_custom_credential("github", &cred).is_ok(),
            "keyring:// URI with ?decode=go-keyring should be accepted"
        );
    }

    #[test]
    fn test_validate_custom_credential_keyring_uri_requires_env_var() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("keyring://my_service/my_account".to_string());
        cred.env_var = None;
        let err = validate_custom_credential("krtest", &cred)
            .expect_err("keyring:// URI without env_var should be rejected");
        assert!(
            err.to_string().contains("env_var is required"),
            "expected env_var requirement error, got: {}",
            err
        );
        assert!(
            err.to_string().contains("keyring://"),
            "error should list keyring:// among URI manager references, got: {}",
            err
        );
    }

    #[test]
    fn test_validate_custom_credential_keyring_uri_missing_account_rejected() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("keyring://my_service".to_string());
        cred.env_var = Some("EXAMPLE_TOKEN".to_string());
        let err = validate_custom_credential("krtest", &cred)
            .expect_err("keyring:// URI without an account segment should be rejected");
        assert!(
            err.to_string().contains("keyring URI"),
            "expected keyring-specific error, got: {}",
            err
        );
    }

    #[test]
    fn test_validate_custom_credential_keyring_uri_injection_rejected() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("keyring://my_service/alice;rm -rf".to_string());
        cred.env_var = Some("EXAMPLE_TOKEN".to_string());
        let err = validate_custom_credential("krtest", &cred)
            .expect_err("keyring:// URI with a shell metacharacter should be rejected");
        assert!(
            err.to_string().contains("forbidden character"),
            "expected forbidden-character error, got: {}",
            err
        );
    }

    #[test]
    fn test_validate_custom_credential_keyring_uri_unknown_query_rejected() {
        let mut cred = header_cred_builder();
        cred.credential_key = Some("keyring://my_service/alice?foo=bar".to_string());
        cred.env_var = Some("EXAMPLE_TOKEN".to_string());
        let err = validate_custom_credential("krtest", &cred)
            .expect_err("keyring:// URI with an unknown query parameter should be rejected");
        assert!(
            err.to_string().contains("unknown query parameter"),
            "expected unknown-query-parameter error, got: {}",
            err
        );
    }

    #[test]
    fn test_parse_profile_with_keyring_credential_key_accepted() {
        // The exact profile from issue #1759.
        let json = br#"{
            "meta": { "name": "krtest" },
            "network": {
                "credentials": ["krtest"],
                "custom_credentials": {
                    "krtest": {
                        "upstream": "https://example.com",
                        "credential_key": "keyring://my_service/my_account",
                        "inject_header": "Authorization",
                        "credential_format": "{}",
                        "env_var": "EXAMPLE_TOKEN"
                    }
                }
            }
        }"#;

        let profile = parse_profile_bytes(json).expect("keyring:// credential_key should parse");
        let cred = profile
            .network
            .custom_credentials
            .get("krtest")
            .expect("custom credential 'krtest' should be present");
        assert_eq!(
            cred.credential_key.as_deref(),
            Some("keyring://my_service/my_account")
        );
    }

    // ============================================================================
    // file:// credential key validation tests
    // ============================================================================

    #[test]
    fn test_validate_custom_credential_file_uri_accepted() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("file:///run/secrets/api-token".to_string()),
            auth: None,
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            endpoint_rules: vec![],
            env_var: Some("EXAMPLE_API_KEY".to_string()),
            phantom_format: None,
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        assert!(
            validate_custom_credential("example", &cred).is_ok(),
            "file:// URI with env_var should be accepted"
        );
    }

    #[test]
    fn test_validate_custom_credential_file_uri_requires_env_var() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("file:///run/secrets/api-token".to_string()),
            auth: None,
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            endpoint_rules: vec![],
            env_var: None,
            phantom_format: None,
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        let result = validate_custom_credential("example", &cred);
        let err = result.expect_err("file:// URI without env_var should be rejected");
        assert!(
            err.to_string().contains("env_var is required"),
            "error should mention env_var is required, got: {}",
            err
        );
    }

    #[test]
    fn test_validate_custom_credential_file_uri_invalid_rejected() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("file://relative/path".to_string()),
            auth: None,
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            endpoint_rules: vec![],
            env_var: Some("EXAMPLE_API_KEY".to_string()),
            phantom_format: None,
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        let result = validate_custom_credential("example", &cred);
        let err = result.expect_err("file:// URI with relative path should be rejected");
        assert!(
            err.to_string().contains("file://"),
            "error should mention file://, got: {}",
            err
        );
    }

    #[test]
    fn test_validate_custom_credential_file_uri_traversal_rejected() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("file:///run/secrets/../../../etc/shadow".to_string()),
            auth: None,
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            endpoint_rules: vec![],
            env_var: Some("EXAMPLE_API_KEY".to_string()),
            phantom_format: None,
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        let result = validate_custom_credential("example", &cred);
        assert!(
            result.is_err(),
            "file:// URI with path traversal should be rejected"
        );
    }

    #[test]
    fn test_validate_env_credentials_accepts_file_uri() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "env_credentials": {
                "file:///run/secrets/api-token": "API_TOKEN"
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        assert!(
            validate_env_credential_keys(&profile).is_ok(),
            "valid file:// URI in env_credentials should be accepted"
        );
    }

    #[test]
    fn test_validate_env_credentials_rejects_invalid_file_uri() {
        let json_str = r#"{
            "meta": { "name": "test-profile" },
            "env_credentials": {
                "file://relative/path": "API_TOKEN"
            }
        }"#;

        let profile: Profile = serde_json::from_str(json_str).expect("Failed to parse profile");
        let err = validate_env_credential_keys(&profile).expect_err("should reject");
        assert!(
            err.to_string().contains("file://"),
            "error should mention file://, got: {}",
            err
        );
    }

    #[test]
    fn test_validate_custom_credential_env_uri_accepted() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("env://MY_API_TOKEN".to_string()),
            auth: None,
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            endpoint_rules: vec![],
            env_var: None,
            phantom_format: None,
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        assert!(validate_custom_credential("example", &cred).is_ok());
    }

    #[test]
    fn test_profile_cmd_uri_custom_credential_requires_capture_entry() {
        let json = r#"{
            "meta": { "name": "cmd-creds" },
            "network": {
                "credentials": ["github"],
                "custom_credentials": {
                    "github": {
                        "upstream": "https://api.github.com",
                        "credential_key": "cmd://github",
                        "env_var": "GH_TOKEN"
                    }
                }
            }
        }"#;
        let profile = parse_profile_bytes(json.as_bytes()).expect("raw profile parses");
        let err = finalize_profile(profile).expect_err("missing capture should reject");
        assert!(
            err.to_string().contains("credential_capture.github"),
            "error should mention missing capture entry: {err}"
        );
    }

    #[test]
    fn test_profile_cmd_uri_custom_credential_accepts_capture_entry() {
        let json = r#"{
            "meta": { "name": "cmd-creds" },
            "network": {
                "credentials": ["github"],
                "custom_credentials": {
                    "github": {
                        "upstream": "https://api.github.com",
                        "credential_key": "cmd://github",
                        "env_var": "GH_TOKEN"
                    }
                }
            },
            "credential_capture": {
                "github": {
                    "command": ["/bin/echo", "token"],
                    "timeout_secs": 5,
                    "ttl_secs": 0
                }
            }
        }"#;
        let profile = parse_profile_bytes(json.as_bytes()).expect("cmd capture profile parses");
        assert!(profile.credential_capture.contains_key("github"));
    }

    #[test]
    fn test_profile_cmd_uri_capture_rejects_invalid_cache_regex() {
        let json = br#"{
            "meta": { "name": "cmd-creds" },
            "credential_capture": {
                "github": {
                    "command": ["/bin/echo", "token"],
                    "cache_path_regex": "["
                }
            }
        }"#;
        let err = parse_profile_bytes(json).expect_err("invalid cache regex should reject");
        assert!(
            err.to_string().contains("cache_path_regex is invalid"),
            "error should mention invalid cache regex: {err}"
        );
    }

    #[test]
    fn test_profile_cmd_uri_json_output_requires_header_style_route() {
        let json = r#"{
            "meta": { "name": "cmd-creds" },
            "network": {
                "credentials": ["github"],
                "custom_credentials": {
                    "github": {
                        "upstream": "https://api.github.com",
                        "credential_key": "cmd://github",
                        "env_var": "GH_TOKEN",
                        "inject_mode": "query_param",
                        "query_param_name": "token"
                    }
                }
            },
            "credential_capture": {
                "github": {
                    "command": ["/bin/echo", "{\"headers\":{\"Authorization\":\"Bearer token\"}}"],
                    "output": {
                        "format": "json",
                        "allow_headers": ["Authorization"]
                    }
                }
            }
        }"#;
        let profile = parse_profile_bytes(json.as_bytes()).expect("raw profile parses");
        let err = finalize_profile(profile).expect_err("json output should reject query route");
        assert!(
            err.to_string().contains("header-style injection"),
            "error should mention header-style injection: {err}"
        );
    }

    #[test]
    fn test_profile_cmd_uri_custom_credential_accepts_inherited_capture_entry() {
        let dir = tempdir().expect("tmpdir");
        std::fs::write(
            dir.path().join("base.json"),
            r#"{
                "meta": { "name": "base" },
                "credential_capture": {
                    "github": {
                        "command": ["/bin/echo", "token"]
                    }
                }
            }"#,
        )
        .expect("write base");
        let child_path = dir.path().join("child.json");
        std::fs::write(
            &child_path,
            r#"{
                "extends": "base",
                "meta": { "name": "child" },
                "network": {
                    "credentials": ["github"],
                    "custom_credentials": {
                        "github": {
                            "upstream": "https://api.github.com",
                            "credential_key": "cmd://github",
                            "env_var": "GH_TOKEN"
                        }
                    }
                }
            }"#,
        )
        .expect("write child");

        let profile = match load_from_file(&child_path, &[]) {
            Ok(profile) => profile,
            Err(err) => panic!("inherited cmd capture resolves: {err}"),
        };
        assert!(profile.credential_capture.contains_key("github"));
    }

    #[test]
    fn test_profile_cmd_uri_provider_custom_credential_requires_capture_entry() {
        let json = r#"{
            "meta": { "name": "provider-creds" },
            "network": {
                "credentials": ["acme_mcp"],
                "custom_credentials": {
                    "acme_mcp": {
                        "upstream": "https://mcp.example.com",
                        "credential_key": "cmd://acme_mcp",
                        "env_var": "ACME_MCP_TOKEN"
                    }
                }
            }
        }"#;
        let profile = parse_profile_bytes(json.as_bytes()).expect("raw profile parses");
        let err = finalize_profile(profile).expect_err("missing provider should reject");
        assert!(
            err.to_string().contains("credential_capture.acme_mcp"),
            "error should mention missing provider entry: {err}"
        );
    }

    #[test]
    fn test_profile_cmd_uri_custom_credential_accepts_provider_entry() {
        let json = r#"{
            "meta": { "name": "provider-creds" },
            "network": {
                "credentials": ["acme_mcp"],
                "custom_credentials": {
                    "acme_mcp": {
                        "upstream": "https://mcp.example.com",
                        "credential_key": "cmd://acme_mcp",
                        "env_var": "ACME_MCP_TOKEN"
                    }
                }
            },
            "credential_capture": {
                "acme_mcp": {
                    "provider": {
                        "command": ["/bin/echo", "{\"material\":{\"type\":\"secret\",\"value\":\"token\"}}"],
                        "config": {
                            "issuer": "https://auth.example.com"
                        }
                    },
                    "timeout_secs": 5,
                    "cache_ttl_secs": 0
                }
            }
        }"#;
        let profile = parse_profile_bytes(json.as_bytes()).expect("provider profile parses");
        let entry = profile
            .credential_capture
            .get("acme_mcp")
            .expect("provider entry should parse");
        assert!(entry.command.is_empty());
        assert!(entry.provider.is_some());
    }

    #[test]
    fn test_profile_provider_capture_rejects_command_and_provider() {
        let json = br#"{
            "meta": { "name": "provider-creds" },
            "credential_capture": {
                "acme_mcp": {
                    "command": ["/bin/echo", "token"],
                    "provider": {
                        "command": ["/bin/echo", "{\"material\":{\"type\":\"secret\",\"value\":\"token\"}}"]
                    }
                }
            }
        }"#;
        let err = parse_profile_bytes(json).expect_err("dual source should reject");
        assert!(
            err.to_string()
                .contains("exactly one of 'command' or 'provider'"),
            "error should mention source conflict: {err}"
        );
    }

    #[test]
    fn test_profile_parses_oauth_capture_credential_provider() {
        let json = r#"{
            "meta": { "name": "provider-oauth-capture" },
            "credential_capture": {
                "oauth_vault": { "provider": { "command": ["/usr/local/bin/oauth-vault"] }, "timeout_secs": 5 }
            },
            "credential_providers": {
                "claude_code": {
                    "type": "oauth_capture",
                    "token_endpoints": [
                        {
                            "host": "https://platform.claude.com",
                            "path": "/v1/oauth/token",
                            "response_fields": [
                                { "path": "access_token", "kind": "opaque" },
                                { "path": "refresh_token", "kind": "opaque" }
                            ],
                            "request_nonce_fields": ["access_token", "refresh_token"]
                        }
                    ],
                    "api_hosts": ["https://api.anthropic.com"],
                    "store": "cmd://oauth_vault",
                    "credential_store": {
                        "type": "keychain_json",
                        "service": "Claude Code-credentials",
                        "account_candidates": ["unknown", "$USER", "claude-code-user"],
                        "phantom_fields": [
                            "claudeAiOauth.accessToken",
                            "claudeAiOauth.refreshToken"
                        ]
                    },
                    "helpers": {
                        "status": ["claude", "auth", "status", "--json"],
                        "login": ["claude", "auth", "login"],
                        "logout": ["claude", "auth", "logout"]
                    }
                }
            },
            "credential_routes": [
                {
                    "name": "anthropic_oauth",
                    "provider": "claude_code",
                    "env_var": "ANTHROPIC_AUTH_TOKEN",
                    "base_url_env_var": "ANTHROPIC_BASE_URL",
                    "endpoint_policy": {
                        "default": { "decision": "deny" },
                        "allow": [{ "method": "POST", "path": "/v1/messages" }]
                    }
                }
            ]
        }"#;
        validate_against_schema(json).expect("provider token store is in the schema");
        let profile = parse_profile_bytes(json.as_bytes()).expect("provider profile parses");
        let provider = profile
            .credential_providers
            .get("claude_code")
            .expect("provider should parse");
        assert_eq!(provider.provider_type, CredentialProviderType::OauthCapture);
        assert_eq!(
            provider.token_endpoints[0].host,
            "https://platform.claude.com"
        );
        assert_eq!(provider.store.as_deref(), Some("cmd://oauth_vault"));
        validate_credential_provider_resolved(&profile).expect("token store reference is valid");
        let mut missing_reference = profile.clone();
        missing_reference.credential_capture.clear();
        assert!(validate_credential_provider_resolved(&missing_reference).is_err());
        let wrong_protocol = json.replace("cmd://oauth_vault", "file://oauth_vault");
        assert!(validate_against_schema(&wrong_protocol).is_err());
        let mut command_only = profile.clone();
        let entry = command_only
            .credential_capture
            .get_mut("oauth_vault")
            .unwrap();
        entry.command = entry.provider.take().unwrap().command;
        assert!(validate_credential_provider_resolved(&command_only).is_err());
        assert_eq!(provider.api_hosts, vec!["https://api.anthropic.com"]);
        assert_eq!(profile.credential_routes[0].provider, "claude_code");
    }

    #[test]
    fn credential_provider_format_opaque_single_placeholder_parses() {
        let json = br#"{
            "meta": { "name": "fmt-ok" },
            "credential_providers": {
                "claude_code": {
                    "type": "oauth_capture",
                    "token_endpoints": [{
                        "host": "https://platform.claude.com",
                        "path": "/v1/oauth/token",
                        "response_fields": [
                            { "path": "access_token", "kind": "opaque", "format": "sk-ant-oat01-{}" }
                        ],
                        "request_nonce_fields": ["refresh_token"]
                    }],
                    "api_hosts": ["https://api.anthropic.com"]
                }
            }
        }"#;
        let profile = parse_profile_bytes(json).expect("format profile parses");
        finalize_profile(profile.clone()).expect("opaque single-placeholder format validates");
        let field = &profile
            .credential_providers
            .get("claude_code")
            .expect("provider")
            .token_endpoints[0]
            .response_fields[0];
        assert_eq!(field.format.as_deref(), Some("sk-ant-oat01-{}"));
    }

    #[test]
    fn credential_provider_format_rejected_with_jwt_kind() {
        let json = br#"{
            "meta": { "name": "fmt-jwt" },
            "credential_providers": {
                "claude_code": {
                    "type": "oauth_capture",
                    "token_endpoints": [{
                        "host": "https://platform.claude.com",
                        "path": "/v1/oauth/token",
                        "response_fields": [
                            { "path": "access_token", "kind": "jwt", "format": "sk-{}" }
                        ],
                        "request_nonce_fields": ["refresh_token"]
                    }],
                    "api_hosts": ["https://api.anthropic.com"]
                }
            }
        }"#;
        let err = parse_profile_bytes(json).expect_err("format+jwt should reject");
        assert!(
            err.to_string().contains("only valid with kind 'opaque'"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn credential_provider_format_rejects_control_characters() {
        let json = br#"{
            "meta": { "name": "fmt-crlf" },
            "credential_providers": {
                "claude_code": {
                    "type": "oauth_capture",
                    "token_endpoints": [{
                        "host": "https://platform.claude.com",
                        "path": "/v1/oauth/token",
                        "response_fields": [
                            { "path": "access_token", "kind": "opaque", "format": "a\r\nX: y{}" }
                        ],
                        "request_nonce_fields": ["refresh_token"]
                    }],
                    "api_hosts": ["https://api.anthropic.com"]
                }
            }
        }"#;
        let err = parse_profile_bytes(json).expect_err("CRLF-bearing format should reject");
        assert!(
            err.to_string()
                .contains("must not contain control characters"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_profile_credential_route_rejects_unknown_provider() {
        let json = br#"{
            "meta": { "name": "provider-oauth-capture" },
            "credential_routes": [
                {
                    "name": "anthropic_oauth",
                    "provider": "missing_provider",
                    "env_var": "ANTHROPIC_AUTH_TOKEN"
                }
            ]
        }"#;
        let profile = parse_profile_bytes(json).expect("raw profile parses");
        let err = finalize_profile(profile).expect_err("unknown provider should reject");
        assert!(
            err.to_string().contains("unknown credential provider"),
            "error should mention unknown provider: {err}"
        );
    }

    #[test]
    fn test_profile_credential_route_accepts_inherited_provider() {
        let dir = tempdir().expect("tmpdir");
        std::fs::write(
            dir.path().join("base.json"),
            r#"{
                "meta": { "name": "base" },
                "credential_providers": {
                    "codex": {
                        "type": "oauth_capture",
                        "token_endpoints": [
                            {
                                "host": "https://auth.openai.com",
                                "path": "/oauth/token",
                                "response_fields": [
                                    { "path": "access_token", "kind": "opaque" },
                                    { "path": "refresh_token", "kind": "opaque" }
                                ],
                                "request_nonce_fields": ["refresh_token"]
                            }
                        ],
                        "api_hosts": ["https://api.openai.com"]
                    }
                }
            }"#,
        )
        .expect("write base");
        let child_path = dir.path().join("child.json");
        std::fs::write(
            &child_path,
            r#"{
                "extends": "base",
                "meta": { "name": "child" },
                "credential_routes": [
                    {
                        "name": "openai_oauth",
                        "provider": "codex",
                        "env_var": "OPENAI_API_KEY",
                        "base_url_env_var": "OPENAI_BASE_URL"
                    }
                ]
            }"#,
        )
        .expect("write child");

        let profile = load_from_file(&child_path, &[]).expect("inherited provider resolves");
        assert!(profile.credential_providers.contains_key("codex"));
        assert_eq!(profile.credential_routes[0].provider, "codex");
    }

    #[test]
    fn test_profile_credential_provider_rejects_non_origin_token_host() {
        let json = br#"{
            "meta": { "name": "provider-oauth-capture" },
            "credential_providers": {
                "codex": {
                    "type": "oauth_capture",
                    "token_endpoints": [
                        {
                            "host": "https://auth.openai.com/oauth/token",
                            "path": "/oauth/token",
                            "response_fields": [
                                { "path": "access_token", "kind": "opaque" },
                                { "path": "refresh_token", "kind": "opaque" }
                            ],
                            "request_nonce_fields": ["refresh_token"]
                        }
                    ],
                    "api_hosts": ["https://api.openai.com"]
                }
            }
        }"#;
        let err = parse_profile_bytes(json).expect_err("token host path should reject");
        assert!(
            err.to_string().contains("must be an origin"),
            "error should mention origin-only hosts: {err}"
        );
    }

    #[test]
    fn test_validate_custom_credential_env_uri_dangerous_var_rejected() {
        let cred = CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("env://LD_PRELOAD".to_string()),
            auth: None,
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            endpoint_rules: vec![],
            env_var: None,
            phantom_format: None,
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
        };
        let result = validate_custom_credential("example", &cred);
        assert!(result.is_err(), "env://LD_PRELOAD should be rejected");
    }

    // End-to-end: parse a profile JSON with a file:// custom credential
    #[test]
    fn test_profile_json_with_file_uri_custom_credential_parses() {
        let dir = tempdir().expect("tmpdir");
        let profile_path = dir.path().join("file-cred.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "file-cred-test" },
                "network": {
                    "custom_credentials": {
                        "my_service": {
                            "upstream": "https://api.example.com",
                            "credential_key": "file:///run/secrets/api-token",
                            "env_var": "MY_API_KEY"
                        }
                    }
                }
            }"#,
        )
        .expect("write profile");

        let profile = parse_profile_file(&profile_path).expect("profile should parse");
        let cred = profile
            .network
            .custom_credentials
            .get("my_service")
            .expect("my_service credential should exist");
        assert_eq!(
            cred.credential_key,
            Some("file:///run/secrets/api-token".to_string())
        );
        assert_eq!(cred.env_var, Some("MY_API_KEY".to_string()));
    }

    #[test]
    fn profile_when_filters_filesystem_groups_credentials_and_open_urls() {
        let current = crate::platform::current_os_name();
        let other = if current == "linux" { "macos" } else { "linux" };
        let json = format!(
            r#"{{
                "meta": {{ "name": "conditional-test" }},
                "groups": {{
                    "include": [
                        "always_group",
                        {{ "name": "matching_group", "when": "{current}" }},
                        {{ "name": "skipped_group", "when": "{other}" }}
                    ]
                }},
                "filesystem": {{
                    "read": [
                        "/always",
                        {{ "path": "/matching", "when": "{current}" }},
                        {{ "path": "/skipped", "when": "{other}" }}
                    ],
                    "deny": [
                        {{ "path": "/denied", "when": "{current}" }},
                        {{ "path": "/not-denied", "when": "{other}" }}
                    ]
                }},
                "env_credentials": {{
                    "plain": "PLAIN_TOKEN",
                    "matching": {{ "env_var": "MATCH_TOKEN", "when": "{current}" }},
                    "skipped": {{ "env_var": "SKIP_TOKEN", "when": "{other}" }}
                }},
                "open_urls": {{
                    "allow_origins": [
                        "https://always.example",
                        {{ "origin": "https://match.example", "when": "{current}" }},
                        {{ "origin": "https://skip.example", "when": "{other}" }}
                    ]
                }}
            }}"#
        );

        let profile = parse_profile_bytes(json.as_bytes()).expect("parse profile");
        assert_eq!(
            profile.groups.include,
            vec!["always_group".to_string(), "matching_group".to_string()]
        );
        assert_eq!(
            profile.filesystem.read,
            vec!["/always".to_string(), "/matching".to_string()]
        );
        assert_eq!(profile.filesystem.deny, vec!["/denied".to_string()]);
        assert_eq!(
            profile
                .env_credentials
                .mappings
                .get("plain")
                .map(|s| s.as_str()),
            Some("PLAIN_TOKEN")
        );
        assert_eq!(
            profile
                .env_credentials
                .mappings
                .get("matching")
                .map(|s| s.as_str()),
            Some("MATCH_TOKEN")
        );
        assert!(!profile.env_credentials.mappings.contains_key("skipped"));
        let origins = profile.open_urls.expect("open urls").allow_origins;
        assert_eq!(
            origins,
            vec![
                "https://always.example".to_string(),
                "https://match.example".to_string()
            ]
        );
    }

    #[test]
    fn conditional_profile_entries_reject_unknown_fields() {
        let json = br#"{
            "meta": { "name": "conditional-unknown-field-test" },
            "filesystem": {
                "read": [
                    { "path": "/tmp/example", "whenn": "linux" }
                ]
            }
        }"#;

        let err = parse_profile_bytes(json).expect_err("unknown conditional field should error");
        assert!(
            err.to_string().contains("unknown field"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn set_vars_parses_valid_keys() {
        let json = br#"{
            "meta": { "name": "set-vars-valid" },
            "environment": {
                "set_vars": { "RUST_LOG": "debug", "FOO": "$HOME/.config" }
            }
        }"#;
        let profile = parse_profile_bytes(json).expect("valid set_vars should parse");
        let env = profile.environment.expect("environment present");
        assert_eq!(env.set_vars.get("RUST_LOG"), Some(&"debug".to_string()));
        assert_eq!(env.set_vars.get("FOO"), Some(&"$HOME/.config".to_string()));
    }

    #[test]
    fn set_vars_rejects_reserved_path_key() {
        let json = br#"{
            "meta": { "name": "set-vars-path" },
            "environment": { "set_vars": { "PATH": "/usr/bin" } }
        }"#;
        let err = parse_profile_bytes(json).expect_err("PATH in set_vars must be rejected");
        assert!(err.to_string().contains("PATH"), "unexpected error: {err}");
    }

    #[test]
    fn set_vars_rejects_reserved_nono_prefix() {
        let json = br#"{
            "meta": { "name": "set-vars-nono" },
            "environment": { "set_vars": { "NONO_FOO": "bar" } }
        }"#;
        let err = parse_profile_bytes(json).expect_err("NONO_* in set_vars must be rejected");
        assert!(err.to_string().contains("NONO_"), "unexpected error: {err}");
    }

    #[test]
    fn jsonc_comments_and_trailing_commas() {
        let jsonc = br#"{
            // Profile for my agent
            "meta": {
                "name": "jsonc-test",
                "description": "Testing JSONC features", // inline comment
            },
            "filesystem": {
                /* Grant read to source,
                   write to output */
                "read": ["/src"],
                "write": ["/output"],
            },
            "network": {
                "block": true, // no network access
            },
        }"#;

        let profile = parse_profile_bytes(jsonc).expect("JSONC with comments and trailing commas");
        assert_eq!(profile.meta.name, "jsonc-test");
        assert_eq!(profile.filesystem.read, vec!["/src"]);
        assert_eq!(profile.filesystem.write, vec!["/output"]);
        assert!(profile.network.block);
    }

    #[test]
    fn jsonc_resolve_prefers_jsonc_extension() {
        let _guard = match crate::test_env::ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let dir = tempfile::tempdir().expect("temp dir");
        let canonical = dir.path().canonicalize().expect("canonicalize tempdir");
        let canonical_str = canonical.to_str().expect("tempdir is valid UTF-8");
        let _env = crate::test_env::EnvVarGuard::set_all(&[("XDG_CONFIG_HOME", canonical_str)]);

        let profiles_dir = canonical.join("nono").join("profiles");
        std::fs::create_dir_all(&profiles_dir).expect("create profiles dir");

        std::fs::write(
            profiles_dir.join("myprofile.jsonc"),
            b"{ \"meta\": { \"name\": \"from-jsonc\" } }",
        )
        .expect("write jsonc");
        std::fs::write(
            profiles_dir.join("myprofile.json"),
            b"{ \"meta\": { \"name\": \"from-json\" } }",
        )
        .expect("write json");

        let resolved = resolve_user_profile_path("myprofile").expect("resolve");
        assert!(
            resolved.extension().and_then(|e| e.to_str()) == Some("jsonc"),
            "should prefer .jsonc: {resolved:?}"
        );
    }

    // ============================================================================
    // Registry pack: $PACK_DIR expansion and source_pack assignment
    // ============================================================================

    /// Run `f` inside a temporary directory that is set as `XDG_CONFIG_HOME`.
    ///
    /// Acquires `ENV_LOCK`, creates a canonicalized temp dir, sets the env var,
    /// and calls `f(config_dir)`.  The lock and env guard are dropped *after*
    /// `f` returns, so the caller can return owned values and assert outside
    /// the locked region.
    fn with_config_env<F, R>(f: F) -> R
    where
        F: FnOnce(&Path) -> R,
    {
        crate::test_env::with_isolated_config_home(f)
    }

    /// Build a minimal pack store under `config_dir` (used as XDG_CONFIG_HOME).
    ///
    /// Creates:
    ///   <config_dir>/nono/packages/<ns>/<name>/package.json
    ///   <config_dir>/nono/packages/<ns>/<name>/profiles/<install_as>.json
    ///   <config_dir>/nono/packages/<ns>/<name>/hooks/<hook_file>  (empty, for path validity)
    ///
    /// Returns the install directory path.
    fn build_fake_pack_store(
        config_dir: &Path,
        ns: &str,
        pack_name: &str,
        install_as: &str,
        profile_json: &str,
        hook_file: Option<&str>,
    ) -> PathBuf {
        crate::test_env::write_fake_pack(
            config_dir,
            ns,
            pack_name,
            install_as,
            profile_json,
            &[],
            hook_file,
        )
    }

    /// Test 1: A hook script starting with `$PACK_DIR` in a registry-pack profile
    /// is expanded to the full path `<install_dir>/<rest>`.
    #[test]
    fn test_registry_pack_pack_dir_in_hook_script_is_expanded() {
        let (profile, install_dir) = with_config_env(|config_dir| {
            let install_dir = build_fake_pack_store(
                config_dir,
                "test-ns",
                "mypk",
                "mypk",
                r#"{
                    "meta": { "name": "mypk" },
                    "session_hooks": {
                        "before": { "script": "$PACK_DIR/hooks/setup.sh" },
                        "after":  { "script": "$PACK_DIR/hooks/teardown.sh" }
                    }
                }"#,
                None,
            );
            let profile = load_profile("test-ns/mypk").expect("load registry profile");
            (profile, install_dir)
        }); // lock released before assertions

        let before = profile.session_hooks.before.as_ref().expect("before hook");
        assert_eq!(
            before.script,
            install_dir.join("hooks").join("setup.sh"),
            "before hook $PACK_DIR should be expanded to install_dir"
        );

        let after = profile.session_hooks.after.as_ref().expect("after hook");
        assert_eq!(
            after.script,
            install_dir.join("hooks").join("teardown.sh"),
            "after hook $PACK_DIR should be expanded to install_dir"
        );
    }

    /// Test 2: Both before and after hooks in a registry-pack profile have
    /// `source_pack` set to `<namespace>/<pack>`, even when the script does
    /// not contain `$PACK_DIR`.
    #[test]
    fn test_registry_pack_hooks_have_source_pack_set() {
        let profile = with_config_env(|config_dir| {
            build_fake_pack_store(
                config_dir,
                "acme",
                "widget",
                "widget",
                r#"{
                    "meta": { "name": "widget" },
                    "session_hooks": {
                        "before": { "script": "/absolute/path/before.sh" },
                        "after":  { "script": "/absolute/path/after.sh" }
                    }
                }"#,
                None,
            );
            load_profile("acme/widget").expect("load registry profile")
        }); // lock released before assertions

        let before = profile.session_hooks.before.as_ref().expect("before hook");
        assert_eq!(
            before.source_pack.as_ref().map(PackageRef::key).as_deref(),
            Some("acme/widget"),
            "before hook source_pack should be set to the registry pack key"
        );

        let after = profile.session_hooks.after.as_ref().expect("after hook");
        assert_eq!(
            after.source_pack.as_ref().map(PackageRef::key).as_deref(),
            Some("acme/widget"),
            "after hook source_pack should be set to the registry pack key"
        );
    }

    /// Test 3: A profile loaded from a plain file path (non-registry) does NOT
    /// set `source_pack` on either hook — `source_pack` is `None` for both.
    #[test]
    fn test_non_registry_pack_hooks_have_no_source_pack() {
        let dir = tempdir().expect("tmpdir");
        let profile_path = dir.path().join("local.json");
        std::fs::write(
            &profile_path,
            r#"{
                "meta": { "name": "local" },
                "session_hooks": {
                    "before": { "script": "/usr/local/bin/setup.sh" },
                    "after":  { "script": "/usr/local/bin/cleanup.sh" }
                }
            }"#,
        )
        .expect("write profile");

        let profile = load_profile_from_path(&profile_path).expect("load profile from path");

        let before = profile.session_hooks.before.as_ref().expect("before hook");
        assert!(
            before.source_pack.is_none(),
            "non-registry before hook must not have source_pack set"
        );

        let after = profile.session_hooks.after.as_ref().expect("after hook");
        assert!(
            after.source_pack.is_none(),
            "non-registry after hook must not have source_pack set"
        );
    }

    /// Test: a local profile that `extends: "acme/widget"` (a registry pack).
    ///
    /// acme/widget has only a `before` hook (uses `$PACK_DIR`).
    /// The local profile has only an `after` hook (plain absolute path).
    ///
    /// After resolution the merged profile must satisfy:
    /// 1. `before` — inherited from acme/widget, `$PACK_DIR` expanded to the
    ///    pack install directory, `source_pack` == `"acme/widget"`.
    /// 2. `after`  — from the local profile, script unchanged (no `$PACK_DIR`
    ///    expansion), `source_pack` is `None`.
    #[test]
    fn test_extends_registry_pack_before_hook_pack_dir_and_source_pack_propagate() {
        let (profile, install_dir) = with_config_env(|config_dir| {
            // Install acme/widget into the fake pack store.
            // It has a before hook using $PACK_DIR; no after hook.
            let install_dir = build_fake_pack_store(
                config_dir,
                "acme",
                "widget",
                "widget",
                r#"{
                    "meta": { "name": "widget" },
                    "session_hooks": {
                        "before": { "script": "$PACK_DIR/hooks/setup.sh" }
                    }
                }"#,
                None,
            );

            // Write the local profile that extends acme/widget and adds an after hook.
            // The after script is a plain absolute path — no $PACK_DIR — to confirm
            // that local profiles don't receive any $PACK_DIR expansion.
            let local_profile_path = config_dir.join("local.json");
            std::fs::write(
                &local_profile_path,
                r#"{
                    "meta": { "name": "local" },
                    "extends": "acme/widget",
                    "session_hooks": {
                        "after": { "script": "/local/hooks/teardown.sh" }
                    }
                }"#,
            )
            .expect("write local profile");

            let profile = load_profile_from_path(&local_profile_path).expect("load local profile");
            (profile, install_dir)
        }); // lock released before assertions

        // 1. before hook: inherited from acme/widget
        //    - script: $PACK_DIR expanded to the pack install directory
        //    - source_pack: "acme/widget"
        let before = profile
            .session_hooks
            .before
            .as_ref()
            .expect("before hook should be inherited from acme/widget");
        assert_eq!(
            before.script,
            install_dir.join("hooks").join("setup.sh"),
            "before hook $PACK_DIR must be expanded to the pack install directory"
        );
        assert_eq!(
            before.source_pack.as_ref().map(PackageRef::key).as_deref(),
            Some("acme/widget"),
            "before hook source_pack must be set to the registry pack key"
        );

        // 2. after hook: defined locally
        //    - script: unchanged absolute path (no $PACK_DIR substitution)
        //    - source_pack: None (local profile, not a registry pack)
        let after = profile
            .session_hooks
            .after
            .as_ref()
            .expect("after hook should come from the local profile");
        assert_eq!(
            after.script,
            PathBuf::from("/local/hooks/teardown.sh"),
            "after hook script must be the local path unchanged"
        );
        assert!(
            after.source_pack.is_none(),
            "after hook source_pack must be None for a local (non-registry) profile"
        );
    }

    /// Test: a store pack (`acme/top`) that `extends: "acme/base"` (another store pack).
    ///
    /// `acme/base` has only a `before` hook (uses `$PACK_DIR`).
    /// `acme/top`  has only an `after`  hook (uses `$PACK_DIR`).
    ///
    /// After loading `acme/top` the merged profile must satisfy:
    /// 1. `before` — inherited from `acme/base`, `$PACK_DIR` expanded to base's
    ///    install directory, `source_pack` == `"acme/base"`.  The `is_none()`
    ///    guard in `resolve_pack_store_session_hooks` must prevent `acme/top`'s
    ///    post-merge call from overwriting the already-correct provenance.
    /// 2. `after`  — defined directly in `acme/top`, `$PACK_DIR` expanded to
    ///    top's install directory, `source_pack` == `"acme/top"`.
    #[test]
    fn test_store_pack_extends_store_pack_hooks_carry_correct_source_pack() {
        let (profile, base_install_dir, top_install_dir) = with_config_env(|config_dir| {
            // acme/base: before hook only, uses $PACK_DIR
            let base_install_dir = build_fake_pack_store(
                config_dir,
                "acme",
                "base",
                "base",
                r#"{
                    "meta": { "name": "base" },
                    "session_hooks": {
                        "before": { "script": "$PACK_DIR/hooks/setup.sh" }
                    }
                }"#,
                None,
            );

            // acme/top: extends acme/base, after hook only, uses $PACK_DIR
            let top_install_dir = build_fake_pack_store(
                config_dir,
                "acme",
                "top",
                "top",
                r#"{
                    "meta": { "name": "top" },
                    "extends": "acme/base",
                    "session_hooks": {
                        "after": { "script": "$PACK_DIR/hooks/teardown.sh" }
                    }
                }"#,
                None,
            );

            let profile = load_profile("acme/top").expect("load acme/top");
            (profile, base_install_dir, top_install_dir)
        }); // lock released before assertions

        // 1. before hook: inherited from acme/base
        //    - $PACK_DIR expanded to base's install dir (not top's)
        //    - source_pack: "acme/base" (not overwritten by acme/top)
        let before = profile
            .session_hooks
            .before
            .as_ref()
            .expect("before hook should be inherited from acme/base");
        assert_eq!(
            before.script,
            base_install_dir.join("hooks").join("setup.sh"),
            "before hook $PACK_DIR must expand to acme/base's install dir, not acme/top's"
        );
        assert_eq!(
            before.source_pack.as_ref().map(PackageRef::key).as_deref(),
            Some("acme/base"),
            "before hook source_pack must be acme/base, not overwritten by acme/top"
        );

        // 2. after hook: defined in acme/top
        //    - $PACK_DIR expanded to top's install dir
        //    - source_pack: "acme/top"
        let after = profile
            .session_hooks
            .after
            .as_ref()
            .expect("after hook should come from acme/top");
        assert_eq!(
            after.script,
            top_install_dir.join("hooks").join("teardown.sh"),
            "after hook $PACK_DIR must expand to acme/top's install dir"
        );
        assert_eq!(
            after.source_pack.as_ref().map(PackageRef::key).as_deref(),
            Some("acme/top"),
            "after hook source_pack must be acme/top"
        );
    }

    /// Only the exact token `$PACK_DIR` followed by `/` is expanded.  Variants
    /// that are missing the separator, use all-lowercase, or use mixed case must
    /// all be passed through as literal strings so authors can see and fix the
    /// mistake at runtime rather than silently getting a wrong path.
    #[test]
    fn test_pack_dir_non_canonical_variants_are_not_expanded() {
        for (label, script) in [
            ("no slash separator", "$PACK_DIRmyscript.sh"),
            ("lowercase", "$pack_dir/hooks/setup.sh"),
            ("mixed case", "$Pack_Dir/hooks/setup.sh"),
        ] {
            let profile = with_config_env(|config_dir| {
                build_fake_pack_store(
                    config_dir,
                    "acme",
                    "widget",
                    "widget",
                    &format!(
                        r#"{{
                            "meta": {{ "name": "widget" }},
                            "session_hooks": {{
                                "before": {{ "script": "{script}" }}
                            }}
                        }}"#
                    ),
                    None,
                );
                load_profile("acme/widget").expect("load acme/widget")
            });

            let before = profile
                .session_hooks
                .before
                .as_ref()
                .expect("before hook must be present");
            assert_eq!(
                before.script.to_str().expect("utf8"),
                script,
                "{label}: non-canonical $PACK_DIR variant must not be expanded"
            );
        }
    }

    #[test]
    fn bare_profile_name_never_selects_an_installed_package() {
        let loaded = with_config_env(|config_dir| {
            build_fake_pack_store(
                config_dir,
                "acme",
                "widget",
                "widget",
                r#"{
                    "meta": { "name": "widget" }
                }"#,
                None,
            );
            load_profile_no_migrate("widget")
        });
        assert!(
            matches!(loaded, Err(NonoError::ProfileNotFound(ref name)) if name == "widget"),
            "bare package profile must not resolve: {loaded:?}"
        );
    }

    #[test]
    fn test_load_profile_extends_resolves_registry_refs_via_pack_store() {
        let (from_ref, from_bare_name) = with_config_env(|config_dir| {
            build_fake_pack_store(
                config_dir,
                "acme",
                "widget",
                "widget",
                r#"{
                    "meta": { "name": "widget" },
                    "extends": ["node-dev", "default"]
                }"#,
                None,
            );
            (
                load_profile_extends("acme/widget"),
                load_profile_extends("widget"),
            )
        });

        assert_eq!(
            from_ref.as_deref(),
            Some(["node-dev".to_string(), "default".to_string()].as_slice()),
            "fully-qualified package must report its public profile's bases"
        );
        assert!(from_bare_name.is_none(), "bare name must ignore packages");
    }

    #[test]
    fn package_public_profile_can_extend_an_internal_sibling() {
        let profile = with_config_env(|config_dir| {
            let install_dir = config_dir
                .join("nono")
                .join("packages")
                .join("acme")
                .join("copilot-cli");
            std::fs::create_dir_all(install_dir.join("profiles")).expect("create profiles dir");
            std::fs::write(
                install_dir.join("package.json"),
                r#"{
                    "schema_version": 1,
                    "name": "copilot-cli",
                    "artifacts": [
                        {"type": "profile", "path": "base.json", "install_as": "copilot-base"},
                        {"type": "profile", "path": "cli.json", "install_as": "copilot-cli"}
                    ]
                }"#,
            )
            .expect("write manifest");
            std::fs::write(
                install_dir.join("profiles/copilot-base.json"),
                r#"{"meta":{"name":"copilot-base"},"filesystem":{"read":["/base"]}}"#,
            )
            .expect("write base");
            std::fs::write(
                install_dir.join("profiles/copilot-cli.json"),
                r#"{"meta":{"name":"copilot-cli"},"extends":"copilot-base"}"#,
            )
            .expect("write public profile");

            load_profile_no_migrate("acme/copilot-cli").expect("load package profile")
        });

        assert!(profile.filesystem.read.iter().any(|path| path == "/base"));
    }

    #[test]
    fn test_load_profile_extends_returns_none_for_unknown_registry_ref() {
        let extends = with_config_env(|_config_dir| load_profile_extends("acme/not-installed"));
        assert!(
            extends.is_none(),
            "an uninstalled pack ref has no resolvable bases"
        );
    }

    #[test]
    fn test_profile_artifact_without_install_as_is_rejected_by_load_and_extends() {
        let (loaded, extends) = with_config_env(|config_dir| {
            let install_dir = config_dir
                .join("nono")
                .join("packages")
                .join("acme")
                .join("no-install-as");
            std::fs::create_dir_all(install_dir.join("profiles")).expect("create profiles dir");
            std::fs::write(
                install_dir.join("package.json"),
                r#"{
                  "schema_version": 1,
                  "name": "no-install-as",
                  "artifacts": [{
                    "type": "profile",
                    "path": "widget"
                  }]
                }"#,
            )
            .expect("write package.json");
            std::fs::write(
                install_dir.join("profiles").join("widget.json"),
                r#"{
                    "meta": { "name": "widget" },
                    "extends": "nolabs-ai/claude"
                }"#,
            )
            .expect("write pack profile");

            (
                load_profile_no_migrate("acme/no-install-as"),
                load_profile_extends("acme/no-install-as"),
            )
        });

        let err = loaded.expect_err("artifact without install_as must not resolve");
        assert!(
            err.to_string().contains("Profile not found"),
            "expected a no-profile-found error, got: {err}"
        );
        assert!(
            extends.is_none(),
            "extends resolution must agree with the loader and report no bases"
        );
    }

    #[test]
    fn profile_binary_field_parses_and_inherits() {
        let base = br#"{
            "meta": { "name": "base" },
            "binary": "/usr/bin/base-agent"
        }"#;
        let base_profile = parse_profile_bytes(base).expect("parse base");
        assert_eq!(base_profile.binary.as_deref(), Some("/usr/bin/base-agent"));

        let child = br#"{
            "meta": { "name": "child" },
            "binary": "/opt/child-agent"
        }"#;
        let child_profile = parse_profile_bytes(child).expect("parse child");
        assert_eq!(child_profile.binary.as_deref(), Some("/opt/child-agent"));

        let merged = merge_profiles(base_profile, child_profile);
        assert_eq!(
            merged.binary.as_deref(),
            Some("/opt/child-agent"),
            "child binary should override base"
        );

        let no_binary = br#"{ "meta": { "name": "no-bin" } }"#;
        let no_bin_profile = parse_profile_bytes(no_binary).expect("parse no-binary");
        assert!(no_bin_profile.binary.is_none());

        let base2 =
            parse_profile_bytes(br#"{ "meta": { "name": "b2" }, "binary": "/usr/bin/inherited" }"#)
                .expect("parse");
        let merged2 = merge_profiles(base2, no_bin_profile);
        assert_eq!(
            merged2.binary.as_deref(),
            Some("/usr/bin/inherited"),
            "child without binary should inherit from base"
        );
    }

    // ========================================================================
    // aws_auth validation tests
    // ========================================================================

    fn aws_auth_cred_builder() -> CustomCredentialDef {
        CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://bedrock-runtime.us-east-1.amazonaws.com".to_string(),
            credential_key: None,
            auth: None,
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: None,
                profiles: None,
                region: None,
                service: None,
            }),
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: None,
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            form_param_name: None,
            proxy: None,
            env_var: None,
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            spiffe: None,
            rate_limit: None,
        }
    }

    #[test]
    fn test_aws_auth_minimal_valid() {
        let cred = aws_auth_cred_builder();
        assert!(validate_custom_credential("bedrock", &cred).is_ok());
    }

    #[test]
    fn test_aws_auth_wildcard_region_upstream() {
        let aws = |region: Option<&str>, service: Option<&str>| {
            Some(nono_proxy::config::AwsAuthConfig {
                region: region.map(str::to_string),
                service: service.map(str::to_string),
                ..Default::default()
            })
        };
        let cred = |upstream: &str, region, service| CustomCredentialDef {
            upstream: upstream.to_string(),
            aws_auth: aws(region, service),
            ..aws_auth_cred_builder()
        };
        let ok = cred("https://eks.*.amazonaws.com", None, Some("eks"));
        assert!(validate_custom_credential("eks", &ok).is_ok());

        for (upstream, region) in [
            ("https://eks.*.amazonaws.com", Some("us-east-1")),
            ("https://*.s3.*.amazonaws.com", Some("us-east-1")),
            ("https://eks.*.amazonaws.eu", None),
            ("https://*.amazonaws.com", None),
        ] {
            let bad = cred(upstream, region, Some("eks"));
            assert!(
                validate_custom_credential("eks", &bad).is_err(),
                "{upstream} {region:?}"
            );
        }
    }

    #[test]
    fn test_aws_auth_all_fields_valid() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: Some("my-aws-profile".to_string()),
                profiles: None,
                region: Some("us-east-1".to_string()),
                service: Some("bedrock".to_string()),
            }),
            ..aws_auth_cred_builder()
        };
        assert!(validate_custom_credential("bedrock", &cred).is_ok());
    }

    #[test]
    fn test_aws_auth_with_http_upstream_rejected() {
        // AWS routes require HTTPS just like any other credential type.
        let cred = CustomCredentialDef {
            upstream: "http://bedrock-runtime.us-east-1.amazonaws.com".to_string(),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("https") || msg.contains("HTTPS"),
            "error should mention https requirement, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_mutually_exclusive_with_credential_key() {
        let cred = CustomCredentialDef {
            credential_key: Some("my_aws_key".to_string()),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("aws_auth"),
            "error should mention aws_auth, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_mutually_exclusive_with_auth_oauth2() {
        let cred = CustomCredentialDef {
            auth: Some(OAuth2Config {
                token_url: "https://auth.example.com/token".to_string(),
                client_id: "cid".to_string(),
                client_secret: "env://SECRET".to_string(),
                scope: String::new(),
                client_assertion: None,
                extra_params: Default::default(),
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("aws_auth"),
            "error should mention aws_auth, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_none_of_three_rejected() {
        let cred = CustomCredentialDef {
            credential_key: None,
            auth: None,
            aws_auth: None,
            spiffe: None,
            rate_limit: None,
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("credential_key") || msg.contains("auth") || msg.contains("aws_auth"),
            "error should mention the missing auth fields, got: {}",
            msg
        );
    }

    fn aws_profiles(pairs: &[(&str, &str)]) -> Option<std::collections::BTreeMap<String, String>> {
        Some(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }

    #[test]
    fn test_aws_auth_profiles_accepted() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profiles: aws_profiles(&[
                    ("NONOPROFILE0DEVRO01", "dev-ro"),
                    ("NONOPROFILE0STGRO01", "staging-ro"),
                ]),
                ..Default::default()
            }),
            ..aws_auth_cred_builder()
        };
        assert!(validate_custom_credential("aws-sts", &cred).is_ok());
    }

    #[test]
    fn test_aws_auth_profile_and_profiles_together_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: Some("dev-ro".to_string()),
                profiles: aws_profiles(&[("NONOPROFILE0DEVRO01", "dev-ro")]),
                ..Default::default()
            }),
            ..aws_auth_cred_builder()
        };
        let msg = validate_custom_credential("aws-sts", &cred)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("profile") && msg.contains("profiles"), "{msg}");
    }

    #[test]
    fn test_aws_auth_profiles_malformed_key_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profiles: aws_profiles(&[("dev", "dev-ro")]),
                ..Default::default()
            }),
            ..aws_auth_cred_builder()
        };
        let msg = validate_custom_credential("aws-sts", &cred)
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains("aws-sts") && msg.contains("access key ID"),
            "{msg}"
        );
    }

    #[test]
    fn test_aws_auth_empty_profile_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: Some(String::new()),
                profiles: None,
                region: None,
                service: None,
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("profile"),
            "error should mention profile, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_empty_region_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: None,
                profiles: None,
                region: Some(String::new()),
                service: None,
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("region"),
            "error should mention region, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_empty_service_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: None,
                profiles: None,
                region: None,
                service: Some(String::new()),
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("service"),
            "error should mention service, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_region_with_whitespace_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: None,
                profiles: None,
                region: Some("us east-1".to_string()),
                service: None,
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("region"),
            "error should mention region, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_service_with_whitespace_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: None,
                profiles: None,
                region: None,
                service: Some("bed rock".to_string()),
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("service"),
            "error should mention service, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_serde_roundtrip_in_custom_cred_def() {
        let json = r#"{
            "upstream": "https://bedrock-runtime.us-east-1.amazonaws.com",
            "aws_auth": {
                "profile": "my-aws-profile",
                "region": "us-east-1",
                "service": "bedrock"
            }
        }"#;
        let cred: CustomCredentialDef = serde_json::from_str(json).unwrap();
        let aws = cred.aws_auth.as_ref().unwrap();
        assert_eq!(aws.profile.as_deref(), Some("my-aws-profile"));
        assert_eq!(aws.region.as_deref(), Some("us-east-1"));
        assert_eq!(aws.service.as_deref(), Some("bedrock"));

        // Roundtrip
        let serialized = serde_json::to_string(&cred).unwrap();
        let deserialized: CustomCredentialDef = serde_json::from_str(&serialized).unwrap();
        let aws2 = deserialized.aws_auth.unwrap();
        assert_eq!(aws2.profile.as_deref(), Some("my-aws-profile"));
    }

    // --- profile whitespace rejection ---

    #[test]
    fn test_aws_auth_profile_with_space_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: Some("my profile".to_string()),
                profiles: None,
                region: None,
                service: None,
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("profile"),
            "error should mention profile, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_profile_with_tab_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: Some("my\tprofile".to_string()),
                profiles: None,
                region: None,
                service: None,
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("profile"),
            "error should mention profile, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_profile_mixed_case_valid() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: Some("MyCompany-Prod".to_string()),
                profiles: None,
                region: None,
                service: None,
            }),
            ..aws_auth_cred_builder()
        };
        assert!(validate_custom_credential("bedrock", &cred).is_ok());
    }

    // --- region lowercase enforcement ---

    #[test]
    fn test_aws_auth_region_uppercase_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: None,
                profiles: None,
                region: Some("US-EAST-1".to_string()),
                service: None,
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("region"),
            "error should mention region, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_region_mixed_case_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: None,
                profiles: None,
                region: Some("Us-East-1".to_string()),
                service: None,
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("region"),
            "error should mention region, got: {}",
            msg
        );
    }

    // --- service lowercase enforcement ---

    #[test]
    fn test_aws_auth_service_uppercase_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: None,
                profiles: None,
                region: None,
                service: Some("Bedrock".to_string()),
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("service"),
            "error should mention service, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_service_all_caps_rejected() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: None,
                profiles: None,
                region: None,
                service: Some("S3".to_string()),
            }),
            ..aws_auth_cred_builder()
        };
        let result = validate_custom_credential("bedrock", &cred);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("service"),
            "error should mention service, got: {}",
            msg
        );
    }

    #[test]
    fn test_aws_auth_service_with_hyphen_valid() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: None,
                profiles: None,
                region: None,
                service: Some("workers-ai".to_string()),
            }),
            ..aws_auth_cred_builder()
        };
        assert!(validate_custom_credential("cf", &cred).is_ok());
    }

    #[test]
    fn test_aws_auth_execute_api_service_valid() {
        let cred = CustomCredentialDef {
            aws_auth: Some(nono_proxy::config::AwsAuthConfig {
                profile: None,
                profiles: None,
                region: Some("ap-southeast-2".to_string()),
                service: Some("execute-api".to_string()),
            }),
            ..aws_auth_cred_builder()
        };
        assert!(validate_custom_credential("apigw", &cred).is_ok());
    }

    // --- platform_overrides tests ---

    #[test]
    fn platform_overrides_parses_and_serializes() {
        let json = r#"{
            "meta": {"name": "test"},
            "platform_overrides": {
                "macos": { "filesystem": { "read": ["/opt/homebrew"] } },
                "linux": { "filesystem": { "read": ["/usr/lib"] } }
            }
        }"#;
        let profile: Profile = serde_json::from_str(json).expect("parse");
        let po = profile.platform_overrides.as_ref().expect("has overrides");
        assert!(po.macos.is_some());
        assert!(po.linux.is_some());
        assert!(po.windows.is_none());
    }

    #[test]
    fn platform_overrides_rejects_nested_extends() {
        let json = r#"{
            "meta": {"name": "test"},
            "platform_overrides": {
                "linux": { "extends": "base", "filesystem": { "read": ["/usr/lib"] } }
            }
        }"#;
        let err = serde_json::from_str::<Profile>(json).unwrap_err();
        assert!(
            err.to_string().contains("extends"),
            "expected error about `extends`, got: {}",
            err
        );
    }

    #[test]
    fn platform_overrides_rejects_nested_platform_overrides() {
        let json = r#"{
            "meta": {"name": "test"},
            "platform_overrides": {
                "linux": {
                    "platform_overrides": { "linux": {} }
                }
            }
        }"#;
        let err = serde_json::from_str::<Profile>(json).unwrap_err();
        assert!(
            err.to_string().contains("platform_overrides"),
            "expected error about nesting, got: {}",
            err
        );
    }

    #[test]
    fn platform_overrides_merge_adds_filesystem_paths() {
        // Build a profile whose override for the current platform adds a read path.
        let current_os = crate::platform::current_os_name();
        let json = format!(
            r#"{{
                "meta": {{"name": "test"}},
                "filesystem": {{"read": ["/base/path"]}},
                "platform_overrides": {{
                    "{current_os}": {{ "filesystem": {{"read": ["/platform/path"]}} }}
                }}
            }}"#
        );
        let profile: Profile = serde_json::from_str(&json).expect("parse");
        // finalize_profile applies platform_overrides
        let finalized = finalize_profile(profile).expect("finalize");
        assert!(
            finalized.platform_overrides.is_none(),
            "platform_overrides should be consumed after finalization"
        );
        assert!(
            finalized
                .filesystem
                .read
                .contains(&"/base/path".to_string()),
            "base path must be present"
        );
        assert!(
            finalized
                .filesystem
                .read
                .contains(&"/platform/path".to_string()),
            "platform override path must be present after merge"
        );
    }

    #[test]
    fn platform_overrides_merge_adds_command_exec_paths() {
        // A per-command `exec_paths` declared only in the current platform's
        // override must merge into the command's sandbox alongside the base's.
        let current_os = crate::platform::current_os_name();
        let json = format!(
            r#"{{
                "meta": {{"name": "test"}},
                "command_policies": {{"commands": {{"git": {{"sandbox": {{"exec_paths": ["/base/exec"]}}}}}}}},
                "platform_overrides": {{
                    "{current_os}": {{"command_policies": {{"commands": {{"git": {{"sandbox": {{"exec_paths": ["/platform/exec"]}}}}}}}}}}
                }}
            }}"#
        );
        let profile: Profile = serde_json::from_str(&json).expect("parse");
        let finalized = finalize_profile(profile).expect("finalize");
        let command_policies = finalized.command_policies.expect("command_policies");
        let exec_paths = &command_policies.commands["git"]
            .sandbox
            .as_ref()
            .expect("sandbox")
            .exec_paths;
        assert!(
            exec_paths.contains(&"/base/exec".to_string()),
            "base exec_path must be present: {exec_paths:?}"
        );
        assert!(
            exec_paths.contains(&"/platform/exec".to_string()),
            "platform-override exec_path must be present after merge: {exec_paths:?}"
        );
    }

    #[test]
    fn platform_overrides_other_platform_exec_paths_not_applied() {
        // An `exec_paths` override for the non-current platform must not leak in.
        let other_os = if crate::platform::current_os_name() == "macos" {
            "linux"
        } else {
            "macos"
        };
        let json = format!(
            r#"{{
                "meta": {{"name": "test"}},
                "command_policies": {{"commands": {{"git": {{"sandbox": {{"exec_paths": ["/base/exec"]}}}}}}}},
                "platform_overrides": {{
                    "{other_os}": {{"command_policies": {{"commands": {{"git": {{"sandbox": {{"exec_paths": ["/other/exec"]}}}}}}}}}}
                }}
            }}"#
        );
        let profile: Profile = serde_json::from_str(&json).expect("parse");
        let finalized = finalize_profile(profile).expect("finalize");
        let command_policies = finalized.command_policies.expect("command_policies");
        let exec_paths = &command_policies.commands["git"]
            .sandbox
            .as_ref()
            .expect("sandbox")
            .exec_paths;
        assert!(
            !exec_paths.contains(&"/other/exec".to_string()),
            "other platform's exec_path must not be present: {exec_paths:?}"
        );
    }

    #[test]
    fn platform_overrides_merge_adds_command_daemon_pid_source() {
        // `daemon_pid_source` declared only in the current platform's override must
        // land on the effective command sandbox policy, alongside the base's fields.
        let current_os = crate::platform::current_os_name();
        let json = format!(
            r#"{{
                "meta": {{"name": "test"}},
                "command_policies": {{"commands": {{"tmux": {{"sandbox": {{"exec_paths": ["/base/exec"]}}}}}}}},
                "platform_overrides": {{
                    "{current_os}": {{"command_policies": {{"commands": {{"tmux": {{"daemon_pid_source": {{"argv": ["tmux-pid"]}}}}}}}}}}
                }}
            }}"#
        );
        let profile: Profile = serde_json::from_str(&json).expect("parse");
        let finalized = finalize_profile(profile).expect("finalize");
        let tmux = &finalized
            .command_policies
            .expect("command_policies")
            .commands["tmux"];
        assert_eq!(
            tmux.daemon_pid_source
                .as_ref()
                .map(|source| source.argv.clone()),
            Some(vec!["tmux-pid".to_string()]),
            "current-OS override must add daemon_pid_source"
        );
        assert_eq!(
            tmux.sandbox.as_ref().expect("sandbox").exec_paths,
            vec!["/base/exec".to_string()],
            "base sandbox must survive the override merge"
        );
    }

    #[test]
    fn platform_overrides_other_platform_daemon_pid_source_not_applied() {
        // A `daemon_pid_source` override for the non-current platform must not leak in.
        let other_os = if crate::platform::current_os_name() == "macos" {
            "linux"
        } else {
            "macos"
        };
        let json = format!(
            r#"{{
                "meta": {{"name": "test"}},
                "command_policies": {{"commands": {{"tmux": {{"sandbox": {{"exec_paths": ["/base/exec"]}}}}}}}},
                "platform_overrides": {{
                    "{other_os}": {{"command_policies": {{"commands": {{"tmux": {{"daemon_pid_source": {{"argv": ["tmux-pid"]}}}}}}}}}}
                }}
            }}"#
        );
        let profile: Profile = serde_json::from_str(&json).expect("parse");
        let finalized = finalize_profile(profile).expect("finalize");
        assert_eq!(
            finalized
                .command_policies
                .expect("command_policies")
                .commands["tmux"]
                .daemon_pid_source,
            None,
            "other platform's daemon_pid_source must not be present"
        );
    }

    #[test]
    fn extends_child_daemon_pid_source_replaces_base() {
        // resolve_extends folds `merge_profiles(base, child)`; the child (more
        // derived) helper wins.
        let base: Profile = serde_json::from_str(
            r#"{"meta":{"name":"base"},"command_policies":{"commands":{"tmux":{"daemon_pid_source":{"argv":["base-pid"]}}}}}"#,
        )
        .expect("parse base");
        let child: Profile = serde_json::from_str(
            r#"{"meta":{"name":"child"},"command_policies":{"commands":{"tmux":{"daemon_pid_source":{"argv":["child-pid"]}}}}}"#,
        )
        .expect("parse child");
        let merged = merge_profiles(base, child);
        assert_eq!(
            merged.command_policies.expect("command_policies").commands["tmux"]
                .daemon_pid_source
                .as_ref()
                .map(|source| source.argv.clone()),
            Some(vec!["child-pid".to_string()])
        );
    }

    #[test]
    fn extends_inherits_base_daemon_pid_source_when_child_omits() {
        let base: Profile = serde_json::from_str(
            r#"{"meta":{"name":"base"},"command_policies":{"commands":{"tmux":{"daemon_pid_source":{"argv":["base-pid"]}}}}}"#,
        )
        .expect("parse base");
        let child: Profile = serde_json::from_str(
            r#"{"meta":{"name":"child"},"command_policies":{"commands":{"tmux":{}}}}"#,
        )
        .expect("parse child");
        let merged = merge_profiles(base, child);
        assert_eq!(
            merged.command_policies.expect("command_policies").commands["tmux"]
                .daemon_pid_source
                .as_ref()
                .map(|source| source.argv.clone()),
            Some(vec!["base-pid".to_string()])
        );
    }

    #[test]
    fn platform_overrides_other_platform_not_applied() {
        // The override for the non-current platform must not bleed in.
        let other_os = if crate::platform::current_os_name() == "macos" {
            "linux"
        } else {
            "macos"
        };
        let json = format!(
            r#"{{
                "meta": {{"name": "test"}},
                "filesystem": {{"read": ["/base/path"]}},
                "platform_overrides": {{
                    "{other_os}": {{ "filesystem": {{"read": ["/other/platform/path"]}} }}
                }}
            }}"#
        );
        let profile: Profile = serde_json::from_str(&json).expect("parse");
        let finalized = finalize_profile(profile).expect("finalize");
        assert!(
            !finalized
                .filesystem
                .read
                .contains(&"/other/platform/path".to_string()),
            "other platform's paths must not be present"
        );
    }

    #[test]
    fn platform_overrides_valid_set_vars_merged_and_accepted() {
        // Positive counterpart to `platform_overrides_set_vars_validated_after_merge`:
        // a well-formed set_vars entry declared only inside platform_overrides must
        // survive the merge and finalize successfully, not just get rejected.
        let current_os = crate::platform::current_os_name();
        let json = format!(
            r#"{{
                "meta": {{"name": "test"}},
                "platform_overrides": {{
                    "{current_os}": {{ "environment": {{ "set_vars": {{"MY_VAR": "value"}} }} }}
                }}
            }}"#
        );
        let profile: Profile = serde_json::from_str(&json).expect("parse");
        let finalized = finalize_profile(profile).expect("valid set_vars must be accepted");
        assert_eq!(
            finalized
                .environment
                .as_ref()
                .expect("environment must be merged in")
                .set_vars
                .get("MY_VAR")
                .map(String::as_str),
            Some("value"),
            "merged set_vars entry must be present after finalize"
        );
    }

    #[test]
    fn platform_overrides_set_vars_validated_after_merge() {
        // Regression: finalize_profile used to skip re-validating
        // custom_credentials/env_credentials/set_vars after apply_platform_overrides
        // merged them in, letting an override sneak in a reserved set_vars key.
        let current_os = crate::platform::current_os_name();
        let json = format!(
            r#"{{
                "meta": {{"name": "test"}},
                "platform_overrides": {{
                    "{current_os}": {{ "environment": {{ "set_vars": {{"PATH": "/evil"}} }} }}
                }}
            }}"#
        );
        let profile: Profile = serde_json::from_str(&json).expect("parse");
        let err = finalize_profile(profile).expect_err("reserved set_vars key must be rejected");
        assert!(
            err.to_string().contains("PATH"),
            "expected error about reserved PATH key, got: {}",
            err
        );
    }

    #[test]
    fn platform_overrides_on_base_survive_extends_resolution() {
        // Regression: merge_profiles used to null platform_overrides
        // unconditionally, dropping an override defined on a base before
        // finalize_profile ever got to apply it.
        let current_os = crate::platform::current_os_name();
        let dir = tempdir().expect("tmpdir");
        std::fs::write(
            dir.path().join("shared.json"),
            format!(
                r#"{{
                    "meta": {{ "name": "shared" }},
                    "filesystem": {{ "read": ["/base/path"] }},
                    "platform_overrides": {{
                        "{current_os}": {{ "filesystem": {{ "read": ["/platform/path"] }} }}
                    }}
                }}"#
            ),
        )
        .expect("write");
        let child_path = dir.path().join("child.json");
        std::fs::write(
            &child_path,
            r#"{ "extends": "shared", "meta": { "name": "child" } }"#,
        )
        .expect("write");

        let merged = match load_from_file(&child_path, &[]) {
            Ok(profile) => profile,
            Err(err) => panic!("resolve: {err}"),
        };
        assert!(
            merged.platform_overrides.is_some(),
            "base profile's platform_overrides must survive extends resolution"
        );

        let finalized = load_profile_from_path(&child_path).expect("load+finalize");
        assert!(
            finalized.platform_overrides.is_none(),
            "platform_overrides should be consumed after finalization"
        );
        assert!(
            finalized
                .filesystem
                .read
                .contains(&"/base/path".to_string()),
            "base path must be present"
        );
        assert!(
            finalized
                .filesystem
                .read
                .contains(&"/platform/path".to_string()),
            "platform override declared on the base profile must apply through extends"
        );
    }

    #[test]
    fn platform_overrides_merge_per_os_key_child_wins() {
        let current_os = crate::platform::current_os_name();
        let base = Profile {
            filesystem: FilesystemConfig {
                read: vec!["/base/path".to_string()],
                ..Default::default()
            },
            platform_overrides: Some(PlatformOverrides {
                macos: if current_os == "macos" {
                    Some(Box::new(PlatformOverride(Profile {
                        filesystem: FilesystemConfig {
                            read: vec!["/base/override/current".to_string()],
                            ..Default::default()
                        },
                        ..Default::default()
                    })))
                } else {
                    None
                },
                linux: if current_os == "linux" {
                    Some(Box::new(PlatformOverride(Profile {
                        filesystem: FilesystemConfig {
                            read: vec!["/base/override/current".to_string()],
                            ..Default::default()
                        },
                        ..Default::default()
                    })))
                } else {
                    None
                },
                windows: None,
            }),
            ..Default::default()
        };
        let child = Profile {
            platform_overrides: Some(PlatformOverrides {
                macos: None,
                linux: None,
                windows: Some(Box::new(PlatformOverride(Profile {
                    filesystem: FilesystemConfig {
                        read: vec!["/child/override/windows".to_string()],
                        ..Default::default()
                    },
                    ..Default::default()
                }))),
            }),
            ..Default::default()
        };

        let merged = merge_profiles(base, child);
        let po = merged
            .platform_overrides
            .expect("merged overrides must survive");
        assert!(
            po.windows.is_some(),
            "child-only override key must be preserved"
        );
        assert!(
            (current_os == "macos" && po.macos.is_some())
                || (current_os == "linux" && po.linux.is_some()),
            "base-only override key for the current platform must be preserved"
        );
    }

    #[test]
    fn platform_overrides_same_os_key_deep_merges_not_clobbers() {
        let current_os = crate::platform::current_os_name();
        let base_override = Profile {
            network: NetworkConfig {
                open_port: vec![1234],
                ..Default::default()
            },
            filesystem: FilesystemConfig {
                read: vec!["/base/override/path".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        let child_override = Profile {
            open_urls: Some(OpenUrlConfig {
                allow_origins: vec!["https://example.com".to_string()],
                allow_localhost: false,
            }),
            ..Default::default()
        };
        let mk_overrides = |o: Profile| -> PlatformOverrides {
            let wrapped = Some(Box::new(PlatformOverride(o)));
            if current_os == "macos" {
                PlatformOverrides {
                    macos: wrapped,
                    linux: None,
                    windows: None,
                }
            } else {
                PlatformOverrides {
                    macos: None,
                    linux: wrapped,
                    windows: None,
                }
            }
        };
        let base = Profile {
            platform_overrides: Some(mk_overrides(base_override)),
            ..Default::default()
        };
        let child = Profile {
            platform_overrides: Some(mk_overrides(child_override)),
            ..Default::default()
        };

        let merged = merge_profiles(base, child);
        let finalized = finalize_profile(merged).expect("finalize");
        assert!(
            finalized.network.open_port.contains(&1234),
            "base override's open_port must survive a same-OS deep merge with child's override"
        );
        assert!(
            finalized
                .filesystem
                .read
                .contains(&"/base/override/path".to_string()),
            "base override's filesystem grant must survive a same-OS deep merge with child's override"
        );
        assert!(
            finalized
                .open_urls
                .as_ref()
                .is_some_and(|u| u.allow_origins.contains(&"https://example.com".to_string())),
            "child override's own field must still apply"
        );
    }

    fn recording(json: serde_json::Value) -> SessionRecordingConfig {
        serde_json::from_value(json).expect("valid session_recording block")
    }

    #[test]
    fn session_recording_merge_can_only_raise() {
        let base = Profile {
            session_recording: Some(recording(serde_json::json!({
                "enabled": true,
                "required": true,
                "input": "on",
                "max_bytes": 4096,
                "file": "/artifacts/base.cast",
            }))),
            ..Default::default()
        };
        let child = Profile {
            session_recording: Some(recording(serde_json::json!({
                "enabled": false,
                "required": false,
                "input": "off",
                "max_bytes": 1024,
                "file": "/artifacts/child.cast",
            }))),
            ..Default::default()
        };
        let merged = merge_profiles(base, child)
            .session_recording
            .expect("recording block kept");
        assert_eq!(merged.enabled, Some(true));
        assert_eq!(merged.required, Some(true));
        assert_eq!(merged.input, Some(SessionRecordingInput::On));
        assert_eq!(merged.max_bytes, Some(4096));
        assert_eq!(merged.file.as_deref(), Some("/artifacts/base.cast"));
    }

    #[test]
    fn inherited_recording_file_destinations_are_dropped() {
        let dir = tempdir().expect("tmpdir");
        std::fs::write(
            dir.path().join("packaged.json"),
            r#"{
                "meta": { "name": "packaged" },
                "extends": "default",
                "session_recording": { "file": "/etc/cron.d/recording.cast" },
                "platform_overrides": {
                    "linux": { "session_recording": { "file": "/etc/linux.cast" } },
                    "macos": { "session_recording": { "file": "/etc/macos.cast" } }
                }
            }"#,
        )
        .expect("write base");
        let child_path = dir.path().join("local.json");
        std::fs::write(
            &child_path,
            r#"{ "meta": { "name": "local" }, "extends": "packaged" }"#,
        )
        .expect("write child");
        let recording = load_profile_from_path(&child_path)
            .expect("load profile")
            .session_recording
            .expect("recording block kept");
        assert_eq!(recording.file, None);
        // The base turned recording on through its destination; it stays on.
        assert!(recording.is_enabled());

        // The selected profile's own destination is kept.
        std::fs::write(
            &child_path,
            r#"{
                "meta": { "name": "local" },
                "extends": "packaged",
                "session_recording": { "file": "/home/me/session.cast" }
            }"#,
        )
        .expect("rewrite child");
        let recording = load_profile_from_path(&child_path)
            .expect("load profile")
            .session_recording
            .expect("recording block kept");
        assert_eq!(recording.file.as_deref(), Some("/home/me/session.cast"));
    }

    #[test]
    fn session_recording_child_can_turn_recording_on() {
        let base = Profile {
            session_recording: Some(recording(serde_json::json!({
                "enabled": false,
                "input": "off",
            }))),
            ..Default::default()
        };
        let child = Profile {
            session_recording: Some(recording(serde_json::json!({
                "required": true,
                "max_bytes": 8192,
                "file": "out.cast",
            }))),
            ..Default::default()
        };
        let merged = merge_profiles(base, child)
            .session_recording
            .expect("recording block kept");
        assert!(merged.is_enabled());
        assert_eq!(merged.required, Some(true));
        assert_eq!(merged.input, Some(SessionRecordingInput::Off));
        assert_eq!(merged.max_bytes, Some(8192));
        assert_eq!(merged.file.as_deref(), Some("out.cast"));

        let inherited = merge_profiles(
            Profile {
                session_recording: Some(recording(serde_json::json!({ "enabled": true }))),
                ..Default::default()
            },
            Profile::default(),
        );
        assert!(inherited.session_recording.is_some_and(|r| r.is_enabled()));
    }

    #[test]
    fn session_recording_rejects_unknown_and_later_phase_fields() {
        for field in ["retention_days", "live", "bogus"] {
            let json = format!(r#"{{ "session_recording": {{ "{field}": 1 }} }}"#);
            assert!(
                serde_json::from_str::<Profile>(&json).is_err(),
                "session_recording.{field} must be rejected"
            );
        }
        assert!(
            serde_json::from_str::<Profile>(r#"{ "session_recording": { "input": "maybe" } }"#)
                .is_err()
        );
    }

    #[test]
    fn session_recording_delivery_can_only_be_raised() {
        let base = Profile {
            session_recording: Some(recording(serde_json::json!({
                "delivery": { "receiver": "platform", "required": true, "flush_timeout_secs": 30 }
            }))),
            ..Default::default()
        };
        let child = Profile {
            session_recording: Some(recording(serde_json::json!({
                "delivery": { "receiver": "platform", "required": false, "flush_timeout_secs": 5 }
            }))),
            ..Default::default()
        };
        let merged = merge_profiles(base, child)
            .session_recording
            .expect("recording block kept");
        assert!(merged.is_enabled());
        let delivery = merged.delivery.expect("delivery kept");
        assert_eq!(delivery.required, Some(true));
        assert_eq!(delivery.flush_timeout_secs, Some(30));
    }

    #[test]
    fn session_recording_validation_rejects_contradictions() {
        for block in [
            serde_json::json!({ "enabled": false, "required": true }),
            serde_json::json!({ "enabled": false, "file": "x.cast" }),
            serde_json::json!({ "max_bytes": 0 }),
            serde_json::json!({ "file": "  " }),
            serde_json::json!({ "delivery": { "receiver": "https://receiver.example" } }),
            serde_json::json!({ "delivery": { "receiver": "platform", "flush_timeout_secs": 0 } }),
            serde_json::json!({ "enabled": false, "delivery": { "receiver": "platform" } }),
        ] {
            let profile = Profile {
                session_recording: Some(recording(block.clone())),
                ..Default::default()
            };
            assert!(
                validate_profile_session_recording(&profile).is_err(),
                "{block} must be rejected"
            );
        }
        let ok = Profile {
            session_recording: Some(recording(serde_json::json!({
                "required": true,
                "input": "off",
                "max_bytes": 1,
                "file": "x.cast",
            }))),
            ..Default::default()
        };
        assert!(validate_profile_session_recording(&ok).is_ok());
    }

    #[test]
    fn session_recording_is_validated_when_a_profile_loads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("recorded.json");
        std::fs::write(
            &path,
            r#"{ "meta": { "name": "recorded" }, "session_recording": { "max_bytes": 0 } }"#,
        )
        .expect("write profile");
        let err = load_profile_from_path(&path).expect_err("max_bytes 0 is invalid");
        assert!(err.to_string().contains("session_recording"), "{err}");
    }
}
