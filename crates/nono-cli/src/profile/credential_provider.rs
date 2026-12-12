use super::Profile;
use nono::{NonoError, Result};
use serde::{Deserialize, Serialize};

/// Declarative provider used by mediated credential routes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialProviderDef {
    #[serde(rename = "type")]
    pub provider_type: CredentialProviderType,
    /// OAuth token endpoints whose responses must be captured before the
    /// sandboxed agent can persist real tokens.
    #[serde(default)]
    pub token_endpoints: Vec<CredentialProviderTokenEndpoint>,
    /// API origins where phantom tokens are resolved on egress.
    #[serde(default)]
    pub api_hosts: Vec<String>,
    /// Header the resolved credential is injected into on `api_hosts` egress.
    /// Defaults to `Authorization` (OAuth Bearer APIs). Vault, for example,
    /// needs `X-Vault-Token`.
    #[serde(default)]
    pub inject_header: Option<String>,
    /// Format applied to the resolved credential before injection; `{}` is the
    /// token. Defaults to `Bearer {}`. Use `{}` for a raw token (e.g. Vault).
    #[serde(default)]
    pub credential_format: Option<String>,
    /// cmd:// credential provider that owns token capture, resolution, and refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
    /// Optional provider-specific logout/session detection.
    #[serde(default)]
    pub credential_store: Option<CredentialProviderStore>,
    /// Optional human-invoked lifecycle commands. These are not run by capture.
    #[serde(default)]
    pub helpers: Option<CredentialProviderHelpers>,
    /// Whether the provider puts the session on a domain allowlist. Defaults
    /// to true: capture only covers a token exchange that reaches the token
    /// host through the proxy, and an open network lets the sandbox reach it
    /// another way. Set false only when sign-in happens outside the sandbox,
    /// so the sandbox holds nothing but phantoms; a sign-in started inside an
    /// open sandbox is then not protected.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub narrow_network: bool,
}

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialProviderType {
    OauthCapture,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialProviderTokenEndpoint {
    /// Origin serving the token endpoint, for example
    /// `https://platform.claude.com`.
    pub host: String,
    /// Absolute URL path of the token endpoint.
    pub path: String,
    /// JSON fields in the token response that carry real credentials.
    pub response_fields: CredentialProviderResponseFields,
    /// Request body encoding for refresh/exchange requests.
    #[serde(default)]
    pub request_body: CredentialProviderRequestBodyFormat,
    /// JSON request fields where phantom tokens must be resolved on refresh.
    #[serde(default)]
    pub request_nonce_fields: Vec<String>,
    /// Other exact paths on this token host that are forwarded unchanged:
    /// no capture, no phantom resolution, and token-shaped responses are
    /// still rejected. For client checks such as a reachability probe. Only
    /// honoured when no credential route serves the host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passthrough_paths: Vec<String>,
}

pub type CredentialProviderResponseFields = Vec<CredentialProviderResponseField>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialProviderResponseField {
    pub path: String,
    #[serde(default)]
    pub kind: CredentialProviderResponseFieldKind,
    /// Literal template for the visible phantom, `{}` standing in for the random
    /// body (e.g. `"sk-ant-oat01-{}"`), so a client that classifies a credential by
    /// sniffing a token prefix still recognises it. `kind: opaque` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialProviderResponseFieldKind {
    #[default]
    Opaque,
    Jwt,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialProviderRequestBodyFormat {
    #[default]
    Auto,
    Json,
    Form,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CredentialProviderStore {
    KeychainJson {
        service: String,
        #[serde(default)]
        account_candidates: Vec<String>,
        #[serde(default)]
        phantom_fields: Vec<String>,
    },
    FileJson {
        path: String,
        #[serde(default)]
        phantom_fields: Vec<String>,
    },
    CommandStatus {
        command: Vec<String>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialProviderHelpers {
    #[serde(default)]
    pub status: Vec<String>,
    #[serde(default)]
    pub login: Vec<String>,
    #[serde(default)]
    pub logout: Vec<String>,
}

/// Route binding for a declarative provider. The provider declares where
/// capture happens; the route declares how the sandbox sees the phantom.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRouteDef {
    pub name: String,
    pub provider: String,
    #[serde(default)]
    pub env_var: Option<String>,
    #[serde(default)]
    pub base_url_env_var: Option<String>,
    #[serde(default)]
    pub endpoint_policy: Option<nono_proxy::config::EndpointPolicyConfig>,
    /// Allow-listed classic WebSocket targets for this route. Each origin
    /// must be one of the provider's HTTPS `api_hosts`. Classic WebSockets
    /// imply HTTP/1.1 GET, so neither is configurable here.
    #[serde(default)]
    pub upgrades: Vec<CredentialWebSocketRuleDef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialWebSocketRuleDef {
    pub origin: String,
    pub path: String,
}

pub(super) fn validate_credential_provider_entries(profile: &Profile) -> Result<()> {
    for (name, provider) in &profile.credential_providers {
        validate_provider_name("credential_providers", name)?;
        match provider.provider_type {
            CredentialProviderType::OauthCapture => {}
        }
        if provider.token_endpoints.is_empty() {
            return Err(NonoError::ProfileParse(format!(
                "credential_providers.{name}.token_endpoints must not be empty"
            )));
        }
        if provider.api_hosts.is_empty() {
            return Err(NonoError::ProfileParse(format!(
                "credential_providers.{name}.api_hosts must not be empty"
            )));
        }
        for (index, endpoint) in provider.token_endpoints.iter().enumerate() {
            validate_provider_origin(
                &format!("credential_providers.{name}.token_endpoints[{index}].host"),
                &endpoint.host,
            )?;
            validate_provider_path(
                &format!("credential_providers.{name}.token_endpoints[{index}].path"),
                &endpoint.path,
            )?;
            if endpoint.response_fields.is_empty() {
                return Err(NonoError::ProfileParse(format!(
                    "credential_providers.{name}.token_endpoints[{index}].response_fields must not be empty"
                )));
            }
            for field in &endpoint.response_fields {
                validate_provider_field(
                    &format!(
                        "credential_providers.{name}.token_endpoints[{index}].response_fields.path"
                    ),
                    &field.path,
                )?;
                if let Some(template) = &field.format {
                    validate_provider_format(
                        &format!(
                            "credential_providers.{name}.token_endpoints[{index}].response_fields.format"
                        ),
                        template,
                        field.kind,
                    )?;
                }
            }
            // request_nonce_fields is only meaningful for refresh/exchange
            // flows that re-send a phantom in the request body. Capture-only
            // endpoints (e.g. Vault's OIDC callback, whose token is captured
            // from the response and later sent in a header) leave it empty.
            for field in &endpoint.request_nonce_fields {
                validate_provider_field(
                    &format!(
                        "credential_providers.{name}.token_endpoints[{index}].request_nonce_fields"
                    ),
                    field,
                )?;
            }
            for path in &endpoint.passthrough_paths {
                let label = format!(
                    "credential_providers.{name}.token_endpoints[{index}].passthrough_paths"
                );
                validate_provider_path(&label, path)?;
                // Matching ignores the query, so a query here could never match.
                if path.contains(['?', '#']) {
                    return Err(NonoError::ProfileParse(format!(
                        "{label} entries must be paths without a query or fragment"
                    )));
                }
                // A token endpoint must always be captured, never forwarded raw.
                if provider
                    .token_endpoints
                    .iter()
                    .any(|other| other.host == endpoint.host && other.path == *path)
                {
                    return Err(NonoError::ProfileParse(format!(
                        "{label} must not name a token endpoint path"
                    )));
                }
            }
        }
        for (index, api_host) in provider.api_hosts.iter().enumerate() {
            validate_provider_origin(
                &format!("credential_providers.{name}.api_hosts[{index}]"),
                api_host,
            )?;
        }
        // A custom injection format must carry the `{}` token placeholder, or
        // the redemption route would inject a constant header that never
        // contains the resolved credential.
        if provider
            .credential_format
            .as_deref()
            .is_some_and(|format| !format.contains("{}"))
        {
            return Err(NonoError::ProfileParse(format!(
                "credential_providers.{name}.credential_format must contain the '{{}}' token placeholder"
            )));
        }
        // Same raw header-value path as the header name; reject control chars
        // to prevent header injection.
        if provider
            .credential_format
            .as_deref()
            .is_some_and(|format| format.bytes().any(|b| b.is_ascii_control() && b != b'\t'))
        {
            return Err(NonoError::ProfileParse(format!(
                "credential_providers.{name}.credential_format must not contain control characters"
            )));
        }
        if provider
            .inject_header
            .as_deref()
            .is_some_and(|header| !nono_proxy::config::is_http_header_token(header))
        {
            return Err(NonoError::ProfileParse(format!(
                "credential_providers.{name}.inject_header must be a valid HTTP header name (RFC 7230 token)"
            )));
        }
        if let Some(store) = &provider.credential_store {
            validate_credential_provider_store(name, store)?;
        }
        if let Some(helpers) = &provider.helpers {
            validate_optional_helper_command(name, "status", &helpers.status)?;
            validate_optional_helper_command(name, "login", &helpers.login)?;
            validate_optional_helper_command(name, "logout", &helpers.logout)?;
        }
    }

    let mut seen_routes = std::collections::HashSet::new();
    for route in &profile.credential_routes {
        validate_provider_name("credential_routes.name", &route.name)?;
        if !seen_routes.insert(route.name.clone()) {
            return Err(NonoError::ProfileParse(format!(
                "credential_routes contains duplicate route name '{}'",
                route.name
            )));
        }
        validate_provider_name("credential_routes.provider", &route.provider)?;
        if let Some(env_var) = &route.env_var {
            nono::validate_destination_env_var(env_var).map_err(|err| {
                NonoError::ProfileParse(format!(
                    "credential_routes.{} has invalid env_var '{}': {err}",
                    route.name, env_var
                ))
            })?;
        }
        if let Some(env_var) = &route.base_url_env_var {
            nono::validate_destination_env_var(env_var).map_err(|err| {
                NonoError::ProfileParse(format!(
                    "credential_routes.{} has invalid base_url_env_var '{}': {err}",
                    route.name, env_var
                ))
            })?;
        }
    }

    Ok(())
}

fn validate_credential_provider_references(profile: &Profile) -> Result<()> {
    for route in &profile.credential_routes {
        let Some(provider) = profile.credential_providers.get(&route.provider) else {
            return Err(NonoError::ProfileParse(format!(
                "credential_routes.{} references unknown credential provider '{}'",
                route.name, route.provider
            )));
        };
        if let Some(policy) = &route.endpoint_policy
            && policy
                .deny
                .iter()
                .chain(&policy.approve)
                .chain(&policy.allow)
                .any(|r| r.operations.is_some())
        {
            return Err(NonoError::ProfileParse(format!(
                "credential_routes.{}.endpoint_policy 'operations' is only valid on aws_auth credentials",
                route.name
            )));
        }
        for (index, rule) in route.upgrades.iter().enumerate() {
            let context = format!("credential_routes.{}.upgrades[{index}]", route.name);
            validate_provider_origin(&format!("{context}.origin"), &rule.origin)?;
            validate_provider_path(&format!("{context}.path"), &rule.path)?;
            if !provider.api_hosts.iter().any(|host| host == &rule.origin) {
                return Err(NonoError::ProfileParse(format!(
                    "{context}.origin '{}' is not in provider '{}'.api_hosts",
                    rule.origin, route.provider
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn validate_credential_provider_resolved(profile: &Profile) -> Result<()> {
    validate_credential_provider_entries(profile)?;
    validate_credential_provider_references(profile)?;
    for (provider, config) in &profile.credential_providers {
        if let Some(reference) = &config.store {
            let name = oauth_store_name(reference)?;
            let entry = profile.credential_capture.get(name).ok_or_else(|| {
                NonoError::ProfileParse(format!(
                    "credential_providers.{provider}.store references unknown credential_capture entry '{name}'"
                ))
            })?;
            validate_token_store_entry(name, entry)?;
        }
    }
    Ok(())
}

pub(crate) fn oauth_store_name(reference: &str) -> Result<&str> {
    nono::keystore::validate_cmd_uri(reference).map_err(|_| {
        NonoError::ProfileParse(
            "OAuth store must be a valid cmd:// credential_capture reference".into(),
        )
    })?;
    reference
        .strip_prefix("cmd://")
        .ok_or_else(|| NonoError::ProfileParse("OAuth store must use cmd://".into()))
}

pub(crate) fn validate_token_store_entry<'a>(
    name: &str,
    entry: &'a super::CredentialCaptureEntry,
) -> Result<&'a super::CredentialCaptureProvider> {
    if let Some(provider) = &entry.provider
        && !provider.command.is_empty()
        && entry.command.is_empty()
        && entry.interaction.is_none()
        && entry.stdin == super::CredentialCaptureStdinMode::Null
        && entry.output == super::CredentialCaptureOutput::default()
        && entry.cache_path_regex.is_none()
    {
        return Ok(provider);
    }
    Err(NonoError::ProfileParse(format!(
        "OAuth store credential_capture.{name} requires provider.command and supports timeout and cache TTL settings"
    )))
}

fn validate_credential_provider_store(
    provider_name: &str,
    store: &CredentialProviderStore,
) -> Result<()> {
    match store {
        CredentialProviderStore::KeychainJson {
            service,
            account_candidates,
            phantom_fields,
        } => {
            validate_provider_field(
                &format!("credential_providers.{provider_name}.credential_store.service"),
                service,
            )?;
            if account_candidates.is_empty() {
                return Err(NonoError::ProfileParse(format!(
                    "credential_providers.{provider_name}.credential_store.account_candidates must not be empty"
                )));
            }
            for candidate in account_candidates {
                validate_provider_field(
                    &format!(
                        "credential_providers.{provider_name}.credential_store.account_candidates"
                    ),
                    candidate,
                )?;
            }
            validate_phantom_fields(provider_name, phantom_fields)?;
        }
        CredentialProviderStore::FileJson {
            path,
            phantom_fields,
        } => {
            validate_provider_field(
                &format!("credential_providers.{provider_name}.credential_store.path"),
                path,
            )?;
            validate_phantom_fields(provider_name, phantom_fields)?;
        }
        CredentialProviderStore::CommandStatus { command } => {
            validate_required_helper_command(provider_name, "credential_store.command", command)?;
        }
    }
    Ok(())
}

fn validate_phantom_fields(provider_name: &str, fields: &[String]) -> Result<()> {
    if fields.is_empty() {
        return Err(NonoError::ProfileParse(format!(
            "credential_providers.{provider_name}.credential_store.phantom_fields must not be empty"
        )));
    }
    for field in fields {
        validate_provider_field(
            &format!("credential_providers.{provider_name}.credential_store.phantom_fields"),
            field,
        )?;
    }
    Ok(())
}

/// A JWT phantom's shape is already fixed by its three segments, so a `format`
/// there would have nothing to shape.
fn validate_provider_format(
    context: &str,
    template: &str,
    kind: CredentialProviderResponseFieldKind,
) -> Result<()> {
    if kind != CredentialProviderResponseFieldKind::Opaque {
        return Err(NonoError::ProfileParse(format!(
            "{context} is only valid with kind 'opaque'"
        )));
    }
    nono_proxy::token::PhantomTemplate::parse(template)
        .map_err(|err| NonoError::ProfileParse(format!("{context} {err}")))?;
    Ok(())
}

fn validate_optional_helper_command(
    provider_name: &str,
    helper_name: &str,
    command: &[String],
) -> Result<()> {
    if command.is_empty() {
        return Ok(());
    }
    validate_required_helper_command(provider_name, helper_name, command)
}

fn validate_required_helper_command(
    provider_name: &str,
    helper_name: &str,
    command: &[String],
) -> Result<()> {
    if command.is_empty() {
        return Err(NonoError::ProfileParse(format!(
            "credential_providers.{provider_name}.helpers.{helper_name} must not be empty"
        )));
    }
    for part in command {
        if part.is_empty() || part.contains('\0') {
            return Err(NonoError::ProfileParse(format!(
                "credential_providers.{provider_name}.helpers.{helper_name} contains an empty or NUL-bearing argument"
            )));
        }
    }
    Ok(())
}

fn validate_provider_name(context: &str, name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(NonoError::ProfileParse(format!(
            "{context} entry '{name}' must contain only alphanumeric characters, underscores, and hyphens"
        )));
    }
    Ok(())
}

fn validate_provider_origin(context: &str, origin: &str) -> Result<()> {
    if origin.trim().is_empty() || origin.contains('\0') {
        return Err(NonoError::ProfileParse(format!(
            "{context} must be non-empty and must not contain NUL"
        )));
    }
    let parsed = url::Url::parse(origin).map_err(|err| {
        NonoError::ProfileParse(format!(
            "{context} '{origin}' is not a valid URL origin: {err}"
        ))
    })?;
    if parsed.scheme() != "https" {
        return Err(NonoError::ProfileParse(format!(
            "{context} '{origin}' must use https"
        )));
    }
    if parsed.host_str().is_none() {
        return Err(NonoError::ProfileParse(format!(
            "{context} '{origin}' must include a host"
        )));
    }
    if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(NonoError::ProfileParse(format!(
            "{context} '{origin}' must be an origin without path, query, or fragment"
        )));
    }
    Ok(())
}

fn validate_provider_path(context: &str, path: &str) -> Result<()> {
    if path.is_empty() || path.contains('\0') || !path.starts_with('/') {
        return Err(NonoError::ProfileParse(format!(
            "{context} must be a non-empty absolute path and must not contain NUL"
        )));
    }
    Ok(())
}

fn validate_provider_field(context: &str, field: &str) -> Result<()> {
    if field.trim().is_empty() || field.contains('\0') {
        return Err(NonoError::ProfileParse(format!(
            "{context} entries must be non-empty and must not contain NUL"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider_with(inject_header: Option<&str>, credential_format: Option<&str>) -> Profile {
        let mut profile = Profile::default();
        profile.credential_providers.insert(
            "vault_oidc".to_string(),
            CredentialProviderDef {
                provider_type: CredentialProviderType::OauthCapture,
                token_endpoints: vec![CredentialProviderTokenEndpoint {
                    host: "https://vault.example.com".to_string(),
                    path: "/v1/auth/oidc/oidc/callback".to_string(),
                    response_fields: vec![CredentialProviderResponseField {
                        path: "auth.client_token".to_string(),
                        kind: CredentialProviderResponseFieldKind::Opaque,
                        format: None,
                    }],
                    request_body: CredentialProviderRequestBodyFormat::Auto,
                    // Capture-only endpoint: intentionally no request_nonce_fields.
                    request_nonce_fields: vec![],
                    passthrough_paths: Vec::new(),
                }],
                api_hosts: vec!["https://vault.example.com".to_string()],
                inject_header: inject_header.map(str::to_string),
                credential_format: credential_format.map(str::to_string),
                store: None,
                credential_store: None,
                helpers: None,
                narrow_network: true,
            },
        );
        profile
    }

    #[test]
    fn local_https_token_origins_are_valid() {
        // proxy_runtime's loopback grant checks rely on these being accepted.
        for origin in ["https://localhost.:8443", "https://127.0.0.1:8443"] {
            let mut profile = provider_with(None, None);
            for provider in profile.credential_providers.values_mut() {
                provider.token_endpoints[0].host = origin.to_string();
            }
            validate_credential_provider_entries(&profile).expect(origin);
        }
    }

    #[test]
    fn credential_format_without_placeholder_is_rejected() {
        let profile = provider_with(Some("X-Vault-Token"), Some("Bearer"));
        let err = validate_credential_provider_entries(&profile).expect_err("must reject");
        assert!(
            err.to_string().contains("credential_format"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn credential_format_with_control_chars_is_rejected() {
        for bad in [
            "{}\r\nEvil: 1",
            "Bearer {}\n",
            "{}\0",
            "{}\x01",
            "{}\x0b",
            "{}\x0c",
            "{}\x7f",
        ] {
            let profile = provider_with(Some("X-Vault-Token"), Some(bad));
            let err = validate_credential_provider_entries(&profile)
                .expect_err(&format!("must reject format {bad:?}"));
            assert!(
                err.to_string().contains("credential_format"),
                "unexpected error for {bad:?}: {err}"
            );
        }
        // Horizontal tab is a legal field-value character.
        let ok = provider_with(Some("X-Vault-Token"), Some("Bearer\t{}"));
        validate_credential_provider_entries(&ok).expect("tab is allowed");
    }

    #[test]
    fn invalid_inject_header_is_rejected() {
        for bad in ["", "  ", "X Vault Token", "X-Vault-Token:", "X\r\nEvil"] {
            let profile = provider_with(Some(bad), Some("{}"));
            let err = validate_credential_provider_entries(&profile)
                .expect_err(&format!("must reject header {bad:?}"));
            assert!(
                err.to_string().contains("inject_header"),
                "unexpected error for {bad:?}: {err}"
            );
        }
    }

    #[test]
    fn custom_header_and_capture_only_endpoint_ok() {
        // Raw-token header + empty request_nonce_fields (capture-only) is valid.
        let profile = provider_with(Some("X-Vault-Token"), Some("{}"));
        validate_credential_provider_entries(&profile).expect("valid provider");
    }

    #[test]
    fn passthrough_paths_are_validated() {
        let with_paths = |paths: &[&str]| {
            let mut profile = provider_with(None, None);
            if let Some(provider) = profile.credential_providers.get_mut("vault_oidc") {
                provider.token_endpoints[0].passthrough_paths =
                    paths.iter().map(|path| path.to_string()).collect();
            }
            profile
        };

        validate_credential_provider_entries(&with_paths(&["/v1/sys/health"]))
            .expect("plain path is allowed");
        let err =
            validate_credential_provider_entries(&with_paths(&["/v1/auth/oidc/oidc/callback"]))
                .expect_err("token endpoint path must be rejected");
        assert!(
            err.to_string()
                .contains("must not name a token endpoint path")
        );
        for invalid in ["", "v1/sys/health", "/v1/sys/health?x=1"] {
            validate_credential_provider_entries(&with_paths(&[invalid]))
                .expect_err("invalid passthrough path must be rejected");
        }
    }

    #[test]
    fn credential_route_operations_are_rejected() {
        let mut profile = provider_with(Some("X-Vault-Token"), Some("{}"));
        profile.credential_routes.push(CredentialRouteDef {
            name: "vault".to_string(),
            provider: "vault_oidc".to_string(),
            env_var: None,
            base_url_env_var: None,
            endpoint_policy: Some(nono_proxy::config::EndpointPolicyConfig {
                allow: vec![nono_proxy::config::EndpointPolicyRule {
                    method: "POST".to_string(),
                    path: "/".into(),
                    backend: None,
                    reason: None,
                    timeout_secs: None,
                    operations: Some(vec!["Describe*".to_string()]),
                }],
                ..Default::default()
            }),
            upgrades: vec![],
        });
        let err = validate_credential_provider_references(&profile).expect_err("must reject");
        assert!(err.to_string().contains("operations"), "{err}");
    }
}
