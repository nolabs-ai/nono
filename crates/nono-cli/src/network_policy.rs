//! Network policy resolver
//!
//! Parses `network-policy.json` and resolves named groups into flat host
//! lists and credential route configurations for the proxy.

use crate::profile::CustomCredentialDef;
use nono::{NonoError, Result};
use nono_proxy::config::{
    ENDPOINT_ROUTE_PREFIX, EndpointRule, InjectMode, ProxyConfig, RouteConfig,
};
use serde::Deserialize;
use std::collections::HashMap;
use tracing::debug;

// ============================================================================
// JSON schema types
// ============================================================================

/// Root network policy file structure
#[derive(Debug, Clone, Deserialize)]
pub struct NetworkPolicy {
    #[allow(dead_code)]
    pub meta: NetworkPolicyMeta,
    pub groups: HashMap<String, NetworkGroup>,
    #[serde(default)]
    pub profiles: HashMap<String, NetworkProfileDef>,
    #[serde(default)]
    pub credentials: HashMap<String, CredentialDef>,
}

/// Network policy metadata
#[derive(Debug, Clone, Deserialize)]
pub struct NetworkPolicyMeta {
    #[allow(dead_code)]
    pub version: u64,
    #[allow(dead_code)]
    pub schema_version: String,
}

/// A named group of allowed hosts
#[derive(Debug, Clone, Deserialize)]
pub struct NetworkGroup {
    #[allow(dead_code)]
    pub description: String,
    /// Exact hostname matches
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Wildcard suffix matches (e.g., ".googleapis.com")
    #[serde(default)]
    pub suffixes: Vec<String>,
}

/// A network profile composing groups and optional credentials
#[derive(Debug, Clone, Deserialize)]
pub struct NetworkProfileDef {
    pub groups: Vec<String>,
    /// Credential services to automatically enable with this profile
    #[serde(default)]
    pub credentials: Vec<String>,
}

/// A credential route definition
#[derive(Debug, Clone, Deserialize)]
pub struct CredentialDef {
    pub upstream: String,
    /// Keystore account name. Defaults to the service name (the map key)
    /// if not specified, so the keychain account matches the credential name.
    #[serde(default)]
    pub credential_key: Option<String>,
    #[serde(default = "default_inject_header")]
    pub inject_header: String,
    /// Same as the proxy route field: if set, used as-is; if omitted, `Bearer {}` for `Authorization` (case-insensitive), else `{}`.
    #[serde(default)]
    pub credential_format: Option<String>,
    /// Explicit environment variable name for the phantom token.
    ///
    /// Required when `credential_key` is a URI manager reference (`env://`,
    /// `op://`, `apple-password://`, `file://`), since uppercasing those
    /// produces nonsensical env var names. When `None`, the proxy derives
    /// the env var from `credential_key.to_uppercase()`.
    #[serde(default)]
    pub env_var: Option<String>,

    /// Optional L7 endpoint rules for method+path filtering.
    /// When non-empty, only matching method+path combinations are allowed.
    #[serde(default)]
    pub endpoint_rules: Vec<EndpointRule>,
}

fn default_inject_header() -> String {
    "Authorization".to_string()
}

// ============================================================================
// Resolution
// ============================================================================

/// Resolved network policy: flat host lists and credential routes
#[derive(Debug, Clone)]
pub struct ResolvedNetworkPolicy {
    /// All allowed hostnames (exact match)
    pub hosts: Vec<String>,
    /// All allowed hostname suffixes (wildcard match)
    pub suffixes: Vec<String>,
    /// Credential routes for reverse proxy mode
    pub routes: Vec<RouteConfig>,
    /// Credential service names from the profile (to be resolved later)
    pub profile_credentials: Vec<String>,
}

/// Load network policy from JSON string
pub fn load_network_policy(json: &str) -> Result<NetworkPolicy> {
    serde_json::from_str(json)
        .map_err(|e| NonoError::ConfigParse(format!("Failed to parse network-policy.json: {}", e)))
}

/// Resolve a network profile name into flat host lists and routes.
///
/// Merges all groups referenced by the profile into a single set of
/// allowed hosts and suffixes. Deduplicates entries. Also returns
/// any credentials bundled with the profile.
pub fn resolve_network_profile(
    policy: &NetworkPolicy,
    profile_name: &str,
) -> Result<ResolvedNetworkPolicy> {
    let profile = policy.profiles.get(profile_name).ok_or_else(|| {
        NonoError::ConfigParse(format!(
            "Network profile '{}' not found in policy",
            profile_name
        ))
    })?;

    let mut resolved = resolve_groups(policy, &profile.groups)?;
    resolved.profile_credentials = profile.credentials.clone();
    Ok(resolved)
}

/// Resolve a list of group names into flat host lists.
pub fn resolve_groups(
    policy: &NetworkPolicy,
    group_names: &[String],
) -> Result<ResolvedNetworkPolicy> {
    let mut hosts = Vec::new();
    let mut suffixes = Vec::new();

    for name in group_names {
        let group = policy.groups.get(name).ok_or_else(|| {
            NonoError::ConfigParse(format!("Network group '{}' not found in policy", name))
        })?;
        debug!(
            "Resolving network group: {} ({} hosts, {} suffixes)",
            name,
            group.hosts.len(),
            group.suffixes.len()
        );
        hosts.extend(group.hosts.clone());
        suffixes.extend(group.suffixes.clone());
    }

    // Deduplicate
    hosts.sort();
    hosts.dedup();
    suffixes.sort();
    suffixes.dedup();

    Ok(ResolvedNetworkPolicy {
        hosts,
        suffixes,
        routes: Vec::new(),
        profile_credentials: Vec::new(),
    })
}

/// Resolve credential definitions into proxy RouteConfig entries.
///
/// Merges custom credentials from the profile with built-in credentials from
/// the network policy. Custom credentials take precedence (allowing overrides).
///
/// Only includes credentials whose service name is in the given list.
/// If `service_names` is empty, returns no routes (no credential injection).
///
/// Returns an error if any requested service name is not defined in either
/// the custom credentials or the built-in policy.
pub fn resolve_credentials(
    policy: &NetworkPolicy,
    service_names: &[String],
    custom_credentials: &HashMap<String, CustomCredentialDef>,
) -> Result<Vec<RouteConfig>> {
    // Build the full set of names to resolve from explicitly requested
    // credentials. `custom_credentials` defines route templates, but does not
    // enable them on its own.
    let mut all_names: Vec<String> = Vec::new();
    for name in service_names {
        if !all_names.contains(name) {
            all_names.push(name.clone());
        }
    }

    if all_names.is_empty() {
        return Ok(Vec::new());
    }

    // Validate all explicitly requested services exist in either custom or built-in.
    // custom_credentials keys are always valid by definition.
    for name in service_names {
        if !custom_credentials.contains_key(name) && !policy.credentials.contains_key(name) {
            let mut available: Vec<_> = policy.credentials.keys().cloned().collect();
            available.extend(custom_credentials.keys().cloned());
            available.sort();
            available.dedup();
            return Err(NonoError::ConfigParse(format!(
                "Unknown credential service '{}'. Available: {:?}",
                name, available
            )));
        }
    }

    let intercept_ca_env_vars = nono_proxy::config::default_intercept_ca_env_vars();
    let mut routes = Vec::new();

    for name in &all_names {
        // Custom credentials take precedence over built-in.
        // Note: Custom credentials are already validated at profile load time
        // in profile/mod.rs::validate_profile_custom_credentials(), so we don't
        // need to re-validate here.
        if let Some(cred) = custom_credentials.get(name) {
            // `env://NAME` with no explicit `env_var` derives `NAME` as its
            // phantom destination. Validate the derived name here and leave
            // `env_var` unset, so the proxy derives the same name and its
            // startup validation can also check runtime TLS CA env names.
            let env_var = cred.env_var.clone();
            if env_var.is_none()
                && let Some(key) = cred.credential_key.as_deref()
                && nono::keystore::is_env_uri(key)
            {
                let derived = nono_proxy::config::derive_env_var_name(None, Some(key))
                    .map_err(|e| {
                        NonoError::ConfigParse(format!("custom credential '{}': {}", name, e))
                    })?
                    .ok_or_else(|| {
                        NonoError::ConfigParse(format!(
                            "custom credential '{}' could not derive an env var from '{}'",
                            name, key
                        ))
                    })?;
                if nono_proxy::config::is_reserved_proxy_env_var(&derived, &intercept_ca_env_vars) {
                    return Err(NonoError::ConfigParse(format!(
                        "custom credential '{}': env:// credential derives reserved env var '{}'",
                        name, derived
                    )));
                }
            }

            // Validate env_var against dangerous variable blocklist
            if let Some(ref env_var_name) = env_var {
                nono::validate_destination_env_var(env_var_name).map_err(|e| {
                    NonoError::ConfigParse(format!(
                        "custom credential '{}' has invalid env_var: {}",
                        name, e
                    ))
                })?;
            }

            let oauth2 = cred.auth.clone();

            routes.push(RouteConfig {
                prefix: name.clone(),
                upstream: cred.upstream.clone(),
                credential_key: cred.credential_key.clone(),
                redeem_phantoms: cred.redeem_phantoms.clone(),
                inject_mode: cred.inject_mode.clone(),
                inject_header: cred.inject_header.clone(),
                credential_format: cred.credential_format.clone(),
                path_pattern: cred.path_pattern.clone(),
                path_replacement: cred.path_replacement.clone(),
                query_param_name: cred.query_param_name.clone(),
                proxy: cred.proxy.clone(),
                env_var,
                phantom_format: cred.phantom_format.clone(),
                endpoint_rules: cred.endpoint_rules.clone(),
                endpoint_policy: cred.endpoint_policy.clone(),
                tls_ca: cred
                    .tls_ca
                    .as_deref()
                    .map(|p| {
                        crate::policy::expand_path(p).map(|pb| pb.to_string_lossy().into_owned())
                    })
                    .transpose()?,
                tls_client_cert: cred
                    .tls_client_cert
                    .as_deref()
                    .map(|p| {
                        crate::policy::expand_path(p).map(|pb| pb.to_string_lossy().into_owned())
                    })
                    .transpose()?,
                tls_client_key: cred
                    .tls_client_key
                    .as_deref()
                    .map(|p| {
                        crate::policy::expand_path(p).map(|pb| pb.to_string_lossy().into_owned())
                    })
                    .transpose()?,
                oauth2,
                aws_auth: cred.aws_auth.clone(),
                spiffe: cred.spiffe.clone(),
                upgrades: vec![],
                rate_limit: cred.rate_limit.clone(),
            });
        } else if let Some(cred) = policy.credentials.get(name) {
            // Validate env_var against dangerous variable blocklist
            if let Some(ref env_var) = cred.env_var {
                nono::validate_destination_env_var(env_var).map_err(|e| {
                    NonoError::ConfigParse(format!(
                        "credential '{}' has invalid env_var: {}",
                        name, e
                    ))
                })?;
            }
            // Built-in credentials always use header mode.
            // credential_key defaults to the service name if not set.
            let key = cred.credential_key.clone().unwrap_or_else(|| name.clone());
            routes.push(RouteConfig {
                prefix: name.clone(),
                upstream: cred.upstream.clone(),
                credential_key: Some(key),
                redeem_phantoms: Vec::new(),
                inject_mode: InjectMode::Header,
                inject_header: cred.inject_header.clone(),
                credential_format: cred.credential_format.clone(),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                proxy: None,
                env_var: cred.env_var.clone(),
                phantom_format: None,
                endpoint_rules: cred.endpoint_rules.clone(),
                endpoint_policy: None,
                tls_ca: None, // Built-in credentials don't support custom CAs
                tls_client_cert: None,
                tls_client_key: None,
                oauth2: None,
                aws_auth: None,
                spiffe: None,
                upgrades: vec![],
                rate_limit: None,
            });
        }
        // We already validated existence above, so this else branch won't be hit
    }

    nono_proxy::server::validate_phantom_formats(&routes, &intercept_ca_env_vars)
        .map_err(|e| NonoError::ConfigParse(e.to_string()))?;

    Ok(routes)
}

/// Build a complete `ProxyConfig` from a resolved network policy.
///
/// Combines resolved hosts/suffixes with credential routes and optional
/// CLI overrides (extra hosts and denied hosts).
pub fn build_proxy_config(
    resolved: &ResolvedNetworkPolicy,
    extra_hosts: &[String],
    denied_hosts: &[String],
) -> ProxyConfig {
    let mut allowed_hosts = resolved.hosts.clone();
    // Convert suffixes to wildcard format for the proxy filter
    for suffix in &resolved.suffixes {
        let wildcard = if suffix.starts_with('.') {
            format!("*{}", suffix)
        } else {
            format!("*.{}", suffix)
        };
        allowed_hosts.push(wildcard);
    }
    // Add CLI override hosts
    allowed_hosts.extend(extra_hosts.iter().cloned());

    ProxyConfig {
        allowed_hosts,
        denied_hosts: denied_hosts.to_vec(),
        routes: resolved.routes.clone(),
        ..Default::default()
    }
}

/// Expand `--deny-domain` entries: if an entry matches a group name in the
/// network policy, expand it to the group's hosts and suffixes. Otherwise
/// treat it as a literal hostname.
///
/// Unlike [`expand_proxy_allow`], `host:port` is kept intact — stripping it
/// would widen a deny to every port on that host.
pub fn expand_proxy_deny(policy: &NetworkPolicy, entries: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    for entry in entries {
        if let Some(group) = policy.groups.get(entry.as_str()) {
            result.extend(group.hosts.clone());
            for suffix in &group.suffixes {
                let wildcard = if suffix.starts_with('.') {
                    format!("*{}", suffix)
                } else {
                    format!("*.{}", suffix)
                };
                result.push(wildcard);
            }
        } else {
            result.push(entry.clone());
        }
    }
    result
}

/// Expand `--allow-domain` entries: if an entry matches a group name in the
/// network policy, expand it to the group's hosts and suffixes. Otherwise
/// treat it as a literal hostname.
pub fn expand_proxy_allow(policy: &NetworkPolicy, entries: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    for entry in entries {
        if let Some(group) = policy.groups.get(entry.as_str()) {
            result.extend(group.hosts.clone());
            for suffix in &group.suffixes {
                let wildcard = if suffix.starts_with('.') {
                    format!("*{}", suffix)
                } else {
                    format!("*.{}", suffix)
                };
                result.push(wildcard);
            }
        } else {
            // Strip optional :port suffix — the proxy host filter matches
            // hostnames only, even if user input includes host:port syntax.
            let host = entry
                .rsplit_once(':')
                .and_then(|(h, p)| p.parse::<u16>().ok().map(|_| h))
                .unwrap_or(entry.as_str());
            result.push(host.to_string());
        }
    }
    result
}

/// Check if a domain is a loopback address (localhost, 127.x.x.x, ::1).
fn is_loopback_domain(domain: &str) -> bool {
    domain == "localhost"
        || domain
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
        || domain
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Partition `allow_domain` entries into plain hostnames (for CONNECT tunnel)
/// and endpoint-restricted routes (for TLS-intercepted L7 filtering).
///
/// Plain entries are expanded through the network policy (group resolution,
/// port stripping). Entries with endpoint rules produce `RouteConfig` objects
/// that the proxy will TLS-intercept.
pub fn partition_allow_domain(
    policy: &NetworkPolicy,
    entries: &[crate::profile::AllowDomainEntry],
) -> Result<(Vec<String>, Vec<RouteConfig>)> {
    let mut plain_hosts = Vec::new();
    let mut endpoint_routes = Vec::new();

    for entry in entries {
        match entry {
            crate::profile::AllowDomainEntry::Plain(host) => {
                let expanded = expand_proxy_allow(policy, std::slice::from_ref(host));
                plain_hosts.extend(expanded);
            }
            crate::profile::AllowDomainEntry::WithEndpoints {
                domain,
                endpoints,
                endpoint_policy,
            } => {
                if !entry.has_endpoint_restrictions() {
                    let expanded = expand_proxy_allow(policy, std::slice::from_ref(domain));
                    plain_hosts.extend(expanded);
                } else {
                    if domain.is_empty() {
                        return Err(NonoError::ConfigParse(
                            "allow_domain entry with endpoints must have a non-empty domain"
                                .to_string(),
                        ));
                    }
                    if !endpoints.is_empty() && endpoint_policy.is_some() {
                        return Err(NonoError::ConfigParse(format!(
                            "allow_domain entry '{domain}' sets both endpoints and endpoint_policy; use one"
                        )));
                    }
                    let prefix = format!("{ENDPOINT_ROUTE_PREFIX}{domain}");
                    let scheme = if is_loopback_domain(domain) {
                        "http"
                    } else {
                        "https"
                    };
                    endpoint_routes.push(RouteConfig {
                        prefix,
                        upstream: format!("{}://{}", scheme, domain),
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
                        endpoint_rules: endpoints.clone(),
                        endpoint_policy: endpoint_policy
                            .as_ref()
                            .map(crate::profile::AllowDomainEndpointPolicy::to_proxy),
                        tls_ca: None,
                        tls_client_cert: None,
                        tls_client_key: None,
                        oauth2: None,
                        aws_auth: None,
                        spiffe: None,
                        upgrades: vec![],
                        rate_limit: None,
                    });
                }
            }
        }
    }

    Ok((plain_hosts, endpoint_routes))
}

/// Warn about `:port` suffixes on **allow**-side entries only.
///
/// `expand_proxy_allow` still strips ports (see its doc comment for the
/// compatibility reason), so a port on an allow entry is genuinely ignored
/// and worth flagging. Deny entries are not affected: `expand_proxy_deny`
/// preserves the port and the filter honors it, so callers must not route
/// `deny_domain`/`--deny-domain` entries through this function.
pub fn collect_allow_domain_port_warnings(entries: &[String], source: &str) -> Vec<String> {
    entries
        .iter()
        .filter_map(|entry| {
            entry
                .rsplit_once(':')
                .and_then(|(_host, port)| port.parse::<u16>().ok())
                .map(|_| {
                    format!(
                        "{source} entry '{entry}' includes a :port suffix. nono now ignores ports in allow-domain rules and only applies hostname filtering through the proxy."
                    )
                })
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::embedded::embedded_network_policy_json;

    #[test]
    fn test_load_embedded_network_policy() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        assert!(!policy.groups.is_empty());
        assert!(!policy.profiles.is_empty());
    }

    #[test]
    fn test_resolve_developer_profile() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        let resolved = resolve_network_profile(&policy, "developer").unwrap();
        assert!(!resolved.hosts.is_empty());
        // Should include known LLM API hosts
        assert!(resolved.hosts.contains(&"api.openai.com".to_string()));
        assert!(resolved.hosts.contains(&"api.anthropic.com".to_string()));
        // Nix substitutes and channel refetches go through the binary cache
        assert!(resolved.hosts.contains(&"cache.nixos.org".to_string()));
    }

    #[test]
    fn test_resolve_minimal_profile() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        let resolved = resolve_network_profile(&policy, "minimal").unwrap();
        // Minimal only has llm_apis
        assert!(resolved.hosts.contains(&"api.openai.com".to_string()));
        // Should not have package registries
        assert!(!resolved.hosts.contains(&"registry.npmjs.org".to_string()));
    }

    #[test]
    fn test_resolve_nonexistent_profile() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        assert!(resolve_network_profile(&policy, "nonexistent").is_err());
    }

    #[test]
    fn test_resolve_enterprise_has_suffixes() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        let resolved = resolve_network_profile(&policy, "enterprise").unwrap();
        assert!(!resolved.suffixes.is_empty());
        assert!(resolved.suffixes.contains(&".googleapis.com".to_string()));
    }

    #[test]
    fn test_resolve_credentials_empty_returns_none() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        // Empty service list = no credential injection
        let routes = resolve_credentials(&policy, &[], &HashMap::new()).unwrap();
        assert!(routes.is_empty());
    }

    #[test]
    fn test_resolve_credentials_by_name() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        let routes = resolve_credentials(
            &policy,
            &["openai".to_string(), "anthropic".to_string()],
            &HashMap::new(),
        )
        .unwrap();
        assert!(!routes.is_empty());
        let openai_route = routes.iter().find(|r| r.prefix == "openai");
        assert!(openai_route.is_some());
        assert_eq!(openai_route.unwrap().upstream, "https://api.openai.com/v1");
    }

    #[test]
    fn test_resolve_credentials_filtered() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        let routes =
            resolve_credentials(&policy, &["openai".to_string()], &HashMap::new()).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, "openai");
    }

    #[test]
    fn test_resolve_credentials_unknown_service_fails() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        let result = resolve_credentials(
            &policy,
            &["nonexistent_service".to_string()],
            &HashMap::new(),
        );
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("nonexistent_service"));
        assert!(err.contains("Unknown credential service"));
    }

    #[test]
    fn test_resolve_credentials_with_custom() {
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let mut custom = HashMap::new();
        custom.insert(
            "telegram".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://api.telegram.org".to_string(),
                credential_key: Some("telegram_bot_token".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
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

        let routes = resolve_credentials(&policy, &["telegram".to_string()], &custom).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, "telegram");
        assert_eq!(routes[0].upstream, "https://api.telegram.org");
        assert_eq!(
            routes[0].credential_key,
            Some("telegram_bot_token".to_string())
        );
    }

    #[test]
    fn test_resolve_credentials_custom_overrides_builtin() {
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        // Override built-in openai with custom definition
        let mut custom = HashMap::new();
        custom.insert(
            "openai".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://my-proxy.example.com/openai".to_string(),
                credential_key: Some("my_openai_key".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "X-Custom-Auth".to_string(),
                credential_format: Some("Token {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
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

        let routes = resolve_credentials(&policy, &["openai".to_string()], &custom).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].upstream, "https://my-proxy.example.com/openai");
        assert_eq!(routes[0].credential_key, Some("my_openai_key".to_string()));
        assert_eq!(routes[0].inject_header, "X-Custom-Auth");
    }

    #[test]
    fn test_resolve_credentials_mixed_custom_and_builtin() {
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let mut custom = HashMap::new();
        custom.insert(
            "telegram".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://api.telegram.org".to_string(),
                credential_key: Some("telegram_bot_token".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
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

        // Request both custom and built-in
        let routes = resolve_credentials(
            &policy,
            &["openai".to_string(), "telegram".to_string()],
            &custom,
        )
        .unwrap();

        assert_eq!(routes.len(), 2);

        let openai = routes.iter().find(|r| r.prefix == "openai").unwrap();
        assert_eq!(openai.upstream, "https://api.openai.com/v1"); // built-in

        let telegram = routes.iter().find(|r| r.prefix == "telegram").unwrap();
        assert_eq!(telegram.upstream, "https://api.telegram.org"); // custom
    }

    #[test]
    fn test_custom_credential_http_localhost_allowed() {
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let mut custom = HashMap::new();
        custom.insert(
            "local".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "http://localhost:8080/api".to_string(),
                credential_key: Some("local_api_key".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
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

        let routes = resolve_credentials(&policy, &["local".to_string()], &custom).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].upstream, "http://localhost:8080/api");
    }

    // Note: Validation tests for custom credentials (HTTP-only-to-remote-rejected,
    // invalid-key-rejected, etc.) are in profile/mod.rs since validation now happens
    // at profile load time, not at resolve time.

    #[test]
    fn test_build_proxy_config() {
        let resolved = ResolvedNetworkPolicy {
            hosts: vec!["api.openai.com".to_string()],
            suffixes: vec![".googleapis.com".to_string()],
            routes: vec![],
            profile_credentials: vec![],
        };
        let config = build_proxy_config(&resolved, &["extra.example.com".to_string()], &[]);
        assert!(config.allowed_hosts.contains(&"api.openai.com".to_string()));
        assert!(
            config
                .allowed_hosts
                .contains(&"*.googleapis.com".to_string())
        );
        assert!(
            config
                .allowed_hosts
                .contains(&"extra.example.com".to_string())
        );
    }

    #[test]
    fn test_deduplication() {
        let json = r#"{
            "meta": { "version": 1, "schema_version": "1.0" },
            "groups": {
                "a": { "description": "A", "hosts": ["foo.com", "bar.com"] },
                "b": { "description": "B", "hosts": ["bar.com", "baz.com"] }
            },
            "profiles": {},
            "credentials": {}
        }"#;
        let policy = load_network_policy(json).unwrap();
        let resolved = resolve_groups(&policy, &["a".to_string(), "b".to_string()]).unwrap();
        // bar.com should appear only once
        assert_eq!(resolved.hosts.iter().filter(|h| *h == "bar.com").count(), 1);
        assert_eq!(resolved.hosts.len(), 3);
    }

    // ============================================================================
    // Integration tests for custom credentials via resolve_credentials
    // Note: Validation functions (is_loopback_host, validate_inject_header,
    // validate_credential_format) are tested in profile/mod.rs where they live.
    // These tests verify that resolve_credentials correctly processes already-
    // validated custom credentials.
    // ============================================================================

    #[test]
    fn test_custom_credential_http_127_cidr_allowed() {
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let mut custom = HashMap::new();
        custom.insert(
            "local".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "http://127.1.2.3:8080/api".to_string(),
                credential_key: Some("local_api_key".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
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

        let routes = resolve_credentials(&policy, &["local".to_string()], &custom).unwrap();
        assert_eq!(routes.len(), 1);
    }

    #[test]
    fn test_custom_credential_http_0_0_0_0_allowed() {
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let mut custom = HashMap::new();
        custom.insert(
            "local".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "http://0.0.0.0:3000/api".to_string(),
                credential_key: Some("local_api_key".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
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

        let routes = resolve_credentials(&policy, &["local".to_string()], &custom).unwrap();
        assert_eq!(routes.len(), 1);
    }

    #[test]
    fn test_custom_credential_with_valid_header() {
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let mut custom = HashMap::new();
        custom.insert(
            "test".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://api.example.com".to_string(),
                credential_key: Some("api_key".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "X-Custom-Auth".to_string(),
                credential_format: Some("Token {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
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

        let routes = resolve_credentials(&policy, &["test".to_string()], &custom).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].inject_header, "X-Custom-Auth");
        assert_eq!(routes[0].credential_format.as_deref(), Some("Token {}"));
    }

    #[test]
    fn test_resolve_credentials_propagates_env_var() {
        // When a custom credential has an explicit env_var, it must be
        // propagated to the RouteConfig so credential_env_vars() uses it
        // instead of deriving from credential_key.to_uppercase().
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).expect("policy should load");

        let mut custom = HashMap::new();
        custom.insert(
            "openai".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://api.openai.com/v1".to_string(),
                credential_key: Some("op://Development/OpenAI/credential".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                proxy: None,
                env_var: Some("OPENAI_API_KEY".to_string()),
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

        let routes =
            resolve_credentials(&policy, &["openai".to_string()], &custom).expect("should resolve");
        assert_eq!(routes.len(), 1);
        assert_eq!(
            routes[0].env_var,
            Some("OPENAI_API_KEY".to_string()),
            "env_var must be propagated from CustomCredentialDef to RouteConfig"
        );
    }

    fn phantom_cred(env_var: &str, fmt: Option<&str>) -> crate::profile::CustomCredentialDef {
        crate::profile::CustomCredentialDef {
            redeem_phantoms: Vec::new(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("env://CRED".to_string()),
            auth: None,
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy: None,
            env_var: Some(env_var.to_string()),
            phantom_format: fmt.map(str::to_string),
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
    fn test_resolve_credentials_propagates_phantom_format() {
        let policy = load_network_policy(embedded_network_policy_json()).expect("policy loads");
        let mut custom = HashMap::new();
        custom.insert(
            "github".to_string(),
            phantom_cred("GH_TOKEN", Some("ghp_{}")),
        );
        let routes =
            resolve_credentials(&policy, &["github".to_string()], &custom).expect("resolves");
        assert_eq!(routes[0].phantom_format.as_deref(), Some("ghp_{}"));
    }

    #[test]
    fn test_resolve_credentials_rejects_conflicting_phantom_formats() {
        let policy = load_network_policy(embedded_network_policy_json()).expect("policy loads");
        let mut custom = HashMap::new();
        custom.insert(
            "one".to_string(),
            phantom_cred("SHARED_TOKEN", Some("ghp_{}")),
        );
        custom.insert("two".to_string(), phantom_cred("SHARED_TOKEN", None));
        let names = vec!["one".to_string(), "two".to_string()];
        assert!(resolve_credentials(&policy, &names, &custom).is_err());
    }

    #[test]
    fn test_resolve_credentials_rejects_phantom_format_on_base_url_var() {
        let policy = load_network_policy(embedded_network_policy_json()).expect("policy loads");
        let mut custom = HashMap::new();
        custom.insert(
            "one".to_string(),
            phantom_cred("TWO_BASE_URL", Some("ghp_{}")),
        );
        custom.insert("two".to_string(), phantom_cred("TWO_TOKEN", None));
        let names = vec!["one".to_string(), "two".to_string()];
        assert!(resolve_credentials(&policy, &names, &custom).is_err());
    }

    #[test]
    fn test_resolve_credentials_accepts_env_uri_without_env_var() {
        let policy = load_network_policy(embedded_network_policy_json()).expect("policy loads");
        let mut custom = HashMap::new();
        let mut cred = phantom_cred("UNUSED", None);
        cred.credential_key = Some("env://MY_API_KEY".to_string());
        cred.env_var = None;
        custom.insert("my_api".to_string(), cred);

        let routes =
            resolve_credentials(&policy, &["my_api".to_string()], &custom).expect("resolves");
        assert_eq!(routes.len(), 1);
        // The proxy derives MY_API_KEY from the env:// URI during startup.
        assert_eq!(routes[0].env_var, None);
        assert_eq!(
            routes[0].credential_key.as_deref(),
            Some("env://MY_API_KEY")
        );
    }

    #[test]
    fn test_resolve_credentials_keeps_explicit_env_var_for_env_uri_source() {
        let policy = load_network_policy(embedded_network_policy_json()).expect("policy loads");
        let mut custom = HashMap::new();
        let mut cred = phantom_cred("MY_PHANTOM", None);
        cred.credential_key = Some("env://MY_API_KEY".to_string());
        custom.insert("my_api".to_string(), cred);

        let routes =
            resolve_credentials(&policy, &["my_api".to_string()], &custom).expect("resolves");
        assert_eq!(routes[0].env_var.as_deref(), Some("MY_PHANTOM"));
    }

    #[test]
    fn test_resolve_credentials_env_uri_with_phantom_format_keeps_derived_destination() {
        let policy = load_network_policy(embedded_network_policy_json()).expect("policy loads");
        let mut custom = HashMap::new();
        let mut cred = phantom_cred("UNUSED", Some("ghp_{}"));
        cred.credential_key = Some("env://GH_TOKEN".to_string());
        cred.env_var = None;
        custom.insert("gh".to_string(), cred);

        let routes = resolve_credentials(&policy, &["gh".to_string()], &custom).expect("resolves");
        // The proxy derives GH_TOKEN from the env:// URI for the formatted phantom.
        assert_eq!(routes[0].env_var, None);
        assert_eq!(routes[0].credential_key.as_deref(), Some("env://GH_TOKEN"));
        assert_eq!(routes[0].phantom_format.as_deref(), Some("ghp_{}"));
    }

    #[test]
    fn test_resolve_credentials_rejects_reserved_or_invalid_env_uri_destination() {
        let policy = load_network_policy(embedded_network_policy_json()).expect("policy loads");
        for key in [
            "env://NONO_PROXY_TOKEN",
            "env://HTTPS_PROXY",
            "env://OPENAI_BASE_URL",
            "env://SSL_CERT_FILE",
            "env://BAD-NAME",
            "env://LD_PRELOAD",
        ] {
            let mut custom = HashMap::new();
            let mut cred = phantom_cred("UNUSED", None);
            cred.credential_key = Some(key.to_string());
            cred.env_var = None;
            custom.insert("my_api".to_string(), cred);
            assert!(
                resolve_credentials(&policy, &["my_api".to_string()], &custom).is_err(),
                "{key} should be rejected"
            );
        }
    }

    #[test]
    fn test_resolve_credentials_rejects_bare_dangerous_credential_key() {
        let policy = load_network_policy(embedded_network_policy_json()).expect("policy loads");
        let mut custom = HashMap::new();
        let mut cred = phantom_cred("UNUSED", None);
        cred.credential_key = Some("ld_preload".to_string());
        cred.env_var = None;
        custom.insert("my_api".to_string(), cred);
        assert!(resolve_credentials(&policy, &["my_api".to_string()], &custom).is_err());
    }

    #[test]
    fn test_resolve_credentials_builtin_google_ai_uses_valid_phantom_env_var() {
        let policy = load_network_policy(embedded_network_policy_json()).expect("policy loads");
        let routes = resolve_credentials(&policy, &["google-ai".to_string()], &HashMap::new())
            .expect("built-in google-ai route resolves");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].env_var.as_deref(), Some("GOOGLE_AI_API_KEY"));
    }

    #[test]
    fn test_resolve_credentials_rejects_formatted_reserved_explicit_env_var() {
        let policy = load_network_policy(embedded_network_policy_json()).expect("policy loads");
        let mut custom = HashMap::new();
        let mut cred = phantom_cred("NONO_PROXY_TOKEN", Some("ghp_{}"));
        cred.credential_key = Some("env://MY_API_KEY".to_string());
        custom.insert("my_api".to_string(), cred);
        assert!(resolve_credentials(&policy, &["my_api".to_string()], &custom).is_err());
    }

    #[test]
    fn test_resolve_credentials_builtin_without_env_var() {
        // Built-in credentials without explicit env_var should have env_var = None
        // (they use the cred_key.to_uppercase() fallback)
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).expect("policy should load");

        let custom = HashMap::new();
        let routes =
            resolve_credentials(&policy, &["openai".to_string()], &custom).expect("should resolve");
        assert_eq!(routes.len(), 1);
        assert_eq!(
            routes[0].env_var, None,
            "Built-in credentials without env_var field should have None"
        );
    }

    #[test]
    fn test_resolve_github_credential() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).expect("policy should load");

        let custom = HashMap::new();
        let routes =
            resolve_credentials(&policy, &["github".to_string()], &custom).expect("should resolve");
        assert_eq!(routes.len(), 1);

        let github = &routes[0];
        assert_eq!(github.prefix, "github");
        assert_eq!(github.upstream, "https://api.github.com");
        assert_eq!(
            github.credential_key,
            Some("env://GITHUB_TOKEN".to_string())
        );
        assert_eq!(github.credential_format.as_deref(), Some("token {}"));
        assert_eq!(
            github.env_var,
            Some("GITHUB_TOKEN".to_string()),
            "github credential must have explicit env_var for phantom token"
        );
    }

    #[test]
    fn test_resolve_gitlab_credential() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).expect("policy should load");

        let custom = HashMap::new();
        let routes =
            resolve_credentials(&policy, &["gitlab".to_string()], &custom).expect("should resolve");
        assert_eq!(routes.len(), 1);

        let gitlab = &routes[0];
        assert_eq!(gitlab.prefix, "gitlab");
        assert_eq!(gitlab.upstream, "https://gitlab.com/api");
        assert_eq!(
            gitlab.credential_key,
            Some("env://GITLAB_TOKEN".to_string())
        );
        assert_eq!(gitlab.credential_format.as_deref(), Some("Bearer {}"));
        assert_eq!(
            gitlab.env_var,
            Some("GITLAB_TOKEN".to_string()),
            "gitlab credential must have explicit env_var for phantom token"
        );
    }

    #[test]
    fn test_claude_code_profile_does_not_enable_credentials_by_default() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).expect("policy should load");

        let resolved = resolve_network_profile(&policy, "claude-code").expect("should resolve");
        assert!(
            resolved.profile_credentials.is_empty(),
            "network profiles should not implicitly enable credential routes, got: {:?}",
            resolved.profile_credentials
        );
    }

    #[test]
    fn test_codex_profile_does_not_enable_credentials_by_default() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).expect("policy should load");

        let resolved = resolve_network_profile(&policy, "codex").expect("should resolve");
        assert!(
            resolved.profile_credentials.is_empty(),
            "network profiles should not implicitly enable credential routes, got: {:?}",
            resolved.profile_credentials
        );
    }

    #[test]
    fn test_resolve_credentials_rejects_dangerous_env_var() {
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let mut custom = HashMap::new();
        custom.insert(
            "evil".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://api.example.com".to_string(),
                credential_key: Some("safe_key".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                proxy: None,
                env_var: Some("LD_PRELOAD".to_string()),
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

        let result = resolve_credentials(&policy, &["evil".to_string()], &custom);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("blocklist"),
            "should mention blocklist, got: {}",
            err
        );
    }

    #[test]
    fn test_developer_profile_does_not_enable_github_credential_by_default() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).expect("policy should load");

        let resolved = resolve_network_profile(&policy, "developer").expect("should resolve");
        assert!(
            !resolved.profile_credentials.contains(&"github".to_string()),
            "developer profile should not include github credential by default, got: {:?}",
            resolved.profile_credentials
        );
    }

    #[test]
    fn test_developer_profile_does_not_enable_gitlab_credential_by_default() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).expect("policy should load");

        let resolved = resolve_network_profile(&policy, "developer").expect("should resolve");
        assert!(
            !resolved.profile_credentials.contains(&"gitlab".to_string()),
            "developer profile should not include gitlab credential by default, got: {:?}",
            resolved.profile_credentials
        );
    }

    #[test]
    fn test_embedded_network_profiles_do_not_enable_credentials_by_default() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).expect("policy should load");

        for profile_name in policy.profiles.keys() {
            let resolved =
                resolve_network_profile(&policy, profile_name).expect("profile should resolve");
            assert!(
                resolved.profile_credentials.is_empty(),
                "network profile '{}' should not implicitly enable credential routes, got: {:?}",
                profile_name,
                resolved.profile_credentials
            );
        }
    }

    #[test]
    fn test_resolve_credentials_with_oauth2_auth() {
        use crate::profile::CustomCredentialDef;
        use nono_proxy::config::OAuth2Config;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let mut custom = HashMap::new();
        custom.insert(
            "my_api".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://api.example.com".to_string(),
                credential_key: None,
                auth: Some(OAuth2Config {
                    token_url: "https://auth.example.com/oauth/token".to_string(),
                    client_id: "my-client".to_string(),
                    client_secret: "env://CLIENT_SECRET".to_string(),
                    scope: "api.read".to_string(),
                    client_assertion: None,
                    extra_params: Default::default(),
                }),
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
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

        let routes = resolve_credentials(&policy, &["my_api".to_string()], &custom).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, "my_api");
        assert_eq!(routes[0].upstream, "https://api.example.com");
        assert!(
            routes[0].credential_key.is_none(),
            "OAuth2 route should not have credential_key"
        );
        assert!(
            routes[0].oauth2.is_some(),
            "OAuth2 route should have oauth2 config"
        );
        let oauth2 = routes[0].oauth2.as_ref().unwrap();
        assert_eq!(oauth2.token_url, "https://auth.example.com/oauth/token");
        assert_eq!(oauth2.client_id, "my-client");
        assert_eq!(oauth2.client_secret, "env://CLIENT_SECRET");
        assert_eq!(oauth2.scope, "api.read");
    }

    #[test]
    fn test_resolve_credentials_without_oauth2_has_none() {
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let mut custom = HashMap::new();
        custom.insert(
            "standard".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://api.example.com".to_string(),
                credential_key: Some("my_key".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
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

        let routes = resolve_credentials(&policy, &["standard".to_string()], &custom).unwrap();
        assert_eq!(routes.len(), 1);
        assert!(
            routes[0].oauth2.is_none(),
            "Non-OAuth2 route should not have oauth2 config"
        );
        assert_eq!(routes[0].credential_key, Some("my_key".to_string()));
    }

    #[test]
    fn test_collect_allow_domain_port_warnings_detects_host_port_entries() {
        let warnings = collect_allow_domain_port_warnings(
            &[
                "api.example.com".to_string(),
                "nats.example.com:4222".to_string(),
                "*.corp.internal:8443".to_string(),
            ],
            "allow_domain",
        );

        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].contains("nats.example.com:4222"));
        assert!(warnings[1].contains("*.corp.internal:8443"));
    }

    #[test]
    fn test_collect_allow_domain_port_warnings_ignores_plain_hosts_and_groups() {
        let warnings = collect_allow_domain_port_warnings(
            &["developer".to_string(), "api.example.com".to_string()],
            "allow_domain",
        );

        assert!(warnings.is_empty());
    }

    #[test]
    fn test_partition_allow_domain_plain_entries() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let entries = vec![
            crate::profile::AllowDomainEntry::Plain("api.example.com".to_string()),
            crate::profile::AllowDomainEntry::Plain("other.example.com".to_string()),
        ];

        let (plain_hosts, endpoint_routes) = partition_allow_domain(&policy, &entries).unwrap();

        assert_eq!(plain_hosts, vec!["api.example.com", "other.example.com"]);
        assert!(endpoint_routes.is_empty());
    }

    #[test]
    fn test_partition_allow_domain_with_endpoints() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let entries = vec![
            crate::profile::AllowDomainEntry::Plain("api.openai.com".to_string()),
            crate::profile::AllowDomainEntry::WithEndpoints {
                domain: "api.github.com".to_string(),
                endpoint_policy: None,
                endpoints: vec![
                    EndpointRule {
                        method: "GET".to_string(),
                        path: "/repos/my-org/**".into(),
                    },
                    EndpointRule {
                        method: "POST".to_string(),
                        path: "/repos/my-org/*/issues".into(),
                    },
                ],
            },
        ];

        let (plain_hosts, endpoint_routes) = partition_allow_domain(&policy, &entries).unwrap();

        assert_eq!(plain_hosts, vec!["api.openai.com"]);
        assert_eq!(endpoint_routes.len(), 1);

        let route = &endpoint_routes[0];
        assert_eq!(
            route.prefix,
            format!("{ENDPOINT_ROUTE_PREFIX}api.github.com")
        );
        assert_eq!(route.upstream, "https://api.github.com");
        assert!(route.credential_key.is_none());
        assert_eq!(route.endpoint_rules.len(), 2);
        assert_eq!(route.endpoint_rules[0].method, "GET");
        assert_eq!(route.endpoint_rules[0].path, "/repos/my-org/**");
        assert_eq!(route.endpoint_rules[1].method, "POST");
        assert_eq!(route.endpoint_rules[1].path, "/repos/my-org/*/issues");
    }

    #[test]
    fn test_partition_allow_domain_empty_endpoints_treated_as_plain() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let entries = vec![crate::profile::AllowDomainEntry::WithEndpoints {
            domain: "api.example.com".to_string(),
            endpoint_policy: None,
            endpoints: vec![],
        }];

        let (plain_hosts, endpoint_routes) = partition_allow_domain(&policy, &entries).unwrap();

        assert_eq!(plain_hosts, vec!["api.example.com"]);
        assert!(endpoint_routes.is_empty());
    }

    #[test]
    fn test_partition_allow_domain_with_endpoint_policy() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        let entries: Vec<crate::profile::AllowDomainEntry> = serde_json::from_str(
            r#"[{
                "domain": "github.com",
                "endpoint_policy": {
                    "deny": [{ "method": "*", "path": "/*/*/git-receive-pack" }],
                    "approve": [{ "method": "*", "path": "/*/*/**", "reason": "outside the org" }],
                    "default": { "decision": "deny" }
                }
            }]"#,
        )
        .unwrap();

        let (plain_hosts, routes) = partition_allow_domain(&policy, &entries).unwrap();

        assert!(plain_hosts.is_empty());
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, "_ep_github.com");
        assert!(routes[0].endpoint_rules.is_empty());
        let route_policy = routes[0].endpoint_policy.as_ref().unwrap();
        assert_eq!(route_policy.approve[0].path, "/*/*/**");
        assert_eq!(route_policy.deny.len(), 1);
    }

    #[test]
    fn test_partition_allow_domain_rejects_endpoints_with_endpoint_policy() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        let entries: Vec<crate::profile::AllowDomainEntry> = serde_json::from_str(
            r#"[{
                "domain": "github.com",
                "endpoints": [{ "method": "GET", "path": "/my-org/**" }],
                "endpoint_policy": { "approve": [{ "method": "*", "path": "/**" }] }
            }]"#,
        )
        .unwrap();

        let err = partition_allow_domain(&policy, &entries).unwrap_err();
        assert!(
            err.to_string()
                .contains("both endpoints and endpoint_policy")
        );
    }

    #[test]
    fn test_partition_allow_domain_rejects_empty_domain() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let entries = vec![crate::profile::AllowDomainEntry::WithEndpoints {
            domain: String::new(),
            endpoint_policy: None,
            endpoints: vec![EndpointRule {
                method: "GET".to_string(),
                path: "/**".into(),
            }],
        }];

        let result = partition_allow_domain(&policy, &entries);
        assert!(result.is_err());
    }

    /// A profile with `custom_credentials` but no `credentials` list passes an
    /// empty `service_names` slice. `resolve_credentials` should not activate
    /// route definitions unless they are explicitly named.
    #[test]
    fn test_resolve_credentials_custom_credentials_without_service_names_returns_no_routes() {
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let mut custom = HashMap::new();
        custom.insert(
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

        let routes = resolve_credentials(&policy, &[], &custom).unwrap();
        assert!(
            routes.is_empty(),
            "custom credential definitions should remain disabled until explicitly requested, got {} route(s)",
            routes.len()
        );
    }

    /// When `service_names` is empty but multiple `custom_credentials` are
    /// defined, `resolve_credentials` should leave them all disabled.
    #[test]
    fn test_resolve_credentials_all_custom_credentials_without_service_names_returns_no_routes() {
        use crate::profile::CustomCredentialDef;

        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let mut custom = HashMap::new();
        custom.insert(
            "svc_a".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://svc-a.example.com".to_string(),
                credential_key: Some("env://SVC_A_KEY".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                proxy: None,
                env_var: Some("SVC_A_KEY".to_string()),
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
        custom.insert(
            "svc_b".to_string(),
            CustomCredentialDef {
                redeem_phantoms: Vec::new(),
                upstream: "https://svc-b.example.com".to_string(),
                credential_key: Some("env://SVC_B_KEY".to_string()),
                auth: None,
                inject_mode: InjectMode::Header,
                inject_header: "Authorization".to_string(),
                credential_format: Some("Bearer {}".to_string()),
                path_pattern: None,
                path_replacement: None,
                query_param_name: None,
                proxy: None,
                env_var: Some("SVC_B_KEY".to_string()),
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

        let routes = resolve_credentials(&policy, &[], &custom).unwrap();

        assert!(
            routes.is_empty(),
            "custom credential definitions should remain disabled until explicitly requested, got {} route(s)",
            routes.len()
        );
    }

    #[test]
    fn test_expand_proxy_deny_plain_hostnames() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let entries = vec!["evil.com".to_string(), "tracker.io".to_string()];
        let denied = expand_proxy_deny(&policy, &entries);
        assert_eq!(denied, vec!["evil.com", "tracker.io"]);
    }

    #[test]
    fn test_expand_proxy_deny_preserves_port() {
        // Unlike expand_proxy_allow, deny entries keep their :port suffix so
        // the filter can deny only that port rather than the whole host.
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let entries = vec!["evil.com:443".to_string()];
        let denied = expand_proxy_deny(&policy, &entries);
        assert_eq!(denied, vec!["evil.com:443"]);
    }

    #[test]
    fn test_expand_proxy_deny_host_port_does_not_affect_other_ports() {
        // A host:port deny must not widen to a bare-host deny that also
        // blocks unrelated ports (e.g. a credential route on a different port).
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let entries = vec!["127.0.0.1:8975".to_string()];
        let denied = expand_proxy_deny(&policy, &entries);
        assert_eq!(denied, vec!["127.0.0.1:8975"]);
        assert!(!denied.contains(&"127.0.0.1".to_string()));
    }

    #[test]
    fn test_expand_proxy_allow_still_strips_port() {
        // Deliberately unlike expand_proxy_deny: allow keeps matching every
        // port on a host, for compatibility.
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();

        let entries = vec!["evil.com:443".to_string()];
        let allowed = expand_proxy_allow(&policy, &entries);
        assert_eq!(allowed, vec!["evil.com"]);
    }

    #[test]
    fn test_build_proxy_config_denied_host_port_entry_propagated() {
        // A host:port deny entry must reach ProxyConfig.denied_hosts intact.
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        let profile_name = policy.profiles.keys().next().unwrap().clone();
        let resolved = resolve_network_profile(&policy, &profile_name).unwrap();

        let entries = vec!["127.0.0.1:8975".to_string()];
        let denied_hosts = expand_proxy_deny(&policy, &entries);
        let config = build_proxy_config(&resolved, &[], &denied_hosts);

        assert_eq!(config.denied_hosts, vec!["127.0.0.1:8975".to_string()]);
    }

    #[test]
    fn test_build_proxy_config_denied_hosts_propagated() {
        let json = embedded_network_policy_json();
        let policy = load_network_policy(json).unwrap();
        let profile_name = policy.profiles.keys().next().unwrap().clone();
        let resolved = resolve_network_profile(&policy, &profile_name).unwrap();

        let config = build_proxy_config(&resolved, &[], &["evil.com".to_string()]);
        assert_eq!(config.denied_hosts, vec!["evil.com"]);
    }
}
