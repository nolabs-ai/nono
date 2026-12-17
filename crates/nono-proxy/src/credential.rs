//! Credential loading and management for reverse proxy mode.
//!
//! Loads API credentials from the system keystore or 1Password at proxy startup.
//! Credentials are stored in `Zeroizing<String>` and injected into
//! requests via headers, URL paths, query parameters, or Basic Auth.
//! The sandboxed agent never sees the real credentials.
//!
//! Route-level configuration (upstream URL, L7 endpoint rules, custom TLS CA)
//! is handled by [`crate::route::RouteStore`], which loads independently of
//! credentials. This module handles only credential-specific concerns.

use crate::aws::route::{AwsRoute, AwsRouteTable};
use crate::capture::CredentialCaptureMaterial;
use crate::config::{InjectMode, RouteConfig};
use crate::diagnostic::{ProxyDiagnostic, ProxyDiagnosticCode};
use crate::error::{ProxyError, Result};
use crate::oauth2::{OAuth2ExchangeConfig, SpiffeAssertionTokenCache, TokenCache};
use crate::secret_registry::SecretRegistry;
use base64::Engine;
use std::collections::HashMap;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use zeroize::Zeroizing;

/// Safe client-facing diagnostic shared by all proxy transports. Never include
/// credential references, route details, or backend errors.
pub(crate) const CREDENTIAL_UNAVAILABLE_BODY: &str = concat!(
    r#"{"error":"credential_unavailable","message":"nono could not load the managed credential. "#,
    r#"Check the host credential configuration and proxy logs."}"#,
);

/// A loaded credential ready for injection.
///
/// Contains only credential-specific fields (injection mode, header name/value,
/// raw secret). Route-level configuration (upstream URL, L7 endpoint rules,
/// custom TLS CA) is stored in [`crate::route::LoadedRoute`].
pub struct LoadedCredential {
    /// Upstream injection mode
    pub inject_mode: InjectMode,
    /// Proxy-side injection mode used for phantom token parsing.
    pub proxy_inject_mode: InjectMode,
    /// Raw credential value from keystore (for modes that need it directly)
    pub raw_credential: Zeroizing<String>,

    // --- Header mode ---
    /// Header name to inject (e.g., "Authorization")
    pub header_name: String,
    /// Header name used for proxy-side phantom token validation.
    pub proxy_header_name: String,
    /// Formatted header value (e.g., "Bearer sk-...")
    pub header_value: Zeroizing<String>,
    /// Additional fully materialized headers returned by a command-backed
    /// capture. Values are redacted by the type and never audited.
    pub extra_headers: Vec<(String, Zeroizing<String>)>,

    // --- URL path mode ---
    /// Pattern to match in incoming path (with {} placeholder)
    pub path_pattern: Option<String>,
    /// Pattern to match in incoming proxy path (with {} placeholder)
    pub proxy_path_pattern: Option<String>,
    /// Pattern for outgoing path (with {} placeholder)
    pub path_replacement: Option<String>,

    // --- Query param mode ---
    /// Query parameter name
    pub query_param_name: Option<String>,
    /// Proxy-side query parameter name for phantom token validation.
    pub proxy_query_param_name: Option<String>,
}

/// Metadata for a command-backed credential route. The actual secret is
/// captured lazily by the supervisor and then materialized into a
/// [`LoadedCredential`] for a single request.
#[derive(Debug, Clone)]
pub struct CmdCredentialRoute {
    pub credential_name: String,
    pub inject_mode: InjectMode,
    pub proxy_inject_mode: InjectMode,
    pub header_name: String,
    pub proxy_header_name: String,
    pub credential_format: Option<String>,
    pub path_pattern: Option<String>,
    pub proxy_path_pattern: Option<String>,
    pub path_replacement: Option<String>,
    pub query_param_name: Option<String>,
    pub proxy_query_param_name: Option<String>,
    /// Session secret registry; each captured value is registered on
    /// materialization so it can be redacted from terminal recordings.
    pub(crate) secret_registry: Option<SecretRegistry>,
}

impl CmdCredentialRoute {
    pub fn materialize(&self, material: CredentialCaptureMaterial) -> LoadedCredential {
        let (raw_credential, header_value, extra_headers) = match material {
            CredentialCaptureMaterial::Secret(secret) => {
                let header_value = match self.inject_mode {
                    InjectMode::Header => {
                        let format = crate::config::resolved_credential_format(
                            &self.header_name,
                            self.credential_format.as_deref(),
                        );
                        Zeroizing::new(format.replace("{}", &secret))
                    }
                    InjectMode::BasicAuth => {
                        let formatted = self
                            .credential_format
                            .as_deref()
                            .map(|format| Zeroizing::new(format.replace("{}", &secret)));
                        let value = formatted
                            .as_ref()
                            .map_or(secret.as_str(), |value| value.as_str());
                        let encoded =
                            Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(value));
                        Zeroizing::new(format!("Basic {}", encoded.as_str()))
                    }
                    InjectMode::UrlPath | InjectMode::QueryParam => Zeroizing::new(String::new()),
                };
                (secret, header_value, Vec::new())
            }
            CredentialCaptureMaterial::Headers(headers) => (
                Zeroizing::new(String::new()),
                Zeroizing::new(String::new()),
                headers,
            ),
        };

        let loaded = LoadedCredential {
            inject_mode: self.inject_mode.clone(),
            proxy_inject_mode: self.proxy_inject_mode.clone(),
            raw_credential,
            header_name: self.header_name.clone(),
            proxy_header_name: self.proxy_header_name.clone(),
            header_value,
            extra_headers,
            path_pattern: self.path_pattern.clone(),
            proxy_path_pattern: self.proxy_path_pattern.clone(),
            path_replacement: self.path_replacement.clone(),
            query_param_name: self.query_param_name.clone(),
            proxy_query_param_name: self.proxy_query_param_name.clone(),
        };
        if let Some(registry) = &self.secret_registry {
            register_loaded_credential(registry, &self.credential_name, &loaded);
        }
        loaded
    }
}

/// Register every secret value a loaded credential can put on the wire.
///
/// The raw value covers formatted headers such as `Bearer <raw>`, so the
/// formatted header value is registered only when it does not contain the raw
/// value (for example Basic auth, where the value is base64-encoded). Names
/// are route prefixes or credential names, never values.
pub(crate) fn register_loaded_credential(
    registry: &SecretRegistry,
    name: &str,
    cred: &LoadedCredential,
) {
    registry.register(name, cred.raw_credential.as_str());
    let header_value = cred.header_value.as_str();
    if !header_value.is_empty()
        && (cred.raw_credential.is_empty() || !header_value.contains(cred.raw_credential.as_str()))
    {
        register_header_value(registry, name, header_value);
    }
    for (header_name, value) in &cred.extra_headers {
        let entry_name = format!("{name}:{header_name}");
        register_header_value(registry, &entry_name, value.as_str());
    }
}

/// Register a header value and, when it has the `<scheme> <token>` shape, the
/// bare token as well so it is redacted wherever it appears on its own.
fn register_header_value(registry: &SecretRegistry, name: &str, value: &str) {
    registry.register(name, value);
    if let Some((_, token)) = value.split_once(' ') {
        let token = token.trim();
        if !token.is_empty() && token != value {
            registry.register(name, token);
        }
    }
}

/// Custom Debug impl that redacts secret values to prevent accidental leakage
/// in logs, panic messages, or debug output.
impl std::fmt::Debug for LoadedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedCredential")
            .field("inject_mode", &self.inject_mode)
            .field("proxy_inject_mode", &self.proxy_inject_mode)
            .field("raw_credential", &"[REDACTED]")
            .field("header_name", &self.header_name)
            .field("proxy_header_name", &self.proxy_header_name)
            .field("header_value", &"[REDACTED]")
            .field(
                "extra_headers",
                &self
                    .extra_headers
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
            .field("path_pattern", &self.path_pattern)
            .field("proxy_path_pattern", &self.proxy_path_pattern)
            .field("path_replacement", &self.path_replacement)
            .field("query_param_name", &self.query_param_name)
            .field("proxy_query_param_name", &self.proxy_query_param_name)
            .finish()
    }
}

/// An OAuth2 route entry: token cache + upstream URL.
#[derive(Debug)]
pub struct OAuth2Route {
    pub cache: TokenCache,
    pub upstream: String,
    /// Header the client sends the phantom token in (e.g. `x-api-key`, `Authorization`).
    pub inject_header: String,
}

/// An OAuth2 jwt-bearer route backed by a SPIFFE JWT-SVID assertion.
#[derive(Debug)]
pub struct SpiffeAssertionRoute {
    pub cache: SpiffeAssertionTokenCache,
    pub upstream: String,
    /// Header the client sends the phantom token in (e.g. `x-api-key`, `Authorization`).
    pub inject_header: String,
}

/// Result of loading credentials at proxy startup.
#[derive(Debug)]
pub struct CredentialLoadOutcome {
    /// Loaded store; may omit routes whose credentials were unavailable.
    pub store: CredentialStore,
    /// Per-route warnings for missing or unavailable credentials.
    pub diagnostics: Vec<ProxyDiagnostic>,
}

impl CredentialLoadOutcome {
    #[must_use]
    pub fn into_store(self) -> CredentialStore {
        self.store
    }
}

/// Credential store for all configured routes.
#[derive(Debug)]
pub struct CredentialStore {
    /// Map from route prefix to loaded credential
    credentials: HashMap<String, LoadedCredential>,
    /// Map from route prefix to lazy command-backed credential config.
    cmd_routes: HashMap<String, CmdCredentialRoute>,
    oauth2_routes: HashMap<String, OAuth2Route>,
    /// Map from route prefix to AWS SigV4 route (region, service, provider).
    aws_routes: AwsRouteTable,
    spiffe_assertion_routes: HashMap<String, SpiffeAssertionRoute>,
}

impl CredentialStore {
    /// Load credentials for all configured routes from the system keystore.
    ///
    /// Routes without a `credential_key` or `oauth2` block are skipped (no
    /// credential injection). Routes whose credential is not found remain
    /// configured but unavailable at request time, so managed-credential
    /// requests fail closed instead of silently accepting agent-supplied
    /// upstream credentials.
    ///
    /// OAuth2 routes perform an initial token exchange at startup. If the
    /// exchange fails, the route remains configured but unavailable until
    /// token acquisition succeeds.
    ///
    /// The `tls_connector` is required for OAuth2 token exchange HTTPS calls.
    ///
    /// `outer_caps` is the sandboxed session's write policy, when this proxy
    /// is serving one (`None` for the standalone `nono proxy` command). It's
    /// used to strip sandbox-writable PATH entries before resolving `op`/
    /// `bw`/`security` by bare name for a keystore-backed credential.
    ///
    /// Returns an error only for hard failures (config parse errors,
    /// non-UTF-8 values). Missing credentials are logged, recorded in
    /// `diagnostics`, and the route is skipped.
    pub async fn load_with_diagnostics(
        routes: &[RouteConfig],
        tls_connector: &TlsConnector,
        outer_caps: Option<&nono::CapabilitySet>,
    ) -> Result<CredentialLoadOutcome> {
        Self::load_with_registry(routes, tls_connector, outer_caps, None).await
    }

    /// Like [`Self::load_with_diagnostics`], additionally registering every
    /// credential value the store holds or later obtains (OAuth2 refreshes,
    /// command captures, AWS credential resolution) in `secret_registry`
    /// so the supervisor can redact them from terminal recordings
    /// (NEP-0010 §3.1). `None` behaves exactly like `load_with_diagnostics`.
    pub async fn load_with_registry(
        routes: &[RouteConfig],
        tls_connector: &TlsConnector,
        outer_caps: Option<&nono::CapabilitySet>,
        secret_registry: Option<&SecretRegistry>,
    ) -> Result<CredentialLoadOutcome> {
        let mut credentials = HashMap::new();
        let mut cmd_routes = HashMap::new();
        let mut oauth2_routes = HashMap::new();
        let mut aws_routes = AwsRouteTable::empty();
        aws_routes.set_secret_registry(secret_registry.cloned());
        let mut spiffe_assertion_routes = HashMap::new();
        let mut diagnostics = Vec::new();

        for route in routes {
            // Normalize prefix: strip leading/trailing slashes so it matches
            // the bare service name returned by parse_service_prefix() in
            // the reverse proxy path (e.g., "/anthropic" -> "anthropic").
            let normalized_prefix = route.prefix.trim_matches('/').to_string();
            if let Some(ref key) = route.credential_key {
                if nono::keystore::is_cmd_uri(key) {
                    let credential_name = key.trim_start_matches("cmd://").to_string();
                    cmd_routes.insert(
                        normalized_prefix.clone(),
                        CmdCredentialRoute {
                            credential_name,
                            inject_mode: route.inject_mode.clone(),
                            proxy_inject_mode: route
                                .proxy
                                .as_ref()
                                .and_then(|p| p.inject_mode.clone())
                                .unwrap_or_else(|| route.inject_mode.clone()),
                            header_name: route.inject_header.clone(),
                            proxy_header_name: route
                                .proxy
                                .as_ref()
                                .and_then(|p| p.inject_header.clone())
                                .unwrap_or_else(|| route.inject_header.clone()),
                            credential_format: route.credential_format.clone(),
                            path_pattern: route.path_pattern.clone(),
                            proxy_path_pattern: route
                                .proxy
                                .as_ref()
                                .and_then(|p| p.path_pattern.clone())
                                .or_else(|| route.path_pattern.clone()),
                            path_replacement: route.path_replacement.clone(),
                            query_param_name: route.query_param_name.clone(),
                            proxy_query_param_name: route
                                .proxy
                                .as_ref()
                                .and_then(|p| p.query_param_name.clone())
                                .or_else(|| route.query_param_name.clone()),
                            secret_registry: secret_registry.cloned(),
                        },
                    );
                    continue;
                }
                debug!(
                    "Loading credential for route prefix: {} (mode: {:?})",
                    normalized_prefix, route.inject_mode
                );

                let secret =
                    match nono::keystore::load_secret_by_ref(KEYRING_SERVICE, key, outer_caps) {
                        Ok(s) => s,
                        Err(nono::NonoError::SecretNotFound(_)) => {
                            let hint = build_credential_miss_hint(key);
                            let redacted = redact_credential_ref(key);
                            let message = format!(
                                "Credential not found for route '{normalized_prefix}' — \
                             managed-credential requests on this route will be denied until \
                             the credential is available.{hint}"
                            );
                            warn!("{message}");
                            diagnostics.push(
                                ProxyDiagnostic::warning(
                                    ProxyDiagnosticCode::CredentialNotFound,
                                    &normalized_prefix,
                                    message,
                                )
                                .with_credential_ref(redacted)
                                .with_hint(strip_tip_prefix(&hint)),
                            );
                            continue;
                        }
                        Err(nono::NonoError::KeystoreAccess(msg)) => {
                            push_secret_unavailable_diagnostic(
                                &mut diagnostics,
                                ProxyDiagnosticCode::CredentialUnavailable,
                                &normalized_prefix,
                                key,
                                &msg,
                                "Credential",
                                true,
                            );
                            continue;
                        }
                        Err(e) => return Err(ProxyError::Credential(e.to_string())),
                    };

                let effective_format = crate::config::resolved_credential_format(
                    route.inject_header.as_str(),
                    route.credential_format.as_deref(),
                );

                let header_value = match route.inject_mode {
                    InjectMode::Header => Zeroizing::new(effective_format.replace("{}", &secret)),
                    InjectMode::BasicAuth => {
                        // Base64 encode the credential for Basic auth
                        let encoded =
                            base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
                        Zeroizing::new(format!("Basic {}", encoded))
                    }
                    // For url_path and query_param, header_value is not used
                    InjectMode::UrlPath | InjectMode::QueryParam => Zeroizing::new(String::new()),
                };

                let loaded = LoadedCredential {
                    inject_mode: route.inject_mode.clone(),
                    proxy_inject_mode: route
                        .proxy
                        .as_ref()
                        .and_then(|p| p.inject_mode.clone())
                        .unwrap_or_else(|| route.inject_mode.clone()),
                    raw_credential: secret,
                    header_name: route.inject_header.clone(),
                    proxy_header_name: route
                        .proxy
                        .as_ref()
                        .and_then(|p| p.inject_header.clone())
                        .unwrap_or_else(|| route.inject_header.clone()),
                    header_value,
                    extra_headers: Vec::new(),
                    path_pattern: route.path_pattern.clone(),
                    proxy_path_pattern: route
                        .proxy
                        .as_ref()
                        .and_then(|p| p.path_pattern.clone())
                        .or_else(|| route.path_pattern.clone()),
                    path_replacement: route.path_replacement.clone(),
                    query_param_name: route.query_param_name.clone(),
                    proxy_query_param_name: route
                        .proxy
                        .as_ref()
                        .and_then(|p| p.query_param_name.clone())
                        .or_else(|| route.query_param_name.clone()),
                };
                if let Some(registry) = secret_registry {
                    register_loaded_credential(registry, &normalized_prefix, &loaded);
                }
                credentials.insert(normalized_prefix.clone(), loaded);
                continue;
            }

            // OAuth2 path
            if let Some(ref oauth2) = route.oauth2 {
                if let Some(ref assertion) = oauth2.client_assertion {
                    // jwt-bearer grant via SPIFFE JWT-SVID
                    use crate::config::ClientAssertionConfig;
                    let ClientAssertionConfig::SpiffeJwt {
                        workload_api_socket,
                        audience,
                        svid_hint,
                    } = assertion;
                    debug!(
                        "Loading SPIFFE assertion OAuth2 credential for route: {}",
                        route.prefix
                    );

                    let jwt_source = match tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current().block_on(
                            crate::spiffe::SpiffeJwtSource::connect(
                                workload_api_socket,
                                audience.clone(),
                                "Authorization".to_string(),
                                None,
                                svid_hint.as_deref(),
                            ),
                        )
                    }) {
                        Ok(s) => std::sync::Arc::new(s),
                        Err(e) => {
                            let message = format!(
                                "SPIFFE JWT source failed for route '{}': {e}. \
                                 Requests on this route will be denied.",
                                route.prefix
                            );
                            warn!("{message}");
                            diagnostics.push(ProxyDiagnostic::warning(
                                ProxyDiagnosticCode::OAuthTokenExchangeFailed,
                                &route.prefix,
                                message,
                            ));
                            continue;
                        }
                    };

                    let extra_params = sorted_extra_params(&oauth2.extra_params);

                    match tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current().block_on(SpiffeAssertionTokenCache::new(
                            oauth2.token_url.clone(),
                            jwt_source,
                            audience.clone(),
                            oauth2.scope.clone(),
                            extra_params,
                            tls_connector.clone(),
                        ))
                    }) {
                        Ok(cache) => {
                            let cache = match secret_registry {
                                Some(registry) => {
                                    cache.with_secret_registry(registry.clone(), &normalized_prefix)
                                }
                                None => cache,
                            };
                            spiffe_assertion_routes.insert(
                                normalized_prefix.clone(),
                                SpiffeAssertionRoute {
                                    cache,
                                    upstream: route.upstream.clone(),
                                    inject_header: route.inject_header.clone(),
                                },
                            );
                        }
                        Err(e) => {
                            let message = format!(
                                "SPIFFE assertion token exchange failed for route '{}': {e}. \
                                 Requests on this route will be denied.",
                                route.prefix
                            );
                            warn!("{message}");
                            diagnostics.push(ProxyDiagnostic::warning(
                                ProxyDiagnosticCode::OAuthTokenExchangeFailed,
                                &route.prefix,
                                message,
                            ));
                            continue;
                        }
                    }
                } else {
                    // client_credentials grant
                    debug!(
                        "Loading OAuth2 credential for route prefix: {}",
                        route.prefix
                    );

                    let Some(client_id) = load_oauth_keystore_ref(
                        &mut diagnostics,
                        &route.prefix,
                        &oauth2.client_id,
                        "OAuth2 client_id",
                        ProxyDiagnosticCode::OAuthClientIdUnavailable,
                        outer_caps,
                    )?
                    else {
                        continue;
                    };

                    let Some(client_secret) = load_oauth_keystore_ref(
                        &mut diagnostics,
                        &route.prefix,
                        &oauth2.client_secret,
                        "OAuth2 client_secret",
                        ProxyDiagnosticCode::OAuthClientSecretUnavailable,
                        outer_caps,
                    )?
                    else {
                        continue;
                    };

                    if let Some(registry) = secret_registry {
                        registry.register(
                            &format!("{normalized_prefix}:oauth2_client_secret"),
                            client_secret.as_str(),
                        );
                    }

                    let config = OAuth2ExchangeConfig {
                        token_url: oauth2.token_url.clone(),
                        client_id,
                        client_secret,
                        scope: oauth2.scope.clone(),
                        extra_params: sorted_extra_params(&oauth2.extra_params),
                    };

                    match TokenCache::new(config, tls_connector.clone()).await {
                        Ok(cache) => {
                            let cache = match secret_registry {
                                Some(registry) => {
                                    cache.with_secret_registry(registry.clone(), &normalized_prefix)
                                }
                                None => cache,
                            };
                            oauth2_routes.insert(
                                normalized_prefix.clone(),
                                OAuth2Route {
                                    cache,
                                    upstream: route.upstream.clone(),
                                    inject_header: route.inject_header.clone(),
                                },
                            );
                        }
                        Err(e) => {
                            let message = format!(
                                "OAuth2 token exchange failed for route '{}': {e}. \
                                 Managed-credential requests on this route will be denied.",
                                route.prefix
                            );
                            warn!("{message}");
                            diagnostics.push(ProxyDiagnostic::warning(
                                ProxyDiagnosticCode::OAuthTokenExchangeFailed,
                                &route.prefix,
                                message,
                            ));
                            continue;
                        }
                    }
                }
            } else if let Some(ref aws_auth) = route.aws_auth {
                // Identity source for logs: the listed profiles on a
                // multi-profile route, else the single profile (None = default chain).
                let identity = match aws_auth.profiles {
                    Some(ref profiles) => {
                        format!("profiles={:?}", profiles.values().collect::<Vec<_>>())
                    }
                    None => format!("profile={:?}", aws_auth.profile),
                };
                debug!(
                    "aws credential load: prefix='{}' upstream='{}' \
                     explicit_region={:?} explicit_service={:?} {}",
                    normalized_prefix, route.upstream, aws_auth.region, aws_auth.service, identity,
                );

                let Some((region, service)) = crate::aws::endpoints::resolve_signing_params(
                    &normalized_prefix,
                    aws_auth,
                    &route.upstream,
                ) else {
                    continue;
                };
                let wildcard =
                    match crate::aws::endpoints::validate_aws_upstream(&route.upstream, aws_auth) {
                        Ok(pattern) => pattern,
                        Err(_) => continue,
                    };
                debug!(
                    "aws credential load: prefix='{}' region={:?} service='{}'",
                    normalized_prefix, region, service
                );

                // Build or reuse the credential provider, then insert the route.
                // Profile deduplication is handled inside AwsRouteTable.
                let profile_opt = aws_auth.profile.as_deref();
                debug!(
                    "aws credential load: prefix='{}' building providers for {}",
                    normalized_prefix, identity
                );

                let inserted = match aws_auth.profiles {
                    Some(ref profiles) => {
                        aws_routes
                            .insert_multi_profile_route(
                                normalized_prefix.clone(),
                                profiles,
                                route.upstream.clone(),
                                region,
                                wildcard,
                                service,
                            )
                            .await
                    }
                    None => {
                        aws_routes
                            .insert_route(
                                normalized_prefix.clone(),
                                profile_opt,
                                route.upstream.clone(),
                                region,
                                wildcard,
                                service,
                            )
                            .await
                    }
                };
                match inserted {
                    Ok(()) => {
                        debug!(
                            "aws credential load: prefix='{}' route inserted ({})",
                            normalized_prefix, identity
                        );
                    }
                    Err(msg) => {
                        let message = format!(
                            "AWS route '{}': could not build credential provider: {} — \
                             managed-credential requests on this route will be denied.",
                            normalized_prefix, msg
                        );
                        warn!("{message}");
                        diagnostics.push(ProxyDiagnostic::warning(
                            ProxyDiagnosticCode::CredentialUnavailable,
                            &normalized_prefix,
                            message,
                        ));
                        continue;
                    }
                }
            }
        }

        Ok(CredentialLoadOutcome {
            store: Self {
                credentials,
                cmd_routes,
                oauth2_routes,
                spiffe_assertion_routes,
                aws_routes,
            },
            diagnostics,
        })
    }

    /// Create an empty credential store (no credential injection).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            credentials: HashMap::new(),
            cmd_routes: HashMap::new(),
            oauth2_routes: HashMap::new(),
            aws_routes: AwsRouteTable::empty(),
            spiffe_assertion_routes: HashMap::new(),
        }
    }

    /// Get a static credential for a route prefix, if configured.
    #[must_use]
    pub fn get(&self, prefix: &str) -> Option<&LoadedCredential> {
        self.credentials.get(prefix)
    }

    /// Get a command-backed credential route, if configured.
    #[must_use]
    pub fn get_cmd(&self, prefix: &str) -> Option<&CmdCredentialRoute> {
        self.cmd_routes.get(prefix)
    }

    #[must_use]
    pub fn get_oauth2(&self, prefix: &str) -> Option<&OAuth2Route> {
        self.oauth2_routes.get(prefix)
    }

    #[must_use]
    pub fn get_spiffe_assertion(&self, prefix: &str) -> Option<&SpiffeAssertionRoute> {
        self.spiffe_assertion_routes.get(prefix)
    }

    /// Returns `Some(&AwsRoute)` if an AWS SigV4 route is configured for the
    /// given prefix, `None` otherwise.
    #[must_use]
    pub fn get_aws(&self, prefix: &str) -> Option<&AwsRoute> {
        self.aws_routes.get(prefix)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.credentials.is_empty()
            && self.cmd_routes.is_empty()
            && self.oauth2_routes.is_empty()
            && self.spiffe_assertion_routes.is_empty()
            && self.aws_routes.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.credentials.len()
            + self.cmd_routes.len()
            + self.oauth2_routes.len()
            + self.spiffe_assertion_routes.len()
            + self.aws_routes.len()
    }

    #[must_use]
    pub fn loaded_prefixes(&self) -> std::collections::HashSet<String> {
        self.credentials
            .keys()
            .chain(self.cmd_routes.keys())
            .chain(self.oauth2_routes.keys())
            .chain(self.spiffe_assertion_routes.keys())
            .chain(self.aws_routes.keys())
            .cloned()
            .collect()
    }

    /// Insert a pre-built credential for testing. Not available in production.
    #[cfg(test)]
    pub fn insert_for_test(&mut self, prefix: String, cred: LoadedCredential) {
        self.credentials.insert(prefix, cred);
    }
}

/// The keyring service name used by nono for all credentials.
/// Uses the same constant as `nono::keystore::DEFAULT_SERVICE` to ensure consistency.
const KEYRING_SERVICE: &str = nono::keystore::DEFAULT_SERVICE;

const KEYRING_TIMEOUT_HINT: &str = " Set NONO_KEYRING_TIMEOUT_SECS=N (default 120) to wait longer for keychain unlock; 0 disables the timeout.";

/// Token-request extra params in key order, so the request body is deterministic.
fn sorted_extra_params(
    params: &std::collections::HashMap<String, String>,
) -> Vec<(String, String)> {
    let mut sorted: Vec<(String, String)> =
        params.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    sorted.sort();
    sorted
}

/// Redact a credential reference for safe display in warnings.
///
/// Delegates to the appropriate URI-specific redaction helper so that
/// secrets (account names, file paths, field names) are never echoed raw.
fn redact_credential_ref(key: &str) -> String {
    if nono::keystore::is_op_uri(key) {
        nono::keystore::redact_op_uri(key)
    } else if nono::keystore::is_apple_password_uri(key) {
        nono::keystore::redact_apple_password_uri(key)
    } else if nono::keystore::is_keyring_uri(key) {
        nono::keystore::redact_keyring_uri(key)
    } else if nono::keystore::is_bw_uri(key) {
        nono::keystore::redact_bw_uri(key)
    } else if nono::keystore::is_file_uri(key) {
        nono::keystore::redact_file_uri(key)
    } else {
        key.to_string()
    }
}

/// Redact a credential ref and any verbatim repeat of it in a keystore error.
fn keystore_error_detail(key: &str, msg: &str) -> (String, String) {
    let redacted = redact_credential_ref(key);
    let mut detail = msg.replace(key, &redacted);
    // file:// errors quote the absolute path, not the full URI.
    if nono::keystore::is_file_uri(key)
        && let Some(path) = key.strip_prefix("file://")
        && let Some(redacted_path) = redacted.strip_prefix("file://")
    {
        detail = detail.replace(path, redacted_path);
    }
    (redacted, detail)
}

fn push_secret_unavailable_diagnostic(
    diagnostics: &mut Vec<ProxyDiagnostic>,
    code: ProxyDiagnosticCode,
    route_prefix: &str,
    key: &str,
    msg: &str,
    subject: &str,
    keyring_hint: bool,
) {
    let (redacted, detail) = keystore_error_detail(key, msg);
    let timeout = if keyring_hint {
        KEYRING_TIMEOUT_HINT
    } else {
        ""
    };
    let denied = " Managed-credential requests on this route will be denied.";
    let message =
        format!("{subject} not available for route '{route_prefix}': {detail}.{denied}{timeout}");
    warn!(
        "{subject} '{redacted}' not available for route '{route_prefix}': {detail}.{denied}{timeout}"
    );
    diagnostics
        .push(ProxyDiagnostic::warning(code, route_prefix, message).with_credential_ref(redacted));
}

fn load_oauth_keystore_ref(
    diagnostics: &mut Vec<ProxyDiagnostic>,
    route_prefix: &str,
    key: &str,
    subject: &str,
    code: ProxyDiagnosticCode,
    outer_caps: Option<&nono::CapabilitySet>,
) -> Result<Option<Zeroizing<String>>> {
    match nono::keystore::load_secret_by_ref(KEYRING_SERVICE, key, outer_caps) {
        Ok(s) => Ok(Some(s)),
        Err(nono::NonoError::SecretNotFound(msg)) => {
            push_secret_unavailable_diagnostic(
                diagnostics,
                code,
                route_prefix,
                key,
                &msg,
                subject,
                false,
            );
            Ok(None)
        }
        Err(nono::NonoError::KeystoreAccess(msg)) => {
            push_secret_unavailable_diagnostic(
                diagnostics,
                code,
                route_prefix,
                key,
                &msg,
                subject,
                true,
            );
            Ok(None)
        }
        Err(e) => Err(ProxyError::Credential(e.to_string())),
    }
}

/// Remove the leading "Tip:" prefix from credential miss hints.
fn strip_tip_prefix(hint: &str) -> String {
    hint.trim()
        .strip_prefix("Tip:")
        .map(str::trim)
        .unwrap_or(hint.trim())
        .to_string()
}

/// Build a hint for the credential-not-found warning that probes other
/// credential sources for the same name.
///
/// Targets the most common confusion pattern in the wild: a route shipped
/// with `credential_key: env://X` while the user stored their secret in
/// the system keyring (or vice versa). When we detect the secret in a
/// *different* source, we name it explicitly so the user can fix the
/// route's URI in one edit.
///
/// The probe is deliberately scoped: we only check the obvious "you put
/// it in the wrong place" cases (env↔keyring), not URI-managed sources
/// like `op://` or `apple-password://` whose lookups have side effects.
fn build_credential_miss_hint(key: &str) -> String {
    // Case 1: `env://X` failed → the env var isn't set. Check whether a
    // bare-name keyring entry exists; if so, suggest dropping the prefix.
    if let Some(var) = key.strip_prefix("env://") {
        if nono::keystore::load_secret_by_ref(KEYRING_SERVICE, var, None).is_ok() {
            return format!(
                " Tip: a keyring entry exists for '{}'. Change credential_key to bare \
                 '{}' (no env:// prefix) to use the keyring, or set the env var.",
                var, var
            );
        }
        return format!(
            " Looked for env var '{}' (not set). To add to the macOS keychain: \
             security add-generic-password -s \"nono\" -a \"{}\" -w  — and set credential_key \
             to bare '{}' (no env:// prefix).",
            var, var, var
        );
    }

    // Case 2: bare key (default keyring) failed → check whether the env
    // var of the same name is set; if so, suggest the env:// URI.
    if !key.contains("://") {
        if std::env::var_os(key).is_some() {
            return format!(
                " Tip: env var '{}' is set on the host. Change credential_key to \
                 'env://{}' to use it, or add a keyring entry for '{}'.",
                key, key, key
            );
        }
        if cfg!(target_os = "macos") {
            return format!(
                " To add it to the macOS keychain: security add-generic-password \
                 -s \"nono\" -a \"{}\" -w",
                key
            );
        }
    }

    // URI-managed sources (op://, apple-password://, file://, keyring://)
    // — no automatic cross-probe; the URI scheme is itself an explicit
    // statement of where to look, so we trust the user's intent.
    String::new()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::test_env::{ENV_LOCK, EnvVarGuard};
    use std::sync::Arc;
    /// Build a TLS connector for tests (never used for real connections).
    fn test_tls_connector() -> TlsConnector {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();
        TlsConnector::from(Arc::new(tls_config))
    }

    #[test]
    fn test_sorted_extra_params_orders_by_key() {
        let params = std::collections::HashMap::from([
            ("organization".to_string(), "org_123".to_string()),
            (
                "audience".to_string(),
                "https://api.example.com/".to_string(),
            ),
        ]);
        assert_eq!(
            sorted_extra_params(&params),
            vec![
                (
                    "audience".to_string(),
                    "https://api.example.com/".to_string()
                ),
                ("organization".to_string(), "org_123".to_string()),
            ]
        );
    }

    #[test]
    fn test_empty_credential_store() {
        let store = CredentialStore::empty();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert!(store.get("openai").is_none());
        assert!(store.get("/openai").is_none());
        assert!(store.get_oauth2("/openai").is_none());
    }

    /// `env://X` lookup misses but the env var IS set on the host (the
    /// "I think I added the keychain entry but the route is env://"
    /// case from issue #797): hint should suggest stripping the prefix.
    /// We simulate this by setting the env var inside the test.
    #[test]
    fn test_miss_hint_env_uri_with_keyring_fallback_message() {
        // We can't actually plant a keyring entry in tests, so this case
        // exercises the unconditional macOS fallback / cross-platform
        // suggestion path: the hint should still name the missing var.
        let hint = build_credential_miss_hint("env://NONONO_TEST_MISSING_VAR");
        assert!(
            hint.contains("NONONO_TEST_MISSING_VAR"),
            "hint should name the missing variable, got: {}",
            hint
        );
    }

    /// Bare key (default keyring lookup) misses but env var IS set —
    /// hint should suggest the `env://` URI form.
    #[test]
    fn test_miss_hint_bare_key_with_env_var_set() {
        let _lock = ENV_LOCK.lock().expect("env mutex poisoned");
        let _guard = EnvVarGuard::set_all(&[("NONONO_TEST_BARE_KEY", "secret-value")]);

        let hint = build_credential_miss_hint("NONONO_TEST_BARE_KEY");
        assert!(
            hint.contains("env://NONONO_TEST_BARE_KEY"),
            "hint should suggest env:// URI, got: {}",
            hint
        );
    }

    /// URI-managed sources should not get an automatic cross-probe.
    #[test]
    fn test_miss_hint_op_uri_returns_empty() {
        let hint = build_credential_miss_hint("op://Vault/Item/field");
        assert!(
            hint.is_empty(),
            "URI-managed sources should not get cross-probe hints, got: {}",
            hint
        );
    }

    #[test]
    fn test_loaded_credential_debug_redacts_secrets() {
        // Security: Debug output must NEVER contain real secret values.
        // This prevents accidental leakage in logs, panic messages, or
        // tracing output at debug level.
        let cred = LoadedCredential {
            inject_mode: InjectMode::Header,
            proxy_inject_mode: InjectMode::Header,
            raw_credential: Zeroizing::new("sk-secret-12345".to_string()),
            header_name: "Authorization".to_string(),
            proxy_header_name: "Authorization".to_string(),
            header_value: Zeroizing::new("Bearer sk-secret-12345".to_string()),
            extra_headers: Vec::new(),
            path_pattern: None,
            proxy_path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy_query_param_name: None,
        };

        let debug_output = format!("{:?}", cred);

        // Must contain REDACTED markers
        assert!(
            debug_output.contains("[REDACTED]"),
            "Debug output should contain [REDACTED], got: {}",
            debug_output
        );
        // Must NOT contain the actual secret
        assert!(
            !debug_output.contains("sk-secret-12345"),
            "Debug output must not contain the real secret"
        );
        assert!(
            !debug_output.contains("Bearer sk-secret"),
            "Debug output must not contain the formatted secret"
        );
        // Non-secret fields should still be visible
        assert!(debug_output.contains("Authorization"));
    }

    fn oauth2_route_with_refs(
        prefix: &str,
        client_id: &str,
        client_secret: &str,
        token_url: &str,
    ) -> RouteConfig {
        use crate::config::OAuth2Config;

        RouteConfig {
            redeem_phantoms: Vec::new(),
            prefix: prefix.to_string(),
            upstream: "https://api.example.com".to_string(),
            credential_key: None,
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy: None,
            env_var: Some("MY_API_KEY".to_string()),
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            oauth2: Some(OAuth2Config {
                token_url: token_url.to_string(),
                client_id: client_id.to_string(),
                client_secret: client_secret.to_string(),
                scope: String::new(),
                client_assertion: None,
                extra_params: Default::default(),
            }),
            aws_auth: None,
            spiffe: None,
            upgrades: vec![],
            rate_limit: None,
        }
    }

    #[tokio::test]
    async fn test_load_missing_env_credential_records_credential_not_found() {
        let tls = test_tls_connector();
        let routes = vec![RouteConfig {
            redeem_phantoms: Vec::new(),
            prefix: "preview-missing".to_string(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("env://NONO_PROXY_TEST_MISSING_CRED".to_string()),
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
            oauth2: None,
            aws_auth: None,
            spiffe: None,
            upgrades: vec![],
            rate_limit: None,
        }];
        let outcome = CredentialStore::load_with_diagnostics(&routes, &tls, None)
            .await
            .expect("load");
        assert!(outcome.store.is_empty());
        assert_eq!(outcome.diagnostics.len(), 1);
        assert_eq!(
            outcome.diagnostics[0].code,
            ProxyDiagnosticCode::CredentialNotFound
        );
        assert_eq!(
            outcome.diagnostics[0].credential_ref.as_deref(),
            Some("env://NONO_PROXY_TEST_MISSING_CRED")
        );
    }

    #[test]
    fn test_redact_credential_ref_op_uri() {
        assert_eq!(
            redact_credential_ref("op://vault/item/secret"),
            "op://vault/item/<redacted>"
        );
    }

    #[test]
    fn test_keystore_error_detail_redacts_credential_ref_in_message() {
        let cases = [
            (
                "op://Vault/Item/secret",
                "1Password lookup failed for 'op://Vault/Item/secret': timed out",
                "op://Vault/Item/<redacted>",
                "/secret",
            ),
            (
                "file:///run/secrets/api-token",
                "failed to read credential file '/run/secrets/api-token'",
                "/run/secrets/[REDACTED]",
                "api-token",
            ),
        ];
        for (key, msg, want, leak) in cases {
            let (_redacted, detail) = keystore_error_detail(key, msg);
            assert!(
                detail.contains(want),
                "expected redacted fragment '{want}' in '{detail}'"
            );
            assert!(
                !detail.contains(leak),
                "raw credential fragment '{leak}' leaked in '{detail}'"
            );
        }
    }

    /// A multi-profile AWS route naming a profile that is not defined fails
    /// at load; the user must see why, not just a 503 on every request.
    #[test]
    fn test_load_aws_missing_profile_records_diagnostic() {
        let _lock = crate::test_env::ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        std::fs::write(&config, "[profile dev-ro]\nregion = us-east-1\n").unwrap();
        let _env = crate::test_env::EnvVarGuard::set_all(&[
            ("AWS_CONFIG_FILE", config.to_str().unwrap()),
            ("AWS_SHARED_CREDENTIALS_FILE", config.to_str().unwrap()),
            ("AWS_EC2_METADATA_DISABLED", "true"),
        ]);
        let route: RouteConfig = serde_json::from_value(serde_json::json!({
            "prefix": "sts",
            "upstream": "https://sts.us-east-1.amazonaws.com",
            "aws_auth": { "profiles": { "NONOPROFILE0TYPO001": "dev-r0" } }
        }))
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let tls = test_tls_connector();
            let outcome = CredentialStore::load_with_diagnostics(&[route], &tls, None)
                .await
                .expect("load");
            assert!(outcome.store.get_aws("sts").is_none());
            assert_eq!(outcome.diagnostics.len(), 1);
            assert_eq!(
                outcome.diagnostics[0].code,
                ProxyDiagnosticCode::CredentialUnavailable
            );
            assert!(
                outcome.diagnostics[0].message.contains("dev-r0"),
                "{}",
                outcome.diagnostics[0].message
            );
        });
    }

    #[tokio::test]
    async fn test_load_oauth2_missing_client_id_records_diagnostic() {
        let tls = test_tls_connector();
        let routes = vec![oauth2_route_with_refs(
            "my-api",
            "env://NONO_PROXY_TEST_MISSING_CLIENT_ID",
            "env://NONO_PROXY_TEST_CLIENT_SECRET",
            "https://127.0.0.1:1/oauth/token",
        )];
        let outcome = CredentialStore::load_with_diagnostics(&routes, &tls, None)
            .await
            .expect("load");
        assert!(outcome.store.is_empty());
        assert_eq!(outcome.diagnostics.len(), 1);
        assert_eq!(
            outcome.diagnostics[0].code,
            ProxyDiagnosticCode::OAuthClientIdUnavailable
        );
    }

    #[tokio::test]
    async fn test_load_oauth2_missing_client_secret_records_diagnostic() {
        let _env = {
            let _lock = ENV_LOCK.lock().expect("env mutex poisoned");
            EnvVarGuard::set_all(&[("NONO_PROXY_TEST_CLIENT_ID", "test-client")])
        };
        let tls = test_tls_connector();
        let routes = vec![oauth2_route_with_refs(
            "my-api",
            "env://NONO_PROXY_TEST_CLIENT_ID",
            "env://NONO_PROXY_TEST_MISSING_CLIENT_SECRET",
            "https://127.0.0.1:1/oauth/token",
        )];
        let outcome = CredentialStore::load_with_diagnostics(&routes, &tls, None)
            .await
            .expect("load");
        assert!(outcome.store.is_empty());
        assert_eq!(outcome.diagnostics.len(), 1);
        assert_eq!(
            outcome.diagnostics[0].code,
            ProxyDiagnosticCode::OAuthClientSecretUnavailable
        );
    }

    #[tokio::test]
    async fn test_load_no_credential_routes() {
        let tls = test_tls_connector();
        let routes = vec![RouteConfig {
            redeem_phantoms: Vec::new(),
            prefix: "/test".to_string(),
            upstream: "https://example.com".to_string(),
            credential_key: None,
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
            oauth2: None,
            aws_auth: None,
            spiffe: None,
            upgrades: vec![],
            rate_limit: None,
        }];
        let outcome = CredentialStore::load_with_diagnostics(&routes, &tls, None).await;
        assert!(outcome.is_ok());
        let store = outcome
            .unwrap_or_else(|_| CredentialLoadOutcome {
                store: CredentialStore::empty(),
                diagnostics: Vec::new(),
            })
            .store;
        assert!(store.is_empty());
    }

    #[test]
    fn test_get_oauth2_returns_none_for_non_oauth2_routes() {
        let store = CredentialStore::empty();
        assert!(store.get_oauth2("openai").is_none());
        assert!(store.get_oauth2("my-api").is_none());
    }

    #[tokio::test]
    async fn test_load_cmd_uri_registers_lazy_route() {
        let tls = test_tls_connector();
        let routes = vec![RouteConfig {
            redeem_phantoms: Vec::new(),
            prefix: "/github".to_string(),
            upstream: "https://api.github.com".to_string(),
            credential_key: Some("cmd://github".to_string()),
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("token {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy: None,
            env_var: Some("GH_TOKEN".to_string()),
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            oauth2: None,
            aws_auth: None,
            spiffe: None,
            upgrades: vec![],
            rate_limit: None,
        }];
        let store = CredentialStore::load_with_diagnostics(&routes, &tls, None)
            .await
            .expect("credential store loads")
            .store;
        assert!(store.get("github").is_none());
        let cmd = store.get_cmd("github").expect("cmd route registered");
        assert_eq!(cmd.credential_name, "github");
        let materialized = cmd.materialize(CredentialCaptureMaterial::Secret(Zeroizing::new(
            "ghp_secret".to_string(),
        )));
        assert_eq!(materialized.header_value.as_str(), "token ghp_secret");
        assert!(store.loaded_prefixes().contains("github"));
    }

    #[test]
    fn test_is_empty_false_with_only_oauth2_routes() {
        // Simulate a store with only OAuth2 routes by constructing directly.
        // We cannot load a real OAuth2 route here (there is no token server),
        // so we build the struct manually to test the is_empty/len logic.
        use std::time::Duration;

        let cache = make_test_token_cache("test-token", Duration::from_secs(3600));
        let mut oauth2_routes = HashMap::new();
        oauth2_routes.insert(
            "my-api".to_string(),
            OAuth2Route {
                cache,
                upstream: "https://api.example.com".to_string(),
                inject_header: "Authorization".to_string(),
            },
        );

        let store = CredentialStore {
            credentials: HashMap::new(),
            cmd_routes: HashMap::new(),
            oauth2_routes,
            aws_routes: AwsRouteTable::empty(),
            spiffe_assertion_routes: HashMap::new(),
        };

        assert!(
            !store.is_empty(),
            "store with OAuth2 routes should not be empty"
        );
        assert_eq!(store.len(), 1);
        assert!(store.get_oauth2("my-api").is_some());
        assert!(store.get("my-api").is_none());
    }

    #[test]
    fn test_loaded_prefixes_includes_oauth2() {
        use std::time::Duration;

        let cache = make_test_token_cache("test-token", Duration::from_secs(3600));
        let mut oauth2_routes = HashMap::new();
        oauth2_routes.insert(
            "my-api".to_string(),
            OAuth2Route {
                cache,
                upstream: "https://api.example.com".to_string(),
                inject_header: "Authorization".to_string(),
            },
        );

        let store = CredentialStore {
            credentials: HashMap::new(),
            cmd_routes: HashMap::new(),
            oauth2_routes,
            aws_routes: AwsRouteTable::empty(),
            spiffe_assertion_routes: HashMap::new(),
        };

        let prefixes = store.loaded_prefixes();
        assert!(prefixes.contains("my-api"));
    }

    #[tokio::test]
    async fn test_load_non_authorization_header_explicit_bearer_format() {
        let _guard = {
            let _lock = ENV_LOCK.lock().expect("env mutex poisoned");
            EnvVarGuard::set_all(&[("NONO_PROXY_TEST_LITELLM_TOKEN", "sk-litellm-test")])
        };
        let tls = test_tls_connector();
        let routes = vec![RouteConfig {
            redeem_phantoms: Vec::new(),
            prefix: "litellm".to_string(),
            upstream: "https://litellm".to_string(),
            credential_key: Some("env://NONO_PROXY_TEST_LITELLM_TOKEN".to_string()),
            inject_mode: InjectMode::Header,
            inject_header: "x-litellm-api-key".to_string(),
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
            oauth2: None,
            aws_auth: None,
            spiffe: None,
            upgrades: vec![],
            rate_limit: None,
        }];
        let store = CredentialStore::load_with_diagnostics(&routes, &tls, None)
            .await
            .expect("credential load")
            .store;
        let cred = store.get("litellm").expect("route should be loaded");
        assert_eq!(cred.header_name, "x-litellm-api-key");
        assert_eq!(cred.header_value.as_str(), "Bearer sk-litellm-test");
    }

    #[tokio::test]
    async fn test_load_non_authorization_header_omitted_format_injects_bare_secret() {
        let _guard = {
            let _lock = ENV_LOCK.lock().expect("env mutex poisoned");
            EnvVarGuard::set_all(&[("NONO_PROXY_TEST_API_KEY", "secret-key")])
        };
        let tls = test_tls_connector();
        let routes = vec![RouteConfig {
            redeem_phantoms: Vec::new(),
            prefix: "api".to_string(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some("env://NONO_PROXY_TEST_API_KEY".to_string()),
            inject_mode: InjectMode::Header,
            inject_header: "x-api-key".to_string(),
            credential_format: None,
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
            oauth2: None,
            aws_auth: None,
            spiffe: None,
            upgrades: vec![],
            rate_limit: None,
        }];
        let store = CredentialStore::load_with_diagnostics(&routes, &tls, None)
            .await
            .expect("credential load")
            .store;
        let cred = store.get("api").expect("route should be loaded");
        assert_eq!(cred.header_value.as_str(), "secret-key");
    }

    #[tokio::test]
    async fn test_load_oauth2_sends_extra_params() {
        use crate::config::OAuth2Config;
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let _env = {
            let _lock = ENV_LOCK.lock().unwrap();
            EnvVarGuard::set_all(&[
                ("TEST_OAUTH2_EXTRA_CLIENT_ID", "test-client"),
                ("TEST_OAUTH2_EXTRA_CLIENT_SECRET", "test-secret"),
            ])
        };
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
            let json = r#"{"access_token":"extra-params-token","expires_in":3600}"#;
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

        let routes = vec![RouteConfig {
            prefix: "my-api".to_string(),
            upstream: "https://api.example.com".to_string(),
            oauth2: Some(OAuth2Config {
                token_url: format!("http://{addr}/oauth/token"),
                client_id: "env://TEST_OAUTH2_EXTRA_CLIENT_ID".to_string(),
                client_secret: "env://TEST_OAUTH2_EXTRA_CLIENT_SECRET".to_string(),
                scope: "api.read".to_string(),
                client_assertion: None,
                extra_params: std::collections::HashMap::from([
                    ("resource".to_string(), "urn:example:api".to_string()),
                    (
                        "audience".to_string(),
                        "https://api.example.com/".to_string(),
                    ),
                ]),
            }),
            ..Default::default()
        }];

        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            CredentialStore::load_with_diagnostics(&routes, &test_tls_connector(), None),
        )
        .await
        .unwrap()
        .unwrap();
        let body = server.await.unwrap();

        assert_eq!(
            String::from_utf8(body).unwrap(),
            "grant_type=client_credentials&client_id=test-client&client_secret=test-secret\
             &scope=api.read&audience=https%3A%2F%2Fapi.example.com%2F&resource=urn%3Aexample%3Aapi"
        );
        let route = outcome.store.get_oauth2("my-api").unwrap();
        assert_eq!(
            route.cache.get_or_refresh().await.as_str(),
            "extra-params-token"
        );
    }

    #[tokio::test]
    async fn test_load_oauth2_unreachable_endpoint_skips_route() {
        use crate::config::OAuth2Config;

        let _env = {
            let _lock = ENV_LOCK.lock().unwrap();
            EnvVarGuard::set_all(&[
                ("TEST_OAUTH2_CLIENT_ID", "test-client"),
                ("TEST_OAUTH2_CLIENT_SECRET", "test-secret"),
            ])
        };
        let tls = test_tls_connector();
        let routes = vec![RouteConfig {
            redeem_phantoms: Vec::new(),
            prefix: "my-api".to_string(),
            upstream: "https://api.example.com".to_string(),
            credential_key: None,
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            path_pattern: None,
            path_replacement: None,
            query_param_name: None,
            proxy: None,
            env_var: Some("MY_API_KEY".to_string()),
            phantom_format: None,
            endpoint_rules: vec![],
            endpoint_policy: None,
            tls_ca: None,
            tls_client_cert: None,
            tls_client_key: None,
            oauth2: Some(OAuth2Config {
                // Non-routable address: exchange will fail at TCP connect
                token_url: "https://127.0.0.1:1/oauth/token".to_string(),
                // Use env:// refs that point at test env vars
                client_id: "env://TEST_OAUTH2_CLIENT_ID".to_string(),
                client_secret: "env://TEST_OAUTH2_CLIENT_SECRET".to_string(),
                scope: String::new(),
                client_assertion: None,
                extra_params: Default::default(),
            }),
            aws_auth: None,
            spiffe: None,
            upgrades: vec![],
            rate_limit: None,
        }];

        let outcome = CredentialStore::load_with_diagnostics(&routes, &tls, None).await;

        // The load should succeed (route skipped, not hard error).
        assert!(
            outcome.is_ok(),
            "load should not fail on unreachable OAuth2 endpoint"
        );
        let outcome = outcome.unwrap();
        let store = outcome.store;

        // The route should have been skipped (token exchange failed)
        assert!(
            store.is_empty(),
            "unreachable OAuth2 endpoint should result in skipped route"
        );
        assert!(store.get_oauth2("my-api").is_none());
        assert_eq!(outcome.diagnostics.len(), 1);
        assert_eq!(
            outcome.diagnostics[0].code,
            ProxyDiagnosticCode::OAuthTokenExchangeFailed
        );
    }

    fn registered(registry: &SecretRegistry) -> Vec<(String, String)> {
        registry
            .snapshot()
            .1
            .into_iter()
            .map(|e| (e.name, e.value.to_string()))
            .collect()
    }

    fn file_route(prefix: &str, secret_path: &std::path::Path, mode: InjectMode) -> RouteConfig {
        RouteConfig {
            prefix: prefix.to_string(),
            upstream: "https://api.example.com".to_string(),
            credential_key: Some(format!("file://{}", secret_path.display())),
            inject_mode: mode,
            inject_header: "Authorization".to_string(),
            credential_format: Some("Bearer {}".to_string()),
            ..RouteConfig::default()
        }
    }

    #[tokio::test]
    async fn test_load_with_registry_registers_loaded_credentials() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bearer_path = dir.path().join("bearer");
        let basic_path = dir.path().join("basic");
        std::fs::write(&bearer_path, "sk-bearer-registry-1234").expect("write");
        std::fs::write(&basic_path, "user:basic-registry-5678").expect("write");
        let routes = vec![
            file_route("/bearer-api", &bearer_path, InjectMode::Header),
            file_route("basic-api", &basic_path, InjectMode::BasicAuth),
        ];
        let registry = SecretRegistry::new();
        let outcome = CredentialStore::load_with_registry(
            &routes,
            &test_tls_connector(),
            None,
            Some(&registry),
        )
        .await
        .expect("credential load");
        assert!(outcome.store.get("bearer-api").is_some());
        assert!(outcome.store.get("basic-api").is_some());

        let entries = registered(&registry);
        let encoded = base64::engine::general_purpose::STANDARD.encode("user:basic-registry-5678");
        assert!(entries.contains(&(
            "bearer-api".to_string(),
            "sk-bearer-registry-1234".to_string()
        )));
        assert!(entries.contains(&(
            "basic-api".to_string(),
            "user:basic-registry-5678".to_string()
        )));
        // Basic auth puts a base64 form on the wire; it must be covered too.
        assert!(entries.contains(&("basic-api".to_string(), encoded)));
        // `Bearer <raw>` is already covered by the raw value.
        assert!(
            !entries
                .iter()
                .any(|(_, v)| v == "Bearer sk-bearer-registry-1234")
        );
    }

    #[tokio::test]
    async fn test_load_without_registry_is_unchanged() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("secret");
        std::fs::write(&path, "sk-no-registry-1234").expect("write");
        let routes = vec![file_route("api", &path, InjectMode::Header)];
        let store = CredentialStore::load_with_registry(&routes, &test_tls_connector(), None, None)
            .await
            .expect("credential load")
            .store;
        let cred = store.get("api").expect("route should be loaded");
        assert_eq!(cred.header_value.as_str(), "Bearer sk-no-registry-1234");
    }

    #[tokio::test]
    async fn test_cmd_materialize_registers_captured_values() {
        let routes = vec![RouteConfig {
            prefix: "github".to_string(),
            upstream: "https://api.github.com".to_string(),
            credential_key: Some("cmd://gh".to_string()),
            inject_mode: InjectMode::Header,
            inject_header: "Authorization".to_string(),
            credential_format: Some("token {}".to_string()),
            ..RouteConfig::default()
        }];
        let registry = SecretRegistry::new();
        let store = CredentialStore::load_with_registry(
            &routes,
            &test_tls_connector(),
            None,
            Some(&registry),
        )
        .await
        .expect("credential load")
        .store;
        assert!(registry.is_empty(), "cmd routes capture lazily");
        let cmd = store.get_cmd("github").expect("cmd route");

        let _ = cmd.materialize(CredentialCaptureMaterial::Secret(Zeroizing::new(
            "ghp_captured_secret_1".to_string(),
        )));
        let _ = cmd.materialize(CredentialCaptureMaterial::Headers(vec![(
            "Authorization".to_string(),
            Zeroizing::new("Bearer captured-header-token-2".to_string()),
        )]));

        let entries = registered(&registry);
        assert!(entries.contains(&("gh".to_string(), "ghp_captured_secret_1".to_string())));
        assert!(entries.contains(&(
            "gh:Authorization".to_string(),
            "Bearer captured-header-token-2".to_string()
        )));
        assert!(entries.contains(&(
            "gh:Authorization".to_string(),
            "captured-header-token-2".to_string()
        )));
        assert!(!entries.iter().any(|(_, v)| v.contains("token ghp_")));
    }

    #[tokio::test]
    async fn test_cmd_basic_auth_credential_format() {
        let tls = test_tls_connector();
        let cases = [
            (
                Some("x-access-token:{}"),
                "fixture-token",
                "x-access-token:fixture-token",
            ),
            (
                None,
                "fixture-user:fixture-password",
                "fixture-user:fixture-password",
            ),
        ];
        for (format, captured, expected) in cases {
            let route = RouteConfig {
                prefix: "github".to_string(),
                upstream: "https://github.com".to_string(),
                credential_key: Some("cmd://github".to_string()),
                inject_mode: InjectMode::BasicAuth,
                inject_header: "Authorization".to_string(),
                credential_format: format.map(str::to_string),
                ..RouteConfig::default()
            };
            let registry = SecretRegistry::new();
            let store = CredentialStore::load_with_registry(&[route], &tls, None, Some(&registry))
                .await
                .expect("credential load")
                .store;
            let cmd = store.get_cmd("github").expect("cmd route");
            let loaded = cmd.materialize(CredentialCaptureMaterial::Secret(Zeroizing::new(
                captured.to_string(),
            )));

            let encoded = base64::engine::general_purpose::STANDARD.encode(expected);
            let header = format!("Basic {encoded}");
            assert_eq!(loaded.header_value.as_str(), header);
            let debug = format!("{loaded:?}");
            assert!(!debug.contains(captured));
            assert!(!debug.contains(&encoded));
            let entries = registered(&registry);
            for value in [captured.to_string(), encoded, header] {
                assert!(entries.contains(&("github".to_string(), value)));
            }
        }
    }

    #[tokio::test]
    async fn test_oauth2_cache_registers_initial_access_token() {
        let registry = SecretRegistry::new();
        let cache = make_test_token_cache(
            "oauth-initial-token-1",
            std::time::Duration::from_secs(3600),
        )
        .with_secret_registry(registry.clone(), "my-api");
        assert_eq!(
            cache.get_or_refresh().await.as_str(),
            "oauth-initial-token-1"
        );
        assert!(
            registered(&registry)
                .contains(&("my-api".to_string(), "oauth-initial-token-1".to_string()))
        );
    }

    /// Build a test `TokenCache` with a pre-populated token.
    fn make_test_token_cache(token: &str, ttl: std::time::Duration) -> TokenCache {
        use crate::oauth2::OAuth2ExchangeConfig;

        let config = OAuth2ExchangeConfig {
            token_url: "https://127.0.0.1:1/oauth/token".to_string(),
            client_id: Zeroizing::new("test-client".to_string()),
            client_secret: Zeroizing::new("test-secret".to_string()),
            scope: String::new(),
            extra_params: Vec::new(),
        };

        TokenCache::new_from_parts(config, test_tls_connector(), token, ttl)
    }
}
