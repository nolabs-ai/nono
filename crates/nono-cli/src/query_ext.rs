//! CLI-specific query extensions for the sandbox
//!
//! This module provides query functions and output formatting for the
//! `nono why` command.

use crate::config;
use crate::sandbox_state::PathnameSocketEnforcement;
use colored::Colorize;
use nono::{AccessMode, CapabilitySet, Result, try_canonicalize};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Structured description of the capability that matched or nearly matched
/// a query.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityMatch {
    /// Granted path for the capability.
    pub path: String,
    /// Granted access mode.
    pub access: String,
    /// Capability source such as user, profile, group:<name>, or system.
    pub source: String,
}

/// Scope type for Landlock scope policy queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeQuery {
    /// `LANDLOCK_SCOPE_SIGNAL`.
    Signal,
    /// `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`.
    AbstractUnixSocket,
}

impl ScopeQuery {
    fn as_str(self) -> &'static str {
        match self {
            ScopeQuery::Signal => "signal",
            ScopeQuery::AbstractUnixSocket => "abstract-unix-socket",
        }
    }
}

/// Result of querying whether an operation is permitted
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum QueryResult {
    /// The operation is allowed
    #[serde(rename = "allowed")]
    Allowed {
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        granted_path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        access: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        endpoint_rules: Option<Vec<crate::sandbox_state::EndpointRuleState>>,
        /// Advisory caveat: policy allows the operation, but enforcement may
        /// still deny it (e.g. a sibling file grant went stale).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        warning: Option<String>,
    },
    /// The operation is denied
    #[serde(rename = "denied")]
    Denied {
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        details: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        policy_source: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        matching_capability: Option<CapabilityMatch>,
        #[serde(skip_serializing_if = "Option::is_none")]
        suggested_flag: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        endpoint_rules: Option<Vec<crate::sandbox_state::EndpointRuleState>>,
    },
    /// The operation requires an approval decision.
    #[serde(rename = "approval_required")]
    ApprovalRequired {
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        details: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        policy_source: Option<String>,
    },
    /// nono is not mediating this operation on the active platform/configuration.
    #[serde(rename = "unmediated")]
    Unmediated {
        surface: String,
        operation: String,
        path: String,
        reason: String,
        details: String,
    },
    /// The persisted state predates the information needed to answer safely.
    #[serde(rename = "unknown")]
    Unknown {
        surface: String,
        operation: String,
        path: String,
        reason: String,
        details: String,
    },
    /// Not running inside a sandbox
    #[serde(rename = "not_sandboxed")]
    NotSandboxed { message: String },
    /// Landlock scope policy status.
    #[serde(rename = "scope")]
    Scope {
        scope: String,
        state: String,
        requested: bool,
        enforced: bool,
        supported: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        kernel_abi: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        details: Option<String>,
    },
}

/// Query whether a path operation is permitted
///
/// `overridden_paths` contains canonicalized paths that have been exempted from
/// deny groups via `bypass_protection`. The sensitive-path check is skipped for any
/// query path that is equal to or a child of an overridden path.
pub fn query_path(
    path: &Path,
    requested: AccessMode,
    caps: &CapabilitySet,
    overridden_paths: &[std::path::PathBuf],
) -> Result<QueryResult> {
    // Canonicalize the path for proper comparison using ancestor-walk fallback
    // so that macOS symlinks (/tmp → /private/tmp) are resolved correctly even
    // when the leaf path doesn't exist yet.
    let canonical = try_canonicalize(path);

    // Check if this path is covered by a bypass_protection exemption
    let is_overridden = overridden_paths
        .iter()
        .any(|op| canonical == *op || canonical.starts_with(op));

    // Check if this is a sensitive path (CLI security policy), but skip
    // the check for paths that have been explicitly overridden.
    if !is_overridden
        && let Some(matched) = config::check_sensitive_path(&canonical.to_string_lossy())?
    {
        return Ok(QueryResult::Denied {
            reason: "sensitive_path".to_string(),
            details: Some(format!(
                "Blocked by policy group '{}': {} Use filesystem.bypass_protection to exempt specific paths when appropriate.",
                matched.group_name, matched.description
            )),
            policy_source: Some(format!("group:{}", matched.group_name)),
            matching_capability: None,
            suggested_flag: None,
            endpoint_rules: None,
        });
    }

    // Prefer the most specific matching grant so broad system reads (e.g.
    // /private on macOS) do not shadow explicit user grants, and union
    // separate read/write grants for a `readwrite` query.
    let covering = caps.scan_covering(requested, |cap| {
        if cap.is_file {
            cap.resolved == canonical
        } else {
            canonical.starts_with(&cap.resolved)
        }
    });

    if let Some(cap) = covering.best_sufficient {
        return Ok(QueryResult::Allowed {
            reason: "granted_path".to_string(),
            granted_path: Some(cap.resolved.display().to_string()),
            access: Some(cap.access.to_string()),
            source: Some(cap.source.to_string()),
            endpoint_rules: None,
            warning: None,
        });
    }

    if let (Some(read_cap), Some(write_cap)) = (covering.best_read, covering.best_write) {
        return Ok(QueryResult::Allowed {
            reason: "granted_path_union".to_string(),
            granted_path: Some(format!(
                "{} (read) + {} (write)",
                read_cap.resolved.display(),
                write_cap.resolved.display()
            )),
            access: Some("readwrite".to_string()),
            source: Some(format!("{} + {}", read_cap.source, write_cap.source)),
            endpoint_rules: None,
            warning: None,
        });
    }

    if let Some(cap) = covering.best_covering {
        return Ok(QueryResult::Denied {
            reason: "insufficient_access".to_string(),
            details: Some(format!(
                "Path is covered by '{}', which grants {} access from {} but {} was requested",
                cap.resolved.display(),
                cap.access,
                cap.source,
                requested
            )),
            policy_source: None,
            matching_capability: Some(CapabilityMatch {
                path: cap.resolved.display().to_string(),
                access: cap.access.to_string(),
                source: cap.source.to_string(),
            }),
            suggested_flag: Some(suggested_flag_for_path(&canonical, requested)),
            endpoint_rules: None,
        });
    }

    Ok(QueryResult::Denied {
        reason: "path_not_granted".to_string(),
        details: Some(format!(
            "Path is not covered by any capability: {}",
            canonical.display()
        )),
        policy_source: None,
        matching_capability: None,
        suggested_flag: Some(suggested_flag_for_path(&canonical, requested)),
        endpoint_rules: None,
    })
}

/// Query nono's effective policy for a pathname AF_UNIX operation.
///
/// `denied_by_filesystem_policy` matters on macOS because nono translates a
/// filesystem deny for a socket path into a Seatbelt `network-outbound` deny.
/// Linux Landlock filesystem denies do not mediate AF_UNIX operations.
/// Answer a pathname socket query for a path hidden by the Linux mount mask
/// (`linux.isolate.mounts`), from the paths the applied plan masks and
/// re-binds. The deepest of those at or above the path decides what the
/// sandbox sees there, exactly as the mounts stack: a mask hides the path,
/// and a re-bind (of the socket, or of any directory above it, whichever
/// grant caused it) shows the host's. Returns `None` when the path is not
/// hidden; the regular socket query then decides.
#[must_use]
pub fn query_masked_unix_socket(
    path: &Path,
    masked_paths: &[std::path::PathBuf],
    rebound_paths: &[std::path::PathBuf],
) -> Option<QueryResult> {
    let resolved = try_canonicalize(path);
    let deepest = |paths: &[std::path::PathBuf]| {
        paths
            .iter()
            .filter(|candidate| resolved.starts_with(candidate))
            .max_by_key(|candidate| candidate.components().count())
            .cloned()
    };
    let mask = deepest(masked_paths)?;
    if deepest(rebound_paths)
        .is_some_and(|rebind| rebind.components().count() > mask.components().count())
    {
        return None;
    }
    Some(QueryResult::Denied {
        reason: "isolation_mount_masked".to_string(),
        details: Some(format!(
            "{} is hidden by the linux.isolate.mounts mask over {}; only explicitly granted \
             paths are re-bound through the mask",
            resolved.display(),
            mask.display()
        )),
        policy_source: Some("linux.isolate.mounts".to_string()),
        matching_capability: None,
        suggested_flag: Some(format!("--allow-unix-socket {}", resolved.display())),
        endpoint_rules: None,
    })
}

pub fn query_unix_socket(
    path: &Path,
    op: nono::UnixSocketOp,
    caps: &CapabilitySet,
    enforcement: Option<PathnameSocketEnforcement>,
    denied_by_filesystem_policy: bool,
) -> QueryResult {
    let resolved = try_canonicalize(path);
    let surface = "pathname_unix_socket".to_string();
    let operation = op.to_string();
    let display_path = resolved.display().to_string();

    let Some(enforcement) = enforcement else {
        return QueryResult::Unknown {
            surface,
            operation,
            path: display_path,
            reason: "socket_enforcement_state_unavailable".to_string(),
            details: "The sandbox state was written without pathname Unix socket enforcement metadata. Start a new sandbox with the current nono version and query again."
                .to_string(),
        };
    };

    if enforcement == PathnameSocketEnforcement::LinuxUnmediated {
        return QueryResult::Unmediated {
            surface,
            operation,
            path: display_path,
            reason: "linux_af_unix_mediation_off".to_string(),
            details: "nono does not restrict pathname Unix socket operations in this configuration. Host permissions or an outer sandbox may still deny the operation. Enable linux.af_unix_mediation = \"pathname\" to enforce explicit socket grants."
                .to_string(),
        };
    }

    if enforcement == PathnameSocketEnforcement::MacosSeatbelt && denied_by_filesystem_policy {
        return QueryResult::Denied {
            reason: "filesystem_deny".to_string(),
            details: Some(format!(
                "Seatbelt blocks {} on the denied socket path {}",
                op,
                resolved.display()
            )),
            policy_source: Some("filesystem.deny".to_string()),
            matching_capability: None,
            suggested_flag: None,
            endpoint_rules: None,
        };
    }

    if enforcement == PathnameSocketEnforcement::MacosSeatbelt
        && matches!(caps.network_mode(), nono::NetworkMode::AllowAll)
    {
        return QueryResult::Allowed {
            reason: "macos_socket_unrestricted".to_string(),
            granted_path: None,
            access: Some(op.to_string()),
            source: Some("default network policy".to_string()),
            endpoint_rules: None,
            warning: None,
        };
    }

    if let Some(cap) = caps.matching_unix_socket(&resolved, op) {
        return QueryResult::Allowed {
            reason: "unix_socket_granted".to_string(),
            granted_path: Some(cap.resolved.display().to_string()),
            access: Some(cap.mode.to_string()),
            source: Some(cap.source.to_string()),
            endpoint_rules: None,
            warning: None,
        };
    }

    let suggested_flag = match op {
        nono::UnixSocketOp::Connect | nono::UnixSocketOp::Send => "--allow-unix-socket",
        nono::UnixSocketOp::Bind => "--allow-unix-socket-bind",
    };
    QueryResult::Denied {
        reason: "unix_socket_not_granted".to_string(),
        details: Some(format!(
            "No pathname Unix socket capability permits {} on {}",
            op,
            resolved.display()
        )),
        policy_source: None,
        matching_capability: None,
        suggested_flag: Some(format!("{suggested_flag} {}", resolved.display())),
        endpoint_rules: None,
    }
}

/// Check host:port then bare host against the deny list, so a port-scoped
/// `deny_domain` entry isn't shadowed by a wildcard allowlist. Mirrors
/// `ProxyFilter::check_host_result` (`nono-proxy/src/filter.rs`) minus DNS.
fn check_domain_deny(
    filter: &nono::net_filter::HostFilter,
    domain: &str,
    port: u16,
) -> Option<nono::net_filter::FilterResult> {
    let normalized_domain = nono::net_filter::HostFilter::normalize_authority_host(domain);
    // Bracket IPv6 literals so their colons aren't mistaken for the port separator.
    let host_port = if normalized_domain.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{normalized_domain}]:{port}")
    } else {
        format!("{normalized_domain}:{port}")
    };
    filter
        .check_deny(&host_port)
        .or_else(|| filter.check_deny(domain))
}

/// Query whether network access is permitted.
///
/// `allowed_domains`/`denied_domains` are the resolved proxy allow/deny
/// lists (profile config + CLI `--allow-domain`/`--deny-domain`); deny is
/// evaluated before allow, matching real proxy precedence.
pub fn query_network(
    host: &str,
    port: u16,
    caps: &CapabilitySet,
    allowed_domains: &[String],
    denied_domains: &[String],
    domain_endpoints: &[crate::sandbox_state::DomainEndpointState],
    network_approvals: bool,
) -> QueryResult {
    let (domain, url_path) = parse_host_input(host);

    match caps.network_mode() {
        nono::NetworkMode::Blocked => QueryResult::Denied {
            reason: "network_blocked".to_string(),
            details: Some(format!(
                "Network access is fully blocked. Connection to {}:{} would be denied.",
                domain, port
            )),
            policy_source: None,
            matching_capability: None,
            suggested_flag: Some(format!("--allow-domain {}", domain)),
            endpoint_rules: None,
        },
        nono::NetworkMode::AllowAll
            if allowed_domains.is_empty() && denied_domains.is_empty() && !network_approvals =>
        {
            QueryResult::Allowed {
                reason: "network_allowed".to_string(),
                granted_path: None,
                access: Some(format!(
                    "Connection to {}:{} would be allowed",
                    domain, port
                )),
                source: None,
                endpoint_rules: None,
                warning: None,
            }
        }
        nono::NetworkMode::ProxyOnly { .. } | nono::NetworkMode::AllowAll => {
            let filter = if allowed_domains.is_empty() && !network_approvals {
                nono::net_filter::HostFilter::allow_all()
            } else {
                nono::net_filter::HostFilter::new_strict(allowed_domains)
            }
            .with_denied_hosts(denied_domains);
            // Pass empty IPs: DNS resolution happens at proxy time, not query time.
            let check_result = check_domain_deny(&filter, &domain, port)
                .unwrap_or_else(|| filter.check_host(&domain, &[]));
            match check_result {
                nono::net_filter::FilterResult::Allow => {
                    let matching_endpoints = domain_endpoints
                        .iter()
                        .find(|de| de.domain.eq_ignore_ascii_case(&domain));

                    match (matching_endpoints, &url_path) {
                        (Some(de), Some(path)) => endpoint_path_result(de, &domain, port, path),
                        (Some(de), None) => QueryResult::Allowed {
                            reason: "proxy_allowed".to_string(),
                            granted_path: None,
                            access: Some(format!(
                                "Connection to {}:{} allowed via proxy \
                                 (restricted to {} endpoint rules)",
                                domain,
                                port,
                                de.endpoints.len(),
                            )),
                            source: Some("domain allowlist".to_string()),
                            endpoint_rules: Some(de.endpoints.clone()),
                            warning: None,
                        },
                        (None, _) => QueryResult::Allowed {
                            reason: "proxy_allowed".to_string(),
                            granted_path: None,
                            access: Some(format!(
                                "Connection to {}:{} would be allowed via proxy{}",
                                domain,
                                port,
                                if allowed_domains.is_empty() {
                                    " (no domain filter)"
                                } else {
                                    ""
                                }
                            )),
                            source: Some(if allowed_domains.is_empty() {
                                "proxy".to_string()
                            } else {
                                "domain allowlist".to_string()
                            }),
                            endpoint_rules: None,
                            warning: None,
                        },
                    }
                }
                deny_result @ nono::net_filter::FilterResult::DenyHost { .. } => {
                    QueryResult::Denied {
                        reason: "domain_deny".to_string(),
                        details: Some(format!(
                            "Host is blocked by network.deny_domain. {}",
                            deny_result.reason()
                        )),
                        policy_source: Some("proxy domain filter (deny_domain)".to_string()),
                        matching_capability: None,
                        suggested_flag: None,
                        endpoint_rules: None,
                    }
                }
                nono::net_filter::FilterResult::DenyNotAllowed { .. } if network_approvals => {
                    QueryResult::ApprovalRequired {
                        reason: "network_approval_required".into(),
                        details: Some(format!(
                            "Connection to {domain}:{port} requires the configured network approval backend"
                        )),
                        policy_source: Some("network.approval_backends".into()),
                    }
                }
                deny => QueryResult::Denied {
                    reason: "proxy_filtered".to_string(),
                    details: Some(format!("Domain filtering is active. {}", deny.reason())),
                    policy_source: Some("proxy domain filter".to_string()),
                    matching_capability: None,
                    suggested_flag: Some(format!("--allow-domain {}", domain)),
                    endpoint_rules: None,
                },
            }
        }
    }
}

/// Parse a `--host` input that may be a bare hostname or a full URL.
/// Returns `(domain, optional_path)`.
fn parse_host_input(input: &str) -> (String, Option<String>) {
    if let Ok(parsed) = url::Url::parse(input) {
        let domain = parsed.host_str().unwrap_or(input).to_lowercase();
        let path = parsed.path();
        let url_path = if path.is_empty() || path == "/" {
            None
        } else {
            Some(path.to_string())
        };
        (domain, url_path)
    } else {
        (input.to_lowercase(), None)
    }
}

/// `nono why` has no request method, so endpoint policies are evaluated for
/// the method a plain fetch uses.
const QUERY_ENDPOINT_METHOD: &str = "GET";

/// The query result for `path` on a domain with endpoint restrictions.
fn endpoint_path_result(
    de: &crate::sandbox_state::DomainEndpointState,
    domain: &str,
    port: u16,
    path: &str,
) -> QueryResult {
    let denied =
        |reason: &str, details: String, suggested_flag: Option<String>| QueryResult::Denied {
            reason: reason.to_string(),
            details: Some(details),
            policy_source: Some("endpoint rules".to_string()),
            matching_capability: None,
            suggested_flag,
            endpoint_rules: Some(de.endpoints.clone()),
        };
    let allowed = || QueryResult::Allowed {
        reason: "proxy_allowed".to_string(),
        granted_path: None,
        access: Some(format!(
            "Connection to {}:{} allowed via proxy (path {} matches endpoint rules)",
            domain, port, path,
        )),
        source: Some("domain allowlist".to_string()),
        endpoint_rules: Some(de.endpoints.clone()),
        warning: None,
    };

    let Some(policy) = &de.endpoint_policy else {
        let verdict = endpoint_rules_verdict(path, &de.endpoints);
        return if verdict == EndpointRulesVerdict::Allowed {
            allowed()
        } else {
            let cause = nono_proxy::config::endpoint_rules_denial_cause(
                verdict == EndpointRulesVerdict::AmbiguousPath,
            );
            denied(
                "endpoint_restricted",
                format!("{domain} is allowed but {path} is refused by its endpoint rules: {cause}"),
                Some(format!("--allow-domain https://{}{}", domain, path)),
            )
        };
    };

    // Evaluate exactly as the proxy does. `--allow-domain` only adds `allow`
    // rules, which cannot override a `deny` or `approve` match, so no flag is
    // suggested.
    let compiled = match nono_proxy::config::CompiledEndpointPolicy::compile(Some(policy), &[]) {
        Ok(compiled) => compiled,
        Err(err) => {
            return denied(
                "endpoint_restricted",
                format!("{domain} has an invalid endpoint_policy: {err}"),
                None,
            );
        }
    };
    match compiled.evaluate(QUERY_ENDPOINT_METHOD, path) {
        nono_proxy::config::EndpointPolicyOutcome::Allow { .. } => allowed(),
        nono_proxy::config::EndpointPolicyOutcome::Deny { rule_label, .. } => denied(
            "endpoint_restricted",
            format!(
                "{domain} is allowed but {QUERY_ENDPOINT_METHOD} {path} is denied by {rule_label}"
            ),
            None,
        ),
        nono_proxy::config::EndpointPolicyOutcome::Approve { rule_label, .. } => denied(
            "endpoint_approval_required",
            format!(
                "{domain} is allowed but {QUERY_ENDPOINT_METHOD} {path} needs approval ({rule_label})"
            ),
            None,
        ),
    }
}

use nono_proxy::config::EndpointRulesVerdict;

/// `true` if the proxy would allow `path` for at least one method.
#[cfg(test)]
fn path_matches_endpoint_rules(
    path: &str,
    rules: &[crate::sandbox_state::EndpointRuleState],
) -> bool {
    endpoint_rules_verdict(path, rules) == EndpointRulesVerdict::Allowed
}

/// The proxy's verdict for `path` across methods: `Allowed` if at least one
/// method is allowed, otherwise why it is refused. `nono why` has no request
/// method here, so the check stays method-agnostic, but each method is
/// evaluated by the proxy's own matcher so the answer matches enforcement
/// (including ambiguous-path refusal).
fn endpoint_rules_verdict(
    path: &str,
    rules: &[crate::sandbox_state::EndpointRuleState],
) -> EndpointRulesVerdict {
    if rules.is_empty() {
        return EndpointRulesVerdict::Allowed;
    }
    let to_proxy_rule =
        |r: &crate::sandbox_state::EndpointRuleState| nono_proxy::config::EndpointRule {
            method: r.method.clone(),
            path: r.path.clone(),
        };
    let all_rules: Vec<_> = rules.iter().map(to_proxy_rule).collect();
    // The rules seen by a method no rule names: the `*` rules alone.
    // Evaluated on their own so no probe method name can collide with a
    // method a rule does name.
    let wildcard_rules: Vec<_> = rules
        .iter()
        .filter(|r| r.method == "*")
        .map(to_proxy_rule)
        .collect();
    // Rules that do not compile authorize nothing.
    let (Ok(compiled), Ok(wildcard_only)) = (
        nono_proxy::config::CompiledEndpointRules::compile(&all_rules),
        nono_proxy::config::CompiledEndpointRules::compile(&wildcard_rules),
    ) else {
        return EndpointRulesVerdict::NoRuleMatched;
    };
    // Methods fall into classes with one verdict each: every method a rule
    // names, plus all the methods that only `*` rules apply to. The second
    // class matters: with `* /**` and `GET /x`, an ambiguous path is refused
    // for GET but allowed for HEAD.
    let mut verdicts: Vec<EndpointRulesVerdict> = rules
        .iter()
        .filter(|r| r.method != "*")
        .map(|r| compiled.check(&r.method, path))
        .collect();
    if !wildcard_only.is_empty() {
        verdicts.push(wildcard_only.check("*", path));
    }
    if verdicts.contains(&EndpointRulesVerdict::Allowed) {
        EndpointRulesVerdict::Allowed
    } else if verdicts.contains(&EndpointRulesVerdict::AmbiguousPath) {
        EndpointRulesVerdict::AmbiguousPath
    } else {
        EndpointRulesVerdict::NoRuleMatched
    }
}

/// Query whether a Landlock scope is requested and enforced.
#[cfg(target_os = "linux")]
pub fn query_scope(scope: ScopeQuery, caps: &CapabilitySet) -> QueryResult {
    match nono::landlock_scope_policy(caps) {
        Ok(policy) => {
            let (requested, enforced) = match scope {
                ScopeQuery::Signal => (policy.signal_requested, policy.signal_enforced),
                ScopeQuery::AbstractUnixSocket => (
                    policy.abstract_unix_socket_requested,
                    policy.abstract_unix_socket_enforced,
                ),
            };
            QueryResult::Scope {
                scope: scope.as_str().to_string(),
                state: scope_state(requested, enforced, policy.scoping_supported).to_string(),
                requested,
                enforced,
                supported: policy.scoping_supported,
                kernel_abi: Some(policy.abi_version.to_string()),
                details: Some(scope_details(
                    scope,
                    requested,
                    enforced,
                    policy.scoping_supported,
                )),
            }
        }
        Err(err) => QueryResult::Scope {
            scope: scope.as_str().to_string(),
            state: "unavailable".to_string(),
            requested: false,
            enforced: false,
            supported: false,
            kernel_abi: None,
            details: Some(format!(
                "Landlock scope policy could not be resolved: {err}"
            )),
        },
    }
}

/// Query whether a Landlock scope is requested and enforced.
#[cfg(not(target_os = "linux"))]
pub fn query_scope(scope: ScopeQuery, _caps: &CapabilitySet) -> QueryResult {
    QueryResult::Scope {
        scope: scope.as_str().to_string(),
        state: "not_applicable".to_string(),
        requested: false,
        enforced: false,
        supported: false,
        kernel_abi: None,
        details: Some("Landlock scope queries are only available on Linux.".to_string()),
    }
}

#[cfg(target_os = "linux")]
fn scope_state(requested: bool, enforced: bool, supported: bool) -> &'static str {
    match (requested, enforced, supported) {
        (true, true, _) => "enforced",
        (true, false, false) => "unsupported",
        (true, false, true) => "not_enforced",
        (false, _, _) => "not_requested",
    }
}

#[cfg(target_os = "linux")]
fn scope_details(scope: ScopeQuery, requested: bool, enforced: bool, supported: bool) -> String {
    let label = scope.as_str();
    match (requested, enforced, supported) {
        (true, true, _) => {
            format!("{label} scope is requested by the capability set and enforced.")
        }
        (true, false, false) => {
            format!("{label} scope is requested, but this Landlock ABI does not support scoping.")
        }
        (true, false, true) => {
            format!("{label} scope is requested, but it is not enforced.")
        }
        (false, _, true) => format!("{label} scope is not requested by the capability set."),
        (false, _, false) => {
            format!("{label} scope is not requested; this Landlock ABI has no scope support.")
        }
    }
}

/// Print a query result in human-readable format
pub fn print_result(result: &QueryResult) {
    match result {
        QueryResult::Allowed {
            reason,
            granted_path,
            access,
            source,
            endpoint_rules,
            warning,
        } => {
            println!("{}", "ALLOWED".green().bold());
            println!("  Reason: {}", reason);
            if let Some(path) = granted_path {
                println!("  Granted by: {}", path);
            }
            if let Some(acc) = access {
                println!("  Access: {}", acc);
            }
            if let Some(src) = source {
                println!("  Source: {}", src);
            }
            if let Some(rules) = endpoint_rules {
                println!("  Endpoint rules ({} total):", rules.len());
                for rule in rules {
                    println!("    {} {}", rule.method, rule.path);
                }
            }
            if let Some(warn) = warning {
                println!("  {} {}", "Warning:".yellow().bold(), warn);
            }
        }
        QueryResult::Denied {
            reason,
            details,
            policy_source,
            matching_capability,
            suggested_flag,
            endpoint_rules,
        } => {
            println!("{}", "DENIED".red().bold());
            println!("  Reason: {}", reason);
            if let Some(d) = details {
                println!("  Details: {}", d);
            }
            if let Some(policy) = policy_source {
                println!("  Policy: {}", policy);
            }
            if let Some(cap) = matching_capability {
                println!(
                    "  Closest match: {} ({}, {})",
                    cap.path, cap.access, cap.source
                );
            }
            if let Some(flag) = suggested_flag {
                println!("  Suggested fix: {}", flag);
            }
            if let Some(rules) = endpoint_rules {
                println!("  Permitted endpoints ({} total):", rules.len());
                for rule in rules {
                    println!("    {} {}", rule.method, rule.path);
                }
            }
        }
        QueryResult::ApprovalRequired {
            reason,
            details,
            policy_source,
        } => {
            println!("{}", "APPROVAL REQUIRED".yellow().bold());
            println!("  Reason: {}", reason);
            if let Some(d) = details {
                println!("  Details: {}", d);
            }
            if let Some(policy) = policy_source {
                println!("  Policy: {}", policy);
            }
        }
        QueryResult::Unmediated {
            surface,
            operation,
            path,
            reason,
            details,
        } => {
            println!("{}", "UNMEDIATED".yellow().bold());
            println!("  Surface: {}", surface);
            println!("  Operation: {}", operation);
            println!("  Path: {}", path);
            println!("  Reason: {}", reason);
            println!("  Details: {}", details);
        }
        QueryResult::Unknown {
            surface,
            operation,
            path,
            reason,
            details,
        } => {
            println!("{}", "UNKNOWN".yellow().bold());
            println!("  Surface: {}", surface);
            println!("  Operation: {}", operation);
            println!("  Path: {}", path);
            println!("  Reason: {}", reason);
            println!("  Details: {}", details);
        }
        QueryResult::NotSandboxed { message } => {
            println!("{}", "NOT SANDBOXED".yellow().bold());
            println!("  {}", message);
        }
        QueryResult::Scope {
            scope,
            state,
            requested,
            enforced,
            supported,
            kernel_abi,
            details,
        } => {
            println!("{}", "SCOPE".blue().bold());
            println!("  Scope: {}", scope);
            println!("  State: {}", state);
            println!("  Requested: {}", requested);
            println!("  Enforced: {}", enforced);
            println!("  Supported: {}", supported);
            if let Some(abi) = kernel_abi {
                println!("  Kernel ABI: {}", abi);
            }
            if let Some(detail) = details {
                println!("  Details: {}", detail);
            }
        }
    }
}

/// Format a flag for a known grant target (file vs directory).
pub(crate) fn suggested_flag_for_existing_target(
    target: &Path,
    is_file: bool,
    requested: AccessMode,
) -> String {
    let flag = if is_file {
        match requested {
            AccessMode::Read => "--read-file",
            AccessMode::Write => "--write-file",
            AccessMode::ReadWrite => "--allow-file",
        }
    } else {
        match requested {
            AccessMode::Read => "--read",
            AccessMode::Write => "--write",
            AccessMode::ReadWrite => "--allow",
        }
    };

    format!("{flag} {}", target.display())
}

/// Map a remediation to a CLI flag string when one applies.
pub(crate) fn suggested_flag_for_remediation(rem: &nono::NonoRemediation) -> Option<String> {
    match rem {
        nono::NonoRemediation::GrantPath {
            path,
            access,
            is_file,
        } => {
            if *is_file && !path.exists() {
                Some(suggested_flag_for_path(path, *access))
            } else {
                Some(suggested_flag_for_existing_target(path, *is_file, *access))
            }
        }
        nono::NonoRemediation::GrantUnixSocket { path, bind } => {
            let flag = if *bind {
                "--allow-unix-socket-bind"
            } else {
                "--allow-unix-socket"
            };
            Some(format!("{flag} {}", path.display()))
        }
        nono::NonoRemediation::AllowCwd => Some("--allow-cwd".to_string()),
        nono::NonoRemediation::DisableRollback => Some("--no-rollback".to_string()),
        nono::NonoRemediation::GrantNetwork => Some("--allow-net".to_string()),
        nono::NonoRemediation::RunDiscovery
        | nono::NonoRemediation::CheckPolicy
        | nono::NonoRemediation::AuthenticateCredentialProvider { .. }
        | nono::NonoRemediation::AdjustRollbackBudget { .. } => None,
    }
}

pub(crate) fn suggested_flag_for_path(path: &Path, requested: AccessMode) -> String {
    let (flag, target) = suggested_flag_parts(path, requested);
    format!("{flag} {}", target.display())
}

pub(crate) fn suggested_flag_parts(path: &Path, requested: AccessMode) -> (&'static str, PathBuf) {
    let flag = if path.is_file() {
        match requested {
            AccessMode::Read => "--read-file",
            AccessMode::Write => "--write-file",
            AccessMode::ReadWrite => "--allow-file",
        }
    } else {
        match requested {
            AccessMode::Read => "--read",
            AccessMode::Write => "--write",
            AccessMode::ReadWrite => "--allow",
        }
    };

    let target = if path.exists() || path.is_dir() || path.parent().is_none() {
        path.to_path_buf()
    } else if let Some(parent) = path.parent() {
        if is_sensitive_root(parent) {
            // Never widen to a sensitive top-level directory; suggest the exact path instead.
            path.to_path_buf()
        } else {
            parent.to_path_buf()
        }
    } else {
        path.to_path_buf()
    };

    // When the target is an exact file path (not widened to a directory), use
    // file-specific flags regardless of whether the file currently exists.
    let flag = if target == path && !path.is_dir() {
        match requested {
            AccessMode::Read => "--read-file",
            AccessMode::Write => "--write-file",
            AccessMode::ReadWrite => "--allow-file",
        }
    } else {
        flag
    };

    (flag, target)
}

/// Returns true for directories that should never be used as a widened grant target:
/// the filesystem root, the user's home directory, and XDG base directories.
///
/// All candidate roots are canonicalized before comparison so that symlinked home
/// directories (e.g. macOS `/Users/foo` → `/private/Users/foo`) match the
/// canonicalized `path` that arrives from `suggested_flag_parts`.
pub(crate) fn is_sensitive_root(path: &Path) -> bool {
    if path == Path::new("/") {
        return true;
    }

    if let Some(home) = dirs::home_dir()
        && try_canonicalize(&home) == path
    {
        return true;
    }

    // XDG base directories (use env vars with standard defaults).
    let home = dirs::home_dir();
    let xdg_roots: Vec<PathBuf> = [
        std::env::var("XDG_CONFIG_HOME")
            .ok()
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                home.as_deref()
                    .map(|h| h.join(".config"))
                    .unwrap_or_default()
            }),
        std::env::var("XDG_DATA_HOME")
            .ok()
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                home.as_deref()
                    .map(|h| h.join(".local/share"))
                    .unwrap_or_default()
            }),
        std::env::var("XDG_STATE_HOME")
            .ok()
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                home.as_deref()
                    .map(|h| h.join(".local/state"))
                    .unwrap_or_default()
            }),
        std::env::var("XDG_CACHE_HOME")
            .ok()
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                home.as_deref()
                    .map(|h| h.join(".cache"))
                    .unwrap_or_default()
            }),
    ]
    .into_iter()
    .filter(|p| !p.as_os_str().is_empty())
    .map(|p| try_canonicalize(&p))
    .collect();

    xdg_roots.iter().any(|root| path == root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nono::{
        CapabilitySource, FsCapability, UnixSocketCapability, UnixSocketMode, UnixSocketOp,
    };
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use tempfile::tempdir;

    #[cfg(unix)]
    #[test]
    fn test_query_masked_unix_socket_denies_unless_granted() {
        let dir = tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonical");
        let socket = root.join("agent.sock");
        let _listener = UnixListener::bind(&socket).expect("bind");
        let masked = vec![root.clone()];
        let is_masked = |result: Option<QueryResult>| matches!(&result, Some(QueryResult::Denied { reason, .. }) if reason == "isolation_mount_masked");

        assert!(is_masked(query_masked_unix_socket(&socket, &masked, &[])));
        assert!(
            query_masked_unix_socket(&socket, &masked, std::slice::from_ref(&socket)).is_none(),
            "a re-bound socket is reachable"
        );
        assert!(query_masked_unix_socket(Path::new("/elsewhere.sock"), &masked, &[]).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn test_query_masked_unix_socket_follows_the_mount_stack() {
        let dir = tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonical");
        let granted_dir = root.join("app");
        let inner_mask = granted_dir.join("private");
        std::fs::create_dir_all(&inner_mask).expect("mkdir");
        let socket = granted_dir.join("agent.sock");
        let _listener = UnixListener::bind(&socket).expect("bind");
        let hidden = inner_mask.join("x.sock");

        // A read grant of the directory re-binds it, so its sockets connect.
        let masked = vec![root.clone(), inner_mask.clone()];
        let rebound = vec![granted_dir.clone()];
        assert!(query_masked_unix_socket(&socket, &masked, &rebound).is_none());
        // A mask beneath the re-bound directory hides its subtree again.
        assert!(query_masked_unix_socket(&hidden, &masked, &rebound).is_some());
        // A grant exactly at a directory mask is not re-bound by the plan, so
        // the path stays masked even though a grant names it.
        assert!(query_masked_unix_socket(&socket, std::slice::from_ref(&root), &[]).is_some());
    }

    #[test]
    fn test_query_unix_socket_linux_unmediated_is_not_reported_allowed() {
        let path = PathBuf::from("/run/example.sock");
        let result = query_unix_socket(
            &path,
            UnixSocketOp::Connect,
            &CapabilitySet::new(),
            Some(PathnameSocketEnforcement::LinuxUnmediated),
            false,
        );
        assert!(matches!(
            result,
            QueryResult::Unmediated { reason, .. } if reason == "linux_af_unix_mediation_off"
        ));
    }

    #[test]
    fn test_query_unix_socket_missing_enforcement_state_is_unknown() {
        let result = query_unix_socket(
            Path::new("/run/example.sock"),
            UnixSocketOp::Connect,
            &CapabilitySet::new(),
            None,
            false,
        );
        assert!(matches!(result, QueryResult::Unknown { .. }));
    }

    #[test]
    fn test_query_unix_socket_allowlist_denies_ungranted_path() {
        let result = query_unix_socket(
            Path::new("/run/example.sock"),
            UnixSocketOp::Connect,
            &CapabilitySet::new(),
            Some(PathnameSocketEnforcement::LinuxAllowlist),
            false,
        );
        assert!(matches!(
            result,
            QueryResult::Denied { reason, suggested_flag: Some(flag), .. }
                if reason == "unix_socket_not_granted" && flag.starts_with("--allow-unix-socket ")
        ));
    }

    #[test]
    #[cfg(unix)]
    fn test_query_unix_socket_allowlist_reports_matching_grant() {
        let dir = tempdir().expect("tempdir");
        let socket_path = dir.path().join("service.sock");
        let _listener = UnixListener::bind(&socket_path).expect("bind socket");
        let mut cap =
            UnixSocketCapability::new_file(&socket_path, UnixSocketMode::Connect).expect("cap");
        cap.source = CapabilitySource::Profile;
        let mut caps = CapabilitySet::new();
        caps.add_unix_socket(cap);

        let result = query_unix_socket(
            &socket_path,
            UnixSocketOp::Connect,
            &caps,
            Some(PathnameSocketEnforcement::LinuxAllowlist),
            false,
        );
        assert!(matches!(
            result,
            QueryResult::Allowed { reason, source: Some(source), .. }
                if reason == "unix_socket_granted" && source == "profile"
        ));

        let bind = query_unix_socket(
            &socket_path,
            UnixSocketOp::Bind,
            &caps,
            Some(PathnameSocketEnforcement::LinuxAllowlist),
            false,
        );
        assert!(matches!(
            bind,
            QueryResult::Denied { suggested_flag: Some(flag), .. }
                if flag.starts_with("--allow-unix-socket-bind ")
        ));
    }

    #[test]
    fn test_query_unix_socket_macos_filesystem_deny_wins() {
        let result = query_unix_socket(
            Path::new("/var/run/docker.sock"),
            UnixSocketOp::Connect,
            &CapabilitySet::new(),
            Some(PathnameSocketEnforcement::MacosSeatbelt),
            true,
        );
        assert!(matches!(
            result,
            QueryResult::Denied { reason, .. } if reason == "filesystem_deny"
        ));
    }

    #[test]
    fn test_query_unix_socket_macos_allow_all_is_allowed_without_grant() {
        let result = query_unix_socket(
            Path::new("/var/run/example.sock"),
            UnixSocketOp::Connect,
            &CapabilitySet::new(),
            Some(PathnameSocketEnforcement::MacosSeatbelt),
            false,
        );
        assert!(matches!(
            result,
            QueryResult::Allowed { reason, .. } if reason == "macos_socket_unrestricted"
        ));
    }

    #[test]
    fn test_query_path_granted() {
        let dir = tempdir().expect("Failed to create temp dir");
        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: dir.path().to_path_buf(),
            resolved: dir.path().canonicalize().expect("Failed to canonicalize"),
            access: AccessMode::ReadWrite,
            is_file: false,
            source: CapabilitySource::User,
        });

        let test_file = dir.path().join("test.txt");
        std::fs::write(&test_file, "test").expect("Failed to write test file");
        let expected_grant = dir
            .path()
            .canonicalize()
            .expect("Failed to canonicalize dir");

        let result = query_path(&test_file, AccessMode::Read, &caps, &[]).expect("Query failed");
        match result {
            QueryResult::Allowed {
                source,
                granted_path,
                access,
                ..
            } => {
                assert_eq!(source.as_deref(), Some("user"));
                assert_eq!(
                    granted_path.as_deref(),
                    Some(expected_grant.to_string_lossy().as_ref())
                );
                assert_eq!(access.as_deref(), Some("read+write"));
            }
            _ => panic!("expected allowed result"),
        }
    }

    #[test]
    fn test_query_path_readwrite_from_two_separate_grants() {
        // #1628: read and write granted by two separate capabilities should
        // still satisfy a `readwrite` query.
        let dir = tempdir().expect("Failed to create temp dir");
        let dir_canonical = dir.path().canonicalize().expect("canonicalize dir");
        let subdir = dir_canonical.join("sub");
        std::fs::create_dir(&subdir).expect("create subdir");

        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: dir_canonical.clone(),
            resolved: dir_canonical.clone(),
            access: AccessMode::Read,
            is_file: false,
            source: CapabilitySource::Group("read_group".to_string()),
        });
        caps.add_fs(FsCapability {
            original: subdir.clone(),
            resolved: subdir.clone(),
            access: AccessMode::Write,
            is_file: false,
            source: CapabilitySource::Group("write_group".to_string()),
        });

        let result = query_path(&subdir, AccessMode::Read, &caps, &[]).expect("query failed");
        assert!(
            matches!(result, QueryResult::Allowed { .. }),
            "expected read alone to be allowed"
        );

        let result = query_path(&subdir, AccessMode::Write, &caps, &[]).expect("query failed");
        assert!(
            matches!(result, QueryResult::Allowed { .. }),
            "expected write alone to be allowed"
        );

        let result = query_path(&subdir, AccessMode::ReadWrite, &caps, &[]).expect("query failed");
        match result {
            QueryResult::Allowed { access, source, .. } => {
                assert_eq!(access.as_deref(), Some("readwrite"));
                let source = source.expect("expected a source");
                assert!(source.contains("read_group"), "got: {source}");
                assert!(source.contains("write_group"), "got: {source}");
            }
            other => panic!("expected readwrite to be allowed via union, got: {other:?}"),
        }
    }

    #[test]
    fn test_query_path_denied() {
        let caps = CapabilitySet::new();
        let path = PathBuf::from("/some/random/path");

        let result = query_path(&path, AccessMode::Read, &caps, &[]).expect("Query failed");
        match result {
            QueryResult::Denied {
                reason,
                suggested_flag,
                matching_capability,
                ..
            } => {
                assert_eq!(reason, "path_not_granted");
                assert_eq!(suggested_flag.as_deref(), Some("--read /some/random"));
                assert!(matching_capability.is_none());
            }
            _ => panic!("expected denied result"),
        }
    }

    #[test]
    fn test_query_path_prefers_more_specific_sufficient_capability() {
        let dir = tempdir().expect("Failed to create temp dir");
        let dir_canon = dir.path().canonicalize().expect("Failed to canonicalize");

        let mut caps = CapabilitySet::new();
        let parent = dir_canon
            .parent()
            .expect("tempdir has parent")
            .to_path_buf();

        // Broad read-only capability.
        caps.add_fs(FsCapability {
            original: parent.clone(),
            resolved: parent,
            access: AccessMode::Read,
            is_file: false,
            source: CapabilitySource::System,
        });

        // More specific read-write user capability.
        caps.add_fs(FsCapability {
            original: dir_canon.clone(),
            resolved: dir_canon.clone(),
            access: AccessMode::ReadWrite,
            is_file: false,
            source: CapabilitySource::User,
        });

        let test_file = dir_canon.join("test.txt");
        std::fs::write(&test_file, "test").expect("Failed to write test file");

        let result = query_path(&test_file, AccessMode::Write, &caps, &[]).expect("Query failed");
        assert!(matches!(result, QueryResult::Allowed { .. }));
    }

    #[test]
    fn test_query_path_reports_near_miss_with_source_and_fix() {
        let dir = tempdir().expect("Failed to create temp dir");
        let dir_canon = dir.path().canonicalize().expect("Failed to canonicalize");
        let test_file = dir.path().join("test.txt");
        std::fs::write(&test_file, "test").expect("Failed to write test file");
        let test_file_canon = test_file
            .canonicalize()
            .expect("Failed to canonicalize file");

        let mut caps = CapabilitySet::new();
        caps.add_fs(FsCapability {
            original: dir_canon.clone(),
            resolved: dir_canon,
            access: AccessMode::Read,
            is_file: false,
            source: CapabilitySource::Group("dev".to_string()),
        });

        let result = query_path(&test_file, AccessMode::Write, &caps, &[]).expect("Query failed");
        match result {
            QueryResult::Denied {
                reason,
                matching_capability,
                suggested_flag,
                details,
                ..
            } => {
                let expected_flag = format!("--write-file {}", test_file_canon.display());
                assert_eq!(reason, "insufficient_access");
                assert_eq!(suggested_flag.as_deref(), Some(expected_flag.as_str()));
                let capability = matching_capability.expect("expected matching capability");
                assert_eq!(capability.access, "read");
                assert_eq!(capability.source, "group:dev");
                assert!(
                    details.as_deref().is_some_and(
                        |d| d.contains("group:dev") && d.contains("write was requested")
                    )
                );
            }
            _ => panic!("expected denied result"),
        }
    }

    #[test]
    fn test_query_path_sensitive_policy_includes_policy_source() {
        let _lock = match crate::test_env::ENV_LOCK.lock() {
            Ok(lock) => lock,
            Err(poisoned) => poisoned.into_inner(),
        };
        let ssh_path = PathBuf::from(format!(
            "{}/.ssh",
            crate::config::validated_home().expect("HOME should be valid in test")
        ));
        let caps = CapabilitySet::new();

        let result = query_path(&ssh_path, AccessMode::Read, &caps, &[]).expect("Query failed");
        match result {
            QueryResult::Denied {
                reason,
                policy_source,
                suggested_flag,
                details,
                ..
            } => {
                assert_eq!(reason, "sensitive_path");
                assert!(
                    policy_source
                        .as_deref()
                        .is_some_and(|policy| policy.starts_with("group:"))
                );
                assert!(
                    details
                        .as_deref()
                        .is_some_and(|detail| detail.contains("filesystem.bypass_protection"))
                );
                assert!(suggested_flag.is_none());
            }
            _ => panic!("expected denied result"),
        }
    }

    #[test]
    fn test_query_network_allowed() {
        let caps = CapabilitySet::new();
        let result = query_network("example.com", 443, &caps, &[], &[], &[], false);
        assert!(matches!(result, QueryResult::Allowed { .. }));
    }

    #[test]
    fn test_query_network_blocked() {
        let caps = CapabilitySet::new().block_network();
        let result = query_network("example.com", 443, &caps, &[], &[], &[], false);
        assert!(matches!(result, QueryResult::Denied { .. }));
    }

    #[test]
    fn test_query_scope_returns_structured_result() {
        let caps = CapabilitySet::new();
        let result = query_scope(ScopeQuery::AbstractUnixSocket, &caps);
        match result {
            QueryResult::Scope {
                scope,
                state,
                requested,
                enforced,
                ..
            } => {
                assert_eq!(scope, "abstract-unix-socket");
                assert!(!state.is_empty());
                assert!(!enforced || requested);
            }
            _ => panic!("expected scope result"),
        }
    }

    #[test]
    fn test_query_network_proxy_domain_filtering() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        let allowed = vec!["api.example.com".to_string()];

        let result = query_network("api.example.com", 443, &caps, &allowed, &[], &[], false);
        assert!(matches!(result, QueryResult::Allowed { .. }));

        match query_network("evil.com", 443, &caps, &allowed, &[], &[], false) {
            QueryResult::Denied {
                reason,
                suggested_flag,
                ..
            } => {
                assert_eq!(reason, "proxy_filtered");
                assert_eq!(suggested_flag.as_deref(), Some("--allow-domain evil.com"));
            }
            _ => panic!("expected denied result"),
        }
    }

    #[test]
    fn test_query_network_proxy_wildcard_and_bare_domain() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        let allowed = vec!["*.example.com".to_string()];

        assert!(matches!(
            query_network("sub.example.com", 443, &caps, &allowed, &[], &[], false),
            QueryResult::Allowed { .. }
        ));
        // *.example.com must NOT match bare example.com (mirrors HostFilter)
        assert!(matches!(
            query_network("example.com", 443, &caps, &allowed, &[], &[], false),
            QueryResult::Denied { .. }
        ));
    }

    #[test]
    fn test_query_network_proxy_no_domain_filter() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        assert!(matches!(
            query_network("anything.com", 443, &caps, &[], &[], &[], false),
            QueryResult::Allowed { .. }
        ));
    }

    #[test]
    fn test_query_network_proxy_denies_cloud_metadata() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        // Cloud metadata endpoints are denied even with an empty allowlist
        assert!(matches!(
            query_network("169.254.169.254", 80, &caps, &[], &[], &[], false),
            QueryResult::Denied { .. }
        ));
        // Also denied even if explicitly in the allowlist
        let allowed = vec!["169.254.169.254".to_string()];
        assert!(matches!(
            query_network("169.254.169.254", 80, &caps, &allowed, &[], &[], false),
            QueryResult::Denied { .. }
        ));
    }

    /// A port-scoped deny entry must bracket an IPv6 literal (`[::1]:8975`),
    /// not naively append `:port` (ambiguous `::1:8975`).
    #[test]
    fn test_query_network_port_scoped_deny_matches_ipv6_literal() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        let allowed = vec!["*".to_string()];
        let denied = vec!["[::1]:8975".to_string()];
        assert!(matches!(
            query_network("::1", 8975, &caps, &allowed, &denied, &[], false),
            QueryResult::Denied { reason, .. } if reason == "domain_deny"
        ));
        // Different port on the same host is unaffected by a port-scoped deny.
        assert!(matches!(
            query_network("::1", 8787, &caps, &allowed, &denied, &[], false),
            QueryResult::Allowed { .. }
        ));
    }

    #[test]
    fn test_query_network_url_extracts_domain() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        let allowed = vec!["github.com".to_string()];
        // Full URL should extract domain and match
        assert!(matches!(
            query_network(
                "https://github.com/some/repo",
                443,
                &caps,
                &allowed,
                &[],
                &[],
                false
            ),
            QueryResult::Allowed { .. }
        ));
    }

    #[test]
    fn test_query_network_url_with_endpoint_rules_path_matches() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        let allowed = vec!["github.com".to_string()];
        let endpoints = vec![crate::sandbox_state::DomainEndpointState {
            domain: "github.com".to_string(),
            endpoint_policy: None,
            endpoints: vec![
                crate::sandbox_state::EndpointRuleState {
                    method: "*".to_string(),
                    path: "/atko-cic/**".into(),
                },
                crate::sandbox_state::EndpointRuleState {
                    method: "*".to_string(),
                    path: "/nolabs-ai/**".into(),
                },
            ],
        }];
        // Path that matches a rule
        let result = query_network(
            "https://github.com/atko-cic/repo",
            443,
            &caps,
            &allowed,
            &[],
            &endpoints,
            false,
        );
        assert!(matches!(result, QueryResult::Allowed { .. }));
    }

    // #1956: `nono why` must agree with the proxy on encoded separators.
    #[test]
    fn test_query_network_endpoint_rules_ambiguous_path_matches_proxy() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        let allowed = vec!["registry.npmjs.org".to_string()];
        let endpoints_for = |method: &str, path: &str| {
            vec![crate::sandbox_state::DomainEndpointState {
                domain: "registry.npmjs.org".to_string(),
                endpoint_policy: None,
                endpoints: vec![crate::sandbox_state::EndpointRuleState {
                    method: method.to_string(),
                    path: path.into(),
                }],
            }]
        };
        let query = |endpoints: &[crate::sandbox_state::DomainEndpointState], url: &str| {
            query_network(url, 443, &caps, &allowed, &[], endpoints, false)
        };
        let scoped = "https://registry.npmjs.org/@mozilla%2ffirefox-devtools-mcp";

        // A catch-all rule has no path boundary: allowed, as the proxy does.
        assert!(matches!(
            query(&endpoints_for("GET", "/**"), scoped),
            QueryResult::Allowed { .. }
        ));

        // A path-specific rule refuses the ambiguous path, as the proxy does,
        // and the detail names the cause.
        match query(&endpoints_for("GET", "/@mozilla/**"), scoped) {
            QueryResult::Denied {
                reason, details, ..
            } => {
                assert_eq!(reason, "endpoint_restricted");
                assert!(
                    details.as_deref().is_some_and(|d| d.contains("ambiguous")),
                    "{details:?}"
                );
            }
            other => panic!("expected Denied, got {other:?}"),
        }
        assert!(matches!(
            query(
                &endpoints_for("GET", "/@mozilla/**"),
                "https://registry.npmjs.org/@mozilla/firefox-devtools-mcp"
            ),
            QueryResult::Allowed { .. }
        ));
    }

    // #1956 review: methods only `*` rules apply to are their own class.
    #[test]
    fn test_endpoint_rules_verdict_probes_wildcard_only_methods() {
        let rule = |method: &str, path: &str| crate::sandbox_state::EndpointRuleState {
            method: method.to_string(),
            path: path.into(),
        };

        // GET is path-sensitive and refuses the ambiguous path, but HEAD and
        // others fall under `* /**` alone and are allowed.
        let rules = vec![rule("*", "/**"), rule("GET", "/metadata")];
        assert_eq!(
            endpoint_rules_verdict("/a%2fb", &rules),
            EndpointRulesVerdict::Allowed
        );

        // No probe method name can collide with a method a rule names.
        let rules = vec![
            rule("*", "/**"),
            rule("NONO-WHY-ANY-OTHER-METHOD", "/metadata"),
        ];
        assert_eq!(
            endpoint_rules_verdict("/a%2fb", &rules),
            EndpointRulesVerdict::Allowed
        );

        // Refused for every method class: ambiguity is the cause only where
        // a rule for the method could have matched.
        let rules = vec![rule("*", "/repos/**")];
        assert_eq!(
            endpoint_rules_verdict("/repos%2fx", &rules),
            EndpointRulesVerdict::AmbiguousPath
        );
        assert_eq!(
            endpoint_rules_verdict("/other", &rules),
            EndpointRulesVerdict::NoRuleMatched
        );
    }

    #[test]
    fn test_query_network_url_with_endpoint_rules_path_denied() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        let allowed = vec!["github.com".to_string()];
        let endpoints = vec![crate::sandbox_state::DomainEndpointState {
            domain: "github.com".to_string(),
            endpoint_policy: None,
            endpoints: vec![crate::sandbox_state::EndpointRuleState {
                method: "*".to_string(),
                path: "/atko-cic/**".into(),
            }],
        }];
        // Path that does NOT match any rule
        let result = query_network(
            "https://github.com/openai/codex",
            443,
            &caps,
            &allowed,
            &[],
            &endpoints,
            false,
        );
        match result {
            QueryResult::Denied {
                reason,
                details,
                endpoint_rules,
                ..
            } => {
                assert_eq!(reason, "endpoint_restricted");
                assert!(
                    details
                        .as_deref()
                        .is_some_and(|d| d.contains("github.com") && d.contains("/openai/codex"))
                );
                let rules = endpoint_rules.expect("expected endpoint rules");
                assert_eq!(rules.len(), 1);
                assert_eq!(rules[0].path, "/atko-cic/**");
            }
            _ => panic!("expected denied result, got: {:?}", result),
        }
    }

    #[test]
    fn test_query_network_reports_endpoint_policy_entries() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        let allowed = vec!["github.com".to_string()];
        let entry: crate::profile::AllowDomainEntry = serde_json::from_value(serde_json::json!({
            "domain": "github.com",
            "endpoint_policy": {
                "approve": [{ "method": "*", "path": "/*/*/**" }],
                "allow": [{ "method": "GET", "path": "/login" }]
            }
        }))
        .expect("entry");
        let endpoints = vec![
            crate::sandbox_state::DomainEndpointState::from_allow_domain(&entry).expect("state"),
        ];
        assert!(endpoints[0].endpoint_policy.is_some());

        let result = query_network(
            "https://github.com/login",
            443,
            &caps,
            &allowed,
            &[],
            &endpoints,
            false,
        );
        assert!(matches!(result, QueryResult::Allowed { .. }), "{result:?}");

        // `/*/*/**` needs a third segment, so the default denies this one.
        match query_network(
            "https://github.com/torvalds/linux",
            443,
            &caps,
            &allowed,
            &[],
            &endpoints,
            false,
        ) {
            QueryResult::Denied { reason, .. } => assert_eq!(reason, "endpoint_restricted"),
            other => panic!("expected endpoint_restricted, got {other:?}"),
        }

        let result = query_network(
            "https://github.com/torvalds/linux/info/refs",
            443,
            &caps,
            &allowed,
            &[],
            &endpoints,
            false,
        );
        match result {
            QueryResult::Denied {
                reason, details, ..
            } => {
                assert_eq!(reason, "endpoint_approval_required");
                assert!(details.is_some_and(|d| d.contains("needs approval")));
            }
            other => panic!("expected endpoint_approval_required, got {other:?}"),
        }
    }

    #[test]
    fn test_query_network_endpoint_policy_matches_enforcement() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        let allowed = vec!["github.com".to_string()];
        let entry: crate::profile::AllowDomainEntry = serde_json::from_value(serde_json::json!({
            "domain": "github.com",
            "endpoint_policy": {
                "deny": [{ "method": "*", "path": "/acme/secret/**" }],
                "allow": [{ "method": "*", "path": "/acme/**" }],
                "default": { "decision": "allow" }
            }
        }))
        .expect("entry");
        let endpoints = vec![
            crate::sandbox_state::DomainEndpointState::from_allow_domain(&entry).expect("state"),
        ];
        let query = |url: &str| query_network(url, 443, &caps, &allowed, &[], &endpoints, false);

        // A deny rule wins over a matching allow rule.
        match query("https://github.com/acme/secret/x") {
            QueryResult::Denied {
                reason,
                suggested_flag,
                ..
            } => {
                assert_eq!(reason, "endpoint_restricted");
                assert_eq!(suggested_flag, None, "an allow flag cannot override deny");
            }
            other => panic!("expected endpoint_restricted, got {other:?}"),
        }
        // The default allows what no rule matches.
        assert!(
            matches!(
                query("https://github.com/other"),
                QueryResult::Allowed { .. }
            ),
            "default allow must be reported as allowed"
        );
    }

    #[test]
    fn test_query_network_endpoint_policy_without_allow_rules_allows_nothing_outright() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        let allowed = vec!["github.com".to_string()];
        let entry: crate::profile::AllowDomainEntry = serde_json::from_value(serde_json::json!({
            "domain": "github.com",
            "endpoint_policy": { "approve": [{ "method": "*", "path": "/**" }] }
        }))
        .expect("entry");
        let endpoints = vec![
            crate::sandbox_state::DomainEndpointState::from_allow_domain(&entry).expect("state"),
        ];

        let result = query_network(
            "https://github.com/torvalds/linux",
            443,
            &caps,
            &allowed,
            &[],
            &endpoints,
            false,
        );
        assert!(matches!(result, QueryResult::Denied { .. }), "{result:?}");
    }

    #[test]
    fn test_query_network_bare_domain_with_endpoint_rules_shows_allowed() {
        let caps = CapabilitySet::new().set_network_mode(nono::NetworkMode::ProxyOnly {
            port: 0,
            bind_ports: vec![],
        });
        let allowed = vec!["github.com".to_string()];
        let endpoints = vec![crate::sandbox_state::DomainEndpointState {
            domain: "github.com".to_string(),
            endpoint_policy: None,
            endpoints: vec![crate::sandbox_state::EndpointRuleState {
                method: "*".to_string(),
                path: "/atko-cic/**".into(),
            }],
        }];
        // Bare domain (no path) shows allowed with endpoint rules
        let result = query_network("github.com", 443, &caps, &allowed, &[], &endpoints, false);
        match result {
            QueryResult::Allowed {
                endpoint_rules,
                access,
                ..
            } => {
                let rules = endpoint_rules.expect("expected endpoint rules");
                assert_eq!(rules.len(), 1);
                assert!(
                    access
                        .expect("expected access message")
                        .contains("restricted to 1 endpoint rules")
                );
            }
            _ => panic!("expected allowed result, got: {:?}", result),
        }
    }

    #[test]
    fn test_parse_host_input_url() {
        let (domain, path) = parse_host_input("https://github.com/openai/codex");
        assert_eq!(domain, "github.com");
        assert_eq!(path.as_deref(), Some("/openai/codex"));
    }

    #[test]
    fn test_parse_host_input_bare_hostname() {
        let (domain, path) = parse_host_input("github.com");
        assert_eq!(domain, "github.com");
        assert_eq!(path, None);
    }

    #[test]
    fn test_parse_host_input_url_root_path() {
        let (domain, path) = parse_host_input("https://api.example.com/");
        assert_eq!(domain, "api.example.com");
        assert_eq!(path, None);
    }

    #[test]
    fn test_path_matches_endpoint_rules_glob() {
        let rules = vec![
            crate::sandbox_state::EndpointRuleState {
                method: "*".to_string(),
                path: "/atko-cic/**".into(),
            },
            crate::sandbox_state::EndpointRuleState {
                method: "GET".to_string(),
                path: "/public/*".into(),
            },
        ];
        assert!(path_matches_endpoint_rules(
            "/atko-cic/repo/tree/main",
            &rules
        ));
        assert!(path_matches_endpoint_rules("/public/file.txt", &rules));
        assert!(!path_matches_endpoint_rules("/openai/codex", &rules));
        assert!(!path_matches_endpoint_rules("/other/path", &rules));
    }

    #[test]
    fn test_path_matches_empty_rules_allows_all() {
        assert!(path_matches_endpoint_rules("/any/path", &[]));
    }

    // Regression test for https://github.com/nolabs-ai/nono/issues/1824:
    // a single `*` segment must not cross `/` the way `**` does.
    #[test]
    fn test_path_matches_endpoint_rules_single_wildcard_rejects_multi_segment() {
        let rules = vec![crate::sandbox_state::EndpointRuleState {
            method: "*".to_string(),
            path: "/repos/*".into(),
        }];
        assert!(path_matches_endpoint_rules("/repos/one", &rules));
        assert!(!path_matches_endpoint_rules("/repos/one/two", &rules));
        assert!(!path_matches_endpoint_rules("/repos/a/b/c/d", &rules));
    }

    // Regression test for https://github.com/nolabs-ai/nono/issues/2292:
    // a rule with a trailing `/` must match the request it names.
    #[test]
    fn test_path_matches_endpoint_rules_trailing_slash() {
        let rules = vec![crate::sandbox_state::EndpointRuleState {
            method: "*".to_string(),
            path: "/3322/".into(),
        }];
        assert!(path_matches_endpoint_rules("/3322/", &rules));
        assert!(path_matches_endpoint_rules("/3322", &rules));
        assert!(!path_matches_endpoint_rules("/3322/extra", &rules));
    }

    // suggested_flag_parts: non-existent file directly under $HOME must not widen to ~/
    #[test]
    fn test_suggested_flag_parts_home_dir_file() {
        let home = dirs::home_dir().expect("home dir required for this test");
        let nonexistent = home.join("nono-blocked.txt");
        // File must not exist for the widening path to be triggered.
        assert!(!nonexistent.exists());

        let (flag, target) = suggested_flag_parts(&nonexistent, AccessMode::Write);
        assert_eq!(
            flag, "--write-file",
            "should suggest a file grant, not a directory grant"
        );
        assert_eq!(
            target, nonexistent,
            "should not widen to the home directory"
        );
    }

    // suggested_flag_parts: non-existent file under XDG_CONFIG_HOME must not widen to that root
    #[test]
    fn test_suggested_flag_parts_xdg_config_home_file() {
        let home = dirs::home_dir().expect("home dir required for this test");
        let xdg_config = std::env::var("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| home.join(".config"));
        let nonexistent = xdg_config.join("nono-blocked.txt");
        assert!(!nonexistent.exists());

        let (flag, target) = suggested_flag_parts(&nonexistent, AccessMode::Write);
        assert_eq!(flag, "--write-file");
        assert_eq!(target, nonexistent, "should not widen to XDG_CONFIG_HOME");
    }

    // suggested_flag_parts: non-existent file under a nested project subdir should still widen
    // to the parent (this is the intentional behavior we must not regress).
    #[test]
    fn test_suggested_flag_parts_nested_subdir_widens() {
        // Use a temp dir that is guaranteed to exist so we get a real parent, but the
        // file inside it does not exist.
        let dir = tempdir().expect("tempdir");
        let nonexistent = dir.path().join("dist").join("bundle.js");
        assert!(!nonexistent.exists());

        let (flag, target) = suggested_flag_parts(&nonexistent, AccessMode::Write);
        // The parent "dist" doesn't exist either, so it widens to it — that is correct.
        assert_eq!(flag, "--write");
        assert_eq!(target, dir.path().join("dist"));
    }
}
