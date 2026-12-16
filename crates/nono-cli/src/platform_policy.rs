//! Fetch policy once per launch; cached state is for discovery, never offline authority.
pub(crate) mod display;
pub(crate) mod enforced;
pub(crate) mod inputs;
pub(crate) mod protocol;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use nono::{NonoError, Result};
use protocol::*;
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, time::Duration};
use uuid::Uuid;

use crate::{
    cli::SandboxArgs,
    platform_client::{self, PlatformState},
    profile,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PolicySession {
    pub management_mode: String,
    pub assignment_version: String,
    pub assigned_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_name: Option<String>,
    pub assigned_revision: Option<i64>,
    pub assigned_digest: Option<String>,
    pub policy_source: String,
    /// The `@platform/<selector>` this session layered over, when it ran one of
    /// the alternatives its assignment offers. Absent means the session ran the
    /// assignment's own profile; the platform renders this on the device detail
    /// and on the audit event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_selector: Option<String>,
    pub effective_profile_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_packs: Vec<LocalPack>,
    pub overrides: Vec<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub override_sources: inputs::PolicyInputs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LocalPack {
    pub name: String,
    pub version: String,
    /// SHA-256 of the ordered installed artifact inventory from the lockfile.
    pub digest: String,
}

#[derive(Default, Serialize, Deserialize)]
struct CachedPolicy {
    trust_root: Option<PolicyTrustRoot>,
    response: Option<PolicyRefreshResponse>,
}

fn policy_sources(
    policy: &AssignedBundle,
    root: &PolicyTrustRoot,
) -> Result<profile::bundle::PolicySources> {
    let bundle = policy
        .bundle
        .as_ref()
        .ok_or_else(|| NonoError::ConfigParse("missing signed bundle".into()))?;
    profile::bundle::files::verify(bundle, root, &policy.content_digest, policy.revision)
}

#[derive(Debug)]
enum RefreshFailure {
    LaunchBlocked(Option<String>),
    Unauthorized(String),
    Unavailable(String),
    ServiceUnavailable(String),
    Invalid(String),
}

impl RefreshFailure {
    fn allows_local_fallback(
        &self,
        explicit_local: bool,
        previous: Option<&AssignmentClaims>,
        remembered_mode: Option<&str>,
    ) -> bool {
        if remembered_mode == Some("enforced")
            || previous.is_some_and(|policy| policy.management_mode == "enforced")
        {
            return false;
        }
        let mode =
            remembered_mode.or_else(|| previous.map(|policy| policy.management_mode.as_str()));
        if !matches!(mode, Some("audit_only" | "advisory")) {
            return false;
        }
        match self {
            Self::Unavailable(_) => {
                explicit_local
                    || (remembered_mode != Some("advisory")
                        && (remembered_mode == Some("audit_only")
                            || previous
                                .is_some_and(|policy| policy.management_mode == "audit_only")))
            }
            Self::ServiceUnavailable(_) => explicit_local,
            Self::LaunchBlocked(_) | Self::Invalid(_) | Self::Unauthorized(_) => false,
        }
    }

    fn error(self) -> NonoError {
        let message = match self {
            Self::LaunchBlocked(reason) => {
                return NonoError::ActionRequired(crate::platform_session_control::with_reason(
                    "[platform_launch_blocked] Launch blocked by a Platform administrator.",
                    reason.as_deref(),
                ));
            }
            Self::Unauthorized(message) => format!(
                "{message}; device authentication was refused. Check its enrollment on the platform. A revoked device must be restored by a platform operator before `nono platform login` can enroll it again; the existing enrollment and policy remain in place."
            ),
            Self::Unavailable(message)
            | Self::ServiceUnavailable(message)
            | Self::Invalid(message) => message,
        };
        NonoError::ActionRequired(format!("platform policy: {message}"))
    }
}

impl From<NonoError> for RefreshFailure {
    fn from(error: NonoError) -> Self {
        Self::Invalid(error_reason(error))
    }
}

fn error_reason(error: NonoError) -> String {
    match error {
        NonoError::ConfigParse(message) | NonoError::ActionRequired(message) => message,
        other => other.to_string(),
    }
}

fn state_path(state: &PlatformState) -> Result<PathBuf> {
    let scope = serde_json::to_vec(&(&state.platform_url, &state.tenant_id, &state.subject_id))
        .map_err(|error| NonoError::ConfigParse(error.to_string()))?;
    Ok(crate::state_paths::user_state_dir()?
        .join("platform-policy")
        .join(format!("{}.json", platform_client::sha256_hex(&scope))))
}

pub(crate) fn forget(state: &PlatformState) -> Result<()> {
    platform_client::remove_file_if_exists(&state_path(state)?)
}

fn load_record(state: &PlatformState) -> Result<CachedPolicy> {
    match std::fs::read(state_path(state)?) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
            NonoError::ConfigParse(format!("invalid cached platform policy: {error}"))
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(CachedPolicy::default()),
        Err(error) => Err(NonoError::ConfigParse(format!(
            "cannot read cached platform policy: {error}"
        ))),
    }
}

fn load(state: &PlatformState) -> Result<CachedPolicy> {
    let mut cache = load_record(state)?;
    hydrate_cache(state, &mut cache)?;
    Ok(cache)
}

fn hydrate_cache(state: &PlatformState, cache: &mut CachedPolicy) -> Result<()> {
    if let Some(response) = &cache.response {
        let payload = URL_SAFE_NO_PAD
            .decode(&response.payload)
            .map_err(|error| NonoError::ConfigParse(error.to_string()))?;
        let claims: serde_json::Value = serde_json::from_slice(&payload)
            .map_err(|error| NonoError::ConfigParse(error.to_string()))?;
        if claims["protocol_version"].as_str() != Some(PROTOCOL) {
            tracing::debug!(
                "Discarding obsolete cached assignment; a fresh verified assignment is required"
            );
            cache.response = None;
        }
    }
    if let Some(response) = &mut cache.response
        && let Some(bundle) = &response.bundle
    {
        let claims: AssignmentClaims = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(&response.payload)
                .map_err(|e| NonoError::ConfigParse(e.to_string()))?,
        )
        .map_err(|e| NonoError::ConfigParse(e.to_string()))?;
        let policy = claims
            .policy
            .ok_or_else(|| NonoError::ConfigParse("cached bundle has no assignment".into()))?;
        let directory = profile::bundle::files::cache_path(
            &state_path(state)?.with_extension(""),
            bundle,
            &policy.content_digest,
            policy.revision,
        )?;
        let stored = profile::bundle::files::read_directory(&directory)?;
        if stored.signature != bundle.signature {
            tracing::debug!(file = "bundle.sig", directory = ?directory, "Cached signature differs from the recorded platform bundle signature");
            return Err(NonoError::ConfigParse(format!(
                "bundle verification failed: cached signature file {:?} differs from the recorded platform bundle signature",
                directory.join("bundle.sig")
            )));
        }
        response.bundle = Some(stored);
    }
    Ok(())
}

pub(crate) fn validate_root(root: &PolicyTrustRoot) -> Result<()> {
    let bytes = URL_SAFE_NO_PAD
        .decode(&root.public_key)
        .map_err(|_| NonoError::ConfigParse("invalid policy public key".into()))?;
    if root.algorithm != platform_client::KEY_ALGORITHM
        || bytes.len() != 65
        || bytes[0] != 4
        || root.key_id != format!("sha256:{}", platform_client::sha256_hex(&bytes))
    {
        return Err(NonoError::ConfigParse("invalid policy trust root".into()));
    }
    Ok(())
}

pub(crate) fn pinned_trust_root(state: &PlatformState) -> Result<Option<PolicyTrustRoot>> {
    Ok(load(state)?.trust_root)
}

pub(crate) fn pin_enrollment_key(
    state: &PlatformState,
    root: Option<PolicyTrustRoot>,
) -> Result<()> {
    if let Some(root) = root {
        validate_root(&root)?;
        let mut cache = load(state)?;
        if cache
            .trust_root
            .as_ref()
            .is_some_and(|old| old.public_key != root.public_key)
        {
            return Err(NonoError::ActionRequired(
                "platform policy signing key changed; re-enrolment is required".into(),
            ));
        }
        cache.trust_root = Some(root);
        platform_client::write_json_secure(&state_path(state)?, &cache)?;
    }
    Ok(())
}

fn verify(
    response: &PolicyRefreshResponse,
    root: &PolicyTrustRoot,
    state: &PlatformState,
    request_id: Option<&str>,
) -> Result<AssignmentClaims> {
    validate_root(root)?;
    if response.algorithm != root.algorithm || response.key_id != root.key_id {
        return Err(NonoError::ConfigParse(
            "untrusted policy signing key".into(),
        ));
    }
    let decode = |value: &str| {
        URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| NonoError::ConfigParse("invalid signed policy encoding".into()))
    };
    let bytes = decode(&response.payload)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, decode(&root.public_key)?)
        .verify(&bytes, &decode(&response.signature)?)
        .map_err(|_| NonoError::ConfigParse("invalid platform policy signature".into()))?;
    let mut claims: AssignmentClaims = serde_json::from_slice(&bytes)
        .map_err(|error| NonoError::ConfigParse(format!("invalid policy claims: {error}")))?;
    let invalid = |reason: &str| NonoError::ConfigParse(reason.into());
    if claims.protocol_version != PROTOCOL {
        return Err(invalid(
            "platform assignment uses an unsupported delivery protocol; expected v3",
        ));
    }
    if claims.tenant_id != state.tenant_id {
        return Err(invalid("platform assignment belongs to a different tenant"));
    }
    if claims.subject_id != state.subject_id {
        return Err(invalid(
            "platform assignment belongs to a different device or workload",
        ));
    }
    if let Some(id) = request_id {
        if claims.request_id != id {
            return Err(invalid(
                "platform assignment answers a different request; possible replay",
            ));
        }
        if Utc::now()
            .timestamp_millis()
            .abs_diff(claims.issued_at.timestamp_millis())
            > 300_000
        {
            return Err(invalid(
                "platform assignment is outside the five-minute freshness window; check the device clock and retry",
            ));
        }
    }
    match claims.management_mode.as_str() {
        "audit_only" if claims.policy.is_none() => {}
        "advisory" | "enforced" if claims.policy.is_some() => {}
        _ => {
            return Err(NonoError::ConfigParse(
                "unsupported platform management mode or policy shape".into(),
            ));
        }
    }
    if response.bundle.is_some() && claims.policy.is_none() {
        return Err(NonoError::ConfigParse("unexpected file bundle".into()));
    }
    if let Some(policy) = &mut claims.policy {
        policy.bundle = response.bundle.clone();
    }
    if let Some(policy) = &claims.policy {
        policy_sources(policy, root)?;
    }
    // Selectable alternatives. `offered` is metadata the device displays and
    // names in diagnostics; `selected` carries one assignment per selector this
    // request asked for, each bound by its own entry's `content_digest` exactly
    // as the default bundle is bound above.
    if claims
        .offered
        .iter()
        .map(|offer| &offer.selector)
        .chain(claims.selected.iter().map(|entry| &entry.selector))
        .any(|selector| !valid_selector(selector))
    {
        return Err(invalid(
            "platform assignment names an invalid profile selector",
        ));
    }
    let mut selectors = std::collections::BTreeSet::new();
    if !claims
        .selected
        .iter()
        .all(|entry| selectors.insert(entry.selector.as_str()))
    {
        return Err(invalid("platform assignment repeats a profile selector"));
    }
    if response
        .bundles
        .keys()
        .any(|selector| !selectors.contains(selector.as_str()))
    {
        return Err(invalid("unexpected file bundle"));
    }
    for entry in &mut claims.selected {
        entry.policy.bundle = response.bundles.get(&entry.selector).cloned();
    }
    for entry in &claims.selected {
        // A cached response keeps no selected file bytes, so an entry may be
        // unhydrated here. It then fails closed where it would be used: a
        // selected profile is only ever served from this launch's refresh.
        if entry.policy.bundle.is_some() {
            policy_sources(&entry.policy, root)?;
        }
    }
    Ok(claims)
}

fn request<T: serde::de::DeserializeOwned>(
    state: &PlatformState,
    method: &str,
    path: &str,
    body: &[u8],
    id: Uuid,
) -> std::result::Result<T, RefreshFailure> {
    tracing::debug!(method, endpoint = path, request_id = %id, "Requesting platform policy");
    let url = platform_client::endpoint_url(&state.platform_url, path)?;
    let target =
        url::Url::parse(&url).map_err(|error| RefreshFailure::Invalid(error.to_string()))?;
    let signed = platform_client::sign_request_v1(state, method, target.path(), id, body)?;
    let agent = platform_client::http_agent(Duration::from_secs(15));
    let request = ureq::http::Request::builder()
        .method(method)
        .uri(&url)
        .header("x-nono-protocol-version", "1")
        .header(crate::platform_session_control::DETAILS_HEADER, "1")
        .header("x-nono-subject-id", &state.subject_id)
        .header("x-nono-timestamp", &signed.timestamp)
        .header("x-nono-request-id", &signed.request_id)
        .header("x-nono-content-sha256", &signed.body_digest)
        .header("x-nono-signature", &signed.signature)
        .header("content-type", "application/json")
        .body(body)
        .map_err(|error| RefreshFailure::Invalid(error.to_string()))?;
    let request = agent
        .configure_request(request)
        .http_status_as_error(false)
        .max_redirects(0)
        .build();
    let mut response = agent
        .run(request)
        .map_err(|error| RefreshFailure::Unavailable(error.to_string()))?;
    tracing::debug!(endpoint = path, request_id = %id, status = response.status().as_u16(), "Received platform policy response");
    if !response.status().is_success() {
        if path == REFRESH_PATH && response.status().as_u16() == 403 {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct PolicyErrorResponse {
                #[serde(rename = "error")]
                _error: String,
                message: String,
                code: Option<String>,
                reason: Option<String>,
            }

            let blocked = response
                .body_mut()
                .with_config()
                .limit(4096)
                .read_to_vec()
                .ok()
                .and_then(|bytes| serde_json::from_slice::<PolicyErrorResponse>(&bytes).ok())
                .filter(|error| {
                    error.code.as_deref() == Some("platform_launch_blocked")
                        || error.message
                            == "forbidden: New session launches are blocked by a Platform administrator."
                });
            if let Some(blocked) = blocked {
                return Err(RefreshFailure::LaunchBlocked(blocked.reason));
            }
        }
        let mut message = format!(
            "policy endpoint {method} {url} returned HTTP {}",
            response.status()
        );
        if response.status().as_u16() == 404 {
            message.push_str(
                "; the policy API is unavailable at the enrolled origin. Check that the deployment routes /api/v1/policy/refresh and /api/v1/policy/trust-root to platform-server, then retry `nono platform status --refresh`",
            );
        }
        if response.status().as_u16() == 401 {
            return Err(RefreshFailure::Unauthorized(message));
        }
        return Err(
            if response.status().is_server_error()
                || matches!(response.status().as_u16(), 404 | 408 | 429)
            {
                RefreshFailure::ServiceUnavailable(message)
            } else {
                RefreshFailure::Invalid(message)
            },
        );
    }
    let bytes = response
        .body_mut()
        .with_config()
        .limit(profile::bundle::files::MAX_RESPONSE_BYTES)
        .read_to_vec()
        .map_err(|error| RefreshFailure::Invalid(error.to_string()))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| RefreshFailure::Invalid(format!("invalid policy response: {error}")))
}

fn refresh_inner(
    state: &PlatformState,
    repair: bool,
    select: &std::collections::BTreeSet<String>,
) -> std::result::Result<Option<AssignmentClaims>, RefreshFailure> {
    let mut cache = if repair {
        load_record(state)?
    } else {
        load(state)?
    };
    if cache.trust_root.is_none() {
        // Existing audit-only enrollments bootstrap over their authenticated TLS connection.
        let root = request::<PolicyTrustRoot>(state, "GET", TRUST_PATH, &[], Uuid::new_v4())?;
        validate_root(&root)?;
        cache.trust_root = Some(root);
        platform_client::write_json_secure(&state_path(state)?, &cache)?;
    }
    if select.len() > MAX_SELECTORS {
        return Err(RefreshFailure::Invalid(format!(
            "a launch may extend at most {MAX_SELECTORS} platform profiles"
        )));
    }
    let context = PolicyRefreshRequest {
        protocol_version: PROTOCOL.into(),
        platform: std::env::consts::OS.into(),
        home: std::env::var("HOME").unwrap_or_default(),
        workdir: std::env::current_dir()
            .map_err(|error| RefreshFailure::Invalid(error.to_string()))?
            .to_string_lossy()
            .into_owned(),
        select: select.iter().cloned().collect(),
    };
    let body =
        serde_json::to_vec(&context).map_err(|error| RefreshFailure::Invalid(error.to_string()))?;
    let id = Uuid::new_v4();
    let mut response = request::<PolicyRefreshResponse>(state, "POST", REFRESH_PATH, &body, id)?;
    let root = cache
        .trust_root
        .as_ref()
        .ok_or_else(|| RefreshFailure::Invalid("missing policy trust root".into()))?;
    let claims = verify(&response, root, state, Some(&id.to_string()))?;
    tracing::info!(mode = ?claims.management_mode, revision = claims.policy.as_ref().map(|policy| policy.revision), "Verified fresh platform policy assignment");
    if let (Some(policy), Some(bundle)) = (&claims.policy, &mut response.bundle) {
        let directory = profile::bundle::files::cache_path(
            &state_path(state)?.with_extension(""),
            bundle,
            &policy.content_digest,
            policy.revision,
        )?;
        if !directory.exists()
            && let Err(error) = profile::bundle::files::write_directory(&directory, bundle)
            && !repair
            && !directory.exists()
        {
            return Err(error.into());
        }
        let read_verified = || -> Result<SignedBundle> {
            let stored = profile::bundle::files::read_directory(&directory)?;
            profile::bundle::files::verify(&stored, root, &policy.content_digest, policy.revision)?;
            Ok(stored)
        };
        let stored = match read_verified() {
            Ok(stored) => stored,
            Err(_) if repair => {
                tracing::warn!(directory = ?directory, "Replacing damaged policy cache with a freshly verified platform bundle");
                profile::bundle::files::replace_directory(&directory, bundle)?;
                read_verified()?
            }
            Err(error) => return Err(error.into()),
        };
        bundle.signature = stored.signature;
        bundle.files.clear();
    }
    // Selected bundles are never cached. They serve the launch that asked for
    // them and nothing else, so there is no offline copy to fall back to and
    // the cached response keeps its existing shape.
    response.bundles.clear();
    // Keep the last verified mode outside the disposable bundle cache.
    platform_client::remember_policy_mode(state, &claims.management_mode)?;
    cache.response = Some(response);
    platform_client::write_json_secure(&state_path(state)?, &cache)?;
    Ok(Some(claims))
}

pub(crate) fn refresh(state: &PlatformState) -> Result<Option<AssignmentClaims>> {
    refresh_inner(state, true, &Default::default()).map_err(RefreshFailure::error)
}

/// Resolve one reserved platform base for profile inspection. `selector` is
/// `None` for `@platform` itself and `Some(..)` for an offered alternative.
pub(crate) fn load_advisory_base(
    selector: Option<&str>,
) -> Result<profile::bundle::ManagedProfile> {
    let base = safe_base(selector);
    let Some(state) = platform_client::load_policy_state()? else {
        return Err(NonoError::ProfileInheritance(format!(
            "'{base}' requires an enrolled device with a fresh advisory assignment"
        )));
    };
    let select = selector
        .map(|selector| std::collections::BTreeSet::from([selector.to_owned()]))
        .unwrap_or_default();
    let claims = refresh_inner(&state, false, &select)
        .map_err(RefreshFailure::error)?
        .filter(|claims| claims.management_mode == "advisory")
        .ok_or_else(|| {
            NonoError::ProfileInheritance(format!(
                "'{base}' requires advisory mode and a fresh verified platform assignment"
            ))
        })?;
    load_platform_base(&state, &claims, selector)
}

/// Spell a reserved platform base for a terminal. The selector reaches here
/// from a local profile, which is untrusted input like any agent-written file.
fn safe_base(selector: Option<&str>) -> String {
    crate::terminal_approval::sanitize_for_terminal(&profile::platform_base_name(selector))
}

/// Resolve the reserved platform base `selector` names against this launch's
/// verified claims. The default is the assignment's own profile; an alternative
/// must be one the device is offered and this request selected, so a selector
/// the device cannot have fails before the command runs.
fn load_platform_base(
    state: &PlatformState,
    claims: &AssignmentClaims,
    selector: Option<&str>,
) -> Result<profile::bundle::ManagedProfile> {
    load_assigned_base(state, platform_bundle(claims, selector)?)
}

/// The verified bundle `selector` names in this launch's claims, with the same
/// refusals whether it is layered under a local profile or run directly.
fn platform_bundle<'a>(
    claims: &'a AssignmentClaims,
    selector: Option<&str>,
) -> Result<&'a AssignedBundle> {
    let base = safe_base(selector);
    let assignment = match selector {
        None => claims.policy.as_ref().ok_or_else(|| {
            NonoError::ProfileInheritance(format!(
                "'{base}' requires advisory mode and a fresh verified platform assignment"
            ))
        })?,
        Some(selector) => claims
            .selected
            .iter()
            .find(|entry| entry.selector == selector)
            .map(|entry| &entry.policy)
            .ok_or_else(|| NonoError::ActionRequired(unavailable_base(claims, &base)))?,
    };
    if assignment.bundle.is_none() {
        return Err(NonoError::ProfileInheritance(format!(
            "'{base}' requires this launch's fresh verified platform assignment"
        )));
    }
    Ok(assignment)
}

/// Name the alternatives this device is offered when the selected one is not
/// among them. The names come from the platform, so they are sanitised too.
fn unavailable_base(claims: &AssignmentClaims, base: &str) -> String {
    let offered = claims
        .offered
        .iter()
        .map(|offer| format!("'{}'", safe_base(Some(&offer.selector))))
        .collect::<Vec<_>>();
    if offered.is_empty() {
        format!(
            "this device's platform assignment does not offer '{base}' and offers no \
             alternatives. Publishing a profile does not offer it: an administrator adds it to \
             this device's assignment. Run 'nono platform status --refresh' to see what this \
             device is offered"
        )
    } else {
        format!(
            "this device's platform assignment does not offer '{base}'; it offers {}",
            offered.join(", ")
        )
    }
}

fn load_assigned_base(
    state: &PlatformState,
    assignment: &AssignedBundle,
) -> Result<profile::bundle::ManagedProfile> {
    let root = load(state)?
        .trust_root
        .ok_or_else(|| NonoError::ConfigParse("missing policy trust root".into()))?;
    let (profile, policy) = profile::bundle::parse_sources(&policy_sources(assignment, &root)?)?;
    Ok(profile::bundle::ManagedProfile { profile, policy })
}

pub(crate) fn cached(state: &PlatformState) -> Result<Option<AssignmentClaims>> {
    let cache = load(state)?;
    match (&cache.response, &cache.trust_root) {
        (Some(response), Some(root)) => verify(response, root, state, None).map(Some),
        (None, _) => Ok(None),
        _ => Err(NonoError::ConfigParse(
            "cached policy has no trust root".into(),
        )),
    }
}

pub(crate) fn with_effective_profile<T: Serialize>(
    session: Option<&PolicySession>,
    profile: Option<&T>,
) -> Result<Option<PolicySession>> {
    let Some(mut session) = session.cloned() else {
        return Ok(None);
    };
    session.effective_profile_digest = profile
        .map(|profile| -> Result<String> {
            let value = serde_json::to_value(profile)
                .map_err(|error| NonoError::ConfigParse(error.to_string()))?;
            let bytes = serde_json::to_vec(&value)
                .map_err(|error| NonoError::ConfigParse(error.to_string()))?;
            Ok(format!("sha256:{}", platform_client::sha256_hex(&bytes)))
        })
        .transpose()?;
    Ok(Some(session))
}

pub(crate) fn prepare_start(args: &mut SandboxArgs, silent: bool) -> Result<()> {
    prepare_start_inner(args, silent).map_err(|failure| {
        if matches!(failure, RefreshFailure::LaunchBlocked(_)) {
            return failure.error();
        }
        tracing::error!(
            stage = "platform_policy_startup",
            "Platform policy startup rejected; session not started"
        );
        let reason = error_reason(failure.error());
        let reason = reason.strip_prefix("platform policy: ").unwrap_or(&reason);
        NonoError::ActionRequired(format!(
            "platform policy startup failed: {reason}\nSession not started."
        ))
    })
}

fn prepare_start_inner(
    args: &mut SandboxArgs,
    silent: bool,
) -> std::result::Result<(), RefreshFailure> {
    let Some(state) = platform_client::load_policy_state()? else {
        return Ok(());
    };
    // `--profile @platform` or `--profile @platform/<selector>` runs an
    // assigned profile as delivered, with no local file. A malformed name, such
    // as one with a revision suffix, is refused here with the same guidance as
    // in a local profile's `extends`.
    let direct = match args
        .profile
        .as_deref()
        .and_then(profile::platform_base_selector)
    {
        Some(selector) => Some(selector?.map(str::to_owned)),
        None => None,
    };
    if let Some(selector) = &direct
        && (args.config.is_some() || !args.extends.is_empty())
    {
        return Err(NonoError::ConfigParse(format!(
            "--profile '{}' runs the assigned profile as delivered; to add to it, write a \
             local profile that extends it",
            safe_base(selector.as_deref())
        ))
        .into());
    }
    let local_override = (args.profile.is_some() && direct.is_none()) || args.config.is_some();
    let previous = cached(&state)?;
    let remembered_mode = platform_client::last_policy_mode(&state)?;
    // Which reserved platform bases this launch reaches. For a local profile
    // the walk is a stub loader over local files with no network and no
    // package installs, so it runs before the refresh and lets the request
    // name only the profiles this launch needs.
    let requested = match &direct {
        Some(selector) => {
            let mut bases = profile::PlatformBases::default();
            match selector {
                Some(selector) => {
                    bases.selectors.insert(selector.clone());
                }
                None => bases.default = true,
            }
            bases
        }
        None => args
            .profile
            .as_deref()
            .map(|name| profile::extends_platform_assigned(name, &args.extends))
            .unwrap_or_default(),
    };
    requested.validate()?;
    let claims = match refresh_inner(&state, false, &requested.selectors) {
        Ok(claims) => claims,
        Err(error)
            if error.allows_local_fallback(
                local_override,
                previous.as_ref(),
                remembered_mode.as_deref(),
            ) =>
        {
            tracing::debug!(
                explicit_local = local_override,
                "Platform unavailable; using permitted local policy fallback"
            );
            if !silent {
                eprintln!(
                    "{}; using explicit or previously local policy",
                    error.error()
                );
            }
            None
        }
        Err(error) => return Err(error),
    };
    let selected = claims.as_ref().or(previous.as_ref());
    let Some(mode) = selected
        .map(|policy| policy.management_mode.as_str())
        .or(remembered_mode.as_deref())
    else {
        return Ok(());
    };
    let assigned = selected.and_then(|policy| policy.policy.as_ref());
    let mut session = PolicySession {
        management_mode: mode.into(),
        assignment_version: selected
            .map(|policy| policy.assignment_version.clone())
            .unwrap_or_else(|| "unknown".into()),
        assigned_profile: assigned.map(|p| p.profile_id.clone()),
        assigned_name: selected
            .filter(|claims| claims.policy.is_some())
            .and_then(display::assigned_name),
        assigned_revision: assigned.map(|p| p.revision),
        assigned_digest: assigned.map(|p| p.content_digest.clone()),
        policy_source: "local".into(),
        selected_selector: None,
        effective_profile_digest: None,
        local_profile: None,
        local_packs: Vec::new(),
        overrides: args.policy_inputs.keys().cloned().collect(),
        override_sources: args.policy_inputs.clone(),
    };
    if mode == "enforced" {
        enforced::validate_inputs(args)?;
    }
    if mode == "enforced" || (mode == "advisory" && !local_override && direct.is_none()) {
        let policy = claims.as_ref().and_then(|c| c.policy.as_ref()).ok_or_else(|| NonoError::ActionRequired("platform policy could not be refreshed; explicitly choose --profile to run locally".into()))?;
        let root = load(&state)?
            .trust_root
            .ok_or_else(|| NonoError::ConfigParse("missing policy trust root".into()))?;
        let loaded =
            profile::bundle::ManagedProfile::from_sources(&policy_sources(policy, &root)?)?;
        if mode == "enforced" {
            enforced::validate_profile(&loaded.profile, &state)?;
        }
        session.policy_source = "platform".into();
        args.managed_profile = Some(loaded);
    } else if let Some(selector) = &direct {
        let base = safe_base(selector.as_deref());
        if mode != "advisory" {
            return Err(NonoError::ProfileInheritance(format!(
                "'{base}' requires advisory mode and a fresh verified platform assignment"
            ))
            .into());
        }
        // Like a layered selection, a direct one needs this launch's fresh
        // verified assignment: never a cache or local fallback.
        let claims = claims.as_ref().ok_or_else(|| {
            NonoError::ActionRequired(format!(
                "'{base}' needs this launch's fresh verified platform assignment, but the \
                 platform policy could not be refreshed"
            ))
        })?;
        let bundle = platform_bundle(claims, selector.as_deref())?;
        let root = load(&state)?
            .trust_root
            .ok_or_else(|| NonoError::ConfigParse("missing policy trust root".into()))?;
        let loaded =
            profile::bundle::ManagedProfile::from_sources(&policy_sources(bundle, &root)?)?;
        session.policy_source = "platform".into();
        if let Some(selector) = selector {
            // Report the profile that runs, labelled by the selector the user
            // typed, exactly as a layered selection is.
            session.assigned_profile = Some(bundle.profile_id.clone());
            session.assigned_name = Some(selector.clone());
            session.assigned_revision = Some(bundle.revision);
            session.assigned_digest = Some(bundle.content_digest.clone());
            session.selected_selector = Some(selector.clone());
        }
        args.managed_profile = Some(loaded);
        // `--profile` chose a platform profile here, not a local override, so
        // it is not reported as one.
        session.overrides.retain(|name| name != "profile");
        session.override_sources.remove("profile");
        // There is no local profile to load. Leaving the reserved name in place
        // would also let later checks treat it as a user-authored file path.
        args.profile = None;
    } else if let Some(local_name) = args.profile.as_deref().filter(|_| !requested.is_empty()) {
        if mode != "advisory" {
            return Err(NonoError::ProfileInheritance(
                "'@platform' requires advisory mode and a fresh verified platform assignment"
                    .into(),
            )
            .into());
        }
        // A thin local profile layered over an assigned profile. Requires this
        // launch's fresh verified assignment: never a cache or local fallback,
        // and that holds for every selected profile, not just the default.
        let claims = claims.as_ref().ok_or_else(|| {
            NonoError::ActionRequired(
                "profile extends '@platform' but the platform policy could not be refreshed".into(),
            )
        })?;
        // Resolve every base this launch reaches before the local profile is
        // layered, so a selector the device is not offered stops startup with
        // the available ones named, before the command would run.
        let mut bases = std::collections::BTreeMap::new();
        for selector in requested
            .default
            .then_some(None)
            .into_iter()
            .chain(requested.selectors.iter().map(|s| Some(s.as_str())))
        {
            bases.insert(
                selector.map(str::to_owned),
                load_platform_base(&state, claims, selector)?,
            );
        }
        let (layered, selector) =
            profile::load_profile_over_assigned(local_name, &args.extends, |selector| {
                // The pre-flight walk named every base; one appearing only now
                // means the profile changed under us, so fail rather than
                // reach for an unverified assignment.
                bases
                    .get(&selector.map(str::to_owned))
                    .cloned()
                    .ok_or_else(|| {
                        NonoError::ProfileInheritance(format!(
                            "'{}' was not resolved at startup; retry startup",
                            safe_base(selector)
                        ))
                    })
            })?;
        session.local_packs =
            crate::profile_runtime::verify_advisory_packs(&layered.profile, args.dry_run, silent)?;
        session.local_profile = Some(if profile::is_file_path_ref(local_name) {
            std::path::Path::new(local_name)
                .file_name()
                .unwrap_or_else(|| std::ffi::OsStr::new(local_name))
                .to_string_lossy()
                .into_owned()
        } else {
            local_name.to_string()
        });
        session.policy_source = "platform+local".into();
        // A session that ran an alternative is reported as that profile, not as
        // the assignment's default. The platform renders the profile name and
        // revision straight from these fields, so leaving the default here
        // would label the session with a profile it never ran.
        if let Some(selected) = selector
            .as_deref()
            .and_then(|selector| claims.selected.iter().find(|e| e.selector == selector))
        {
            session.assigned_profile = Some(selected.policy.profile_id.clone());
            // The claims carry a display name only for the assignment's own
            // profile, and a bundle's internal name is a generic placeholder
            // when the profile has none. The selector is the name the
            // administrator chose and the user typed, so it labels the session.
            session.assigned_name = Some(selected.selector.clone());
            session.assigned_revision = Some(selected.policy.revision);
            session.assigned_digest = Some(selected.policy.content_digest.clone());
        }
        session.selected_selector = selector;
        args.managed_profile = Some(layered);
    }
    if !silent {
        eprint!("{}", display::session_summary(&session));
    }
    args.policy_session = Some(session);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{
            ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
        },
    };
    use base64::engine::general_purpose::STANDARD;
    use serde_json::{Value, json};

    #[test]
    fn launch_block_is_a_single_line_and_disallows_local_fallback() {
        let failure = RefreshFailure::LaunchBlocked(Some("Speak to\nAdmin".into()));
        assert!(!failure.allows_local_fallback(true, None, Some("advisory")));
        assert_eq!(
            error_reason(failure.error()),
            "[platform_launch_blocked] Launch blocked by a Platform administrator. Reason: Speak to Admin"
        );
    }

    fn state() -> PlatformState {
        PlatformState {
            protocol_version: "1".into(),
            platform_url: "https://platform.example".into(),
            tenant_id: "tenant-a".into(),
            subject_id: "device-a".into(),
            subject_kind: "device".into(),
            management_mode: "audit_only".into(),
            key_algorithm: platform_client::KEY_ALGORITHM.into(),
            key_ref: "unused".into(),
            enrolled_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    fn fixture() -> (PolicyTrustRoot, PolicyRefreshResponse) {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/nono-bundle-v1.json"))
                .expect("fixture");
        (
            serde_json::from_value(fixture["trust_root"].clone()).expect("root"),
            serde_json::from_value(fixture["response"].clone()).expect("response"),
        )
    }

    pub(super) fn claims() -> AssignmentClaims {
        let (_, response) = fixture();
        let mut claims: AssignmentClaims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(response.payload).expect("payload"))
                .expect("claims");
        // The fixture is a mirrored protocol 2 artefact; its envelope is
        // restated under the current protocol the same way its issue time is.
        claims.protocol_version = PROTOCOL.into();
        claims.issued_at = Utc::now();
        claims.policy.as_mut().expect("policy").bundle = response.bundle;
        claims
    }

    fn signed(claims: &AssignmentClaims) -> (PolicyTrustRoot, PolicyRefreshResponse) {
        let rng = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("key");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("key");
        let root = PolicyTrustRoot {
            algorithm: platform_client::KEY_ALGORITHM.into(),
            key_id: format!(
                "sha256:{}",
                platform_client::sha256_hex(key.public_key().as_ref())
            ),
            public_key: URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
        };
        let mut bundle = claims
            .policy
            .as_ref()
            .and_then(|policy| policy.bundle.clone());
        if let Some(bundle) = &mut bundle {
            let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
                .expect("bundle key");
            let payload = STANDARD
                .decode(
                    bundle.signature["dsseEnvelope"]["payload"]
                        .as_str()
                        .expect("payload"),
                )
                .expect("base64");
            let signature = key
                .sign(
                    &rng,
                    &nono::trust::pae(nono::trust::IN_TOTO_PAYLOAD_TYPE, &payload),
                )
                .expect("signature");
            bundle.signature["verificationMaterial"]["publicKey"]["hint"] = json!(root.key_id);
            bundle.signature["dsseEnvelope"]["signatures"] =
                json!([{"sig":STANDARD.encode(signature.as_ref())}]);
        }
        let bytes = serde_json::to_vec(claims).expect("claims");
        let signature = key.sign(&rng, &bytes).expect("signature");
        let response = PolicyRefreshResponse {
            algorithm: root.algorithm.clone(),
            key_id: root.key_id.clone(),
            payload: URL_SAFE_NO_PAD.encode(bytes),
            signature: URL_SAFE_NO_PAD.encode(signature.as_ref()),
            bundle,
            bundles: Default::default(),
        };
        (root, response)
    }

    #[test]
    fn canonical_bundle_fixture_preserves_device_paths_and_grants() {
        let (root, response) = fixture();
        // The mirrored fixture carries a protocol 2 envelope, which this client
        // no longer accepts. Its bundle is still the canonical one every
        // protocol binds to, so that half is verified directly.
        assert!(verify(&response, &root, &state(), None).is_err());
        let mut claims: AssignmentClaims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&response.payload).expect("payload"))
                .expect("claims");
        let mut policy = claims.policy.take().expect("policy");
        policy.bundle = response.bundle.clone();
        assert_eq!(display::policy_name(&policy), "Engineering");
        let sources = policy_sources(&policy, &root).expect("sources");
        let loaded = profile::bundle::ManagedProfile::from_sources(&sources).expect("profile");
        assert!(
            serde_json::to_string(&loaded.profile)
                .expect("profile")
                .contains("$HOME/shared.txt")
        );
    }

    #[test]
    fn signature_binding_and_freshness_fail_closed() {
        let (root, response) = signed(&claims());
        assert!(verify(&response, &root, &state(), Some("request-a")).is_ok());
        assert!(verify(&response, &root, &state(), Some("other-request")).is_err());
        let mut other = state();
        other.subject_id = "other-device".into();
        assert!(verify(&response, &root, &other, Some("request-a")).is_err());
        other = state();
        other.tenant_id = "other-tenant".into();
        assert!(verify(&response, &root, &other, Some("request-a")).is_err());
        let (unknown, _) = signed(&claims());
        assert!(verify(&response, &unknown, &state(), Some("request-a")).is_err());
        let mut tampered = response.clone();
        tampered.payload.push('a');
        assert!(verify(&tampered, &root, &state(), Some("request-a")).is_err());
        let mut stale = claims();
        stale.issued_at -= chrono::Duration::minutes(6);
        let (root, response) = signed(&stale);
        assert!(verify(&response, &root, &state(), Some("request-a")).is_err());
    }

    #[test]
    fn missing_bundles_unsupported_modes_and_legacy_documents_fail_closed() {
        for mode in ["unknown", "audit_only"] {
            let mut value = claims();
            value.management_mode = mode.into();
            let (root, response) = signed(&value);
            assert!(
                verify(&response, &root, &state(), Some("request-a")).is_err(),
                "{mode}"
            );
        }
        let mut value = claims();
        value.management_mode = "enforced".into();
        let (root, response) = signed(&value);
        assert!(verify(&response, &root, &state(), Some("request-a")).is_ok());
        value.policy = None;
        let (root, response) = signed(&value);
        assert!(verify(&response, &root, &state(), Some("request-a")).is_err());
        let mut value = claims();
        value.policy.as_mut().expect("policy").bundle = None;
        let (root, response) = signed(&value);
        assert!(verify(&response, &root, &state(), Some("request-a")).is_err());
        let mut value = claims();
        value.protocol_version = "1".into();
        let (root, response) = signed(&value);
        assert!(verify(&response, &root, &state(), Some("request-a")).is_err());
        let mut legacy = serde_json::to_value(claims()).expect("claims");
        legacy["policy"]["profile_json"] = json!("{}");
        assert!(serde_json::from_value::<AssignmentClaims>(legacy).is_err());
        let (root, mut response) = signed(&claims());
        response
            .bundle
            .as_mut()
            .expect("bundle")
            .files
            .insert("policy.json".into(), STANDARD.encode(b"{}"));
        assert!(verify(&response, &root, &state(), Some("request-a")).is_err());
        let mut local = claims();
        local.management_mode = "audit_only".into();
        local.policy = None;
        let (root, response) = signed(&local);
        assert!(verify(&response, &root, &state(), Some("request-a")).is_ok());
    }

    #[test]
    fn selected_bundles_are_bound_to_their_own_entry() {
        let mut value = claims();
        let policy = value.policy.clone().expect("policy");
        value.offered = vec![SelectableOffer {
            selector: "codex".into(),
            profile_id: policy.profile_id.clone(),
            revision: policy.revision,
        }];
        value.selected = vec![SelectedBundle {
            selector: "codex".into(),
            policy: policy.clone(),
        }];
        let (root, mut response) = signed(&value);
        let bundle = response.bundle.clone().expect("bundle");
        response.bundles.insert("codex".into(), bundle.clone());
        assert!(verify(&response, &root, &state(), Some("request-a")).is_ok());

        // Each selected bundle is bound by its own entry's content_digest, so a
        // tampered file is refused before anything consumes it.
        let mut tampered = response.clone();
        tampered
            .bundles
            .get_mut("codex")
            .expect("selected bundle")
            .files
            .insert("policy.json".into(), STANDARD.encode(b"{}"));
        assert!(verify(&tampered, &root, &state(), Some("request-a")).is_err());

        // File bytes for a selector the signed claims never selected.
        let mut unexpected = response.clone();
        unexpected.bundles.insert("pi".into(), bundle);
        assert!(verify(&unexpected, &root, &state(), Some("request-a")).is_err());

        // Selectors in the claims are validated, so one that no local base
        // could name never reaches the device's diagnostics or status output.
        for selector in ["Codex", "", "co/dex", "-codex"] {
            let mut invalid = value.clone();
            invalid.selected[0].selector = selector.into();
            let (root, response) = signed(&invalid);
            assert!(
                verify(&response, &root, &state(), Some("request-a")).is_err(),
                "{selector:?}"
            );
            let mut invalid = value.clone();
            invalid.offered[0].selector = selector.into();
            let (root, response) = signed(&invalid);
            assert!(
                verify(&response, &root, &state(), Some("request-a")).is_err(),
                "offered {selector:?}"
            );
        }

        // The same selector twice has no single binding.
        let mut repeated = value.clone();
        repeated.selected.push(repeated.selected[0].clone());
        let (root, response) = signed(&repeated);
        assert!(verify(&response, &root, &state(), Some("request-a")).is_err());
    }

    #[test]
    fn startup_fallback_distinguishes_offline_local_use_from_a_rejected_assignment() {
        let advisory = claims();
        let mut local = claims();
        local.management_mode = "audit_only".into();
        local.policy = None;
        let offline = RefreshFailure::Unavailable("offline".into());
        assert!(!offline.allows_local_fallback(false, None, None));
        assert!(offline.allows_local_fallback(false, Some(&local), None));
        assert!(!offline.allows_local_fallback(false, Some(&advisory), None));
        assert!(offline.allows_local_fallback(true, Some(&advisory), None));
        assert!(!offline.allows_local_fallback(false, None, Some("advisory")));
        assert!(!offline.allows_local_fallback(false, Some(&local), Some("advisory")));
        assert!(offline.allows_local_fallback(true, None, Some("advisory")));
        assert!(offline.allows_local_fallback(false, None, Some("audit_only")));
        let service = RefreshFailure::ServiceUnavailable("export unavailable".into());
        assert!(!service.allows_local_fallback(false, None, None));
        assert!(!service.allows_local_fallback(false, Some(&local), None));
        assert!(service.allows_local_fallback(true, Some(&advisory), None));
        let invalid = RefreshFailure::Invalid("invalid signature or assignment".into());
        assert!(!invalid.allows_local_fallback(true, Some(&advisory), Some("advisory")));
        let unauthorized = RefreshFailure::Unauthorized("HTTP 401".into());
        assert!(!unauthorized.allows_local_fallback(true, Some(&advisory), Some("advisory")));
        assert!(!unauthorized.allows_local_fallback(true, Some(&local), Some("audit_only")));
        let mut enforced = claims();
        enforced.management_mode = "enforced".into();
        for failure in [&offline, &service, &invalid, &unauthorized] {
            assert!(!failure.allows_local_fallback(true, None, None));
            assert!(!failure.allows_local_fallback(true, Some(&enforced), Some("advisory")));
            assert!(!failure.allows_local_fallback(true, Some(&advisory), Some("enforced")));
        }
    }
}
