//! Managed-policy delivery contracts; mirrored in platform-protocol.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Adds the profiles an advisory device may select locally. Every struct here
/// denies unknown fields, so a version is never half-understood: a protocol 2
/// client receives protocol 2 claims, and a protocol 2 server refuses a
/// protocol 3 request. Platform and clients deploy together.
pub const PROTOCOL: &str = "3";
pub const REFRESH_PATH: &str = "/api/v1/policy/refresh";
pub const TRUST_PATH: &str = "/api/v1/policy/trust-root";

/// The most selectors one launch may ask for, matching the platform's limit.
pub const MAX_SELECTORS: usize = 16;

/// A selector names one profile an assignment offers. Lowercase only, and `/`
/// is excluded because `@platform/<selector>` is parsed by splitting on the
/// first slash. Mirrors `platform_protocol::policies::valid_selector`.
pub fn valid_selector(selector: &str) -> bool {
    !selector.is_empty()
        && selector.len() <= 63
        && selector
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && selector.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyTrustRoot {
    pub algorithm: String,
    pub key_id: String,
    pub public_key: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRefreshRequest {
    pub protocol_version: String,
    pub platform: String,
    pub home: String,
    pub workdir: String,
    /// Selectors this launch resolved from `@platform/<selector>`, so only the
    /// profiles it actually needs are exported and signed. Protocol 3 only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub select: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignedBundle {
    pub profile_id: String,
    pub revision: i64,
    pub delta_version: i64,
    pub content_digest: String,
    /// Hydrated from the response's file bundle after assignment verification.
    #[serde(skip)]
    pub bundle: Option<SignedBundle>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBundle {
    pub signature: serde_json::Value,
    pub files: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedBundle {
    pub statement: serde_json::Value,
    pub files: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentClaims {
    pub protocol_version: String,
    pub tenant_id: String,
    pub subject_id: String,
    pub request_id: String,
    pub issued_at: DateTime<Utc>,
    pub management_mode: String,
    pub assignment_version: String,
    pub resolved_via: serde_json::Value,
    pub policy: Option<AssignedBundle>,
    /// Every profile this device may select locally, for `platform status` and
    /// for naming the alternatives when a selector is unknown. Metadata only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offered: Vec<SelectableOffer>,
    /// The subset the request asked for, each with its own signed bundle.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected: Vec<SelectedBundle>,
}

/// One profile the assignment offers under `@platform/<selector>`. It carries
/// no digest: what binds a profile is the `content_digest` of the bundle in
/// [`SelectedBundle`], delivered only when a launch asks for that selector.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectableOffer {
    pub selector: String,
    pub profile_id: String,
    pub revision: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedBundle {
    pub selector: String,
    pub policy: AssignedBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRefreshResponse {
    pub algorithm: String,
    pub key_id: String,
    /// Base64url JSON claims; the signature covers the decoded bytes.
    pub payload: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<SignedBundle>,
    /// Transport for the selected profiles' file bundles, by selector. Each is
    /// verified against its own entry's `content_digest` in the signed claims.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub bundles: std::collections::BTreeMap<String, SignedBundle>,
}
