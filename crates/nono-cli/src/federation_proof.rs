//! Workload federation v1 proof signing.

use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nono::{NonoError, Result};
use sha2::{Digest, Sha256};
use url::{Host, Url};
use uuid::{Uuid, Variant};
use zeroize::Zeroizing;

/// Federation key suite identifier.
pub const KEY_SUITE: &str = "ML-DSA-65";

const EXCHANGE_VERSION: &str = "nono-federation-exchange-v1";
const REQUEST_VERSION: &str = "nono-federation-request-v1";
const PUBLIC_KEY_LEN: usize = 1952;
const SIGNATURE_LEN: usize = 3309;

/// An ephemeral job key for signing exchange and resource proofs.
pub struct FederationSigner {
    key: PqdsaKeyPair,
    public_key: String,
    thumbprint: String,
}

/// The resource and scope pair requested at exchange.
#[derive(Clone, Copy)]
pub enum Grant {
    /// Policy fetch, including trust root retrieval.
    Policy,
    /// Audit upload.
    Audit,
}

impl Grant {
    fn resource(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Audit => "audit",
        }
    }

    fn scope(self) -> &'static str {
        match self {
            Self::Policy => "policy:fetch",
            Self::Audit => "audit:upload",
        }
    }
}

/// The session operation covered by an exchange proof.
pub enum ExchangeIntent<'a> {
    /// Create or recover a job session and obtain a grant.
    Job(Grant),
    /// Renew a grant on an existing session.
    Renew {
        /// Existing session ID.
        session_id: &'a str,
        /// Grant to renew.
        grant: Grant,
    },
    /// Prove eligibility for the draft revision carried in the exchange body.
    Activate { binding_revision: &'a str },
}

/// Inputs for a signed exchange. The signer supplies the public key.
pub struct Exchange<'a> {
    /// Canonical HTTPS broker origin.
    pub origin: &'a str,
    /// Binding ID in the exchange route.
    pub binding_id: &'a str,
    /// Exact compact assertion bytes.
    pub assertion: &'a [u8],
    /// Requested session operation.
    pub intent: ExchangeIntent<'a>,
    /// Unix milliseconds.
    pub timestamp_ms: u64,
    /// Fresh random nonce bytes.
    pub nonce: [u8; 16],
}

/// Send the exact body with the bare X-Nono-Exchange-Proof signature.
pub struct SignedExchange {
    body: Zeroizing<Vec<u8>>,
    signature: String,
}

impl SignedExchange {
    /// Serialized JSON containing the secret assertion. Never log it.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Unpadded base64url exchange signature.
    pub fn signature(&self) -> &str {
        &self.signature
    }
}

#[derive(serde::Serialize)]
struct ExchangeBody<'a> {
    version: &'static str,
    assertion_type: &'static str,
    assertion: &'a str,
    key_suite: &'static str,
    public_key: &'a str,
    session_intent: &'static str,
    session_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    binding_revision: Option<&'a str>,
    resource: Option<&'static str>,
    scope: Option<&'static str>,
    timestamp_ms: String,
    nonce: String,
}

/// A signed resource operation and its request ID.
pub enum ResourceOperation {
    /// Policy refresh with a fresh 128-bit random request ID.
    PolicyRefresh([u8; 16]),
    /// Policy trust root fetch with a fresh 128-bit random request ID.
    PolicyTrustRoot([u8; 16]),
    /// Audit ingest with the envelope's UUIDv7 ingest ID.
    AuditIngest(Uuid),
}

/// Fields for a resource proof.
pub struct ResourceRequest<'a> {
    /// Canonical HTTPS platform origin.
    pub origin: &'a str,
    /// The operation covered by the grant.
    pub operation: ResourceOperation,
    /// Credential ID from the grant.
    pub credential_id: &'a str,
    /// Session ID from the grant.
    pub session_id: &'a str,
    /// Unix milliseconds.
    pub timestamp_ms: u64,
    /// Exact HTTP content, or empty for a bodyless request.
    pub body: &'a [u8],
}

/// Derived resource proof header values.
pub struct ResourceProof {
    /// Derived resource audience.
    pub audience: String,
    /// Canonical request ID.
    pub request_id: String,
    /// SHA-256 digest of the exact HTTP content.
    pub body_digest: String,
    /// Bare unpadded base64url signature.
    pub signature: String,
}

impl FederationSigner {
    /// Generate a new ephemeral ML-DSA-65 job key using AWS-LC.
    pub fn generate() -> Result<Self> {
        let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|_| signing_error("ML-DSA-65 key generation failed"))?;
        let raw = key.public_key().as_ref();
        if raw.len() != PUBLIC_KEY_LEN {
            return Err(signing_error("unexpected ML-DSA-65 public key length"));
        }
        let public_key = URL_SAFE_NO_PAD.encode(raw);
        let thumbprint = thumbprint(&public_key);
        Ok(Self {
            key,
            public_key,
            thumbprint,
        })
    }

    /// Raw public key encoded as unpadded base64url.
    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    /// Compact AKP public key thumbprint.
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// Derive the assertion audience for this binding and job key.
    pub fn exchange_audience(&self, origin: &str, binding_id: &str) -> Result<String> {
        exchange_audience(origin, binding_id, &self.thumbprint)
    }

    /// Sign the exchange fields and exact body for the bare exchange proof header.
    pub fn sign_exchange(&self, exchange: &Exchange<'_>) -> Result<SignedExchange> {
        let (body, proof) = exchange.frame(&self.public_key, &self.thumbprint)?;
        Ok(SignedExchange {
            body,
            signature: self.sign(&proof)?,
        })
    }

    /// Sign the request fields and exact body for the resource proof headers.
    pub fn sign_resource(&self, request: &ResourceRequest<'_>) -> Result<ResourceProof> {
        let (proof, audience, request_id, body_digest) = request.frame()?;
        Ok(ResourceProof {
            audience,
            request_id,
            body_digest,
            signature: self.sign(&proof)?,
        })
    }

    fn sign(&self, proof: &[u8]) -> Result<String> {
        let mut signature = [0; SIGNATURE_LEN];
        // AWS-LC sign uses pure ML-DSA with an empty context.
        let len = self
            .key
            .sign(proof, &mut signature)
            .map_err(|_| signing_error("ML-DSA-65 signing failed"))?;
        if len != SIGNATURE_LEN {
            return Err(signing_error("unexpected ML-DSA-65 signature length"));
        }
        Ok(URL_SAFE_NO_PAD.encode(signature))
    }
}

impl Exchange<'_> {
    fn frame(&self, public_key: &str, thumbprint: &str) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        validate_origin(self.origin)?;
        validate_id(self.binding_id, "binding ID")?;
        let assertion =
            std::str::from_utf8(self.assertion).map_err(|_| invalid_field("assertion encoding"))?;
        if assertion.is_empty() || !self.assertion.iter().all(u8::is_ascii_graphic) {
            return Err(invalid_field("assertion encoding"));
        }
        let (session_intent, session_id, binding_revision, grant) = match self.intent {
            ExchangeIntent::Job(grant) => ("job", None, None, Some(grant)),
            ExchangeIntent::Renew { session_id, grant } => {
                validate_id(session_id, "session ID")?;
                ("renew", Some(session_id), None, Some(grant))
            }
            ExchangeIntent::Activate { binding_revision } => {
                validate_id(binding_revision, "binding revision")?;
                ("activate", None, Some(binding_revision), None)
            }
        };
        let wire = ExchangeBody {
            version: EXCHANGE_VERSION,
            assertion_type: "github-actions-oidc",
            assertion,
            key_suite: KEY_SUITE,
            public_key,
            session_intent,
            session_id,
            binding_revision,
            resource: grant.map(Grant::resource),
            scope: grant.map(Grant::scope),
            timestamp_ms: self.timestamp_ms.to_string(),
            nonce: lower_hex(&self.nonce),
        };
        // Reserve before writing the assertion so growth won't leave secret copies.
        // Graphic ASCII takes at most two JSON bytes per input byte.
        let capacity = assertion
            .len()
            .saturating_mul(2)
            .saturating_add(public_key.len())
            .saturating_add(session_id.or(binding_revision).map_or(0, str::len))
            .saturating_add(512);
        let mut body = Zeroizing::new(Vec::new());
        body.try_reserve(capacity)
            .map_err(|_| signing_error("exchange body too large"))?;
        serde_json::to_writer(&mut *body, &wire)
            .map_err(|_| signing_error("exchange serialization failed"))?;
        let path = format!(
            "/api/v1/workload-federation/bindings/{}/exchange",
            self.binding_id
        );
        let proof = [
            wire.version,
            self.origin,
            "POST",
            &path,
            self.binding_id,
            wire.assertion_type,
            &sha256_digest(wire.assertion.as_bytes()),
            wire.key_suite,
            thumbprint,
            wire.session_intent,
            wire.session_id.unwrap_or_default(),
            wire.resource.unwrap_or_default(),
            wire.scope.unwrap_or_default(),
            &wire.timestamp_ms,
            &wire.nonce,
            &sha256_digest(&body),
        ]
        .join("\n")
        .into_bytes();
        Ok((body, proof))
    }
}

impl ResourceRequest<'_> {
    fn frame(&self) -> Result<(Vec<u8>, String, String, String)> {
        validate_origin(self.origin)?;
        validate_id(self.credential_id, "credential ID")?;
        validate_id(self.session_id, "session ID")?;
        let (method, path, grant, request_id) = match self.operation {
            ResourceOperation::PolicyRefresh(id) => (
                "POST",
                "/api/v1/policy/refresh",
                Grant::Policy,
                lower_hex(&id),
            ),
            ResourceOperation::PolicyTrustRoot(id) => {
                if !self.body.is_empty() {
                    return Err(invalid_field("trust root request body"));
                }
                (
                    "GET",
                    "/api/v1/policy/trust-root",
                    Grant::Policy,
                    lower_hex(&id),
                )
            }
            ResourceOperation::AuditIngest(id) => {
                if id.get_variant() != Variant::RFC4122 || id.get_version_num() != 7 {
                    return Err(invalid_field("audit ingest ID"));
                }
                ("POST", "/api/v1/audit/ingest", Grant::Audit, id.to_string())
            }
        };
        let audience = format!(
            "{}/workload-federation/v1/resources/{}",
            self.origin,
            grant.resource()
        );
        let digest = sha256_digest(self.body);
        let proof = [
            REQUEST_VERSION,
            self.origin,
            method,
            path,
            self.credential_id,
            self.session_id,
            &audience,
            &self.timestamp_ms.to_string(),
            &request_id,
            &digest,
        ]
        .join("\n")
        .into_bytes();
        Ok((proof, audience, request_id, digest))
    }
}

fn exchange_audience(origin: &str, binding_id: &str, thumbprint: &str) -> Result<String> {
    validate_origin(origin)?;
    validate_id(binding_id, "binding ID")?;
    Ok(format!(
        "{origin}/workload-federation/v1/bindings/{binding_id}/keys/{thumbprint}"
    ))
}

fn validate_origin(origin: &str) -> Result<()> {
    let url = Url::parse(origin).map_err(|_| invalid_field("origin"))?;
    let Some(Host::Domain(host)) = url.host() else {
        return Err(invalid_field("origin"));
    };
    if url.scheme() != "https"
        || url.origin().ascii_serialization() != origin
        || host.len() > 253
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(invalid_field("origin"));
    }
    Ok(())
}

fn validate_id(id: &str, field: &str) -> Result<()> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(invalid_field(field));
    }
    Ok(())
}

fn thumbprint(public_key: &str) -> String {
    let json = thumbprint_input(public_key);
    URL_SAFE_NO_PAD.encode(Sha256::digest(json))
}

fn thumbprint_input(public_key: &str) -> String {
    format!(r#"{{"alg":"{KEY_SUITE}","kty":"AKP","pub":"{public_key}"}}"#)
}

fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", lower_hex(&Sha256::digest(bytes)))
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|&byte| {
            [
                char::from(HEX[usize::from(byte >> 4)]),
                char::from(HEX[usize::from(byte & 0xf)]),
            ]
        })
        .collect()
}

fn invalid_field(field: &str) -> NonoError {
    signing_error(&format!("invalid {field}"))
}

fn signing_error(reason: &str) -> NonoError {
    NonoError::TrustSigning {
        path: "federation proof".into(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests;
