//! Workload federation v1 proof signing.

use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nono::{NonoError, Result};
use sha2::{Digest, Sha256};
use url::{Host, Url};
use uuid::{Uuid, Variant};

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
    Activate,
}

/// Fields for an exchange proof. The caller serializes these fields into the body.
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
    /// Exact serialized HTTP content.
    pub body: &'a [u8],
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
    pub fn sign_exchange(&self, exchange: &Exchange<'_>) -> Result<String> {
        self.sign(&exchange.proof_bytes(&self.thumbprint)?)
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
    fn proof_bytes(&self, thumbprint: &str) -> Result<Vec<u8>> {
        validate_origin(self.origin)?;
        validate_id(self.binding_id, "binding ID")?;
        if self.assertion.is_empty() || !self.assertion.iter().all(u8::is_ascii_graphic) {
            return Err(invalid_field("assertion encoding"));
        }
        let (intent, session_id, grant) = match self.intent {
            ExchangeIntent::Job(grant) => ("job", "", Some(grant)),
            ExchangeIntent::Renew { session_id, grant } => {
                validate_id(session_id, "session ID")?;
                ("renew", session_id, Some(grant))
            }
            ExchangeIntent::Activate => ("activate", "", None),
        };
        let path = format!(
            "/api/v1/workload-federation/bindings/{}/exchange",
            self.binding_id
        );
        Ok([
            EXCHANGE_VERSION,
            self.origin,
            "POST",
            &path,
            self.binding_id,
            "github-actions-oidc",
            &sha256_digest(self.assertion),
            KEY_SUITE,
            thumbprint,
            intent,
            session_id,
            grant.map_or("", Grant::resource),
            grant.map_or("", Grant::scope),
            &self.timestamp_ms.to_string(),
            &lower_hex(&self.nonce),
            &sha256_digest(self.body),
        ]
        .join("\n")
        .into_bytes())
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
