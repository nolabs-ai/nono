use super::*;
use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use serde_json::Value;

const ORIGIN: &str = "https://broker.example";
const BINDING: &str = "example-binding";
const TIMESTAMP: u64 = 1_800_000_000_000;
const ASSERTION: &[u8] = b"fixture.assertion.invalid";
const NONCE: [u8; 16] = [
    0xc8, 0xc1, 0xb6, 0x81, 0xe3, 0x52, 0x1f, 0x9b, 0xf0, 0x83, 0xf7, 0x34, 0xd7, 0x9e, 0x63, 0x66,
];
const REQUEST_ID: [u8; 16] = [
    0x80, 0x45, 0x2f, 0x3d, 0x89, 0x5d, 0xad, 0xfd, 0xc4, 0xfc, 0xe2, 0xcb, 0x94, 0xe9, 0xd9, 0x1f,
];

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors.json")).expect("valid federation vectors")
}

fn string(value: &Value) -> &str {
    value.as_str().expect("fixture string")
}

fn exchange() -> Exchange<'static> {
    Exchange {
        origin: ORIGIN,
        binding_id: BINDING,
        assertion: ASSERTION,
        intent: ExchangeIntent::Job(Grant::Policy),
        timestamp_ms: TIMESTAMP,
        nonce: NONCE,
    }
}

fn trust_root() -> ResourceRequest<'static> {
    ResourceRequest {
        origin: ORIGIN,
        operation: ResourceOperation::PolicyTrustRoot(REQUEST_ID),
        credential_id: "fixture-credential",
        session_id: "fixture-session",
        timestamp_ms: TIMESTAMP,
        body: b"",
    }
}

fn verifier(public_key: &str) -> UnparsedPublicKey<Vec<u8>> {
    assert_eq!(public_key.len(), 2603);
    let raw = URL_SAFE_NO_PAD.decode(public_key).expect("base64url key");
    assert_eq!(raw.len(), 1952);
    assert_eq!(URL_SAFE_NO_PAD.encode(&raw), public_key);
    UnparsedPublicKey::new(&ML_DSA_65, raw)
}

fn signature(encoded: &str) -> Vec<u8> {
    assert_eq!(encoded.len(), 4412);
    let raw = URL_SAFE_NO_PAD
        .decode(encoded)
        .expect("base64url signature");
    assert_eq!(raw.len(), 3309);
    assert_eq!(URL_SAFE_NO_PAD.encode(&raw), encoded);
    raw
}

#[test]
fn matches_shared_vectors() {
    let vectors = vectors();
    let public = string(&vectors["public_key"]);
    let thumbprint = thumbprint(public);
    assert_eq!(KEY_SUITE, vectors["key_suite"]);
    assert_eq!(thumbprint_input(public), vectors["key_thumbprint_input"]);
    assert_eq!(thumbprint, vectors["key_thumbprint"]);
    assert_eq!(
        exchange_audience(ORIGIN, BINDING, &thumbprint).expect("canonical audience"),
        vectors["github_audience"]
    );

    let verifier = verifier(public);
    let vector = &vectors["exchange"];
    let (body, bytes) = exchange()
        .frame(public, &thumbprint)
        .expect("exchange proof");
    assert_eq!(body.as_slice(), string(&vector["body"]).as_bytes());
    assert_eq!(bytes, string(&vector["proof_input"]).as_bytes());
    verifier
        .verify(
            &bytes,
            &signature(string(&vector["headers"]["X-Nono-Exchange-Proof"])),
        )
        .expect("fixed exchange signature");

    let vector = &vectors["resource_request"];
    let (bytes, audience, request_id, digest) = trust_root().frame().expect("resource proof");
    assert_eq!(bytes, string(&vector["proof_input"]).as_bytes());
    assert_eq!(audience, vector["headers"]["X-Nono-Audience"]);
    assert_eq!(request_id, vector["headers"]["X-Nono-Request-Id"]);
    assert_eq!(digest, vector["headers"]["X-Nono-Content-SHA256"]);
    verifier
        .verify(
            &bytes,
            &signature(string(&vector["headers"]["X-Nono-Signature"])),
        )
        .expect("fixed resource signature");
}

#[test]
fn production_signatures_verify_over_exact_bytes() {
    let vectors = vectors();
    let signer = FederationSigner::generate().expect("ephemeral key");
    let verifier = verifier(signer.public_key());
    assert_eq!(signer.thumbprint().len(), 43);
    let mut body = string(&vectors["exchange"]["body"])
        .replace(string(&vectors["public_key"]), signer.public_key())
        .into_bytes();
    let request = signer.sign_exchange(&exchange()).expect("signed exchange");
    assert_eq!(request.body(), body);
    let signed = signature(request.signature());
    let fixture_body = string(&vectors["exchange"]["body"]).as_bytes();
    let expected = string(&vectors["exchange"]["proof_input"])
        .replace(string(&vectors["key_thumbprint"]), signer.thumbprint())
        .replace(&sha256_digest(fixture_body), &sha256_digest(&body));
    verifier
        .verify(expected.as_bytes(), &signed)
        .expect("exchange signature");
    body.push(b' ');
    let modified = expected.replace(&sha256_digest(request.body()), &sha256_digest(&body));
    assert!(verifier.verify(modified.as_bytes(), &signed).is_err());
    let mut altered = exchange();
    altered.assertion = b"fixture.assertion.altered";
    let (_, modified) = altered
        .frame(signer.public_key(), signer.thumbprint())
        .expect("altered assertion proof");
    assert!(verifier.verify(&modified, &signed).is_err());

    let signed = signer
        .sign_resource(&trust_root())
        .expect("signed resource proof");
    let expected = string(&vectors["resource_request"]["proof_input"]);
    let signed = signature(&signed.signature);
    verifier
        .verify(expected.as_bytes(), &signed)
        .expect("resource signature");
    assert!(
        verifier
            .verify(
                expected
                    .replace("fixture-session", "other-session")
                    .as_bytes(),
                &signed
            )
            .is_err()
    );
}

#[test]
fn frames_other_intents_and_resource_routes() {
    let activated = Exchange {
        intent: ExchangeIntent::Activate {
            binding_revision: "draft-1",
        },
        ..exchange()
    };
    let (body, bytes) = activated
        .frame("key", "thumbprint")
        .expect("activation proof");
    let json: Value = serde_json::from_slice(&body).expect("serialized exchange JSON");
    assert_eq!(json["binding_revision"], "draft-1");
    for key in ["session_id", "resource", "scope"] {
        assert_eq!(json.get(key), Some(&Value::Null));
    }
    assert!(bytes.ends_with(sha256_digest(&body).as_bytes()));
    for binding_revision in ["", "bad/revision"] {
        assert!(
            Exchange {
                intent: ExchangeIntent::Activate { binding_revision },
                ..exchange()
            }
            .frame("key", "thumbprint")
            .is_err()
        );
    }
    let fields: Vec<_> = bytes.split(|&byte| byte == b'\n').collect();
    assert_eq!(&fields[9..13], &[&b"activate"[..], b"", b"", b""]);
    let renewed = Exchange {
        intent: ExchangeIntent::Renew {
            session_id: "existing",
            grant: Grant::Audit,
        },
        ..exchange()
    };
    let (body, bytes) = renewed.frame("key", "thumbprint").expect("renewal proof");
    let json: Value = serde_json::from_slice(&body).expect("serialized exchange JSON");
    assert!(json.get("binding_revision").is_none());
    assert_eq!(json["session_id"], "existing");
    assert_eq!(json["resource"], "audit");
    assert_eq!(json["scope"], "audit:upload");
    let fields: Vec<_> = bytes.split(|&byte| byte == b'\n').collect();
    assert_eq!(
        &fields[9..13],
        &[&b"renew"[..], b"existing", b"audit", b"audit:upload"]
    );

    let refresh = ResourceRequest {
        operation: ResourceOperation::PolicyRefresh(REQUEST_ID),
        body: b"{}",
        ..trust_root()
    };
    let (bytes, ..) = refresh.frame().expect("policy refresh proof");
    assert!(bytes.starts_with(
        b"nono-federation-request-v1\nhttps://broker.example\nPOST\n/api/v1/policy/refresh\n"
    ));

    let id = "01890a5d-ac96-774b-bcce-b30209999192";
    let audit = ResourceRequest {
        operation: ResourceOperation::AuditIngest(Uuid::parse_str(id).expect("UUIDv7")),
        body: b"\x00\xff",
        ..trust_root()
    };
    let (bytes, audience, request_id, digest) = audit.frame().expect("audit proof");
    assert!(bytes.starts_with(
        b"nono-federation-request-v1\nhttps://broker.example\nPOST\n/api/v1/audit/ingest\n"
    ));
    assert_eq!(
        audience,
        "https://broker.example/workload-federation/v1/resources/audit"
    );
    assert_eq!(request_id, id);
    assert_eq!(
        digest,
        "sha256:06eb7d6a69ee19e5fbdf749018d3d2abfa04bcbd1365db312eb86dc7169389b8"
    );
}

#[test]
fn rejects_noncanonical_inputs() {
    assert!(validate_origin("https://xn--bcher-kva.example:8443").is_ok());
    for origin in [
        "http://broker.example",
        "https://Broker.example",
        "https://broker.example.",
        "https://broker.example:443",
        "https://broker.example:08443",
        "https://broker.example/",
        "https://broker.example?",
        "https://broker.example#",
        "https://user@broker.example",
        "https://broker%2eexample",
        "https://bücher.example",
        "https://127.0.0.1",
        "https://[::1]",
        "https://broker.example\n",
        "https://bad_label.example",
        "https://bad..example",
    ] {
        assert!(validate_origin(origin).is_err(), "{origin:?}");
    }
    for id in ["", "bad/path", "bad%2Fpath", "space here", "a\nb", "é"] {
        assert!(exchange_audience(ORIGIN, id, "thumbprint").is_err());
    }
    let signer = FederationSigner::generate().expect("ephemeral key");
    for assertion in [&b""[..], b"bad\nassertion", b"bad\xffassertion"] {
        assert!(
            signer
                .sign_exchange(&Exchange {
                    assertion,
                    ..exchange()
                })
                .is_err()
        );
    }
    assert!(
        signer
            .sign_resource(&ResourceRequest {
                body: b"unexpected",
                ..trust_root()
            })
            .is_err()
    );
    assert!(
        signer
            .sign_resource(&ResourceRequest {
                operation: ResourceOperation::AuditIngest(Uuid::nil()),
                ..trust_root()
            })
            .is_err()
    );
}
