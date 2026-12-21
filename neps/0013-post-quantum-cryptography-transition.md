---
nep: 0013
title: Post-quantum cryptography transition
authors:
  - lukehinds
status: draft
created: 2026-12-03
breaking: true
superseded-by:
---

# NEP-0013: Post-quantum cryptography transition

## Summary

Prefer hybrid TLS key exchange and migrate nono's signing keys to ML-DSA.
Protection against later decryption of recorded traffic applies to each TLS
connection that successfully negotiates post-quantum key exchange. The default
allows classical fallback. Profiles can require PQ key exchange on proxy
upstreams. Interception CA rotation ships separately.

## Motivation

In December 2026 the NSA published a Cybersecurity Advisory, "Immediate
Actions to Push Toward Post-Quantum" (PP-26-4956). It lists six actions,
ordered for the widest reach first:

1. Inventory where cryptography is used, and flag algorithms not approved in
   CNSA 2.0 or CNSA 1.0. Its examples include "elliptic curves other than
   P-384 or P-521 for ECDH or ECDSA" and EdDSA.
2. Move TLS to 1.3. Enable PQC settings where available, otherwise use the
   strongest approved classical options. Hybrid key exchange should follow
   RFC 10024. Remove "all weaker elliptic-curve" options from key exchange
   preferences.
3. Stand up PQC certificate authorities, using RSA-3072 or P-384 as the
   base size for roots (RSA-2048 only for legacy).
4. Reissue certificates, re-sign software and update packages with the new
   algorithms, and remove references to old trust anchors.
5. Update products to enable PQC, then "configure the product to
   exclusively use the approved cryptography profile. Do not leave non-PQC
   defaults in place."
6. Isolate systems that cannot be fixed, and deploy live detection of weak
   cryptography still in use. CNSA 1.0 algorithms (P-384, RSA-3072) are
   named as an acceptable interim solution.

CNSA 2.0 means ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384 or SHA-512,
with LMS and XMSS also allowed for firmware and software signing.

The advisory sets no deadline beyond "in line with Executive Order 14412".
It does not name a broken algorithm or describe a new attack, classical or
quantum. Separate commentary on the advisory, from its press material and
outside cryptographers, suggests that 256-bit curves may be weaker than
assumed. That suggestion is not in the advisory, and this NEP does not
depend on it. The inventory below identifies the nono keys and connections
affected. CNSA 2.0 is the advisory's suite for National Security Systems.
[NSA advisory, pp. 1–2 and Appendix](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)

### Public-key cryptography before the TLS provider migration

| Use | Algorithm before the migration | What an attacker gains |
|-----|-----------------|------------------------|
| Proxy upstream TLS (credential injection, reverse proxy, OAuth capture and intercepted CONNECT) | rustls with the `ring` provider; classical groups including X25519, P-256 and P-384 | Recorded traffic decrypted later, including the API keys and OAuth tokens that nono injects |
| Opaque CONNECT | Client and upstream negotiate inside a TCP relay | Depends on their handshake |
| CLI HTTPS (platform, registry, update check, remote run) and the terminal WebSocket | rustls with the `ring` provider, through ureq and tokio-tungstenite | Recorded platform sessions decrypted later |
| TLS interception CA and leaf certificates | nono generates ECDSA P-256 keys. The CA may also be persisted or operator-supplied | A forged leaf can impersonate a host to clients that trust the CA, for as long as that trust and certificate validity last |
| nono-generated trust keys for instruction files, packages and audit attestations | ECDSA P-256 signatures over DSSE payloads | A verifier trusting a compromised key could accept a tampered instruction file or audit log |
| Managed policy root signatures | ECDSA P-256 | Forged enforcement policy accepted by the CLI |
| Device key, platform request signing, DPoP proofs | ECDSA P-256 (ES256) | Impersonation of a device or session to the platform |

Two risks need different fixes:

1. **Harvest now, decrypt later** applies to key exchange. The proxy sends
   long-lived credentials over TLS. A recording of a classical handshake and
   its traffic can expose those credentials if its key exchange is later
   broken. The AWS-LC provider now lets nono negotiate X25519MLKEM768 with
   compatible TLS 1.3 peers.
2. **Forgery** applies to signatures. A forged policy root signature or
   trust bundle is an enforcement bypass, not just a disclosure. These keys
   can live for years and their verification makes security decisions. The
   fix needs new key types, compatibility testing and platform coordination.

### Goals

- By default, prefer X25519MLKEM768 wherever nono negotiates TLS. Record the
  group for each proxy TLS leg and distinguish observed tunnel handshakes
  from connections authenticated by nono.
- A profile can require an approved PQ group upstream and fail closed when
  the proxy cannot enforce that requirement.
- ML-DSA signing for trust keys, audit attestations and, with the platform,
  device identity and managed policy roots.
- The trust policy pins the accepted algorithm for each key. A bundle never
  chooses its own verification algorithm.
- A documented crypto inventory, kept current in CI, so we can answer "what
  uses P-256?" without a source audit.
- Default to ML-DSA for new trust, device and policy keys in Phase 4.

### Non-Goals

- Fixing the WebPKI. Upstream servers present the certificates their CAs
  issue. If ECDSA P-256 server certificates become forgeable, an active
  attacker can intercept traffic whatever key exchange we choose. nono can
  report this but cannot fix it.
- Sigstore keyless infrastructure (Fulcio, Rekor). We follow upstream
  Sigstore and let trust policy turn keyless off.
- Hashes. SHA-256 in the audit chain, digests and key IDs is not weakened
  in practice by quantum or known classical attacks. CNSA 2.0 does require
  SHA-384 or SHA-512, so a full CNSA profile would need a hash migration.
  That is a separate change.
- Secrets at rest in the system keystore, which use no public-key
  cryptography.
- SSH keys and agents used by sandboxed workloads. nono does not create or
  use these.
- FIPS 140-3 validated builds. aws-lc-rs makes this possible later; it is
  not part of this NEP.

## Proposal

### Phase 1a — Prefer hybrid TLS

Switch the rustls clients and servers in nono-cli and nono-proxy to the
aws-lc-rs provider. Cover the upstream pools, credential and OAuth routes,
interception acceptor, CLI HTTPS and terminal WebSocket. Check transitive
Cargo features and the effective provider in ureq, hyper-rustls and
tokio-tungstenite. Set the default group order explicitly to X25519MLKEM768,
SecP256r1MLKEM768, X25519, P-384 and P-256. The preference change can ship
first with classical fallback and existing CA keys.

Record the negotiated group in proxy audit events, session diagnostics and
`nono why`. With interception, record each leg separately and distinguish a
client's offers from the selection. The upstream policy applies to the
proxy-to-server leg. Standalone `nono proxy --listen` can expose the
client-facing leg over a network, so report its result even when the upstream
negotiated PQ.

#### Optional upstream requirements

| Policy | Accepted key exchange |
|--------|-----------------------|
| Default | Prefer hybrid and permit classical fallback. |
| `require_post_quantum` | Accept any explicitly supported PQ group, hybrid or pure, including pure ML-KEM-1024. |
| Require ML-KEM-1024 | Accept only the pure ML-KEM-1024 group supported by the pinned provider. This narrower setting implies the PQ requirement. |

The CLI applies `require_post_quantum` by default to its own connections to
the nolabs platform, registry and update hosts, which already support
hybrid key exchange. Built-in credential routes apply it per host where the
upstream supports it (see Decisions).

Both strict policies require TLS 1.3, reject plaintext HTTP upstreams and
disable 0-RTT. Apply the policy before forwarding application data or
injecting credentials. Connection pools and resumption state must respect
the effective policy. An incompatible peer gets a host-specific error.
A deployment that permits classical P-384 fallback uses a compatibility
policy. The ML-KEM-1024 setting specifies key establishment alone.

For opaque CONNECT, the agent and upstream negotiate TLS. The proxy can
inspect the cleartext TLS 1.3 ServerHello and report the selected group as
observed PQ or classical. Report unknown when there is insufficient evidence.
A HelloRetryRequest requests a group. Classification requires the final
ServerHello and its selected key share. A relay cannot authenticate the
encrypted Finished messages or establish what untrusted peers do with
subsequent bytes. [TLS 1.3 handshake and key shares](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.8)

Strict mode can reject a tunnel on the observed selection. Permit only a
bounded TLS handshake prefix until the decision, handle fragmented records
and retries, and reject early data, malformed or incomplete handshakes,
missing key shares, unsupported protocols and disallowed groups. Ordinary
opaque CONNECT can carry arbitrary protocols. Where policy requires nono
itself to guarantee the upstream exchange, use an explicitly configured
TLS-terminating route or deny the tunnel. Never broaden interception
implicitly. Exercise both strict policies against hybrid, pure and classical
peers, HTTP upstreams and opaque tunnels before exposing the settings.

### Phase 1b — Migrate interception CAs

Generate new interception CAs and leaf keys with ECDSA P-384 as an interim
step. Ship this independently of hybrid TLS preference. Test client support
for P-384 authentication separately from key exchange.

| CA source | Migration |
|-----------|-----------|
| Per-session CA | Generate P-384 and distribute it in the session trust bundle. Clients using that bundle pick up the new CA at startup. |
| Persisted macOS CA (`--trust-proxy-ca`) | Identify the existing key algorithm. Stage the new P-384 CA, obtain user authorization, verify its trust, switch to it and remove the old trust entry. Serialize concurrent rotations. On cancellation or interruption, report which anchor is trusted, stop the affected startup and resume from the recorded state on retry. Confirm old trust removal before reporting completion. |
| Operator-owned CA (`--proxy-ca-cert` and `--proxy-ca-key`) | Load matching P-256 and P-384 pairs during migration. The operator distributes the new anchor, switches the pair, verifies client connectivity and retires the old trust. nono never replaces operator files. |

Clients that pin a CA or leaf key need coordinated pin updates. A persisted
macOS CA can be trusted by other applications using that user's trust
store. List any old root still trusted after a partial rotation. Strict
key-exchange settings govern the handshake group independently of the CA's
signature algorithm.

### Phase 2: ML-DSA for trust and audit signing

- Add ML-DSA-65 trust key generation and DSSE signing alongside P-256,
  with ML-DSA-87 available. Reuse Sigstore bundle v0.3 and the current
  DSSE signed bytes; released verifiers already accept that encoding (see
  Backward compatibility). Signing must use aws-lc-rs directly. The pinned
  Sigstore crypto crate verifies ML-DSA, but its production provider only
  generates and loads P-256 keys, so `nono trust sign` cannot load an
  ML-DSA key in any released version.
- Generate and reload an ML-DSA key from a fixed test seed and compare
  its public key with the expected value. Sign the DSSE pre-authentication
  encoding with the reloaded key and verify the bundle with an independent
  implementation.
- `nono trust keygen` gains an algorithm option. Keep P-256 as the default
  until Phase 4. Store the 32-byte ML-DSA seed as a zeroizing secret and
  tag the keystore record so existing P-256 PKCS#8 records stay readable.
- The keyed verifier already derives its scheme from the trusted key's
  SubjectPublicKeyInfo (SPKI). Apply the CLI policy to that algorithm.
  Existing policy entries can derive the algorithm from their trusted key.
  Reject an unknown algorithm or a mismatch with an explicit policy pin.
  [Keyed verification](../crates/nono/src/trust/bundle.rs)
- Trust policy gains a minimum-strength setting. With it set, P-256 keyed
  bundles and Sigstore keyless bundles are rejected. This lets
  security-sensitive deployments require post-quantum signatures before
  the default changes.
- Audit attestations follow the signing key's algorithm.
- **Re-attest existing audit history before P-256 is distrusted.** Audit
  records are evidence that is used long after it is written. Their hashes
  stay sound, but once P-256 signatures can be forged an attacker can
  rewrite a session log, recompute its chain and Merkle root, and forge a
  new attestation from the public key alone. Signing new records with
  ML-DSA does not protect the old ones. Add a re-attestation command that
  verifies every existing P-256 audit attestation and the session ledger,
  then signs the current ledger head with ML-DSA. The ledger commits to a
  digest of each session's metadata, including its audit chain head,
  Merkle root and attestation, so one signature covers the whole history.
  A re-attestation proves only what the history looked like when it was
  re-attested, not that it was untouched before then. Evidence held off
  the machine, such as the platform's copy of uploaded sessions, is what
  closes that gap. Ship re-attestation in Phase 2, well before Phase 4
  distrusts P-256, and record its date in the re-attestation itself.

### Phase 3: platform identity and managed policy

This phase changes the CLI-to-platform protocol and needs the matching
platform release.

- **Enrollment.** Pin the managed policy root's public keys and algorithms
  to its deployment through the trusted enrollment process. A root is an
  ML-DSA-87 key and an ECDSA P-384 key, and signed policy must carry valid
  signatures from both.
- **Routine rotation.** While the existing root is trusted, it authorizes a
  successor. The successor countersigns to prove possession. Bind both key
  identities, algorithms, deployment and a strictly increasing generation
  to the handover. Persist the new pin and generation together and reject
  replay or rollback.
- **Suspected compromise or a forgeable root algorithm.** Suspend reliance
  on the affected root. Require an independent administrator-provisioned
  replacement pin, for example through MDM or protected managed config.
  The recovery channel must itself withstand the assumed compromise. A CLI
  update can carry the pin only if the release authentication chain is
  independently PQ-secure. Reject recovery authorized solely by the old root
  or its purported successor. Resume enforcement with policy verified
  under the replacement root.
- **Device keys and DPoP.** Migrate platform request signing, the session
  key, DPoP proofs and token binding together at login after client and
  platform advertise compatible support. Obtain fresh tokens bound to the
  new JWK thumbprint, verify that the session works, then commit the new
  session and retire the old credentials. On interruption recover a
  consistent key/token pair. Existing ES256 sessions follow platform policy
  until reauthentication. Check proof sizes against deployed HTTP header
  limits. The JOSE identifiers ML-DSA-44, ML-DSA-65 and ML-DSA-87 are
  registered. [RFC 9964 §5](https://www.rfc-editor.org/rfc/rfc9964.html#section-5)

### Phase 4: deprecate P-256 for new keys (breaking)

- New trust, device and policy keys default to ML-DSA.
- Verifying P-256 trust bundles needs an explicit policy opt-in, with a
  deprecation warning and a removal version announced in advance.
- **Audit verification after the distrust date.** A P-256 audit
  attestation counts as evidence only when an ML-DSA re-attestation or an
  external anchor dated before the distrust date covers it. Otherwise
  `nono audit verify` reports the hashes as consistent but the signature
  as unproven, and exits non-zero. The output always names the anchor it
  relied on: the original signature, a re-attestation and its date, or an
  external anchor. It never reports a bare "verified" for records whose
  only proof is a distrusted algorithm.
- Remove P-256 key generation from the CLI.

### Crypto inventory

Add a maintained inventory of every algorithm, where it is used and its
migration status. Add a CI check that fails when a new call site uses a
P-256, X25519 or Ed25519 primitive, or a non-aws-lc-rs rustls provider,
without an inventory entry.

### Library and CLI split

- Library (`nono`): ML-DSA sign and verify primitives, and algorithm-tagged
  keys. The caller supplies the algorithm.
- Proxy (`nono-proxy`): the provider and key exchange group list it is
  given, tunnel handshake observation and enforcement, and per-leg audit events.
- CLI (`nono-cli`): defaults, the post-quantum requirement setting, trust
  policy minimum strength, key generation defaults, platform protocol and
  diagnostics.

### Linux and macOS

Nothing here touches Landlock or Seatbelt. Both platforms use the same
rustls provider. ureq's platform verifier checks certificate chains with
the OS verifier (Security.framework on macOS), but key exchange still
happens in rustls, so the hybrid groups apply on both. The macOS keychain
stores ML-DSA seeds as generic secrets, just like P-256 PKCS#8 today. The
Secure Enclave cannot hold ML-DSA keys; device keys do not use it today,
so nothing is lost.

### Backward compatibility

Phase 1a's default preference preserves classical connectivity. Deploy strict
settings only after testing the routes they govern and upgrading clients
that read the profile. Phase 1b changes trust anchors and can require a
prompt, pin update or operator action even with default TLS settings.

Before enabling ML-DSA signing by default, run a signed ML-DSA DSSE fixture
through the normal verification command of each supported released nono
version using a provisioned trusted public key. Test a P-256 control, a
tampered payload, and both legacy and algorithm-pinned policy where
supported. Publish the results by version and policy, including key-import
or policy-parser failures.

A first run of this test, on macOS arm64 against the published release
binaries with `nono trust verify` and an explicit policy, gave these results:

| Verifier | ML-DSA-65 bundle | Tampered payload | ML-DSA bundle against a pinned P-256 key | P-256 control |
|----------|------------------|------------------|------------------------------------------|---------------|
| nono 0.80.0 to 0.83.0 | Accepted | Rejected | Rejected | Accepted |
| nono 0.79.0, 0.71.0, 0.67.0 | Rejected | Rejected | Not run | Accepted |
| cosign 3.0.5 | Cannot load the ML-DSA public key | Not run | Not run | Accepted |

Releases from 0.80.0 accept ML-DSA bundles once the policy pins an ML-DSA
public key. Older releases and cosign fail closed. The verifier side of the
rollout therefore already exists, and the minimum version for ML-DSA trust
keys is 0.80.0. Still to test before writers switch: verification during
`nono run` startup, multi-subject bundles, signed trust policies, audit
attestations, Linux, sigstore-go and sigstore-python.

Roll out verifier and trust updates before switching writers. Phase 4
requires explicit opt-in to keep verifying legacy P-256 bundles.

Phase 3 requires a coordinated platform release and fresh token issuance.
Deploy support for new signatures and independent root recovery before
rotating platform identities or retiring old anchors.

## Security Considerations

- **Least privilege.** Keep existing network grants and interception scope.
  A PQ requirement can further restrict an allowed route. Pin provisioning
  belongs to the administrator's trust boundary.
- **Fail secure.** Provider initialization or verification failure stops the
  affected operation. Strict policies reject plaintext, an unapproved group
  or an indeterminate handshake. Deny managed operations if an affected
  root has been distrusted and independent recovery is incomplete.
- **Downgrade and authentication.** TLS 1.3 authenticates the handshake
  transcript at the endpoints. A hybrid exchange protects a completed
  connection against passive recording when at least one component remains
  secure. Active impersonation remains possible if peer authentication
  fails. Tunnel observations and endpoint-authenticated results must be
  distinguishable in diagnostics.
- **Signature policy.** Take the scheme from the trusted key, enforce
  algorithm restrictions in the CLI, and keep routine handovers separate
  from independent recovery. Pure ML-DSA trust bundles rely on ML-DSA
  alone. Policy roots require both an ML-DSA-87 and an ECDSA P-384
  signature, so a flaw in either algorithm alone cannot forge policy.
- **Secrets.** Keep seeds and credentials in zeroizing types, redact them
  from diagnostics and exclude them from child environments. Record group
  identifiers and policy outcomes without retaining handshake bytes.
- **Certificate issuance.** nono-proxy uses rcgen's `aws_lc_rs` backend,
  which supports ML-DSA. Interception CAs and leaf certificates still use
  ECDSA P-256. Check certificate chain interoperability before proposing
  ML-DSA interception CAs.

## Alternatives Considered

- **Keep `ring` and wait.** ring has no ML-KEM, and recorded traffic cannot
  be protected after the fact.
- **ML-KEM-768 or ML-KEM-1024 alone, without a hybrid.** CNSA 2.0 wants
  ML-KEM-1024, but few public servers offer pure ML-KEM, and a hybrid
  keeps classical security if ML-KEM has a flaw. Prefer the hybrid for
  general connectivity and offer pure ML-KEM-1024 for compatible peers.
- **RSA-3072 or P-384 for signatures instead of ML-DSA.** Acceptable as a
  stopgap; that is why the interception CA moves to P-384 in Phase 1b. But
  P-384 for long-lived roots only postpones a second migration.
- **Composite signatures (ML-DSA plus ECDSA) everywhere.** These are
  stronger against a flaw in either algorithm, but the formats are not
  settled in DSSE, Sigstore or JOSE, and released nono verifiers read only
  the first DSSE signature. Rejected for trust bundles. Policy roots use a
  nono-defined format, so they require two independent signatures instead
  (see Decisions).

## Decisions

These were open questions in earlier drafts. Upstream support figures come
from TLS 1.3 handshakes run on 2026-12-03 that offered a single group.

### ML-DSA parameter sets

- **Policy roots: ML-DSA-87.** Roots sign rarely, live long and decide
  enforcement, so signature size does not matter. CNSA 2.0 requires
  ML-DSA-87 for every use.
- **Device keys, session keys and DPoP: ML-DSA-65, with ML-DSA-87
  available for deployments that follow CNSA 2.0.** A DPoP proof carries
  the full public key in every request header. Estimated proof headers:
  ES256 about 0.7 KiB, ML-DSA-44 about 5.9 KiB, ML-DSA-65 about 8.2 KiB,
  ML-DSA-87 about 11 KiB. ML-DSA-65 already exceeds nginx's default 8 KiB
  header buffer, so the platform ingress must accept at least 16 KiB per
  header, and that limit must be tested through common corporate proxies
  before Phase 3. ML-DSA-44 fits the default buffer, but its security
  level is too low for a long-lived device identity.
- **Trust signing keys: ML-DSA-65 by default, ML-DSA-87 allowed.** A signed
  bundle is about 5 KiB.

### Classical groups in the default key exchange list

Keep classical fallback for arbitrary upstreams. api.anthropic.com,
api.openai.com, the Gemini API, Google OAuth, pypi.org, index.crates.io,
api.mistral.ai and openrouter.ai negotiated X25519MLKEM768. api.github.com
and Amazon Bedrock negotiated only classical X25519. registry.npmjs.org
negotiated only TLS 1.2. Dropping the classical groups would break those
credentials and package installs.

nolabs controls both ends of the CLI's connections to its own services.
app.nolabs.ai, registry.nono.sh and update.nono.sh already negotiate
X25519MLKEM768. The CLI therefore requires post-quantum key exchange for
those hosts by default once Phase 1a ships. This applies the advisory's
"no non-PQC defaults" where nono can do so without breaking users.

### Pure or composite signatures

- **Trust bundles: pure ML-DSA.** Released verifiers read only the first
  DSSE signature, so a second signature would be ignored. No Sigstore
  verifier accepts a composite format, and released nono verifiers already
  accept pure ML-DSA.
- **Policy roots: require two independent signatures, ML-DSA-87 and
  ECDSA P-384.** The policy envelope is a nono-defined format whose root
  validation accepts only P-256 today, so it changes in Phase 3 anyway.
  Both signatures must verify against keys pinned at enrollment.
  Accepting either one alone is not allowed.

### Released verifier support

Answered by the fixture test in Backward compatibility. nono 0.80.0 and
later verify ML-DSA bundles; older releases and cosign 3.0.5 fail closed.
No released version can write one.

### Requiring post-quantum key exchange on credential routes

Decide per host, not as a single default. Built-in credential routes
require post-quantum key exchange where the upstream supports it today,
which covers Anthropic, OpenAI, Google, Mistral and OpenRouter.
User-defined routes keep "prefer". nono has no central telemetry, so
local audit data cannot measure upstream support. A scheduled CI job
probes the built-in route hosts instead and keeps the list current.

### ML-DSA interception chains

Deferred. The interception CA's risk is forgery while its certificate is
valid, not later decryption of recorded traffic, and Phase 1b's move to
P-384 covers that. An ML-DSA CA would have to sit in the merged
`SSL_CERT_FILE` bundle. A TLS library that cannot parse ML-DSA
certificates might reject the whole bundle and break every connection.
Before revisiting, test bundle loading with an ML-DSA certificate in the
Go, Python, Node, OpenSSL and curl stacks, and confirm that macOS
Security.framework can trust an ML-DSA root for the persisted CA.

## Open Questions

- Do common corporate egress proxies pass 16 KiB request headers, which
  ML-DSA DPoP proofs need?
- Do the untested verification paths listed in Backward compatibility
  accept ML-DSA bundles: `nono run` startup, multi-subject bundles, signed
  trust policies, audit attestations, Linux, sigstore-go and
  sigstore-python?
