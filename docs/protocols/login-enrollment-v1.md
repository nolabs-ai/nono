# Enrollment during CLI login

This optional extension to [cli-login-v1](cli-login-v1.md) registers a device
after human sign-in. Human OAuth sessions and device signing keys remain separate.
It changes neither sandbox permissions nor audit opt-outs.

## CLI behavior

```console
nono platform login
nono platform login --url https://nono.acme.example --tenant engineering --name "Alice laptop"
nono platform tenant use personal
nono platform login --no-enroll
nono platform re-enroll --tenant engineering
```

`--name` labels the installation in Fleet and audit views. Repeated login updates
the label without creating another registration; omitting it retains the saved
label, falling back to the hostname for a new installation. Re-enrollment accepts
the same option. It cannot be combined with `--no-enroll`.

`--tenant` replaces `--org`; there is no compatibility alias. `NONO_TENANT`
replaces `NONO_ORG` for a per-command remote tenant override. The old variable is
rejected with a migration message so it cannot silently select the wrong tenant.

After authentication, the CLI selects the only accessible tenant or shows a
terminal picker shared with `nono remote connect`: arrows or `j/k` move, Enter confirms,
and `q`, Escape or Ctrl-C cancels. An explicit `--tenant` takes precedence. In a
noninteractive terminal with several tenants, login retains the credentials but
requires an explicit selection before default remote access or enrollment.
Subsequent logins reuse a completed selection unless another tenant is requested.

Enrollment failure does not invalidate a successful human login. The CLI reports
the failure and how to retry. `--no-enroll` leaves existing registrations intact;
logout revokes only the human session. Voluntary unenrollment disables the
platform identity and retains its history; login can reactivate the same key.
Administrative revocation blocks both ordinary login enrollment and key
replacement until a platform operator restores eligibility.

`nono platform re-enroll` replaces a key for an owned, unenrolled device registration.
A revoked registration requires platform operator restoration first.
It conflicts with `--no-enroll` and `NONO_NO_ENROLL=true`. A missing local registration directs the user
to normal login without starting sign-in or creating a device key. An active
registration is refused by the server with guidance to use normal login.
Recovery defaults to the previously selected tenant and always starts a fresh
browser or device-code consent flow, even if the CLI is already authenticated.

`NONO_NO_ENROLL=true` applies `--no-enroll` to every login and tenant switch.
The summary reports `Skipped (no-enroll enabled)`. Unset it or set it to `false`
when enrollment or explicit recovery is wanted. It does not disable auditing.
Remote commands use the saved human CLI context, independently of enrollment;
see [platform identity and tenant context](../platform-context.md).

## Discovery and consent

Supporting authorization servers advertise `nono_enrollment_endpoint` in RFC 8414
metadata and `nono:enroll` in `scopes_supported`. The endpoint must share the
issuer's origin and must not contain credentials, query parameters or a fragment.
Its standard path is `/api/v1/auth/oauth/enroll`.
Servers supporting replacement also advertise `nono:reenroll`; recovery requests
both enrollment scopes and browser consent identifies replacement explicitly.

Unless `--no-enroll` is supplied, the CLI requests `nono:enroll` in addition to
the three base login scopes. Browser consent shows that registration is requested.
A legacy platform without the endpoint still supports login; the CLI reports that
manual enrollment is needed. A previously authorized CLI session lacking the new
scope, including a first login with `--no-enroll`, requests browser/device-code
consent again when login later requests enrollment. After storing the new session,
the CLI revokes the previous session; revocation failure is reported without
discarding the new login.

## Enrollment request

The client posts JSON to the advertised endpoint with a fresh DPoP proof from
the human login key. As at the token endpoint, there is no `ath` claim. The body
contains `refresh_token`, `intent`, and `signature`. Never log this body.

`intent` fields, in serialization order:

| Field | Value |
|---|---|
| `protocol_version` | `1` |
| `issuer` | Exact discovered issuer |
| `tenant_id` | Selected tenant UUID |
| `user_id` | Platform user UUID from the login ID token |
| `login_key_thumbprint` | Login DPoP key's JWK thumbprint |
| `public_key` | Uncompressed P-256 SEC1 point, base64url without padding |
| `display_name` | Untrusted label, 1–64 characters, no controls |
| `timestamp_ms` | Unix milliseconds, within five minutes |
| `request_id` | Fresh random UUID |
| `replaces_subject_id` | Optional eligible inactive subject UUID; omitted for ordinary enrollment |

The independent device key signs the UTF-8 compact JSON serialization of:

```text
["nono-login-enrollment-v1","POST","/api/v1/auth/oauth/enroll",intent]
```

`signature` is the 64-byte P-256/SHA-256 signature (`r || s`), base64url without
padding. The intent binds every field, including issuer, tenant, user, login key
and the device public key. The shared `login-enrollment-v1.json` fixture is
normative for the encoding. TLS remains required outside loopback development.

The platform validates both key proofs, freshness, durable DPoP replay protection,
an unrotated/unexpired/unrevoked refresh token with `nono:enroll`, current user
membership, and `enrollment:self`. Registration does not rotate the refresh token.
Fresh MFA is required for a new registration when the selected tenant requires
it, using server-captured assurance from the browser approval. Device enrollment
does not raise human assurance or fleet policy assurance.

The platform derives ownership and default group placement itself. It atomically
creates the subject and group membership, with the acting human recorded. The
same public key, user and tenant return the same subject, including concurrent
retries and retries after a lost response. An unenrolled registration can be
reactivated with the same key after checking current permission and MFA. A
revoked registration is refused until operator restoration. Distinct device keys
create independently revocable subjects.

Replacement requires `nono:reenroll`, a CLI session created within five minutes,
current enrollment permission and applicable fresh MFA. The signed intent binds
the previous subject to the new device key. The old subject must be an unenrolled
device owned by this user in this tenant, and the key must differ. Fresh human
consent cannot override revocation. The platform creates a new subject with
`replaces_subject_id` and retires the old row as revoked.
In the same transaction it copies group memberships, administrator-set attributes,
device policy overrides and standing grant deltas to the replacement. Session
approval grants are not copied. Effective policy is resolved normally against
current group and unit assignments.
At most one replacement is accepted per old subject. Retrying with the same new
key returns that replacement; a different competing key is refused. This does
not prevent a permitted user from registering a new installation independently.

Success returns the existing enrollment-v1 response with `subject_kind=device`
and `management_mode=audit_only`. A replacement response also includes
`replaces_subject_id`, confirming the old subject whose policy context was
preserved. The client requires that acknowledgement before activating a
replacement, retains the last verified mode and checks the new assignment.
Deploy supporting servers before updated clients. Without the acknowledgement,
the original local enrollment remains active. A server must persist transfer
completion and refuse to acknowledge an older replacement that lacks it; those
registrations require administrator review. OAuth-style errors include `access_denied`,
`invalid_grant`, `invalid_target`, `invalid_dpop_proof`, `insufficient_scope`,
and `mfa_required`. Neither success nor error responses may be cached.
Recovery errors include `enrollment_revoked`, `enrollment_active`,
`enrollment_replaced`, `reenrollment_authorization_required`, and
`policy_recovery_unconfirmed`.

## Unenrollment and restoration

`POST /api/v1/enrollment/unenroll` uses enrollment-authenticated request signing
with body `{"protocol_version":"1"}`. The server derives tenant and subject from
the verified key, refuses enforced-device unenrollment, and atomically consumes
the request ID and changes the subject to `unenrolled`. It retains the key,
policy membership and historical evidence. Temporary session grants are invalidated.
The response contains `protocol_version`, `tenant_id`, `subject_id` and
`unenrolled_at` (RFC 3339). Ordinary signed APIs accept only active subjects.

An inactive key may authenticate only its own unenrollment retry. Repeating a
request while unenrolled returns confirmation; replaying it after reactivation
cannot disable the identity again. Revoked keys cannot authenticate this endpoint.

The CLI requires platform confirmation before marking its local registration
inactive or deleting a key. Network errors and unsupported servers retain the
local enrollment and report the failure. `unenroll --local-only` explicitly
marks it inactive only on this installation and reports that the platform was
not notified. Local inactive records retain key references for login, but cannot
start sessions or supply an active platform identity. `--delete-key` requires
explicit replacement authorization to enroll again; normal login never silently
mints a new installation key to bypass a revoked registration.

Once the platform has confirmed unenrollment, later unenroll runs do not
contact it again. `--purge-local` removes the local records and any key nono
created, so a later login or token enrollment creates a new installation
identity. It refuses a revoked registration, whose local record is what lets
login report the revocation.

Only a human operator with `enrollment_token:create` and applicable fresh MFA
can call `POST /api/v1/tenants/{tenant}/enrollment/subjects/{subject}/restore`.
It returns 204 and changes a revoked device to `unenrolled`, preserving policy
and history. It does not activate the old key: the device must complete
login-authorized enrollment. Replaced historical registrations cannot be restored;
the operator must restore the current replacement instead.

## Local identity and audit provenance

Device keys and registration records are scoped by issuer, tenant and platform
user. They live beneath nono's protected state root, in `platform-device-keys/`
and `platform-enrollments/`. `platform.json` remains the last activated enrollment
for signed-out and legacy clients. A signed-in client resolves only its selected
tenant/user registration; it never silently uses another tenant's registration.

Replacement keys have distinct paths under `platform-device-keys/`; staging is
stable for the old subject so interrupted requests can retry without replacing
the original key. The selected registration is updated only after server success.
Confirmed revocation is cached locally. Status reports `Revoked`, and new sessions
are not assigned that revoked enrollment. Existing queued evidence retains its
original subject and key reference and is never relabeled as the replacement.

The CLI generates a software P-256 key and stores its PKCS#8 material in an
owner-only file under `platform-device-keys/`. Repeated logins reuse that key.
A copied private key can impersonate the same installation; enrollment proves
possession of the key, not the identity of a physical machine.

Every newly audited session captures its enrollment at session start. Final
delivery and outbox retries retain that original platform, tenant, subject and
key reference across later login switches. Old queue records without an embedded
origin can use only a matching active subject and tenant; they are never
reassigned. Historical unbound sessions are not assigned to a new enrollment.
Deleting a key or revoking its subject may leave its queued evidence undeliverable.
`--no-audit` and `--no-audit-integrity` keep their existing behavior; enrollment
does not enable full terminal recording.

## Status presentation

Login identifies the signed-in account and current tenant after selection
succeeds. An existing login reports a tenant switch explicitly; an unchanged
selection gets a short confirmation. New enrollment is announced before the
request and confirmed only after success. Repeated login reports reuse when
its subject and key reference match the confirmed registration. First enrollment
and tenant switches name the destination for new session audits.
Results use a themed heading and aligned fields, with the current tenant
highlighted and the previous tenant muted on switches. Styling follows the
existing terminal color handling, including `NO_COLOR`.

Local registration records optionally cache the enrolled display name and tenant
label. Human-readable status uses these names, a UTC enrollment date and the
label `Registered locally`; it does not query revocation or verify key availability.
Legacy records remain readable without labels. Full identifiers remain in the
existing JSON status fields; neither format exposes credentials or key paths.
Audit status counts all local pending uploads in the state root, including
historical entries without an enrollment binding.
Delivery is attempted automatically when an audited session finishes. An empty
manual sync reports `No pending audit uploads.`; it is not a delivery history.
Switching tenant leaves existing sessions and queued audits bound to their
original enrollment, and does not revoke other registrations.
