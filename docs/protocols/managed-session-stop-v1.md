# Managed session stop

An enrolled nono supervisor reports its session and launch policy to Platform.
The session keeps its launch sandbox until it ends. An administrator can stop
a session without changing its enrollment or policy assignment.

## Check-in

The supervisor sends a signed `POST /api/v1/policy/session-control` using
`nono-request-v1`. The JSON includes `session_id`, `approval_session_id`,
`program` (the executable basename), and the launch policy metadata. The
check-in worker attempts a final report with `ended: true` when it shuts down,
including on early supervisor exit. It includes `stopped_by` if the supervisor
acted on a stop. The supervisor checks in every five
seconds during normal operation. Network failure leaves the existing
sandbox intact and check-ins retry while the session is running.

A successful check-in without a stop returns `204`. A stop returns a signed
envelope with `algorithm`, `key_id`, `payload`, and `signature`. A signed
approval reply can also carry this envelope in an HTTP `403` response.
Transport authentication and the response signature are independent checks.

## Stop claims

The base64url payload and signature use the pinned enrollment policy trust
root and the fixed-width P-256 SHA-256 signature format. The payload is JSON
with these claims.

| Claim | Meaning |
| --- | --- |
| `protocol` | `nono-session-stop-v1` |
| `tenant_id` and `subject_id` | Enrolled identity |
| `session_id` | The targeted supervisor session |
| `request_id` | The signed request this reply answers |
| `action_id` | Durable stop request identifier |
| `issued_at` | UTC issuance time |

The supervisor verifies the signature, identity, session, request and a
one-minute freshness window. It stops only the process it owns and the
owned process groups it can identify. An older client can treat a refused
approval as a denial. The tenant-wide remote stop setting applies to Advisory
and Enforced sessions. Recorded stops remain deliverable after the setting
is turned off. Audit-only local runs do not check in.

## Launch admission

Platform checks the tenant's launch block during policy refresh for enrolled
clients. An active block returns HTTP `403 Forbidden`. This is a definitive
denial for both Advisory and Enforced launches. Advisory's explicit local
fallback still applies when Platform is unreachable. Enforced launches
require a successful refresh. A launch block leaves running sessions alone
unless an administrator also requests stops.
