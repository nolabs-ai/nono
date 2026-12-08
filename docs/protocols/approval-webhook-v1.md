# Approval webhook protocol v1

This document specifies the open contract between `nono` and an HTTP approval
endpoint. When a policy decision is `approve`, `nono` pauses the sandboxed
action, asks the endpoint, and applies exactly one of three outcomes: granted,
denied, or timed out. Timeouts and every error are treated as denial.

There are two variants of the contract:

- **Unsigned.** One blocking `POST`; the response body is the decision. Any
  HTTP service can implement it. Configure with `type: "webhook"` and a `url`.
- **Signed.** For a client enrolled with a control plane (see
  [Audit delivery protocol v1](audit-delivery-v1.md) for enrollment). Requests
  are authenticated with the enrolled key, the tenant is derived server-side,
  and the exchange is submit-then-poll so the server may hold requests durably
  across replicas. Configure with `type: "webhook"` and `auth: "platform"`.

## Configuration

```json
{
  "command_policies": {
    "approval_backends": {
      "review": { "type": "webhook", "url": "https://approvals.example.com/hook", "timeout_secs": 60 },
      "platform": { "type": "webhook", "auth": "platform", "timeout_secs": 120 }
    },
    "approval_defaults": { "backend": "platform" }
  }
}
```

| Field | Meaning |
| --- | --- |
| `url` | Endpoint to call. Required for unsigned backends. An `http(s)://` URL, or `unix:///abs/path.sock` for a [Unix-socket](#unix-socket-transport) helper. With `auth: "platform"` it defaults to `<enrolled platform URL>/api/v1/approvals`, and if given must be `https://`, or `http://` to a loopback host. |
| `auth` | Omit for unsigned. `"platform"` selects the signed variant and fails closed if the client is not enrolled. |
| `timeout_secs` | Total time this backend waits for a decision (default 60). It is also sent to the server as the hold hint. |

### Unix-socket transport

A local approval helper, such as a dialog drawn next to the session, should
listen on a Unix socket rather than a loopback TCP port. A sandboxed child that
may listen on TCP ports, or signal the helper, can take a loopback port over
whenever the helper is not holding it, and then answer every approval itself.
A socket in a directory the child cannot write to cannot be replaced that way.

```json
{
  "network": {
    "approval_backends": {
      "dialog": { "type": "webhook", "url": "unix:///Users/me/.myhelper/s/approval.sock", "timeout_secs": 120 }
    },
    "approval_defaults": { "backend": "dialog" }
  }
}
```

- The request is the same unsigned exchange as over HTTP: HTTP/1.1
  `POST /` with `Host: localhost`, and the same headers, body, and response
  handling. The URL names only the socket; it has no host, request path,
  query, or fragment.
- The path must be absolute and must not contain `..`. `.` segments and
  repeated `/` are normalized away. A path too long for the platform's
  `sun_path` is rejected.
- `auth: "platform"` cannot use a Unix socket.
- The transport belongs to the backend, so it works for `network`,
  `command_policies`, and `security` backends and inside `chain` backends.
- A missing socket, a refused connection, and any other connect error deny
  the request, like every other webhook failure.

`nono run` and `nono shell` refuse to launch when the sandbox could replace a
configured socket: when it has write access to the socket path, to any
directory above it, or to a symlink on the way to it, or when it holds a
`bind` grant for the socket. Each mediated command's sandbox under
`command_policies` gets the same check before the command runs. Raw
`unsafe_seatbelt_rules` on a macOS command are not inspected; do not use them
to grant writes near the socket. Runtime capability expansion in supervised
mode only hands the child a descriptor for an existing file, so it cannot
create, remove, or bind the socket either.

### Approval-only network configuration

For `run`, `shell`, and standalone `proxy`, `network.approval_backends`
also activates the proxy: no static `allow_domain` entry, credential route, or
upstream proxy is required. `network.block` must be false or omitted, and
`--block-net` must be absent. For example:

```json
{
  "network": {
    "block": false,
    "allow_domain": [],
    "approval_backends": {
      "review": { "type": "terminal" }
    },
    "approval_defaults": { "backend": "review" }
  }
}
```

A non-empty backend map selects strict host filtering. An empty allowlist
therefore sends every otherwise eligible CONNECT target for approval instead of using the legacy empty-list allow-all
behavior. Static allowlist grants still work without a prompt; explicit host
denies and metadata/link-local SSRF protection remain hard denials and cannot
be approved. Approved destinations are resolved and checked again before use.
Without network approval backends, the existing static-policy behavior is
unchanged; `approval_defaults` alone does not activate a proxy.

Both `--block-net` and profile `network.block: true` are hard network blocks,
not default-deny settings that an approval can override. Combining either with
`network.approval_backends` is rejected as contradictory before launch. To use
approval-only mode, remove the hard block; to keep networking blocked, remove
the approval backends. An inherited block also remains a hard block; adding
approvals in a child profile cannot loosen it. The explicit `--allow-net`
override clears a profile block and its approval backends along with its static
proxy settings; this is an explicit unrestricted grant, not an approval.
`nono wrap` cannot host an approval proxy and rejects active network approval
backends rather than silently ignoring them; use `nono run` instead.
Runtime network approvals currently apply to CONNECT tunnels handled directly
by nono, including upstream-bypass destinations. CONNECTs forwarded to an
enterprise upstream proxy do not consult these backends: unlisted destinations
remain denied, so forwarded destinations need static allowlist grants.

### Remote approval display

With a PTY session, nono opens the approval view after a 300 ms delay. For
signed platform approvals, the delay starts when the platform confirms the
request is pending. Agent output continues updating the captured screen while
the view is visible.
Approval, denial, timeout or backend failure restores the current agent screen.
Esc returns to the agent without cancelling or deciding the request. Concurrent
requests remain tracked independently; a new request can reopen the view.
Reattaching shows outstanding requests. Without a PTY, nono prints the existing
request and completion notices. Presentation never changes approval decisions
or enables a local fallback for platform requests.

Use `nono run --no-approval-view -- <command>` for one run or set
`"show_approval_view": false` at the top level of a profile to keep the agent
terminal visible while the remote backend decides. Omitting the profile field
inherits the base value and defaults to `true` when unset. A derived profile
can explicitly set it to `true`. Local terminal prompts still appear when the
selected backend requires a local decision.

### Terminal approval deadline

Terminal approval has a total deadline set by the terminal backend's
`timeout_secs` (ten minutes by default). That budget includes waiting
for another approval prompt to release the terminal and the anti-typeahead
delay, not just time spent reading an answer. Expiry denies the request,
restores terminal state, and leaves no active prompt reader behind. Named and
chained backends advertise their bounded timeout to callers so a proxy backstop
does not prematurely abandon a legitimate terminal prompt. The proxy passes its
absolute deadline through queued approval work and chains; a worker that starts
after expiry cannot open a fresh terminal prompt. For network approvals, set
`timeout_secs` on the terminal or webhook backend entry: only `backend` is read
from `network.approval_defaults`. A chain derives its bound from its children;
a chain-level `timeout_secs` does not override their deadlines.

## Request

Both variants `POST` the same JSON body:

```json
{
  "backend": "<backend name from the profile>",
  "request": { "capability_type": "endpoint", "request_id": "...", "session_id": "...", "...": "..." }
}
```

`request` is the `ApprovalRequest`, internally tagged by `capability_type`.
`request_id` is unique per request and is the identity the server keys on;
`session_id` identifies the sandboxed session. The variants are:

| `capability_type` | Fields |
| --- | --- |
| `capability` | `path`, `access` (`Read`, `Write`, `ReadWrite`) |
| `network` | `host`, `port`, `protocol`, `resolved_ips` |
| `endpoint` | `route_id`, `credential_route`, `upstream`, `method`, `path`, `rule_label`, `operation` (nullable) |
| `command` | `command`, `args`, `caller`, `intercept_rule` |
| `unix_socket` | `path`, `op` (`connect`, `bind`) |

Receivers MUST ignore request fields they do not recognize, so fields can be
added within v1.

`operation` is set on requests for `aws_auth` routes: the AWS operation name
(for example `TerminateInstances`), or `"Unknown"` when it could not be
determined. It is `null` for other routes.

**Endpoint grant scope.** A server that holds standing grants for `endpoint`
requests MUST key them on `(route_id, upstream, method, path, operation)`. A
grant for `DescribeInstances` does not satisfy `TerminateInstances`, a grant for
`"Unknown"` covers only `Unknown`, and a grant for `operation: null` never
satisfies a non-null operation.

Every variant also carries `request_id`, `session_id`, `reason` (nullable), and
`child_pid`. Endpoint requests carry the session that owns the proxy; only an
embedding that starts the proxy without session context reports `"proxy"`.
Network and endpoint requests report `child_pid` 0 because the proxy cannot
attribute a connection to a process.

For endpoint requests, `route_id` names the route whose rule asked: a
credential route, or `_ep_<domain>` for an `allow_domain` entry with an
`endpoint_policy`. `credential_route` names the credential route that will
inject a credential into the approved request, or is `null` when the request
goes out without one; it equals `route_id` when a credential route's own policy
asks. When both routes would ask, one request is sent, naming the `_ep_` route;
its `reason` joins both routes' reasons. `upstream` is the host the request
goes to, never a wildcard pattern. `rule_label` shows the request method and
the matched rule with its `*` path segments filled in from the request
(`endpoint_policy.approve[GET /torvalds/linux/**]` for the rule `* /*/*/**`).
When the policy `default` asks, it shows the exact path
(`endpoint_policy.default[GET /v1/items]`). This is the scope a session
answer covers.

Endpoint requests are answered by the `command_policies` approval backends
when the profile declares them, otherwise by the `network` approval backends,
so credential endpoint policies under `network.custom_credentials` can ask
without a command policy.

`unix_socket` requests come from Linux pathname socket mediation
(`linux.af_unix_mediation: "pathname"`) with `security.capability_elevation`
and are answered by the `security` backend. Only `connect` and `bind` outside
the granted socket set are asked; datagram sends, abstract and unnamed
sockets, denied paths and nono's own state are denied without a request.
Session-scoped decisions are honoured for the rest of the session.
Bind approval requires an existing filesystem write grant on the socket's
parent directory; otherwise the operation is denied without a request.

For CONNECT network approvals, `request_id` is a UUID v4 generated once per
new approval attempt. It is independent of `host`, `port`, and `session_id`:
subsequent connections, concurrent single-use attempts, and separate sessions
or devices must not reuse an earlier attempt's identity. Retries of the same
attempt retain the original body and ID; signed polls use that ID in the URL.
The webhook client does not automatically retry failed HTTP requests.

Headers on every request, in both variants:

```text
Content-Type: application/json
User-Agent: nono-cli/<version>
X-Nono-Timeout-Secs: <seconds>
```

`X-Nono-Timeout-Secs` is the client's remaining patience. On the first request
it equals `timeout_secs`; on each signed poll it is what is left. A server
should hold a request open for no longer than this value minus a small margin,
so it answers before the client gives up.

The client never follows redirects. A `3xx` response is a denial.

## Unsigned variant

The endpoint answers the `POST` with `2xx` and a JSON body:

```json
{ "decision": "granted" }
{ "decision": "denied", "reason": "why" }
{ "decision": "timeout" }
```

Accepted spellings for `decision` are `grant`, `granted`, `approve`,
`approved`, `allow`, `allowed`; `deny`, `denied`, `reject`, `rejected`,
`block`, `blocked`; `grant_session`, `granted_session`, `allow_session`,
`always_allow`; `deny_session`, `denied_session`, `always_deny`; and `timeout`, `timed_out`. Any other value is an error and
therefore a denial. A non-`2xx` status is a denial whose reason names the
status and the elapsed time. The connection stays open until the endpoint
answers or `timeout_secs` elapses.

### CONNECT grant scope and local caching

An ordinary `granted` / `allow` response (`ApprovalDecision::Granted`) authorizes
only the connection that initiated the attempt. It is never cached locally.
Each new connection consults the backend, so remote policy changes and
revocations take effect on the next connection. If concurrent connections are
waiting on that attempt, its single-use grant authorizes only the leader;
followers start new approval attempts with fresh UUIDs.

`allow_session` / `always_allow` (`GrantedForSession`) explicitly authorizes
reuse for the remaining proxy session for the same normalized `(host, port)`.
The backend must understand that later connections can proceed without further
consultation; a remote revocation will not invalidate this local session grant.
It also authorizes waiting followers. Every authorized connection, whether
single-use, a follower, or cached, still independently resolves and checks its
addresses against the SSRF guard. Session denials (`deny_session` /
`always_deny`) are cached for the same scope; ordinary denials are not cached.

In an `all` backend chain, every backend must grant for the session before the
combined result can be `GrantedForSession`. Any ordinary `Granted` limits the
combined result to single-use, regardless of backend order. An `any` chain
uses the scope of its first granting backend. Callers without session caching
treat a session grant as an ordinary grant.

### Endpoint grant scope and local caching

Endpoint approvals for an `allow_domain` route (`_ep_<domain>`) cache
`allow_session` and `deny_session` for the rest of the proxy session, keyed by
`route_id`, `upstream`, `credential_route`, `rule_label`, and `operation`. The `**` part of
a rule is what one answer covers; the method and `*` segments are part of the
key. Only the approval the request shows is cached. Approvals asked by a
credential route's own policy treat a session answer as an ordinary one.
Concurrent requests with the same key share one request; as for CONNECT, only
a session answer authorizes the waiting requests, and any other outcome makes
each waiting request ask on its own, within its own timeout. Ordinary grants
and denials are not cached, and a proxy session caches at most 1024 answers.
`deny` rules, `allow` rules, and the policy `default` are evaluated before the
cache, so a cached grant never overrides a deny.
These session response spellings apply to the unsigned response contract;
the signed `state: "granted"` contract below grants only the current attempt.

## Signed variant

### Authentication

Each request carries the `nono-request-v1` headers defined in
[Audit delivery protocol v1](audit-delivery-v1.md):

```text
X-Nono-Protocol-Version: 1
X-Nono-Subject-Id: <enrolled subject>
X-Nono-Timestamp: <Unix milliseconds>
X-Nono-Request-Id: <UUID, fresh per HTTP request>
X-Nono-Content-SHA256: sha256:<lowercase hex digest of the exact body bytes>
X-Nono-Signature: p256-sha256=<base64url fixed-width ECDSA signature>
```

The signed string is unchanged from the audit protocol:

```text
nono-request-v1
<METHOD>
<path as the server sees it>
<subject_id>
<timestamp_ms>
<request_id>
<body_digest>
```

The poll is a bodiless `GET`, so its digest is the SHA-256 of zero bytes,
`sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
`tests/fixtures/approval-poll-request-v1.json` is a worked example.

`X-Nono-Request-Id` is a transport nonce and is distinct from the approval's
`request_id` in the body. The server must consume each transport nonce once
and reject reuse; it must accept a repeated body `request_id` from the same
subject as an idempotent retry of the same approval.

### Submit

```http
POST /api/v1/approvals
```

The server verifies the signature, derives the tenant from the enrolled
subject, evaluates the assigned policy, and records the request. A client
can send `X-Nono-Approval-Response: immediate` to receive the recorded
status without holding the submit connection open. Requests without the
hint can wait for up to `min(X-Nono-Timeout-Secs - margin, its own cap)`.

- `200` with a final status when a decision exists, including an immediate
  decision from a standing grant.
- `202` with `state: "pending"` when a reviewer decision is still needed.

nono starts its terminal approval view only after receiving a pending
status. Older servers may ignore the hint, delaying the view until the
submit hold expires.

### Poll

```http
GET /api/v1/approvals/{request_id}
```

Same authentication and hold semantics. Only the subject that submitted the
request may poll it; the server answers `404` for any other subject or an
unknown id. The client repeats the poll until a final state or its own
deadline. The client bounds each HTTP request by its remaining budget and
re-checks the deadline after every response, so a decision that arrives after
`timeout_secs` is never applied.

### Status body

```json
{ "request_id": "<body request_id>", "state": "pending" }
{ "request_id": "<body request_id>", "state": "granted", "decision": "granted" }
{ "request_id": "<body request_id>", "state": "denied", "decision": "denied", "reason": "why" }
{ "request_id": "<body request_id>", "state": "timeout", "decision": "timeout", "reason": "..." }
```

`state` is one of `pending`, `granted`, `denied`, `timeout`. `decision`
repeats the final `state` so the body also satisfies the unsigned parser.
`tests/fixtures/approval-status-v1.json` lists the accepted shapes and the
decision each produces.

### Server requirements

- Reject unsupported protocol versions, timestamps outside a short skew
  window, modified bodies, unknown or revoked subjects, and reused transport
  nonces with `401`.
- Derive the tenant from the verified subject. Never trust tenant or subject
  identifiers from the body.
- Accept only subjects enrolled as workloads. A device enrollment identifies a
  person's machine, not a policy-enforcing run.
- Make the request durable before answering, and resolve it with exactly one
  decision. A request past the client's deadline must become `timeout` and
  refuse a later decision.
- Fail secure: when in doubt, answer `denied` or let the client time out.

A server may additionally remember a "for this session" grant keyed on the
verified subject, the body `session_id`, and the exact capability, and answer a
matching repeat with `granted` without a human. Such a grant must never widen
to a different method, path, host, or command.
