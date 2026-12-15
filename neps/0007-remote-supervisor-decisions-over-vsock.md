---
nep: 0007
title: Supervisor decisions, audit and credentials outside a microVM guest
authors:
  - Luke Hinds
status: proposed
created: 2026-10-16
breaking:
superseded-by:
---

# NEP-0007: Supervisor decisions, audit and credentials outside a microVM guest

## Summary

Let nono split its supervisor across a virtual-machine boundary. Enforcement
(Landlock, seccomp, the seccomp user-notify handler, the tool sandbox) stays in
the guest next to the sandboxed process. The profile, approval decisions, the
audit ledger and, optionally, credential injection move to a host-side nono
component reached over vsock. The guest never holds the policy authority, the
audit history or the host-held credentials, so a full guest compromise does
not yield them.

Authority moves to the host only for resources the host enforces
(credentials, egress, the audit record). For resources inside the guest
(files, processes), the guest kernel still applies every decision, and
host decisions are defence in depth, not a boundary. See "Authority by
resource" under Security Considerations.

How the guest reaches the host is deployment wiring, kept out of policy:
whatever launches `nono run` passes `--host vsock://2:<port>`. With it set,
the host serves the profile the guest enforces, decides every approval
request, and carries the session's traffic to the platform over nono's
existing open protocols (approvals, audit and recording delivery, terminal
attach).

The host side is a library, `nono-host`. A platform embeds it in its own
control plane, or wraps it in whatever form of plugin the platform supports.
Deployments that do not use it see no change.

## Implementation status

Nothing described here has been implemented on `main`. Work will land in
the steps listed under "Delivery".

Audit-format compatibility must be assessed before acceptance, so
`breaking` remains unset.

## Motivation

[security-model.mdx](../docs/cli/internals/security-model.mdx) recommends
putting nono inside a microVM for hostile-code and multi-tenant deployments
("Composing with an outer boundary"). Today that composition is all-or-nothing:
the whole supervisor runs in the guest. If an attacker escapes Landlock and
seccomp through a guest kernel bug, they own the guest, and with it:

- the credentials the supervisor or its proxy hold (in guest memory, and in
  every memory snapshot of the guest);
- the network egress policy (the attacker controls the guest network stack);
- the audit log (it can be rewritten or suppressed before it leaves the guest);
- every approval decision (the attacker can answer its own requests).

The VM still protects the host, but the assets worth stealing from an agent
deployment are lost: credentials, egress and an honest record.

Orchestrated agent platforms make this concrete. On Kubernetes-based microVM
platforms (for example Kata guests on Cloud Hypervisor), workloads are suspended,
snapshotted to object storage, restored and moved between worker pods many
times over their life, and thousands of them run per cluster. Anything kept in
guest memory is copied into snapshot storage. Firecracker-based systems have
the same shape.

A second problem is where deployment detail lives. Today a profile's
credential section names the secret, its source and its route, and its
`approval_backends` name the endpoint that decides and how to authenticate to
it. That fits a local `nono run`, where the profile's author, the machine and
the key's owner are the same. On a platform they are different parties.
Policy is written and reviewed by an administrator, while keys and approval
services belong to the deployment and change on their own schedule. Platforms
therefore rewrite the profile at launch to add credential routes and approval
endpoints, and the guest needs a network path, and sometimes a signing key,
to reach the services they name. With the host holding the profile and
speaking to those services, the profile the guest enforces only has to say
what is allowed.

The supervisor cannot simply be moved out of the guest: its enforcement half
depends on primitives that only exist in the guest kernel (the seccomp notify
fd, `/proc/PID/mem`, `SECCOMP_IOCTL_NOTIF_ADDFD`, `SCM_RIGHTS`, `SO_PEERCRED`).
But its decision half already sits behind a narrow interface: the
`ApprovalBackend` trait takes a serializable `ApprovalRequest` and returns an
`ApprovalDecision`. Decisions can cross a VM boundary; file descriptors never
need to.

### Consumers

The design has to serve three kinds of deployment at once:

| Deployment | Host side runs as | Sessions per VM | Credential injection |
|---|---|---|---|
| Platform that embeds the host side in its control plane | The `nono-host` library, inside the platform's own process | One or several (for example a lead agent and the agents it starts) | nono's host-side proxy, with credentials chosen per session |
| Orchestrated microVM platform with its own egress gateway | A plugin built on `nono-host`, in the form the platform supports (for example a sidecar in its worker) | One | The platform's egress gateway for header credentials; nono's host-side proxy, optionally, for the rest |
| Existing single-supervisor users (local `nono run`, a VM without a host side) | Not at all | — | The profile and nono's in-guest proxy, as today |

### Goals

- A host-side nono component can decide a guest supervisor's approval requests
  over vsock, with all enforcement unchanged in the guest.
- The caller's identity comes from the transport (the per-VM vsock socket),
  never from anything the guest sends. Within a VM, a session is identified
  as described under "Session identity within a VM".
- The host owns the profile for its workloads. It gives each guest the
  profile to enforce, records which version it gave, and runs approval
  backends itself.
- Decisions and their delivery are recorded in a host-side, hash-chained audit
  ledger that the guest cannot reach, and that stays one chain per sandboxed
  workload across host-side restarts and workload moves on one host.
- The guest's own audit (sessions, tool-sandbox commands, L7 decisions) and
  recordings reach the host and, from there, the platform.
- Per-binary credentials, argument filtering and L7 rules keep working in the
  guest, whichever component holds the real credential.
- Credentials can be held and injected on the host, with the guest given only
  a placeholder ("phantom") value. This is optional where a platform already
  injects credentials at its egress gateway.
- Terminal detach and attach through `nono remote connect` keep working for
  sessions behind a host.
- Works with VM snapshot/restore and live relocation: a decision pending at
  suspend completes after resume, on whichever host the guest lands on.
- A slow remote decision never stalls the rest of the sandbox.
- Deployment wiring stays out of policy. The host's address is a launch
  setting, so one profile can be enforced by a local `nono run` or by a
  guest attached to a host.
- Everything is opt-in. Existing users see no change in behaviour, profile
  semantics, audit output or timing.

### Non-Goals

- Moving enforcement out of the guest. Landlock and seccomp stay in the guest
  as defence in depth; this NEP does not treat the VM as a replacement.
- New platform protocols. Approvals, audit and recording delivery, and
  terminal attach use nono's existing open protocols
  ([approval-webhook-v1](../docs/protocols/approval-webhook-v1.md),
  [audit-delivery-v1](../docs/protocols/audit-delivery-v1.md),
  [recording-delivery-v1](../docs/protocols/recording-delivery-v1.md),
  [remote-attach-v1](../docs/protocols/remote-attach-v1.md)) unchanged.
- Dynamic host-file grants (exposing new host paths to the guest at runtime
  via virtio-fs or hotplug). Different problem, weakest payoff.
- Interactive approval from a terminal on the host. A platform may route a
  request to a person behind the decider interface or an approval webhook,
  but nono does not prompt on the host.
- macOS hosts running Seatbelt workloads, and macOS hosts running Linux
  guests. The guest side is Linux-only (it relies on Landlock and seccomp
  user-notify).
- Multi-host audit ledgers (one chain across nodes). Off-node anchoring
  under Hardening is the first step towards them.
- Platform-specific integration code in nono (Kubernetes resources, platform
  APIs, a particular secret store). Platforms supply these through the
  `nono-host` interfaces.
- Removing profile credential sections. They remain the mechanism for local
  `nono run` and for VMs without a host side.
- Making in-guest policy trustworthy after a guest kernel compromise. That
  needs measured boot and attestation, or confidential VMs; see Hardening.

## Proposal

The design has five parts: a wire protocol in the library; a guest-side
connection to the host in the CLI; an audit extension in the library;
credential placement; and the `nono-host` library.

### 1. Wire protocol (`nono` library, mechanism)

A new module `nono::supervisor::remote` defines the messages and framing,
independent of transport:

```rust
pub const REMOTE_PROTOCOL_VERSION: u32 = 3;
pub const REMOTE_PROTOCOL_MIN_VERSION: u32 = 1;

pub struct RemoteApprovalRequest  { pub version: u32, pub request: ApprovalRequest }
pub struct RemoteApprovalResponse { pub request_id: String, pub decision: ApprovalDecision }
pub struct RemoteApprovalAck      { pub request_id: String }                      // v2+
pub struct RemoteApprovalOutcome  { pub request_id: String, pub outcome: Outcome } // v3+

pub struct RemotePolicyRequest  { pub version: u32, pub session: Option<String>,   // v3+
                                  pub policy_inputs: BTreeMap<String, LaunchInputSource>,
                                  pub held_digest: Option<String> }
pub struct RemotePolicyResponse { pub assignment: RemoteAssignment,               // v3+
                                  pub bundle: Option<RemoteBundleHeader> }
pub struct RemoteBundleChunk    { pub path: String, pub data: String }           // v3+

pub fn write_message<W: Write, T: Serialize>(w: &mut W, m: &T) -> Result<()>;
pub fn read_message<R: Read, T: DeserializeOwned>(r: &mut R) -> Result<T>;
```

Framing is the existing `SupervisorSocket` encoding: a 4-byte big-endian
length and a JSON payload, with `deny_unknown_fields`. It works over any
`Read`/`Write` stream and never passes file descriptors. From v3, every
message on the connection is a tagged variant, so the policy fetch, decisions
and relayed traffic (part 2) share one vsock port per VM. Decision messages
are capped at 64 KiB. Policy responses have their own cap of 1 MiB.

**Decisions.** The requester sends a request; the decider answers with a
response carrying the same `request_id`; from v2 the requester acknowledges
each response it accepts. From v3, after the acknowledgement, the guest
reports the outcome: `applied` when `inject_fd` succeeded or the denial was
delivered, `expired` when the notification was no longer valid. A decider
answers v1 requesters without expecting an ack or an outcome.

**Policy fetch.** Before it starts the sandbox, the guest supervisor asks
for the policy to enforce. The host answers with a nono bundle
([nono-bundle-v1](../docs/protocols/nono-bundle-v1.md)), the format managed
policy already delivers: an inventory of the policy and everything it
depends on (the profiles it extends, its groups and packs), so nothing is
resolved from the guest image. The guest loads it exactly as an enrolled
device loads a platform bundle.

- `RemotePolicyResponse` carries the assignment (profile ID, optional name,
  revision and `content_digest`, the SHA-256 of the inventory) and the
  inventory itself. The files follow as `RemoteBundleChunk`s of at most
  32 KiB each, so no message exceeds the decision cap however large the
  bundle; the limits are those of nono-bundle-v1 (1,000 files, 32 MiB).
  The guest checks the inventory against `content_digest`, and each file
  against the inventory.
- `content_digest` is the session's policy version. Every later
  `RemoteApprovalRequest` from the session carries it in `policy_version`.
- `held_digest` names a bundle the guest already holds, from an earlier
  session in the same VM or a cache on a persistent volume. If it is still
  the assigned one, the host answers without the bundle.
- `policy_inputs` names the launch options that affect policy, and whether
  each came from the command line or the environment, as managed policy
  records overrides. Their values are not sent (see part 2).

A bundle may be signed. A host that relays a bundle a platform published
sends its `bundle.sig` and the platform's key with it, and the guest
verifies the signature, so the session's evidence records the publisher. A
host serving a policy from its own configuration sends an unsigned bundle,
which `nono profile show <profile> --format bundle` produces. Either way the
guest trusts the bundle because the transport identifies the host (part 5);
a signature records who published it, not whether the host may serve it.
The platform's signed refresh claims are not relayed: they answer the
host's own request to the platform, not the guest's.

**Versions.** The guest and the host are upgraded independently. Each side
accepts any version from its own `REMOTE_PROTOCOL_MIN_VERSION` up to its
`REMOTE_PROTOCOL_VERSION`, and refuses a version outside that range by
closing the connection, which the guest treats as a denial. A version that
adds a field adds a protocol version. Fields are never added within a
version, because `deny_unknown_fields` would reject them. Policy fetch needs
v3 at both ends.

### 2. Guest side (`nono-cli`)

**Connecting to the host: `--host`.** Whatever launches `nono run` in the
guest (the platform's guest agent, or the workload image's entrypoint)
tells it where the host is:

```
nono run --host vsock://2:10243 [--host-session <id>] -- <command>
```

`NONO_HOST` and `NONO_HOST_SESSION` are equivalent environment variables.
This is deployment wiring and never appears in a profile, so an
administrator writing policy does not need to know port numbers, and the
same profile can be enforced by a local `nono run` or a guest attached to a
host. A nono version without the flag rejects it and refuses to start, so a
platform must upgrade the nono in its guest image before its launcher
passes `--host`.

With `--host` set, `nono run`:

1. **Fetches its policy from the host** before applying any sandbox, and
   loads it as a managed profile: hooks are disabled and nothing falls back
   to local policy. It does not read a profile from the guest image, and
   `--profile` together with `--host` is an error. If the host cannot be
   reached, refuses the session, or serves a bundle that does not verify or
   does not validate, `nono run` refuses to start. The session's evidence
   records the existing `platform_policy` event with `policy_source: "host"`,
   the assignment, and whether the bundle was signed.
2. **Reports its launch options.** Options the launcher adds on the command
   line or in the environment (`--allow`, `--read` and similar) are named in
   the policy fetch, as managed policy names overrides. The host records them
   with the policy version and may refuse the session. If it accepts, they
   apply in the guest on top of the served policy, as today; their values
   stay in the guest's own session record.
3. **Sends every approval request to the host.** It runs none of the
   profile's `approval_backends` itself. The host evaluates them (see part
   5).
4. **Sends its audit and recordings to the host** (see "Relaying the
   session's traffic").
5. **Carries the session's terminal to the host** for attach (see "Relaying
   the session's traffic").
6. **Starts the egress bridge** if the host offers a credential proxy (see
   part 4).
7. **Denies `AF_VSOCK` to every process it sandboxes** (see below).

The profile a session was given stays fixed for the life of that session.
A changed profile applies to new sessions. To apply a change sooner, the
host denies further requests from the old version or ends the session.

Without `--host`, nothing changes. The profile is read locally, and its
`approval_backends`, audit delivery and terminal attach work as today.

**Behaviour of the connection for approval requests.**

- Connections are opened lazily (no connection exists when a VM is
  snapshotted before first use, e.g. a template "golden" snapshot).
- Each request in flight uses its own connection from a small idle pool, so
  concurrent requests never queue behind each other.
- On any connection failure (connect error, EOF, broken pipe, timeout) the
  backend reconnects with backoff and re-sends the request with the same
  `request_id` until a per-request deadline (default 60 s).
- Responses for other request IDs (late answers to an earlier attempt) are
  skipped, up to a bound; then the stream is treated as broken.
- After accepting a matching response it sends the acknowledgement and, once
  applied, the outcome (best effort).
- Deadline expiry returns `ApprovalDecision::Timeout`; every non-`Granted`
  outcome is a denial, as today.

**Concurrent decisions in the Linux supervisor.** The Linux supervisor
already decides file-open approvals on worker threads when its backend can
answer concurrently, so one slow decision does not stall every other trapped
`openat` in the sandbox. Only the backend call runs on a worker; everything
that touches the seccomp notify fd stays on the supervisor thread. Beyond
64 decisions in flight, new requests are denied. With `--host` set, the host
connection counts as a concurrent backend, as a webhook backend does today.
This matters more with a host than locally: a decision may wait for the host
to call an approval service, or for the VM to resume.

**Relaying the session's traffic.** A guest behind a host has no direct
route to the platform. The supervisor sends what it would otherwise deliver
itself over the host connection, unchanged, and the host forwards it using
its own identity:

- **Audit.** The session's audit events, including tool-sandbox command
  executions with their arguments and L7 allow and deny decisions, in the
  form [audit-delivery-v1](../docs/protocols/audit-delivery-v1.md) defines.
  The host also appends them to its ledger, labelled as guest-reported.
  File-access decisions made locally (local policy, deny paths, rate
  limiting) are reported too: denials individually, grants as periodic counts
  per path class, both bounded by the existing rate limiter.
- **Recordings,** in the form
  [recording-delivery-v1](../docs/protocols/recording-delivery-v1.md)
  defines.
- **The terminal.** The supervisor's PTY proxy, which today serves `nono
  attach` on a local socket, also offers its attach stream to the host. The
  platform's [remote-attach-v1](../docs/protocols/remote-attach-v1.md)
  endpoint reaches the session through the host, so `nono remote connect`,
  its sign-in and its device enrollment are unchanged. After a suspend and
  resume the stream is re-established, and the client reconnects as it does
  after any dropped connection.

How the host reaches the platform, and how the platform reaches the host for
attach, is the platform's concern. A platform that embeds `nono-host` serves
these protocols in the same process.

**The sandboxed child must not reach vsock.** The host port is meant for the
supervisor and the egress bridge, not for the workload. When `--host` is
set, every process nono sandboxes for the session must be denied
`socket(AF_VSOCK, ...)` by its seccomp filter, regardless of the profile's
network settings (Landlock has no vsock rules). That includes the sandboxed
child and its descendants, and commands brokered through the tool sandbox,
which are started outside the child's process tree and so do not inherit its
filter. Because io_uring's `IORING_OP_SOCKET` creates sockets without a
`socket()` call, `io_uring_setup()` is denied too. Only the supervisor and
the egress bridge, which run outside the sandbox, open vsock connections.

**Session identity within a VM.** One VM may run several nono sessions, for
example an agent and the agents it starts, and a host may need to treat them
differently, for instance to serve a different profile or credential to
each. The transport identifies the VM, not the session.

- When a VM runs one session, `--host-session` is omitted and the VM's
  identity is the session's.
- When a VM runs several, the host assigns each an identifier, and the
  launcher passes it as `--host-session`. How the launcher receives it is
  the platform's concern. The guest supervisor states it in its policy
  fetch, each decision request, each relayed message and each
  egress-bridge connection. The host scopes it to the VM it arrived from, so
  the effective identity is (VM, session), and refuses an identifier it did
  not assign in that VM.
- Because the host assigns identifiers, they never repeat across clones of
  one snapshot.
- A restore from a memory snapshot keeps the running session. A cold boot
  starts `nono run` again, which is a new session with a new identifier. The
  workload's audit chain continues, because the ledger is keyed by VM.
- Because the sandboxed child cannot open vsock, only the supervisor and the
  bridge can make this claim. The claim is therefore as trustworthy as
  in-guest enforcement: sound while the guest kernel holds, not after it is
  compromised.

On guest kernel compromise, an attacker can claim any session in the same VM
and use that session's credentials. It cannot reach another VM's. A platform
that needs sessions in one VM isolated from each other even then must run
them in separate VMs.

### 3. Audit (`nono` library, mechanism)

**Shared, resumable chains.** `AuditRecorder::open_shared(session_dir)`
opens an existing log and continues its chain. Before every append it takes
an exclusive `flock` on the log, then reads and verifies any records other
writers appended since its last append (sequence, previous chain hash, leaf
hash over the canonical event JSON, chain hash), folds them into its state,
and appends. A truncated or non-verifying record is an error and nothing is
appended after it. Writers on one host therefore extend a single linear chain.
`AuditRecorder::new` is unchanged.

**New events.** Two payload variants:

```rust
AuditEventPayload::DecisionAcknowledgement {
    request_id: String,
    acknowledged: bool,
    decider: String,
}

AuditEventPayload::DecisionOutcome {
    request_id: String,
    outcome: Outcome, // applied | expired
}
```

A decider audits the decision *before* sending it (if that fails, it sends a
denial instead — fail closed), then appends the acknowledgement:
`acknowledged: true` when the requester's ack arrived, `false` when the send
failed, the ack timed out or the link dropped. `false` means delivery is
unknown, not that the decision was not applied. When the guest reports the
outcome, the decider appends it. An honest guest therefore gives an exact
record; a dishonest one is no worse than having no outcome.

The host also records, in the same chain, each bundle it served with its
`content_digest` and the launch options reported with it, and the
guest-reported events described in part 2.

**Forks and reverts.** A new VM identity always starts a new chain. When the
platform tells the host which workload a VM was cloned from, the new chain's
first record names the source chain's head. If the host sees a VM it already
has a chain for resume from an earlier snapshot, detected by a
`policy_version` or request sequence that does not follow the chain, it
starts a new chain whose first record names the previous head, and never
rewrites the old one.

Only a host-side decider writes these events. Verifiers from nono v0.82.0
read an event type they do not know as unrecognised and still verify the
chain over it. Older verifiers fail on any log that contains one, so a
deployment must not run a host-side decider while it still verifies
host-side ledgers with a nono older than v0.82.0. That includes verifiers
in platforms that ingest nono audit logs.

### 4. Credential placement

Tool-sandbox credentials work by giving a binary a placeholder ("phantom")
value and swapping in the real one outside that binary: on the wire for
HTTP credentials, by re-signing for AWS SigV4 in nono-proxy, or through an
agent socket for local-socket credentials. The binary never holds the
secret. Raw-file credentials are the exception: they grant the binary a real
credential file.

Which binary gets which placeholder, the arguments it may be run with, and
the methods and paths its requests may use are decided in the guest by the
supervisor and the tool sandbox, whatever holds the real value. With
`--host`, the real value can be held in one of three places:

| Where the swap happens | Secret in the guest | Supports |
|---|---|---|
| nono's proxy on the host | No | Everything nono-proxy supports: header injection, SigV4 re-signing, OAuth capture, method and path rules |
| The platform's egress gateway | No | What the gateway supports, typically header replacement only |
| nono's proxy in the guest | Yes, in the supervisor's proxy (never in the binary) | Everything nono-proxy supports |

**nono's proxy on the host (optional).** The host runs a dedicated `nono
proxy` per VM on a free loopback port, bridged to the VM over vsock. In the
guest, `nono run` starts a local bridge endpoint (e.g. `127.0.0.1:3128`) that
forwards to the host and states the session identity before forwarding; the
sandboxed process sees only an ordinary local proxy endpoint and placeholder
values. Credentials come from the host's credential provider for the
connection's (VM, session). The proxy serves exactly one VM, so it runs
`--no-auth` on loopback. A domain allowlist is mandatory: without one, the
host refuses to start the proxy.

Because the proxy runs on the host, the loopback it would reach is the
host's and not the guest's. It therefore refuses loopback and unspecified
destinations, whether given as an address or reached by resolving a name,
whatever the allowlist, routes or approvals say. It records each of its
decisions in the VM's audit log. When it intercepts TLS, the host offers its
CA certificate together with the names of the variables that should point at
it, and the guest stores a copy that the sandboxed process can read but not
change or replace.

**The platform's egress gateway.** Where a platform already replaces a
placeholder header with a secret at its egress gateway, nono does not need
its own proxy for those credentials. Such a gateway typically replaces the
header whatever its value, so the placeholder alone does not limit which
process gets the credential. nono limits it in two ways:

- **Network scoping.** The command's sandbox may reach the upstream and the
  rest of the session may not, so only the permitted binary's requests
  reach the gateway. This breaks down when the agent itself needs the same
  host.
- **Tool identity.** A command's scoped proxy sends its traffic to the host
  over its own bridge connection, stating (session, command). The host
  forwards it to the gateway under an identity for that command, beneath
  the workload's identity, so the platform can grant a credential to one
  command rather than to the whole workload. This needs the platform to
  accept such identities. The `nono-host` credential-provider interface
  exposes the command, so a provider can make the same distinction.

The command claim, like the session claim, comes from the guest and holds
while the guest kernel holds. After a guest kernel compromise, an attacker
can use any credential granted to that workload's commands, and none granted
to another workload.

**nono's proxy in the guest.** For credentials neither of the above can
inject, the guest's proxy holds the real value, as it does without a host.
With `--host`, the value comes from the host's credential provider when the
session needs it, not from the guest image, and its release is recorded in
the host's ledger. Raw-file credentials always take this path.

### 5. The `nono-host` library

The host side is a library crate, `nono-host`, in this workspace. It is
versioned with the other nono crates and follows the same compatibility rules
as the `nono` library (see the NEP README). Compatibility between a guest and
a host on different releases is carried by the wire protocol's versioning
(part 1), not by the crate's API. A platform embeds it in
the process that already runs beside its VMM, or wraps it in whatever form
of extension the platform supports.

Three interfaces let a deployment supply its own policy and secrets, so nono
contains no platform-specific code:

- **A policy source** returns the bundle and assignment for an identity
  (VM, session): one built with `nono profile show --format bundle`, or one a
  platform signed, with its key.
- **A decider** answers a request for an identity. Its default
  implementation evaluates that identity's profile, including its
  `approval_backends` and `approval_defaults` (see "Approval backends on the
  host"). A platform can supply its own, for example one that asks a person
  through the platform's own approval service.
- **A credential provider** returns the credential for an identity (VM,
  session and, for tool-sandbox traffic, command) and route, for the host-side proxy or for release to the guest's proxy. For
  example, it reads a secret from the platform's store, or the credential
  assigned to the agent the session runs. It returns a credential only for
  the identity it was asked about.

Per VM, the host side:

- **Listens** on the hybrid-vsock host socket for the guest's port
  (Firecracker and Cloud Hypervisor map a guest connection to vsock port N
  onto `<vm socket>_N`), one thread per connection.
- **Takes VM identity from the platform's mapping of the socket** (for
  example a per-VM directory named after the workload's ID). It ignores
  identity claims in requests (`child_pid`, the guest's own session ID),
  apart from the session identifier described in part 2, which it scopes to
  the VM.
- **Serves the policy bundle** for each session from the policy source, and
  records which `content_digest` and launch options it accepted.
- **Decides** through the decider for that identity, and denies a request
  whose `policy_version` is not the one it gave that session.
- **Audits** into `<audit-dir>/<identity>/` via `open_shared`.
- **Relays** the session's audit, recordings and terminal (part 2), using its
  own identity towards the platform.
- **Optionally runs the credential proxy** (part 4).
- **Stops** serving a VM when its socket goes away.

**Approval backends on the host.** With `--host` set, a profile's
`approval_backends` are evaluated by the host's default decider, not by the
guest:

- **Webhook** backends are called from the host, as
  [approval-webhook-v1](../docs/protocols/approval-webhook-v1.md) defines.
  The host authenticates with its own credentials, configured on the host;
  for `auth: platform` that is the host's own enrollment. The guest needs no
  network path to the approval service and holds no signing key. The request
  carries the identity the host established (VM, session, `policy_version`),
  so the service never relies on the guest's claims.
- **Chain** backends work as today, over the backends the host supports.
- **Terminal** backends are not supported on the host, which has no
  terminal to prompt on. A profile whose effective approval routing needs
  one is refused when the host serves it, rather than silently denying
  every request later.

### Platform integration

To run nono behind a host, a platform provides:

1. A per-VM vsock host socket that only the host side can reach, and a
   mapping from that socket to the workload's identity.
2. Session identifiers, if a VM runs more than one session.
3. A policy source and, if it uses credential injection on the host, a
   credential provider.
4. Storage for the host-side ledger.
5. Optionally, identities beneath a workload's identity, so that egress it
   forwards for one command can be granted credentials on its own (part 4).
6. A route from the host side to a nono platform that serves approvals,
   audit and recording delivery, and terminal attach, or those services
   itself.

A platform that already runs a process beside its VMM embeds `nono-host`
there. A platform that runs third-party components through its own
extension mechanism (for example gRPC sidecars in its worker pods) gets a
plugin built on `nono-host` in that form, agreed with the platform's
maintainers.

### Library/CLI split

| Piece | Location | Why |
|---|---|---|
| `supervisor::remote` wire types and framing | `nono` | Mechanism, used by both sides; no policy |
| `AuditRecorder::open_shared`, new audit events | `nono` | Audit mechanism |
| `AF_VSOCK` denial in seccomp filters | `nono` | Enforcement mechanism |
| Listener, profile serving, relays, proxy orchestration; policy-source, decider and credential-provider interfaces; default decider | `nono-host` | Host-side mechanism platforms embed; policy comes through the interfaces |
| `--host` and `--host-session`, policy fetch, the host connection for approvals (decided concurrently), relays, egress bridge | `nono-cli` | Guest runtime wiring |

### Platforms

- **Linux guest:** as above. Landlock and seccomp semantics are unchanged; no
  deny-within-allow is introduced.
- **macOS:** not applicable to Seatbelt workloads. Nothing changes for macOS
  users; `--host` is rejected at runtime on non-Linux.
- **Hosts:** any VMM exposing hybrid vsock (Firecracker, Cloud Hypervisor).

### Backward compatibility

All opt-in. Without `--host`, nothing new runs:

- The profile is read locally, and its `approval_backends`, including
  terminal prompts and webhooks, run in the guest exactly as today. Audit
  delivery, recordings, `nono attach` and `nono remote connect` are
  unchanged.
- No profile field is added. The host's address is a launch setting, so
  existing profiles keep their meaning, and a profile written for local use
  can be served by a host unchanged, apart from terminal approval backends.
- `AuditRecorder::new` is unchanged, and the new audit events appear only in
  logs written by a decider.
- Profile credential sections keep working.
- No `AF_VSOCK` or `io_uring_setup()` denial is added unless `--host` is set.

nono versions from v0.82.0 verify a log that contains the new events,
reading them as unrecognised. Older versions fail on it.

### Delivery

Each step can be released without the next, and none changes behaviour for
existing users:

1. **Library mechanism.** The wire protocol, `open_shared`, the new audit
   events with verifier support, and the `AF_VSOCK` denial.
2. **Guest side.** `--host` and `--host-session`, policy fetch, the host
   connection for approval requests, the relays, `AF_VSOCK` denial for every
   sandboxed process including brokered commands, the host connection
   counted as a concurrent backend, and the egress bridge.
3. **`nono-host`.** The library with its interfaces, the default decider
   with approval backends on the host, relays and the optional credential
   proxy. The hardening items marked "Required before `proposed`" land in
   this step.
4. **Adoption.** Platforms embed `nono-host` or ship a plugin built on it,
   and move to the host side per workload, keeping single-supervisor
   workloads where they have not opted in.

Steps 2 and 3 are tested together, since a guest with `--host` cannot start
without a host to serve its profile.

## Validation

Before this NEP moves to `proposed`, the behaviour below must be covered by
tests in this repository or by a documented procedure on a Firecracker or
Cloud Hypervisor guest that others can repeat:

- A decision pending when a VM is suspended completes after resume,
  including when the VM resumes on a different host side: the guest re-sends
  the same `request_id`.
- A slow decision does not delay other trapped calls in the same sandbox.
- A workload that moves between host-side processes on one host keeps one
  verified, acknowledged audit chain.
- With nono's proxy on the host, the guest receives only a placeholder
  credential, the upstream receives the real one, and the guest cannot reach
  the upstream directly.
- With a platform egress gateway injecting the credential, only the binary
  the profile names can reach the upstream, with the arguments, methods and
  paths it allows.
- With tool identity, a credential granted to one command is injected for
  that command's requests and not for the agent's requests to the same host.
- A sandboxed process cannot open `AF_VSOCK` sockets in any network mode once
  the denial is applied, including from brokered commands, and cannot reach
  other vsock services in the guest (for example a VM agent listening on the
  guest's own CID).
- Policy fetch at start, including a cold boot from a volume-only or
  rootfs-only snapshot, and the added start-up time.
- Launch options are reported, recorded, and refused when the host refuses
  them.
- Bundles served signed and unsigned, with extended profiles, groups and
  packs, and a bundle held from an earlier session reused without transfer.
- Audit events, recordings and terminal attach reach the platform through
  the host, and `nono remote connect` reattaches after suspend and resume.
- Webhook approval backends called from the host, with the host's identity.
- The host's proxy refuses loopback destinations, including names that
  resolve to loopback, and each of its decisions reaches the VM's audit log.
- Long suspensions (hours to days): guest clock jumps, decision expiry, and
  platform certificate lifetimes.
- Cloning a running workload from a snapshot (forking) and reverting to an
  earlier snapshot while the host-side chain has moved on.
- A host or VM crash while a decision is pending.
- Malformed and adversarial input to the host side (fuzzing the framing and
  JSON, connection floods) and to the per-VM proxy.
- Scale: per-workload overhead inside the VM, many workloads per host, and
  resume bursts. Default per-VM limits (see Hardening) are set from these
  measurements.
- Several sessions in one VM with different profiles and credentials.
- Programs that use io_uring, run in a session with the `io_uring_setup()`
  denial, fall back to ordinary I/O rather than failing.

## Security Considerations

**Least privilege.** The sandboxed process gains nothing: enforcement in the
guest is unchanged and every decision the host makes is about authority the
guest kernel enforces anyway. What changes is where authority lives. A full
guest compromise no longer yields host-held credentials, the audit history
(written on the host) or host-enforced egress (the host proxy and its
allowlist). It still yields in-guest file access: a compromised guest kernel
can skip asking. Decisions about in-guest resources are therefore only as
strong as the guest kernel; decisions about host-enforced resources (egress,
host-held credentials) are not.

**Authority by resource.** The policy that governs in-guest resources is
still applied in the guest, so the honest claim is per resource:

| Resource | Enforced by | Holds after guest kernel compromise |
|---|---|---|
| Credentials on nono's host proxy or the platform's gateway | Host or platform | Yes for other VMs: never in guest memory or snapshots. Within the VM, an attacker can use any session's credentials, and per-binary scoping is lost |
| Credentials on nono's in-guest proxy, and raw-file credentials | Guest supervisor | No: the secret is in guest memory while the session uses it |
| Network egress | Host-side proxy or platform gateway, guest has no other route | Yes, given deployment condition 1 |
| Audit records already written | Host-side ledger | Yes, but a compromised guest can stop sending them |
| Approval routing (which service decides, its endpoint and keys) | Host-side decider | Yes: endpoints and signing keys never in the guest |
| The profile and its version | Host (policy source) | Yes: the host knows what each session was told to enforce, though a compromised guest can ignore it |
| Files and processes inside the guest | Guest kernel (Landlock, seccomp) | No: defence in depth only |
| Which binary may use a credential, with which arguments, methods and paths | Guest supervisor and tool sandbox | No: defence in depth only |

The guest also chooses which requests reach the host: local policy, deny
paths and the rate limiter run first, and only what they pass is sent.
Guest-reported events make the host's view more complete but are claims, not
proof.

**Fail-secure behaviour.**

- `--host` set but the host cannot be reached at start, refuses the
  session, or serves a bundle that does not match its content digest or
  inventory, fails its signature check, or does not validate:
  `nono run` refuses to start. It never falls back to a local profile or to
  local decisions.
- The host refuses the reported launch options: the session does not start.
- A profile whose approval routing needs a terminal backend: the host
  refuses to serve it, so the session does not start.
- Decider unreachable, slow or gone: the request is re-sent until the
  deadline, then `Timeout`, which is a denial. With no decider listening the
  VMM resets the guest's connection.
- A request carrying a `policy_version` the host did not give that session:
  denied.
- A session identifier the host did not assign in that VM: refused.
- Protocol version outside the supported range: the connection is closed,
  and the guest treats it as a denial.
- Host cannot audit a decision: it sends a denial instead.
- Host-side proxy cannot start, or no allowlist configured: no proxy, so the
  guest has no route to the upstreams it serves.
- Credential provider has no credential for an identity, or fails: nothing
  is injected or released and the request is refused; it never falls back to
  another identity's credential.
- Concurrency limit reached or worker thread cannot start: the request is
  denied, never skipped or granted.
- `AF_VSOCK` denial cannot be installed for any sandboxed process: that
  process is not started.
- Truncated or tampered audit log: `open_shared` and appends fail; nothing is
  written past the bad record.
- Unsupported platform: `--host` is rejected on non-Linux.
- A nono version that does not know `--host` rejects the flag, so a
  workload is never started without its host.

**Transport identity and confused deputy.** Everything in a message is
attacker-controlled once the guest is compromised: paths, PIDs, session
IDs, reasons, relayed audit events. The host side takes VM identity only
from which per-VM socket the connection arrived on, and must treat message
fields as claims ("the guest wants X", "the guest reports Y"), never as
proof. The session identifier is a claim scoped to that VM, as described in
part 2. Guest-generated identifiers are also unreliable for another reason:
every clone of a VM snapshot starts with identical memory, so userspace
random state, nono session IDs and request-ID counters repeat across clones
(the guest kernel reseeds its random pool after restore, but userspace state
does not change). Host-side identity must not depend on them, which is why
the host assigns session identifiers. When the host relays guest traffic to
a platform, it authenticates as itself and states the identity it
established; it never forwards a guest's credential.

**Listener authentication.** The host socket path must be owned by the VMM's
jailer or the platform runtime and reachable only by the host side; any other
local process that can connect could obtain decisions or attach to a
terminal. Deployments must verify this, and the host side refuses to serve a
socket it cannot attribute to one VM.

**Guest access to vsock.** vsock is not covered by Landlock, and seccomp's
network baselines only block non-IP socket families in some network modes.
If a sandboxed process could open `AF_VSOCK`, it could talk to the host
directly. It could not grant itself anything, because the guest supervisor
applies decisions. But it could claim another session's identity, use that
session's credentials, forge audit events and consume the host side's
capacity. It might also reach other vsock services in the guest, such as a
VM agent listening on the guest's own CID, which would be outside nono's
model entirely. The proposal therefore requires denying `AF_VSOCK` to every
process nono sandboxes for the session. With that in place, only the
supervisor and the bridge can reach the host, so no further authentication
of the supervisor (such as a per-boot secret) is needed: a secret kept in
guest memory would add nothing against a compromised guest kernel.

**Concurrency.** Worker threads only call the backend; all actions on the
seccomp notify fd stay on the supervisor thread, so a worker can never act on
a closed or reused fd. The second `notif_id_valid` check still runs
immediately before acting.

**Denial of service.** A compromised guest can flood requests, relayed events
or connections. The existing rate limiter runs before the backend; the
in-flight cap bounds worker threads; the host side enforces per-VM limits
(see Hardening).

**Audit integrity.** The host-side ledger is out of the guest's reach but is
still local host state, with the limits in "Audit Integrity Limits". Records
other writers appended are verified before a writer extends the chain. Three
honest-but-imperfect properties must be documented: completeness depends on
the guest asking and reporting (a compromised guest can stay silent);
guest-reported events are labelled as such and are claims; and
`acknowledged: true` and `applied` mean the guest supervisor said so, not
that the host observed it.

**Credential & secret secrecy.** Host-held credentials stay in the host-side
proxy, loaded through the credential provider into nono's existing zeroizing
types, with redaction in logs. They never enter the guest's environment,
memory or snapshots. Credentials released to the guest's proxy, and
raw-file credentials, do enter guest memory, and the "Authority by resource"
table says so; their release is recorded on the host. The phantom value
given to a binary is not a secret: it authenticates nothing. Echoing a
credential back to the guest (e.g. an upstream reflecting headers) is outside
nono's control and must be considered in route design.

**Host-side privilege.** The host side runs with the privilege of the
platform process that embeds it, or of the plugin the platform runs (for
example root inside a platform worker container). Its parsers are the same
memory-safe serde framing as today's supervisor IPC. Its blast radius is the
VMs on that host.

**Library/CLI boundary.** The `nono` library gains mechanism only: wire
types, framing, a trait flag, audit primitives and the vsock denial.
`nono-host` holds the host-side machinery, with interfaces for profiles,
decisions and credentials. The choice of profile and credentials stays with
the embedding platform; guest wiring stays in `nono-cli`.

**Deployment conditions.** The guarantees above hold only if:

1. The host side, or the platform's egress gateway, is the guest's only
   egress path (no other guest network route, or a platform egress policy
   that refuses everything else). Note that some platforms exempt DNS.
   Host-held credentials stay out of the guest even without this condition.
   Egress enforcement depends on it.
2. In-guest Landlock and seccomp stay enabled.
3. Shares into the guest (virtio-fs) are as narrow as capabilities would be.
4. The host listener is authenticated as above.
5. Guest-reported context is treated as untrusted.
6. No process nono sandboxes for the session can open vsock sockets.
7. Session identifiers are assigned by the host, not chosen by the guest.
8. The launcher in the guest passes `--host`. A launcher that omits it
   starts an ordinary local session, so a platform that requires the host
   for a workload must make sure its launcher always passes it. The host can
   detect a session it expected that never fetched its profile.

### Hardening

The measures below are grouped by when they are needed.

**Required before `proposed`.** These close gaps in the design as written.

- **Deny `AF_VSOCK` to every sandboxed process** in its seccomp filter
  whenever `--host` is set, in every network mode, including commands
  brokered through the tool sandbox. Verify it on a real guest, including the
  guest's own CID and any VM agent listening there.
- **Authenticate the host listener.** The host side checks the socket's
  owner and mode, refuses a socket it cannot attribute to exactly one VM,
  and documents which other processes on the host can reach it (target:
  none).
- **Per-VM limits on the host side**: concurrent connections, requests per
  second, requests in flight, relayed bytes per second and the message
  caps, with defaults set from the scale measurements under Validation, so
  one guest cannot slow the host side for other VMs.
- **Fuzz the host side**: framing, JSON decoding, the relays, the
  vsock-to-proxy bridge and the proxy's CONNECT handling, with malformed
  input and connection floods.
- **Make the host the only egress path.** Either the VM has no network
  device besides vsock, or the platform's egress policy drops everything
  else, including DNS. Deployment condition 1 becomes a check the host side
  can report, not an assumption.

**Recommended.** These move authority out of the guest or make the host's
view of it more complete.

- **Host-decided path classes.** Profiles can mark sensitive path classes
  as host-decided, so they are never granted locally. A missing request for
  a path the host expects to see becomes a signal.
- **Prefer host-enforced shares.** Expose host paths to the guest through
  narrow, read-only-by-default virtio-fs shares, so the share boundary
  enforces access and guest Landlock is a second layer.
- **Gap detection.** Per-workload sequence numbers on requests, a periodic
  heartbeat over the host connection, and an alert when a running workload
  goes quiet or skips sequence numbers. A silent guest is the attack this
  ledger cannot otherwise see.
- **Short-lived, scoped credentials.** The credential provider issues a
  credential for that workload with a short lifetime (workload identity or a
  token service), not a long-lived key, so a leak through the proxy or a
  reflecting upstream is bounded.
- **Request-level routes.** Route rules restrict method and URL path, not
  only domain (for example, only the model-generation endpoints of an LLM
  API). The phantom value is accepted only on its own route, and response
  redaction strips the real credential from anything returned to the guest.
- **Fresh state after restore.** On every restore the host sends a fresh
  nonce over vsock; the guest supervisor reseeds userspace randomness.
  Clones of one snapshot never share it.
- **Decision expiry.** A decision carries the policy version and an expiry.
  A pending request that comes back after a long suspend, or after a revert
  to an older snapshot, is decided again against current policy instead of
  completing with a stale answer.
- **Off-node anchoring.** The host side streams ledger records, or
  periodically the chain head, to append-only storage (object lock or a
  transparency log), so a later compromise of the node cannot rewrite
  history without detection.

**Longer term.** These change what the guest must be trusted for, and are
outside this NEP's scope.

- **Attestation.** The guest proves its kernel, nono binary and policy hash
  to the host (measured boot) before the host serves its profile or starts
  the proxy. Without valid attestation the workload gets no credentials and
  no egress.
- **Confidential VMs** (SEV-SNP, TDX) where the host is also only partly
  trusted. This interacts with snapshot and restore and needs its own
  design.
- **Guest kernel hardening**: minimal kernel configuration, lockdown mode,
  no module loading. This makes the guest kernel compromise that this NEP
  defends against less likely.

## Alternatives Considered

**Move the whole supervisor to the host.** Impossible: the seccomp notify fd,
`/proc/PID/mem`, fd injection, `SCM_RIGHTS` and `SO_PEERCRED` are guest-kernel
objects.

**Decide over the network instead of vsock** (an HTTPS approval API reached
through the platform's egress gateway, identity from the gateway's mTLS workload
certificate). Works without VMM integration, but requires guest networking,
puts decisions on the data path of an egress gateway, and does not cover
standalone VMs with no network device. vsock is the only channel that exists
in every VM deployment and gives transport identity directly.

**Credential injection only in the platform's egress gateway.** Keeps
secrets in the platform and needs no nono proxy, but supports what the
gateway supports, typically header replacement only (no SigV4 re-signing,
OAuth capture or method/path rules), and cannot tell binaries apart. This
NEP uses it where it suffices and keeps nono's host proxy for the rest.

**nono-proxy inside the guest only.** Fully protects against a sandboxed
agent that stays inside Landlock, but credentials sit in guest memory and
snapshots and are lost on guest kernel compromise. This remains the model
for deployments without a host side and for credentials nothing else can
inject.

**A standalone `nono host` command.** Ships the host side as a process a
platform runs beside its VMM. Useful where a platform has neither a process
to embed the library in nor an extension mechanism, but every platform
considered here has one, and a command would put a second, generic
configuration format alongside each platform's own. It can be added later
on top of `nono-host` if a deployment needs it.

**New protocols between the host and the platform.** A host-specific API for
audit, approvals and attach would let the host batch or reshape traffic, but
it would duplicate the open protocols platforms already serve and need a
second authentication design. Relaying the existing protocols keeps `nono
remote connect`, enrollment and delivery unchanged.

**The host's address in the profile** (a `vsock` approval backend type).
Fits the existing `approval_backends` model with no new flag. But it puts
deployment wiring in policy: an administrator must know port numbers, the
same profile cannot be used locally and in a VM, and a platform has to
rewrite profiles at launch to set the address. It also leaves the profile in
the guest image, where the host cannot see which policy a workload was told
to enforce.

**Keep the profile in the guest and only move decisions to the host.** Less
work up front, and the guest can start without the host. But the host
would decide requests without knowing which policy the guest enforced, and
approval backends defined in that profile could not run on the host. Policy
fetch costs one round trip at start and makes the host the single owner of
policy.

**Refuse launch options the served profile does not allow.** Stricter than
reporting them, but platforms use launch options for paths that only exist
at launch (a checkout, an agent home), which a profile written in advance
cannot name. Reporting and recording them, with the host able to refuse the
session, keeps the host's record complete without breaking those launches.

**Serve a single profile document.** Simpler, but a profile that extends
another, uses custom groups or names a pack would be resolved from whatever
the guest image contains, so the guest could enforce something other than
what the host recorded. A bundle carries every dependency, and reuses the
format, loader and evidence managed policy already has.

**Require every served bundle to be signed.** Without a platform, the host
both builds and serves the policy, so a signature would only show the host
agreeing with itself, and would add key management for every open-source
deployment. Signatures are verified when present, where they add
information: a bundle published by a platform and relayed by a host.

**Push profile changes to running sessions.** Applying a change without a
restart is convenient, but it changes what a session enforces mid-flight
and complicates the audit record of what applied when. Ending or denying an
old session achieves the same effect with a clear record.

**A vsock port per session instead of a session claim.** The host would
learn the session from the port. But a compromised guest kernel can open any
port, so this adds little, and it needs a port per session agreed before
launch and a listener per port. The session claim gives the same guarantee
while the guest kernel holds, with one port per VM.

**A separate port for policy fetch.** Keeps policy traffic apart, but needs
a second listener and a second identity mapping per VM for one message per
session. Tagged messages on one port are simpler.

**A single multiplexed connection instead of a pool.** Fewer sockets, but
head-of-line blocking and more complex failure handling on a link that is
expected to break at every suspend.

## Open Questions

None.
