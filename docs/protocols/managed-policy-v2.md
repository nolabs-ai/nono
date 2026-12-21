# Managed policy delivery v2

The wire protocol is at version 3. Version 3 adds the selectable profiles
described under [local layer over the assigned profile](#local-layer-over-the-assigned-profile-advisory-only)
and changes nothing else: every struct denies unknown fields, so a version is
never half-understood. A protocol 2 client receives protocol 2 claims and a
protocol 2 server refuses a protocol 3 request, so platform and clients deploy
together. A client that speaks version 3 discards any cached version 2
assignment and refreshes.

Every enrolled `nono run`, `nono shell` or `nono wrap` startup discovers its
effective assignment through the enrollment-authenticated platform connection.
Assigned content is always a self-contained [nono Bundle v1](nono-bundle-v1.md).
The bundle specification defines the signature, inventory, delivery encoding,
limits and verification rules. No raw-profile delivery or alternate format is
accepted.

## Authority and modes

Enrollment returns `management_mode: audit_only` and pins the policy trust root;
it installs no profile. Only a fresh verified assignment chooses managed session
behaviour. Existing enrollments without a pinned key obtain the trust root through
an enrollment-authenticated request to the enrolled HTTPS origin. Redirects and
non-loopback HTTP are refused. Responses never choose their own verification key.
A changed key requires re-enrollment; rotation remains separate work.

* `audit_only`: local policy governs. Audit and approvals retain their existing
  behaviour. No applicable assignment means this mode.
* `advisory`: the assigned bundle is the default. An explicit local profile or
  capability manifest replaces it; permitted local policy flags can modify it.
  Overrides and their input sources are recorded.
* `enforced`: the assigned bundle is the only policy source. Every launch needs
  a fresh verified response. Local grants, profile selection and audit suppression
  are refused. `wrap` is refused because it has no supervisor.

### Local layer over the assigned profile (advisory only)

A local profile may list a reserved platform base in `extends` (or pass
`--extends`) and select it with `--profile`. There are two:

* `@platform`, the assignment's own profile.
* `@platform/<selector>`, one of the alternatives the assignment offers. A
  selector is 1-63 characters of lowercase letters, digits, `.`, `_` or `-`,
  starting with a letter or digit. `/` is excluded because `@platform/<selector>`
  is parsed by splitting on the first slash. A selector carries no revision:
  the assignment sets each offered profile's revision, so
  `@platform/<selector>:r2` is refused at startup, before any refresh, with the
  form to use instead.

The profile is then merged over the verified assigned profile with the normal
`extends` rules, so the platform policy is the base and the local profile is a
thin layer on top. The session runs as a managed session using the delivered
group policy; startup reports `Source: Platform + local layer` and records
`policy_source: platform+local` with the usual `profile` override.

For example, a profile selected with `nono run --profile ./project.json -- <command>`
can combine local bases and the assignment:

```json
{
  "extends": ["local-common", "@platform", "local-project"],
  "filesystem": { "read": ["$HOME/extra"] }
}
```

Bases merge left to right, then the selected profile is applied. CLI `--extends`
bases precede the profile's declared bases. A local base may itself extend
`@platform`; the same rules apply throughout the inheritance graph. Local launch
settings, including `binary` and `command_args`, keep their normal meaning.

Profile inspection and draft promotion use a fresh verified advisory assignment
when inheritance reaches a platform base, refreshing each base at most once per
command. Policy bundle exports require self-contained sources and reject every
device-specific reference, `@platform/<selector>` included. `nono profile init
--extends` accepts a platform base before the device knows what it is offered,
so a layer can be authored offline.

#### Selectable profiles

Teams that run several agents side by side need a profile per agent under one
assignment. An assignment may publish alternatives, each under a lowercase
selector, and a launch picks one with `@platform/<selector>`.

Selection is advisory-only. An enforced device has exactly one policy source and
is offered nothing. Alternatives come from whichever assignment layer won
resolution and are never merged across layers; an offered profile that no longer
resolves is left out rather than failing the launch.

Startup resolves the bases a local profile reaches before the refresh, through a
stub loader over local files that performs no network request and installs no
packages, and names them in the request. The response delivers only those, so an
assignment does not export and sign every alternative on a path that runs at each
launch. A selector the device is not offered fails startup before the command
runs and names the alternatives it does offer. When there are none, it says that
publishing a profile does not offer it and points to `nono platform status
--refresh`, which shows `none offered by this assignment` for an advisory device.

A launch can also run an assigned profile directly, with no local file:
`--profile @platform` runs the assignment's own profile and
`--profile @platform/<selector>` runs that alternative. The same rules apply: the
request names the selector, the launch needs this launch's fresh verified
assignment with no cache or local fallback, and a revision suffix or an unoffered
selector fails before the command runs. Startup reports `Source: Platform`. The
profile runs as delivered, so `--extends` and `--config` are refused with it; a
layer goes in a local profile instead. Enforced mode still refuses `--profile`.
`nono profile show` and `nono why --profile` read the name the same way, through
the verified assignment, and a bundle export refuses it as device-specific.

`nono platform status` lists the selectors a device may pick. A session that ran
an alternative records `selected_selector`; its absence means the session ran the
assignment's own profile. The session's `assigned_profile`, `assigned_name`,
`assigned_revision` and `assigned_digest` always describe the profile the session
actually ran, so a selected session reports that profile and its revision rather
than the assignment's default.

* `@` is a reserved namespace for built-in bases and cannot be a profile name;
  `@platform` and `@platform/<selector>` are the only ones defined, and any
  other `@` name is an error. A malformed selector is also an error, and is
  refused locally without a request to the platform.
* One inheritance graph resolves one platform base. The delivered group policy
  that governs the layer, including groups marked `required`, comes from that
  one bundle, so a graph reaching both `@platform` and an alternative, or two
  alternatives, fails startup rather than keeping whichever resolved last.
* Advisory mode only. An unenrolled client, a missing assignment or `audit_only`
  cannot resolve the reserved name. `enforced` rejects local profile selection
  before consulting local files. These cases fail startup with an error.
* It needs this launch's fresh verified assignment, and that holds for every
  selectable profile as well as for the assignment's own. There is no cache or
  offline fallback, so an unreachable platform stops the session instead of
  silently dropping the base. Selected bundles are never written to the policy
  cache. Without a platform base, an explicit local profile still replaces the
  assignment and keeps its offline fallback.
* The layer can extend an installed registry pack, for example
  `"extends": ["@platform", "nolabs-ai/pi"]`. Startup verifies local packs using
  the usual pack verification rules. If a pack is missing, install it with
  `nono pull` before retrying. Startup never installs a pack.
* Only a selected local pack's session hooks use their normal local trust
  rules. Its skills and plugins use the existing installation wiring. Hooks
  and wiring included in the delivered bundle stay inactive, even when the
  same pack is available locally.
* The client loads group definitions from the selected local packs. Definitions
  that conflict with an existing group fail startup. A matching definition
  leaves the delivered group in place. Advisory layers can widen or narrow the
  base under the usual inheritance rules. An exclusion of a delivered group
  marked `required: true` fails startup and names the group.
* The `platform_policy` audit event includes `local_profile` and, when there
  are local packs, a `local_packs` array with each pack's name, installed
  version and digest. The digest is SHA-256 over the ordered artifact inventory
  in the local lockfile. These optional fields accompany the assigned profile
  and revision.

Mode is the strictest applicable subject, group or ancestor-unit assignment,
resolved independently of profile precedence. Assignment mode and content come
from one database snapshot. Tenant and device identities come from the enrolled
request, never from a client-selected profile or tenant field.

## Refresh and failure behaviour

Token enrollment and confirmed login enrollment immediately refresh and verify
the effective assignment after saving the device identity and pinning the policy
key. Successful confirmation reports the mode, policy name and revision, and
`Verified and ready`. An audit-only assignment reports local profiles. If this
check fails, enrollment stays saved, the command exits nonzero and directs the
user to `nono platform status --refresh`. Retrying the policy check needs no new
enrollment token. No mode or readiness is inferred from the enrollment response;
default session startup still requires its normal fresh policy check.

A locally recorded revocation blocks session startup, including explicit local
profile overrides. Revoked enrollment is not treated as an unenrolled device;
an operator must restore enrollment eligibility before login can reactivate it.

A client sends `POST /api/v1/policy/refresh` with body `protocol_version: "3"`,
client `platform`, `home` and `workdir`, and `select`: the selectors this launch
resolved, at most 16, each a valid selector. A platform may keep answering
`protocol_version: "2"` requests from older clients with protocol 2 claims; such
a request cannot carry `select` and is refused if it does. The enrolled request-authentication protocol and HTTP path remain v1.
The response binds tenant, subject, request ID, issuance time, mode, resolution
provenance and assignment identity to the bundle reference. Freshness is checked
within five minutes of the request.

The signed claims carry `offered`, every profile the device may select, as
selector, profile ID and revision; it is metadata, with no bundle of its own. The
claims also carry `selected`, one entry per requested selector, each a full
assignment. The file bytes for those travel beside the claims in `bundles`, keyed
by selector, and each is bound by its own entry's `content_digest` exactly as the
default bundle is. A bundle for a selector the claims did not select is refused,
as is a repeated or invalid selector. An enforced assignment carries neither
list.

The platform invokes `nono profile show <private-profile-file> --format bundle`
to collect and validate policy dependencies. Clients resolve only the source
files named by the signed inventory. Device-specific paths, OS overrides and
conditional rules are evaluated on the device. No client registry lookup or
local-profile fallback can satisfy a missing dependency.

Default managed startup needs a fresh valid response. A new enrollment has no
verified mode yet and cannot assume local policy: HTTP 404, a disconnect, or any
other failed first refresh prevents default startup. A network failure never
silently replaces a previously advisory policy with local defaults. An advisory
user may explicitly select a local profile or capability manifest when the
platform is unavailable; invalid signatures, unsupported formats and rejected
assignments remain errors. An enrollment with no verified mode cannot use an
explicit override to bypass its first check. Locally unenrolled registrations
remain inactive until login-authorized reactivation, including for explicit profiles. Enforced devices have no offline
fallback, including explicit profiles. Previously local and unenrolled clients keep local
offline operation.

The last verified mode is stored with enrollment, separately from disposable
bundle caches. Deleting a cache cannot make an advisory or enforced device local.
Obsolete cached protocol versions are discarded, preserving the trust root and
remembered mode, and require a fresh response before managed use. Same-enrollment
login preserves that mode. A fresh signed audit-only assignment can return the
device to local policy.

`nono platform status` verifies and reports cached state; `--refresh` performs a
fresh exchange. Cached inspection does not grant offline launch authority.
Without a cached assignment, JSON status reports the last verified mode, or
`null` if no mode has been verified. `last_verified_management_mode` exposes that
remembered history separately; `policy_assignment: null` and
`policy_refreshed: false` make clear that no assignment was inspected. Human
output labels remembered mode `last verified` and directs the user to refresh.
Signed `resolved_via` metadata may include `profile_id`, `profile_name` and
`revision` for the effective assignment, including group and unit inheritance.
The CLI uses that platform label, falling back to bundle metadata for older
servers. In audit-only mode it distinguishes the assigned profile from the
local profiles that govern the session.
An explicit `--refresh` can replace damaged cached content after verifying the
fresh assignment and complete bundle against the existing pinned key. It never
accepts a replacement key from that response. Ordinary session startup continues
to reject cache tampering; it does not repair it implicitly. Invalid fresh
responses leave the old cache untouched.

Startup failures identify the failed check and, for file failures, the affected
bundle path. Missing files, unexpected files, size differences and SHA-256
differences have separate diagnostics. Rejected startup exits nonzero and says
`Session not started.` An error-level log records the rejection; `-v` logs fresh
verified assignments, and `-vv` also logs request IDs, endpoint status, cache
directories and file verification failures. Use `--log-file <path>` to retain
these logs. The added events exclude policy contents, authentication headers,
keys and encoded payloads or signatures.

## Session evidence and output

The supervisor stores assignment attribution on the session and emits a
`platform_policy` audit extension after `session_started`. It records mode,
profile ID, optional display name, revision, manifest digest, assignment version,
selected source, resolved-profile digest when available, and explicit override
option names and sources (`command_line` or `environment`). Credentials are never
included. The resolved-profile digest identifies the finalized profile, not the
complete OS sandbox or every command-line option.

Unknown assignment metadata is reported as unknown. An assignment is not proof
of device application; session reports retain the audit ingest/verification
status. Advisory and local modes still permit `--no-audit`, which retains only
local session attribution.

Startup names the signed bundle, revision, mode, selected source and overrides.
Status distinguishes a first fetch, unchanged assignment, revision change and
return to local mode. Human output sanitizes signed labels for terminal display;
timestamps include seconds and cache age. JSON retains exact metadata.

`nono wrap` applies static managed policy, including during `--dry-run`. It refuses
proxy rules and settings requiring a supervisor, including runtime elevation,
command policies and recording. Direct exec cannot deliver session audit
evidence, and advisory wrap launches explain that limitation.

## Enforced startup

Explicit `nono platform re-enroll` can start fresh human consent even when the
old device key is refused. A revoked registration requires platform operator
restoration first. Replacement then requires the server to confirm an owned,
eligible inactive registration with preserved policy context. The client carries its
remembered mode into the replacement and verifies the fresh assignment;
failed recovery does not release enforcement. Other enrollment changes retain
their normal fresh-assignment guard.

Mode is verified before any local policy is loaded, including detached-launch
preflight. The detached supervisor repeats verification. Only the signed bundle
configures the sandbox; locally installed profiles and pack contents are not
consulted. There is no interactive workspace-sharing grant or automatic Claude
LaunchServices exception. Administrators must put required paths in the policy,
including an explicit `$WORKDIR` grant when appropriate. Project-root constraints
on the choice of workspace are separate work.

Enforced launch options use an allow-list. Session/output options and rollback
options retain their existing behavior. Policy inputs permitted today are
`--block-net`, `--deny-domain`, `--block-command`, `--memory`, `--max-processes`,
`--isolate`, `--strict-broker-path`, `--workdir`, `--shell`, `--record`,
`--record-required`, `--deliver-to` (platform only) and `--audit-integrity`.
Resource flags cannot raise a limit from the policy. All other policy inputs
are refused, including explicit false environment settings. `--allow-endpoint`
is refused because its current append semantics can widen an existing endpoint
allow-list. `--record-file` is also refused; destinations belong in the policy.
Unknown future options are refused until reviewed. Child-program arguments are
not nono options.

Policy-changing `NONO_*` variables produce errors naming the setting, without
printing its value. `NONO_PLATFORM_URL`, `NONO_TENANT`, `NONO_ORG` and
`NONO_REGISTRY` cannot redirect an enforced launch. The enrolled origin and
tenant remain authoritative; an enforced enrollment also takes precedence over
the saved human sign-in context.

Command mediation resolves tool policy from the verified bundle and keeps launch
permissions in supervisor memory. On macOS, a private, single-use socket carries
them to the launcher. Before and after a fresh challenge, the launcher verifies
its direct parent's identity using the socket audit token and matching valid
code-signing hash. Failed authentication, changed parents and oversized messages
prevent execution; the handoff closes before the tool starts. On Linux, the
supervisor prepares restrictions before fork and the child applies them before
executing the verified binary through its open descriptor. There is no external
Linux launcher. Both paths apply in every mode, require running-process integrity
and avoid a platform request per tool.

Configured approval backends must be platform-authenticated webhooks to the
enrolled approval endpoint. Runtime elevation without a platform backend is
refused. An enforced supervisor without a configured platform backend denies
capability requests, including direct IPC requests when elevation is disabled;
it never falls back to a local terminal prompt.

Network policy queries preserve approval requirements: an empty domain allow-list
with configured approval backends requires review rather than granting every
host. Static allows still pass, and explicit domain and metadata-IP denies stay
denied. The platform uses this same query for its approval precheck.

Local setup, standalone proxy, profile creation/promotion, trust mutation,
unenrollment, logout and tenant selection are refused while enforced. Human
login remains available: the server checks device eligibility and ownership, and
local enrollment writes retain the pinned enforced identity and remembered mode.
Read-only inspection, cache refresh, session controls and rollback restoration
remain available. To change enrollment through the CLI, an administrator first
changes every applicable enforced assignment on the platform; a fresh signed
response must confirm the less restrictive mode. Offline checks cannot authorize
the change. A dedicated management-approval lease is not implemented.

For an enrollment with no verified enforced history, login, logout and explicit
unenrollment remain available when policy delivery is missing, unreachable or
rejects the old device credentials. A fresh signed enforced response still
blocks these commands. Invalid signatures and damaged caches remain errors.
This recovery path grants no session startup authority: a failed first policy
check continues to block launches, including explicit local profiles. A missing
policy endpoint reports the enrolled URL and the two routes to check at the
deployment edge; retry policy verification with `nono platform status --refresh`.

## Scope

This implements startup delivery and verification. Running sessions retain their
original policy. Enforced startup governs this enrolled client; machine owners
can still replace binaries or local enrollment state, and run agents directly.
Device management and binary attestation are separate controls. Policy polling,
offline managed launches, key rotation, skill activation and hook wiring remain
separate work. Additional signed files do not authorize their execution.
