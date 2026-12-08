---
nep: 0012
title: Workload federation for nono
authors:
  - Kurtis Charnock
status: draft
created: 2026-12-03
breaking:
superseded-by:
---

# NEP-0012: Workload federation for nono

## Summary

Add federated enrolment to `nono-cli` so a short-lived CI job can exchange an
external identity assertion, such as an OIDC assertion, for a key-bound workload
credential.

## Motivation

CI runners are ephemeral but need a way to send signed audits. Tokens only last
for one use or up to 24 hours, so doing this today would require storing a
token-minting credential as a secret in the repo.

### Goals

- Enrol a GitHub Actions job without storing a pre-provisioned secret.
  - Give each job an independent credential
  - Keep workload identities independent and stable
  - Limit credential lifetimes to the length of the job
- Show the feature working with an example that delivers a signed audit
- Maintain the current behaviour of enrolment, auditing and sign-in.
- CLI support

### Non-Goals

- Adding new APIs to the `nono` library
- Defining the platform's admin interface or the enrolment wire format.

## Proposal

Add `nono platform enrol --oidc-provider github-actions --url
<tenant-enrolment-url>`. GitHub Actions is the only provider in v1 and requires
id-token:write. If the runner's OIDC request credentials are unavailable, the
command exits with an error that explains the prerequisite.

A platform admin configures a trust rule for the tenant using GitHub owner and
repository IDs, workflow and ref. The URL selects the tenant to look up. The
matched trust rule determines the tenant, stable workload identity, policy
assignment and permissions.

The CLI generates a per-job signing key and requests a GitHub OIDC assertion
with an audience bound to the enrolment origin and public-key thumbprint. The
shared identity broker verifies the assertion, audience and proof of posession,
rejects unmatched claims and previously used assertion IDs, and issues a
short-lived, key-bound workload credential.

`nono-cli` uses the broker credential for policy fetch and audit upload. Both
retain signed-request checks, and audit uploads retain evidence integrity
checks. Reject expired credentials and use outside the assigned tenant or
audience.

The platform links the session's audit events and any terminal recording to the
verified workflow run, attempt and job using `run_id` and `check_run_id`. Replay
in the session view plays back the recorded nono session within the step.

The acceptance check is a real GitHub Actions job through the deployed edge
which fetches polocy and uploads signed audit evidence with job attribution.
Publish the setup steps and v1 limits.

## Security Considerations

Required section — do not leave blank. Address explicitly, in terms of
the model in [security-model.mdx](../docs/cli/internals/security-model.mdx):

- Least privilege: Workload federation grants no new sandbox capabilities.
- Fail-secure behavior: OIDC enrolment fails if the token environment is
  missing, the exchange fails, the response is invalid, or the credential cannot
  be isolated. There is no fallback.
- Path handling: No new paths are processed within the sandbox boundary.
- Library/CLI boundary:
  - `nono-cli`: local key generation, enrolment (still), storage, signing, audit
    syncing.
- Credential & secret secrecy: Keep the private key, OIDC assertion and GitHub
  credentials for requesting tokens outside of the sandboxed child, command
  arguments, logs and audit records. Use Zeroise for the secret material held in
  memory.

## Alternatives Considered

 - Store the token-minting secret in CI
   - A compromised job could use the secret to mint credentials outside the
     scope of the job.

## Open Questions

 - What kind of PQC key should be used for federated workload keys? Should v1
   use ML-DSA?
   - Audit delivery v1 currently specifies P-256 request signatures. These are
     now considered 'useless'. How should the specification change?
   - Using ML-DSA requires defining the public key and signature encodings and
     updating the CLI signer, platform verifier and independent audit verifiers
     while preserving verification of exiting P-256 evidence.
