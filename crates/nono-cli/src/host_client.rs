//! The guest side of a host supervisor: `nono run --host` (NEP-0007).
//!
//! With `--host`, a session's policy comes from a supervisor on the host,
//! reached over vsock, instead of the guest's own profiles. The host serves a
//! nono bundle; it is loaded exactly as a platform-managed profile, so hooks
//! are disabled and nothing falls back to local policy. Any failure refuses
//! the session.

use crate::cli::{RunArgs, SandboxArgs};
use crate::platform_policy::PolicySession;
use crate::platform_policy::inputs::{InputSource, PolicyInputs};
use crate::platform_policy::protocol::PolicyTrustRoot;
use crate::profile::bundle::ManagedProfile;
use nono::supervisor::remote::{
    BundleReceiver, GuestMessage, HostMessage, LaunchInputSource, MAX_DECISION_MESSAGE_SIZE,
    MAX_POLICY_MESSAGE_SIZE, REMOTE_PROTOCOL_VERSION, ReceivedBundle, RemoteAssignment,
    RemoteEgress, RemotePolicyRequest, read_message, write_message,
};
use nono::{NonoError, Result};
use std::io::{Read, Write};
use std::time::Duration;

/// How long the host may take to serve the policy.
const POLICY_FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// `policy_source` of a session whose bundle the host served unsigned.
const SOURCE_HOST: &str = "host";
/// `policy_source` of a session whose bundle the host relayed with a verified
/// publisher signature.
const SOURCE_HOST_SIGNED: &str = "host+signed";

/// Where the host supervisor listens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostAddress {
    pub cid: u32,
    pub port: u32,
}

/// The host connection of a session that fetched its policy from a host.
#[derive(Debug, Clone)]
pub(crate) struct HostSession {
    pub address: HostAddress,
    /// The session identifier the host assigned, if any.
    pub session: Option<String>,
    /// The content digest of the bundle the host served.
    pub policy_version: String,
    /// The credential proxy the host runs for this session, if it offered one.
    pub egress: Option<RemoteEgress>,
}

/// Parse `vsock://<cid>:<port>`.
pub(crate) fn parse_host_url(url: &str) -> Result<HostAddress> {
    let invalid = || {
        NonoError::ConfigParse(format!(
            "invalid --host '{url}', expected vsock://<cid>:<port>"
        ))
    };
    let (cid, port) = url
        .strip_prefix("vsock://")
        .and_then(|rest| rest.split_once(':'))
        .ok_or_else(invalid)?;
    Ok(HostAddress {
        cid: cid.parse().map_err(|_| invalid())?,
        port: port.parse().map_err(|_| invalid())?,
    })
}

/// Prepare a run's policy: from the host when `--host` is set, otherwise as
/// managed policy and local profiles always have.
pub(crate) fn prepare_run_policy(args: &mut RunArgs, silent: bool) -> Result<()> {
    let Some(url) = args.host.clone() else {
        return crate::platform_policy::prepare_start(&mut args.sandbox, silent);
    };
    prepare_from_host(&url, args.host_session.clone(), &mut args.sandbox, silent).map_err(|error| {
        tracing::error!(
            stage = "host_policy_startup",
            "Host policy startup rejected"
        );
        NonoError::ActionRequired(format!(
            "host policy startup failed: {error}\nSession not started."
        ))
    })
}

fn prepare_from_host(
    url: &str,
    session: Option<String>,
    args: &mut SandboxArgs,
    silent: bool,
) -> Result<()> {
    let address = parse_host_url(url)?;
    let mut stream = connect(address)?;
    set_timeouts(&stream, POLICY_FETCH_TIMEOUT)?;
    let served = fetch_policy(&mut stream, session.clone(), &args.policy_inputs)?;
    let (managed, policy_session) = load_served(&served, &args.policy_inputs)?;
    tracing::info!(
        profile = %served.assignment.profile_id,
        revision = served.assignment.revision,
        digest = %served.assignment.content_digest,
        signed = served.bundle.signature.is_some(),
        "Loaded policy served by the host"
    );
    if !silent {
        eprint!(
            "{}",
            crate::platform_policy::display::session_summary(&policy_session)
        );
    }
    args.host = Some(HostSession {
        address,
        session,
        policy_version: served.assignment.content_digest.clone(),
        egress: served.egress.clone(),
    });
    args.managed_profile = Some(managed);
    args.policy_session = Some(policy_session);
    Ok(())
}

/// A bundle the host served, received in full but not yet verified.
#[derive(Debug)]
pub(crate) struct ServedPolicy {
    pub assignment: RemoteAssignment,
    pub bundle: ReceivedBundle,
    pub egress: Option<RemoteEgress>,
}

/// Ask the host for this session's policy and receive its bundle.
pub(crate) fn fetch_policy<S: Read + Write>(
    stream: &mut S,
    session: Option<String>,
    inputs: &PolicyInputs,
) -> Result<ServedPolicy> {
    let request = GuestMessage::PolicyRequest(RemotePolicyRequest {
        version: REMOTE_PROTOCOL_VERSION,
        session,
        policy_inputs: inputs
            .iter()
            .map(|(name, source)| {
                let source = match source {
                    InputSource::CommandLine => LaunchInputSource::CommandLine,
                    InputSource::Environment => LaunchInputSource::Environment,
                };
                (name.clone(), source)
            })
            .collect(),
        held_digest: None,
    });
    write_message(stream, &request, MAX_DECISION_MESSAGE_SIZE)?;
    let HostMessage::PolicyResponse(response) = read_message(stream, MAX_POLICY_MESSAGE_SIZE)?
    else {
        return Err(unexpected("a policy response"));
    };
    // No bundle is held, so the host must send one.
    response.is_unchanged(None)?;
    let header = response
        .bundle
        .as_ref()
        .ok_or_else(|| unexpected("a bundle"))?;
    let mut receiver = BundleReceiver::new(&response.assignment, header)?;
    while !receiver.is_complete() {
        let HostMessage::BundleChunk(chunk) = read_message(stream, MAX_DECISION_MESSAGE_SIZE)?
        else {
            return Err(unexpected("the rest of the bundle"));
        };
        receiver.accept(&chunk)?;
    }
    Ok(ServedPolicy {
        assignment: response.assignment,
        bundle: receiver.finish()?,
        egress: response.egress,
    })
}

/// Verify a served bundle and load it as a managed profile.
pub(crate) fn load_served(
    served: &ServedPolicy,
    inputs: &PolicyInputs,
) -> Result<(ManagedProfile, PolicySession)> {
    let signature = served
        .bundle
        .signature
        .as_ref()
        .map(|signature| -> Result<_> {
            let root = PolicyTrustRoot {
                algorithm: signature.trust_root.algorithm.clone(),
                key_id: signature.trust_root.key_id.clone(),
                public_key: signature.trust_root.public_key.clone(),
            };
            crate::platform_policy::validate_root(&root)?;
            Ok((&signature.bundle_sig, root))
        })
        .transpose()?;
    let assignment = &served.assignment;
    let sources = crate::profile::bundle::files::verify_served(
        &served.bundle.manifest,
        signature.as_ref().map(|(sig, root)| (*sig, root)),
        &served.bundle.files,
        &assignment.content_digest,
        assignment.revision,
    )?;
    let managed = ManagedProfile::from_sources(&sources)?;
    let session = PolicySession {
        management_mode: "host".into(),
        assignment_version: assignment.content_digest.clone(),
        assigned_profile: Some(assignment.profile_id.clone()),
        assigned_name: assignment.name.clone(),
        assigned_revision: Some(assignment.revision),
        assigned_digest: Some(assignment.content_digest.clone()),
        policy_source: if signature.is_some() {
            SOURCE_HOST_SIGNED
        } else {
            SOURCE_HOST
        }
        .into(),
        selected_selector: None,
        effective_profile_digest: None,
        local_profile: None,
        local_packs: Vec::new(),
        overrides: inputs.keys().cloned().collect(),
        override_sources: inputs.clone(),
    };
    Ok((managed, session))
}

/// Refuse approvals a `--host` session cannot send to the host.
///
/// File, capability and command approvals go to the host. Network and
/// endpoint approvals run in the host's credential proxy when the host offers
/// one. Without a host proxy they would run in the guest, so a served policy
/// that configures them refuses the session rather than deciding anything
/// locally.
pub(crate) fn validate_host_approvals(
    prepared: &crate::sandbox_prepare::PreparedSandbox,
    host: &HostSession,
) -> Result<()> {
    if host.egress.is_none() && !prepared.network_approval_backends.is_empty() {
        return Err(NonoError::ConfigParse(
            "the host's policy configures network approval backends but the host runs \
             no credential proxy to evaluate them"
                .to_string(),
        ));
    }
    Ok(())
}

fn unexpected(wanted: &str) -> NonoError {
    NonoError::SandboxInit(format!(
        "host supervisor sent an unexpected message; expected {wanted}"
    ))
}

#[cfg(target_os = "linux")]
pub(crate) fn connect(address: HostAddress) -> Result<std::fs::File> {
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, VsockAddr, connect, socket};
    use std::os::fd::AsRawFd;

    let fd = socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(|e| NonoError::SandboxInit(format!("vsock socket: {e}")))?;
    connect(fd.as_raw_fd(), &VsockAddr::new(address.cid, address.port)).map_err(|e| {
        NonoError::SandboxInit(format!(
            "cannot reach the host supervisor at vsock://{}:{}: {e}",
            address.cid, address.port
        ))
    })?;
    Ok(std::fs::File::from(fd))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn connect(_address: HostAddress) -> Result<std::fs::File> {
    Err(NonoError::UnsupportedPlatform(
        "--host is only supported on Linux".to_string(),
    ))
}

#[cfg(target_os = "linux")]
pub(crate) fn set_timeouts(stream: &std::fs::File, timeout: Duration) -> Result<()> {
    use nix::sys::socket::{setsockopt, sockopt};
    use nix::sys::time::TimeVal;

    // A zero timeval blocks forever; never pass one.
    let timeout = timeout.max(Duration::from_millis(1));
    let tv = TimeVal::new(
        i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        i64::from(timeout.subsec_micros()),
    );
    setsockopt(stream, sockopt::ReceiveTimeout, &tv)
        .and_then(|()| setsockopt(stream, sockopt::SendTimeout, &tv))
        .map_err(|e| NonoError::SandboxInit(format!("vsock socket timeout: {e}")))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn set_timeouts(_stream: &std::fs::File, _timeout: Duration) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform_policy::protocol::{AssignmentClaims, PolicyRefreshResponse};
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use nono::supervisor::remote::{
        RemoteBundleHeader, RemoteBundleSignature, RemotePolicyResponse, RemoteTrustRoot,
        bundle_chunks, content_digest_of,
    };
    use std::collections::BTreeMap;
    use std::os::unix::net::UnixStream;

    /// What a fake host serves: the response, then these files.
    struct Served {
        response: RemotePolicyResponse,
        files: BTreeMap<String, Vec<u8>>,
    }

    /// Run `fetch_policy` against a fake host, returning what the host was
    /// asked and what the guest received.
    fn fetch(served: Served, inputs: &PolicyInputs) -> (GuestMessage, Result<ServedPolicy>) {
        let (mut guest, mut host) = UnixStream::pair().expect("socket pair");
        let handle = std::thread::spawn(move || {
            let request: GuestMessage =
                read_message(&mut host, MAX_DECISION_MESSAGE_SIZE).expect("request");
            let header_sent = served.response.bundle.is_some();
            write_message(
                &mut host,
                &HostMessage::PolicyResponse(Box::new(served.response)),
                MAX_POLICY_MESSAGE_SIZE,
            )
            .expect("response");
            if header_sent {
                for chunk in bundle_chunks(&served.files) {
                    // The guest may stop reading once it rejects a chunk.
                    if write_message(
                        &mut host,
                        &HostMessage::BundleChunk(chunk),
                        MAX_DECISION_MESSAGE_SIZE,
                    )
                    .is_err()
                    {
                        break;
                    }
                }
            }
            request
        });
        let result = fetch_policy(&mut guest, Some("s1".into()), inputs);
        drop(guest);
        (handle.join().expect("host thread"), result)
    }

    /// An unsigned bundle built from a local profile, as an open-source host
    /// would serve it.
    fn unsigned(dir: &std::path::Path) -> Served {
        let path = dir.join("agent.json");
        std::fs::write(
            &path,
            r#"{"meta":{"name":"agent"},"filesystem":{"read":["/srv/data"]}}"#,
        )
        .expect("profile");
        let bundle = crate::profile::bundle::files::export(&path).expect("export");
        let manifest = serde_json::to_vec(&bundle.statement).expect("manifest");
        let files = bundle
            .files
            .iter()
            .map(|(path, data)| (path.clone(), STANDARD.decode(data).expect("base64")))
            .collect();
        Served {
            response: RemotePolicyResponse {
                assignment: RemoteAssignment {
                    profile_id: "agent".into(),
                    name: Some("Agent".into()),
                    revision: 3,
                    content_digest: content_digest_of(&manifest),
                },
                bundle: Some(RemoteBundleHeader {
                    manifest: STANDARD.encode(&manifest),
                    signature: None,
                }),
                egress: None,
            },
            files,
        }
    }

    /// The platform-signed bundle fixture, as a host relaying it would serve it.
    fn signed() -> Served {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/nono-bundle-v1.json"))
                .expect("fixture");
        let root: PolicyTrustRoot =
            serde_json::from_value(fixture["trust_root"].clone()).expect("root");
        let response: PolicyRefreshResponse =
            serde_json::from_value(fixture["response"].clone()).expect("response");
        let claims: AssignmentClaims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&response.payload).expect("payload"))
                .expect("claims");
        let policy = claims.policy.expect("policy");
        let bundle = response.bundle.expect("bundle");
        let manifest = STANDARD
            .decode(
                bundle.signature["dsseEnvelope"]["payload"]
                    .as_str()
                    .expect("payload"),
            )
            .expect("manifest");
        let files = bundle
            .files
            .iter()
            .map(|(path, data)| (path.clone(), STANDARD.decode(data).expect("base64")))
            .collect();
        Served {
            response: RemotePolicyResponse {
                assignment: RemoteAssignment {
                    profile_id: policy.profile_id,
                    name: None,
                    revision: policy.revision,
                    content_digest: policy.content_digest,
                },
                bundle: Some(RemoteBundleHeader {
                    manifest: STANDARD.encode(&manifest),
                    signature: Some(RemoteBundleSignature {
                        bundle_sig: bundle.signature,
                        trust_root: RemoteTrustRoot {
                            algorithm: root.algorithm,
                            key_id: root.key_id,
                            public_key: root.public_key,
                        },
                    }),
                }),
                egress: None,
            },
            files,
        }
    }

    #[test]
    fn host_url_must_be_vsock_cid_and_port() {
        assert_eq!(
            parse_host_url("vsock://2:10243").expect("valid"),
            HostAddress {
                cid: 2,
                port: 10243
            }
        );
        for url in [
            "vsock://2",
            "unix:///run/host.sock",
            "vsock://x:1",
            "vsock://2:",
        ] {
            assert!(parse_host_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn unsigned_bundle_loads_as_a_host_managed_profile() {
        crate::test_env::with_isolated_config_home(|dir| {
            let inputs = PolicyInputs::from([("allow".to_string(), InputSource::CommandLine)]);
            let (request, served) = fetch(unsigned(dir), &inputs);

            let GuestMessage::PolicyRequest(request) = request else {
                panic!("expected a policy request");
            };
            assert_eq!(request.session.as_deref(), Some("s1"));
            assert_eq!(
                request.policy_inputs.get("allow"),
                Some(&LaunchInputSource::CommandLine)
            );

            let served = served.expect("fetched");
            let (managed, session) = load_served(&served, &inputs).expect("loaded");
            assert_eq!(managed.profile.meta.name, "agent");
            assert_eq!(session.management_mode, "host");
            assert_eq!(session.policy_source, SOURCE_HOST);
            assert_eq!(session.assigned_revision, Some(3));
            assert_eq!(
                session.assigned_digest.as_deref(),
                Some(served.assignment.content_digest.as_str())
            );
            assert_eq!(session.overrides, ["allow"]);
        });
    }

    #[test]
    fn signed_bundle_is_verified_against_the_relayed_key() {
        crate::test_env::with_isolated_config_home(|_| {
            let (_, served) = fetch(signed(), &PolicyInputs::new());
            let (_, session) =
                load_served(&served.expect("fetched"), &PolicyInputs::new()).expect("loaded");
            assert_eq!(session.policy_source, SOURCE_HOST_SIGNED);
        });
    }

    #[test]
    fn signed_bundle_with_another_key_is_refused() {
        crate::test_env::with_isolated_config_home(|_| {
            let mut served = signed();
            let other = unsigned_key();
            if let Some(signature) = served
                .response
                .bundle
                .as_mut()
                .and_then(|bundle| bundle.signature.as_mut())
            {
                signature.trust_root.key_id = other.0;
                signature.trust_root.public_key = other.1;
            }
            let (_, fetched) = fetch(served, &PolicyInputs::new());
            assert!(load_served(&fetched.expect("fetched"), &PolicyInputs::new()).is_err());
        });
    }

    /// A valid P-256 key that did not sign the fixture: (key ID, public key).
    fn unsigned_key() -> (String, String) {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("key");
        let public = key.public_key().as_ref().to_vec();
        (
            format!("sha256:{}", crate::platform_client::sha256_hex(&public)),
            URL_SAFE_NO_PAD.encode(public),
        )
    }

    #[test]
    fn tampered_file_is_refused() {
        crate::test_env::with_isolated_config_home(|dir| {
            let mut served = unsigned(dir);
            if let Some(policy) = served.files.get_mut("policy.json") {
                policy[0] ^= 0x20;
            }
            let (_, fetched) = fetch(served, &PolicyInputs::new());
            assert!(load_served(&fetched.expect("fetched"), &PolicyInputs::new()).is_err());
        });
    }

    #[test]
    fn response_without_a_bundle_is_refused() {
        crate::test_env::with_isolated_config_home(|dir| {
            let mut served = unsigned(dir);
            served.response.bundle = None;
            let (_, fetched) = fetch(served, &PolicyInputs::new());
            assert!(fetched.is_err());
        });
    }

    #[test]
    fn host_cannot_be_combined_with_a_local_profile() {
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from([
            "nono",
            "run",
            "--host",
            "vsock://2:10243",
            "--profile",
            "default",
            "--",
            "true",
        ]);
        assert!(cli.is_err());
    }
}
