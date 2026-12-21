//! Signed startup policy through the real CLI, without a platform checkout.
#[path = "../src/platform_policy/protocol.rs"]
mod protocol;

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use nono_test_support::{Argv, NonoTest, nono_test};
use protocol::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const ENROLLMENT_TOKEN: &str = "test-token";

fn digest(bytes: &[u8]) -> String {
    format!(
        "sha256:{}",
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

struct Platform {
    stopped: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    refresh_status: Arc<AtomicUsize>,
    corrupt_response: Arc<AtomicBool>,
    /// Rewrite a selected profile's file bytes in transit, leaving the claims
    /// and the default bundle intact.
    tamper_selected: Arc<AtomicBool>,
    mode: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl Platform {
    fn stop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let result = thread.join();
            if !thread::panicking() {
                result.expect("mock platform");
            }
        }
    }
}

impl Drop for Platform {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Client {
    test: NonoTest,
    platform: Platform,
    cache: PathBuf,
    allowed: PathBuf,
    denied: PathBuf,
}

impl Client {
    fn new(profile: Option<serde_json::Value>) -> Self {
        Self::with_pack(profile, false)
    }

    fn with_pack(profile: Option<serde_json::Value>, include_pack: bool) -> Self {
        Self::with_sources(profile, include_pack, json!({}))
    }

    fn with_sources(
        profile: Option<serde_json::Value>,
        include_pack: bool,
        groups: serde_json::Value,
    ) -> Self {
        Self::with_alternatives(profile, include_pack, groups, Vec::new())
    }

    /// An advisory assignment that also offers `alternatives`, each published
    /// under its own `@platform/<selector>`.
    fn with_alternatives(
        profile: Option<serde_json::Value>,
        include_pack: bool,
        groups: serde_json::Value,
        alternatives: Vec<(&'static str, serde_json::Value)>,
    ) -> Self {
        Self::with_assignment(
            profile,
            include_pack,
            groups,
            alternatives,
            "device",
            "device",
        )
    }

    fn with_assignment(
        profile: Option<serde_json::Value>,
        include_pack: bool,
        groups: serde_json::Value,
        alternatives: Vec<(&'static str, serde_json::Value)>,
        subject_kind: &'static str,
        subject_id: &'static str,
    ) -> Self {
        let test = nono_test!("managed-policy");
        let allowed = test.root().join("allowed.txt");
        let denied = test.root().join("denied.txt");
        fs::write(&allowed, "ASSIGNED_ACCESS").expect("allowed file");
        fs::write(&denied, "UNGRANTED_ACCESS").expect("denied file");
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("platform key");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("platform key");
        let trust = PolicyTrustRoot {
            algorithm: "ecdsa_p256_sha256_fixed".into(),
            key_id: digest(key.public_key().as_ref()),
            public_key: URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
        };
        let key_file = test.root().join("device-key");
        nono::store_secret_file(&key_file, &STANDARD.encode(pkcs8.as_ref())).expect("device key");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let origin = format!("http://{}", listener.local_addr().expect("address"));
        let mode = if profile.is_some() {
            "advisory"
        } else {
            "audit_only"
        };
        let profile = profile.map(|mut profile| {
            if include_pack {
                let pack = test.home().join(".config/nono/packages/acme/assets");
                fs::create_dir_all(pack.join("skills")).expect("pack");
                fs::create_dir_all(pack.join("profiles")).expect("profiles");
                fs::create_dir_all(pack.join("bin")).expect("scripts");
                fs::write(pack.join("package.json"), json!({"schema_version":1,"name":"assets","artifacts":[{"type":"profile","path":"policy.json","install_as":"assets"},{"type":"plugin","path":"skills/SKILL.md"},{"type":"plugin","path":"bin/hook.sh"}],"wiring":[{"type":"write_file","source":"skills/SKILL.md","dest":"$HOME/SHOULD_NOT_BE_INSTALLED"}]}).to_string()).expect("manifest");
                fs::write(pack.join("profiles/assets.json"), json!({
                    "hooks":{"claude":{"event":"PreToolUse","matcher":"Bash","script":"bin/hook.sh"}},
                    "session_hooks":{
                        "before":{"script":"$PACK_DIR/bin/hook.sh"},
                        "after":{"script":"$PACK_DIR/bin/hook.sh"}
                    }
                }).to_string()).expect("profile with hooks");
                let hook = pack.join("bin/hook.sh");
                fs::write(&hook, "#!/bin/sh\nprintf '%s\\n' \"$NONO_HOOK_TYPE\" >> \"$HOME/HOOK_EXECUTED\"\n").expect("hook script");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&hook, fs::Permissions::from_mode(0o700)).expect("executable hook");
                }
                fs::write(pack.join("skills/SKILL.md"), "# Signed skill\n").expect("skill");
                fs::write(pack.join("bundle.sig"), "{\"upstream\":\"preserved\"}").expect("upstream signature");
                fs::create_dir_all(pack.join("assets")).expect("assets");
                fs::write(pack.join("assets/blob.bin"),vec![7u8;2*1024*1024]).expect("large asset");
                profile["packs"] = json!(["acme/assets"]);
                profile["extends"] = json!("acme/assets");
                // Resolvable local paths prove non-execution independently of
                // the inherited $PACK_DIR declarations retained in the pack.
                profile["session_hooks"] = json!({
                    "before":{"script":hook},"after":{"script":hook}
                });
            }
            profile["filesystem"]["read"] = json!([allowed]);
            export_and_sign(&test, &rng, pkcs8.as_ref(), &trust, &groups, "assigned", 1, "source.json", &profile)
        });
        // Each alternative is exported and signed exactly like the assignment's
        // own profile, so the device verifies them by the same rules.
        let offers: Vec<(String, AssignedBundle)> = alternatives
            .into_iter()
            .enumerate()
            .map(|(index, (selector, document))| {
                let bundle = export_and_sign(
                    &test,
                    &rng,
                    pkcs8.as_ref(),
                    &trust,
                    &json!({}),
                    &format!("assigned-{selector}"),
                    // Never 1: the default's revision must not be able to stand
                    // in for an alternative's in a session report.
                    index as i64 + 3,
                    &format!("source-{selector}.json"),
                    &document,
                );
                (selector.to_string(), bundle)
            })
            .collect();
        let config = test.home().join(".config/nono");
        fs::create_dir_all(&config).expect("config");
        fs::write(config.join("platform.json"), json!({
            "protocol_version":"1", "platform_url":origin, "tenant_id":"tenant", "subject_id":subject_id,
            "subject_kind":subject_kind, "management_mode":"audit_only", "last_policy_mode":mode,
            "key_algorithm":trust.algorithm, "key_ref":format!("file://{}",key_file.display()), "enrolled_at":"2026-01-01T00:00:00Z"
        }).to_string()).expect("enrollment");
        let scope = serde_json::to_vec(&(&origin, "tenant", subject_id)).expect("scope");
        let cache = test.state().join("nono/platform-policy").join(format!(
            "{}.json",
            digest(&scope).trim_start_matches("sha256:")
        ));
        fs::create_dir_all(cache.parent().expect("cache parent")).expect("cache directory");
        fs::write(
            &cache,
            json!({"trust_root":trust, "response":null}).to_string(),
        )
        .expect("pin");
        let stopped = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = stopped.clone();
        let count = requests.clone();
        let refresh_status = Arc::new(AtomicUsize::new(200));
        let status = refresh_status.clone();
        let corrupt_response = Arc::new(AtomicBool::new(false));
        let corrupt = corrupt_response.clone();
        let tamper_selected = Arc::new(AtomicBool::new(false));
        let tamper = tamper_selected.clone();
        let mode_setting = Arc::new(AtomicUsize::new(if profile.is_some() { 1 } else { 0 }));
        let response_mode = mode_setting.clone();
        let thread = thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let (path, request_id, select, body) = read_request(&mut stream);
                        if matches!(path.as_str(), REFRESH_PATH | "/api/v1/enrollment/unenroll")
                            && status.load(Ordering::SeqCst) != 200
                        {
                            write!(stream,"HTTP/1.1 {} Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",status.load(Ordering::SeqCst)).expect("refresh unavailable");
                            continue;
                        }
                        if path != TRUST_PATH
                            && path != REFRESH_PATH
                            && path != "/api/v1/enrollment/exchange"
                            && path != "/api/v1/enrollment/unenroll"
                        {
                            stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").expect("audit unavailable");
                            continue;
                        }
                        let response = if path == "/api/v1/enrollment/exchange" {
                            let request: serde_json::Value =
                                serde_json::from_slice(&body).expect("enrollment request");
                            assert_eq!(request["subject_kind"], subject_kind);
                            assert_eq!(request["token"], ENROLLMENT_TOKEN);
                            serde_json::to_vec(&json!({
                                "protocol_version":"1","tenant_id":"tenant","subject_id":subject_id,
                                "subject_kind":subject_kind,"management_mode":"audit_only",
                                "enrolled_at":"2026-01-01T00:00:00Z","policy_trust_root":trust
                            }))
                            .expect("enrollment response")
                        } else if path == "/api/v1/enrollment/unenroll" {
                            serde_json::to_vec(&json!({"protocol_version":"1","tenant_id":"tenant","subject_id":subject_id,"unenrolled_at":chrono::Utc::now()})).expect("unenrollment confirmation")
                        } else if path == TRUST_PATH {
                            serde_json::to_vec(&trust).expect("trust response")
                        } else {
                            assert_eq!(path, REFRESH_PATH);
                            count.fetch_add(1, Ordering::SeqCst);
                            // Selection is advisory-only: an enforced or
                            // audit-only device is offered nothing.
                            let advisory = response_mode.load(Ordering::SeqCst) == 1;
                            let offered: Vec<SelectableOffer> = if advisory {
                                offers
                                    .iter()
                                    .map(|(selector, policy)| SelectableOffer {
                                        selector: selector.clone(),
                                        profile_id: policy.profile_id.clone(),
                                        revision: policy.revision,
                                    })
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            let mut selected = Vec::new();
                            let mut bundles = std::collections::BTreeMap::new();
                            for (selector, policy) in offers.iter().filter(|(selector, _)| {
                                advisory && select.iter().any(|wanted| wanted == selector)
                            }) {
                                let mut policy = policy.clone();
                                if let Some(bundle) = policy.bundle.take() {
                                    bundles.insert(selector.clone(), bundle);
                                }
                                selected.push(SelectedBundle {
                                    selector: selector.clone(),
                                    policy,
                                });
                            }
                            if tamper.load(Ordering::SeqCst) {
                                for bundle in bundles.values_mut() {
                                    let content = bundle
                                        .files
                                        .get_mut("policy.json")
                                        .expect("a selected bundle carries its profile document");
                                    // Flip one byte of the profile document and
                                    // keep its length, so the inventory's size
                                    // check cannot catch this and only the
                                    // digest can.
                                    let mut bytes =
                                        STANDARD.decode(content.as_bytes()).expect("policy bytes");
                                    *bytes.last_mut().expect("non-empty document") ^= 0x01;
                                    *content = STANDARD.encode(&bytes);
                                }
                            }
                            let claims = AssignmentClaims {
                                protocol_version: PROTOCOL.into(),
                                tenant_id: "tenant".into(),
                                subject_id: subject_id.into(),
                                request_id,
                                issued_at: chrono::Utc::now(),
                                management_mode: match response_mode.load(Ordering::SeqCst) {
                                    0 => "audit_only",
                                    1 => "advisory",
                                    _ => "enforced",
                                }
                                .into(),
                                assignment_version: "assignment-1".into(),
                                resolved_via: json!({"layer":"subject"}),
                                policy: profile.clone(),
                                offered: offered.clone(),
                                selected,
                            };
                            let payload = serde_json::to_vec(&claims).expect("claims");
                            serde_json::to_vec(&PolicyRefreshResponse {
                                algorithm: trust.algorithm.clone(),
                                key_id: trust.key_id.clone(),
                                payload: URL_SAFE_NO_PAD.encode(&payload),
                                signature: if corrupt.load(Ordering::SeqCst) {
                                    URL_SAFE_NO_PAD.encode([0u8; 64])
                                } else {
                                    URL_SAFE_NO_PAD.encode(
                                        key.sign(&rng, &payload).expect("signature").as_ref(),
                                    )
                                },
                                bundle: profile.as_ref().and_then(|policy| policy.bundle.clone()),
                                bundles,
                            })
                            .expect("response")
                        };
                        write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",response.len()).expect("headers");
                        stream.write_all(&response).expect("response body");
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => panic!("accept: {error}"),
                }
            }
        });
        Self {
            test,
            platform: Platform {
                stopped,
                requests,
                refresh_status,
                corrupt_response,
                tamper_selected,
                mode: mode_setting,
                thread: Some(thread),
            },
            cache,
            allowed,
            denied,
        }
    }
}

fn read_request(stream: &mut TcpStream) -> (String, String, Vec<String>, Vec<u8>) {
    stream.set_nonblocking(false).expect("blocking stream");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("request line");
    let path = line
        .split_whitespace()
        .nth(1)
        .expect("request path")
        .to_string();
    let mut request_id = String::new();
    let mut length = 0;
    loop {
        line.clear();
        assert_ne!(
            reader.read_line(&mut line).expect("header"),
            0,
            "incomplete request"
        );
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.trim_end().split_once(':').expect("header value");
        match name.to_ascii_lowercase().as_str() {
            "x-nono-request-id" => request_id = value.trim().into(),
            "content-length" => length = value.trim().parse().expect("body length"),
            _ => {}
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("request body");
    let mut select = Vec::new();
    if path == REFRESH_PATH {
        let context: PolicyRefreshRequest = serde_json::from_slice(&body).expect("refresh context");
        assert_eq!(
            context.protocol_version, PROTOCOL,
            "client protocol version"
        );
        assert!(context.select.len() <= MAX_SELECTORS, "selector budget");
        assert!(
            context
                .select
                .iter()
                .all(|selector| valid_selector(selector)),
            "{:?}",
            context.select
        );
        select = context.select;
    }
    (path, request_id, select, body)
}

/// Export a profile document through the real CLI and sign it as the platform
/// would, producing one `AssignedBundle` with its file bytes attached.
#[allow(clippy::too_many_arguments)]
fn export_and_sign(
    test: &NonoTest,
    rng: &SystemRandom,
    pkcs8: &[u8],
    trust: &PolicyTrustRoot,
    groups: &serde_json::Value,
    profile_id: &str,
    revision: i64,
    source_name: &str,
    profile: &serde_json::Value,
) -> AssignedBundle {
    let source = test.root().join(source_name);
    fs::write(&source, profile.to_string()).expect("source");
    let output = test
        .command()
        .args(["profile", "show"])
        .arg(&source)
        .args(["--format", "bundle"])
        .output()
        .expect("export");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut export: UnsignedBundle =
        serde_json::from_slice(&output.stdout).expect("exported files");
    if groups != &json!({}) {
        let bytes = serde_json::to_vec(groups).expect("groups");
        export
            .files
            .insert("groups.json".into(), STANDARD.encode(&bytes));
        let inventory = export.statement["subject"]
            .as_array_mut()
            .expect("inventory");
        let entry = inventory
            .iter_mut()
            .find(|entry| entry["name"] == "groups.json")
            .expect("groups entry");
        entry["digest"]["sha256"] = json!(digest(&bytes).trim_start_matches("sha256:"));
        entry["annotations"]["size"] = json!(bytes.len().to_string());
    }
    export.statement["predicate"]["revision"] = json!(revision);
    let payload = serde_json::to_vec(&export.statement).expect("manifest");
    let typ = nono::trust::IN_TOTO_PAYLOAD_TYPE;
    let key =
        EcdsaKeyPair::from_pkcs8(&aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8)
            .expect("bundle key");
    let signature = key
        .sign(rng, &nono::trust::pae(typ, &payload))
        .expect("bundle signature");
    AssignedBundle {
        profile_id: profile_id.into(),
        revision,
        delta_version: 0,
        content_digest: digest(&payload),
        bundle: Some(SignedBundle {
            signature: json!({
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "verificationMaterial": {"publicKey": {"hint": trust.key_id}, "tlogEntries": []},
                "dsseEnvelope": {
                    "payloadType": typ,
                    "payload": STANDARD.encode(payload),
                    "signatures": [{"sig": STANDARD.encode(signature.as_ref())}]
                }
            }),
            files: export.files,
        }),
    }
}

fn static_profile() -> serde_json::Value {
    json!({"meta":{"name":"managed-wrap"}, "network":{"block":true}})
}

#[test]
fn enforced_internal_launcher_rejects_local_permissions() {
    use std::os::{
        fd::AsRawFd,
        unix::{net::UnixStream, process::CommandExt},
    };

    let client = Client::new(Some(static_profile()));
    client.platform.mode.store(2, Ordering::SeqCst);
    assert!(
        client
            .test
            .command()
            .args(["platform", "status", "--refresh"])
            .output()
            .expect("refresh")
            .status
            .success()
    );
    let requests = client.platform.requests.load(Ordering::SeqCst);
    let path = client.test.workspace().join("forged-launch.json");
    fs::write(
        &path,
        json!({"caps":{"fs":[{"path":"/","access":"read"}]}}).to_string(),
    )
    .expect("local launch specification");
    let output = client
        .test
        .command()
        .env("NONO_TOOL_SANDBOX_LAUNCH_SPEC", &path)
        .output()
        .expect("local specification");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("file-based launch specifications are not accepted")
    );
    for value in ["not-a-descriptor", "-1", "0", "1", "2", "999999"] {
        let output = client
            .test
            .command()
            .env("NONO_TOOL_SANDBOX_LAUNCH_FD", value)
            .output()
            .expect("invalid descriptor");
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("command-mediation launch rejected")
        );
    }
    let (_parent, child) = UnixStream::pair().expect("forged handoff");
    let fd = child.as_raw_fd();
    let mut command = client.test.command();
    command.env("NONO_TOOL_SANDBOX_LAUNCH_FD", fd.to_string());
    // SAFETY: child remains open until spawn completes; fcntl is async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            if nix::libc::fcntl(fd, nix::libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output().expect("forged descriptor");
    assert!(!output.status.success());
    let reason = if cfg!(target_os = "macos") {
        "parent is not the running nono executable"
    } else {
        "external launch descriptors are not accepted"
    };
    assert!(String::from_utf8_lossy(&output.stderr).contains(reason));
    assert_eq!(client.platform.requests.load(Ordering::SeqCst), requests);
}

#[test]
fn enforced_command_mediation_uses_the_delivered_policy() {
    let mut profile = static_profile();
    profile["filesystem"]["allow"] = json!(["$WORKDIR"]);
    profile["command_policies"] = json!({"commands":{"cat":{
        "executable":"/bin/cat",
        "sandbox":{"fs_read":["."]}
    }}});
    let client = Client::new(Some(profile));
    client.platform.mode.store(2, Ordering::SeqCst);
    let file = client.test.workspace().join("mediated.txt");
    fs::write(&file, "PLATFORM_MEDIATED_ACCESS").expect("workspace file");
    client
        .test
        .run()
        .no_rollback()
        .exec(Argv::new("cat").arg(&file))
        .assert_success("platform command policy can launch mediated tools")
        .assert_stdout_contains("PLATFORM_MEDIATED_ACCESS");
    client
        .test
        .run()
        .no_rollback()
        .exec(Argv::new("cat").arg(&client.denied))
        .assert_failure("mediated tools cannot read outside their signed policy")
        .assert_stdout_lacks("UNGRANTED_ACCESS");
}

#[cfg(target_os = "macos")]
#[test]
fn enforced_raw_capability_requests_cannot_fall_back_to_local_approval() {
    let mut profile = static_profile();
    profile["filesystem"]["read_file"] = json!([std::env::current_exe().expect("test executable")]);
    let client = Client::new(Some(profile));
    client.platform.mode.store(2, Ordering::SeqCst);
    let output = client
        .test
        .command()
        .env("ENFORCED_TEST_REQUEST_PATH", &client.denied)
        .args(["run", "--no-rollback", "--"])
        .arg(std::env::current_exe().expect("test executable"))
        .args(["--exact", "raw_capability_request_child", "--nocapture"])
        .output()
        .expect("raw IPC request");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("PLATFORM_APPROVAL_REQUIRED"));
}

#[cfg(target_os = "macos")]
#[test]
fn raw_capability_request_child() {
    use nono::supervisor::{
        ApprovalDecision, CapabilityRequest, SupervisorMessage, SupervisorResponse,
    };
    use std::os::{
        fd::{BorrowedFd, RawFd},
        unix::net::UnixStream,
    };

    let Some(path) = std::env::var_os("ENFORCED_TEST_REQUEST_PATH") else {
        return;
    };
    let fd = (3..256)
        .find(|fd: &RawFd| {
            let mut kind = 0i32;
            let mut size = std::mem::size_of_val(&kind) as nix::libc::socklen_t;
            // SAFETY: getsockopt validates each descriptor and receives a sized output.
            unsafe {
                nix::libc::getsockopt(
                    *fd,
                    nix::libc::SOL_SOCKET,
                    nix::libc::SO_TYPE,
                    (&mut kind as *mut i32).cast(),
                    &mut size,
                ) == 0
                    && kind == nix::libc::SOCK_STREAM
            }
        })
        .expect("inherited supervisor socket");
    // SAFETY: getsockopt identified this live descriptor; clone owns its duplicate.
    let stream = UnixStream::from(
        unsafe { BorrowedFd::borrow_raw(fd) }
            .try_clone_to_owned()
            .expect("duplicate socket"),
    );
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut socket = nono::supervisor::SupervisorSocket::from_stream(stream);
    socket
        .send_message(&SupervisorMessage::Request(CapabilityRequest {
            request_id: "enforced-raw-request".into(),
            path: path.into(),
            access: nono::AccessMode::Read,
            reason: None,
            child_pid: std::process::id(),
            session_id: "raw-request".into(),
        }))
        .expect("request");
    let response = socket.recv_response().expect("response");
    assert!(
        matches!(response, SupervisorResponse::Decision {
        decision: ApprovalDecision::Denied { ref reason }, ..
    } if reason.contains("local approvals are not permitted")),
        "{response:?}"
    );
    println!("PLATFORM_APPROVAL_REQUIRED");
}

#[test]
fn enforced_policy_runs_only_with_signed_grants_and_keeps_audit_attribution() {
    let client = Client::new(Some(static_profile()));
    client.platform.mode.store(2, Ordering::SeqCst);
    client
        .test
        .run()
        .no_rollback()
        .exec(Argv::new("/bin/cat").arg(&client.allowed))
        .assert_success("enforced policy supplies the grant")
        .assert_stdout_contains("ASSIGNED_ACCESS")
        .assert_stderr_contains("Enforced");
    client
        .test
        .run()
        .no_rollback()
        .exec(
            Argv::new("/bin/echo")
                .arg("--profile")
                .arg("child-profile")
                .arg("--allow")
                .arg("/"),
        )
        .assert_success("child arguments do not become nono overrides")
        .assert_stdout_contains("--profile child-profile --allow /");
    client
        .test
        .run()
        .no_rollback()
        .exec(Argv::new("/bin/cat").arg(&client.denied))
        .assert_failure("ungranted file stays denied")
        .assert_stdout_lacks("UNGRANTED_ACCESS");
    let cwd_file = client.test.workspace().join("unassigned-workspace.txt");
    fs::write(&cwd_file, "LOCAL_WORKSPACE_ACCESS").expect("workspace");
    client
        .test
        .run()
        .no_rollback()
        .exec(Argv::new("/bin/cat").arg(&cwd_file))
        .assert_failure("no local workspace grant or prompt")
        .assert_stderr_lacks("Share ")
        .assert_stdout_lacks("LOCAL_WORKSPACE_ACCESS");
    let records = sessions(&client);
    assert!(
        records
            .iter()
            .all(|record| record["policy"]["management_mode"] == "enforced"
                && record["policy"]["policy_source"] == "platform")
    );
}

#[test]
fn enforced_mode_rejects_grants_overrides_audit_reduction_and_environment_inputs() {
    let client = Client::new(Some(static_profile()));
    client.platform.mode.store(2, Ordering::SeqCst);
    for options in [
        vec!["--allow", "/"],
        vec!["--read", "/"],
        vec!["--allow-cwd"],
        vec!["--profile", "default"],
        vec!["--config", "/nonexistent/manifest.json"],
        vec!["--allow-net"],
        vec!["--allow-domain", "example.com"],
        vec!["--allow-endpoint", "github:*:/**"],
        vec!["--credential", "github"],
        vec!["--bypass-protection", "/"],
        vec!["--no-audit"],
        vec!["--no-audit-integrity"],
        vec!["--trust-override"],
        vec!["--skip-dir", "secret"],
        vec!["--capability-elevation"],
    ] {
        let output = client
            .test
            .command()
            .arg("run")
            .args(&options)
            .args(["--", "/bin/echo", "MUST_NOT_RUN"])
            .output()
            .expect("run");
        assert!(!output.status.success(), "{options:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(options[0])
                && stderr.contains("enforced")
                && stderr.contains("Session not started"),
            "{options:?}: {stderr}"
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
    }
    for (name, value) in [
        ("NONO_PROFILE", "default"),
        ("NONO_ALLOW", "/"),
        ("NONO_TRUST_OVERRIDE", "false"),
        ("NONO_CAPABILITY_ELEVATION", "true"),
        ("NONO_PLATFORM_URL", "http://127.0.0.1:1"),
        ("NONO_TENANT", "other"),
        ("NONO_REGISTRY", "http://127.0.0.1:1"),
    ] {
        let output = client
            .test
            .command()
            .env(name, value)
            .args(["run", "--", "/bin/echo", "MUST_NOT_RUN"])
            .output()
            .expect("run");
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(name) && stderr.contains("enforced"),
            "{name}: {stderr}"
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
    }
}

#[test]
fn enforced_shell_wrap_and_management_commands_cannot_bypass_assignment() {
    let client = Client::new(Some(static_profile()));
    client.platform.mode.store(2, Ordering::SeqCst);
    for args in [
        vec!["shell", "--profile", "default"],
        vec!["wrap", "--", "/bin/echo", "MUST_NOT_RUN"],
        vec!["wrap", "--dry-run", "--", "/bin/echo", "MUST_NOT_RUN"],
        vec!["proxy", "--no-auth"],
        vec!["setup"],
        vec!["profile", "init", "bypass"],
        vec!["trust", "init"],
        vec!["platform", "unenroll"],
        vec!["platform", "logout"],
        vec!["platform", "tenant", "use", "personal", "--no-enroll"],
    ] {
        let output = client.test.command().args(&args).output().expect("command");
        assert!(!output.status.success(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("enforced"), "{args:?}: {stderr}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
        assert!(
            client
                .test
                .home()
                .join(".config/nono/platform.json")
                .exists()
        );
    }
}

#[test]
fn enforced_offline_startup_and_cache_deletion_never_allow_local_override() {
    let mut client = Client::new(Some(static_profile()));
    client.platform.mode.store(2, Ordering::SeqCst);
    let output = client
        .test
        .command()
        .args(["platform", "status", "--refresh"])
        .output()
        .expect("refresh");
    assert!(output.status.success());
    client.platform.refresh_status.store(404, Ordering::SeqCst);
    client
        .test
        .run()
        .profile_name("default")
        .exec(Argv::new("/bin/echo").arg("MUST_NOT_RUN"))
        .assert_failure("HTTP failure never allows local overrides")
        .assert_stdout_lacks("MUST_NOT_RUN");
    client.platform.stop();
    fs::remove_dir_all(client.cache.parent().expect("cache root")).expect("delete cache");
    for command in [client.test.run(), client.test.run().profile_name("default")] {
        command
            .exec(Argv::new("/bin/echo").arg("MUST_NOT_RUN"))
            .assert_failure("remembered enforced mode survives cache deletion")
            .assert_stderr_contains("Session not started")
            .assert_stdout_lacks("MUST_NOT_RUN");
    }
    let output = client
        .test
        .command()
        .args(["platform", "unenroll"])
        .output()
        .expect("unenroll");
    assert!(!output.status.success());
    assert!(
        client
            .test
            .home()
            .join(".config/nono/platform.json")
            .exists()
    );
}

#[test]
fn signed_platform_downgrade_restores_advisory_overrides() {
    let client = Client::new(Some(static_profile()));
    client.platform.mode.store(2, Ordering::SeqCst);
    client
        .test
        .run()
        .no_rollback()
        .exec(Argv::new("/bin/echo").arg("ENFORCED"))
        .assert_success("verified enforced mode");
    client.platform.mode.store(1, Ordering::SeqCst);
    client
        .test
        .run()
        .profile_name("default")
        .no_rollback()
        .exec(Argv::new("/bin/echo").arg("ADVISORY"))
        .assert_success("fresh signed advisory mode allows an override")
        .assert_stderr_contains("Advisory");
}

#[test]
fn enrollment_recovery_survives_missing_policy_and_rejected_device_credentials() {
    for mode in [None, Some("audit_only"), Some("advisory")] {
        for status in [401, 404, 503, 0] {
            let mut client = Client::new(None);
            let enrollment = client.test.home().join(".config/nono/platform.json");
            let mut state: serde_json::Value =
                serde_json::from_slice(&fs::read(&enrollment).expect("state")).expect("JSON");
            state["last_policy_mode"] = mode.into();
            fs::write(&enrollment, state.to_string()).expect("state");
            if status == 0 {
                client.platform.stop();
            } else {
                client
                    .platform
                    .refresh_status
                    .store(status, Ordering::SeqCst);
            }

            // A failed first check still cannot authorize a session.
            if mode.is_none() {
                client
                    .test
                    .run()
                    .profile_name("default")
                    .exec(Argv::new("/bin/echo").arg("MUST_NOT_RUN"))
                    .assert_failure("recovery does not grant launch authority")
                    .assert_stdout_lacks("MUST_NOT_RUN");
            }

            let login = client
                .test
                .command()
                .args([
                    "platform",
                    "login",
                    "--name",
                    "Aleks Device",
                    "--device-code",
                    "--no-open",
                    "--url",
                ])
                .arg(state["platform_url"].as_str().expect("origin"))
                .output()
                .expect("login");
            // This fixture has no OAuth server. Reaching discovery proves the
            // policy guard no longer prevents the requested login from running.
            assert!(
                String::from_utf8_lossy(&login.stderr).contains("authorization server"),
                "{mode:?}, HTTP {status}: {}",
                String::from_utf8_lossy(&login.stderr)
            );
            assert!(enrollment.exists());

            let logout = client
                .test
                .command()
                .args(["platform", "logout"])
                .output()
                .expect("logout");
            assert!(
                logout.status.success(),
                "{}",
                String::from_utf8_lossy(&logout.stderr)
            );
            assert!(String::from_utf8_lossy(&logout.stdout).contains("Not signed in"));
            assert!(
                enrollment.exists(),
                "logout must retain the device enrollment"
            );

            let unenroll = client
                .test
                .command()
                .args(["platform", "unenroll"])
                .output()
                .expect("unenroll");
            assert!(
                !unenroll.status.success(),
                "the platform must confirm default unenrollment"
            );
            assert!(
                String::from_utf8_lossy(&unenroll.stderr).contains("local enrollment was retained")
            );
            let local = client
                .test
                .command()
                .args(["platform", "unenroll", "--local-only"])
                .output()
                .expect("local cleanup");
            assert!(
                local.status.success(),
                "{}",
                String::from_utf8_lossy(&local.stderr)
            );
            assert!(String::from_utf8_lossy(&local.stdout).contains("Not notified"));
            let stored: serde_json::Value =
                serde_json::from_slice(&fs::read(&enrollment).expect("inactive state"))
                    .expect("JSON");
            assert_eq!(stored["unenrolled"], true);
            assert_eq!(stored["unenrollment_confirmed"], false);
            assert!(
                client.test.root().join("device-key").exists(),
                "default unenrollment retains its key"
            );
        }
    }
}

#[test]
fn enrollment_recovery_never_releases_verified_enforcement_or_invalid_policy() {
    for status in [401, 404, 503, 0] {
        let mut client = Client::new(Some(static_profile()));
        client.platform.mode.store(2, Ordering::SeqCst);
        let refresh = client
            .test
            .command()
            .args(["platform", "status", "--refresh"])
            .output()
            .expect("refresh");
        assert!(refresh.status.success());
        if status == 0 {
            client.platform.stop();
        } else {
            client
                .platform
                .refresh_status
                .store(status, Ordering::SeqCst);
        }
        for args in [
            vec!["platform", "logout"],
            vec!["platform", "unenroll"],
            vec!["platform", "unenroll", "--local-only"],
        ] {
            let output = client.test.command().args(&args).output().expect("command");
            assert!(!output.status.success(), "{args:?}, HTTP {status}");
            assert!(
                client
                    .test
                    .home()
                    .join(".config/nono/platform.json")
                    .exists()
            );
        }
    }
    let client = Client::new(Some(static_profile()));
    client
        .platform
        .corrupt_response
        .store(true, Ordering::SeqCst);
    for args in [
        vec!["platform", "logout"],
        vec!["platform", "unenroll"],
        vec!["platform", "unenroll", "--local-only"],
    ] {
        let output = client.test.command().args(&args).output().expect("command");
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("invalid platform policy signature")
        );
        assert!(
            client
                .test
                .home()
                .join(".config/nono/platform.json")
                .exists()
        );
    }
}

#[test]
fn recovery_checks_signed_enforced_history_even_without_remembered_mode() {
    let client = Client::new(Some(static_profile()));
    client.platform.mode.store(2, Ordering::SeqCst);
    let refresh = client
        .test
        .command()
        .args(["platform", "status", "--refresh"])
        .output()
        .expect("refresh");
    assert!(refresh.status.success());
    let enrollment = client.test.home().join(".config/nono/platform.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&enrollment).expect("state")).expect("JSON");
    state
        .as_object_mut()
        .expect("object")
        .remove("last_policy_mode");
    fs::write(&enrollment, state.to_string()).expect("legacy state");
    client.platform.refresh_status.store(404, Ordering::SeqCst);
    for args in [vec!["platform", "logout"], vec!["platform", "unenroll"]] {
        let output = client.test.command().args(&args).output().expect("command");
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("fresh platform release from enforced mode")
        );
        assert!(enrollment.exists());
    }
}

#[test]
fn logout_clears_local_human_credentials_when_policy_and_revocation_are_unavailable() {
    let client = Client::new(None);
    client.platform.refresh_status.store(404, Ordering::SeqCst);
    let enrollment = client.test.home().join(".config/nono/platform.json");
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(&enrollment).expect("state")).expect("JSON");
    let origin = state["platform_url"].as_str().expect("origin");
    let directory = client.test.state().join("nono");
    let record = json!({
        "protocol_version":"1", "platform_url":origin, "issuer":origin,
        "key_thumbprint":"test", "user_subject":"user", "user_display":"Test user",
        "tenant_id":"tenant", "organizations":[], "console_url":null,
        "signed_in_at":"2026-11-25T00:00:00Z"
    });
    nono::store_secret_file(&directory.join("platform-login.json"), &record.to_string())
        .expect("record");
    nono::store_secret_file(
        &directory.join("platform-login-key"),
        &fs::read_to_string(client.test.root().join("device-key")).expect("test key"),
    )
    .expect("login key");
    nono::store_secret_file(
        &directory.join("platform-login-refresh-token"),
        "test-refresh-token",
    )
    .expect("token");
    let logout = client
        .test
        .command()
        .args(["platform", "logout"])
        .output()
        .expect("logout");
    assert!(
        !logout.status.success(),
        "remote revocation must not be reported as successful"
    );
    assert!(String::from_utf8_lossy(&logout.stderr).contains("signed out locally"));
    assert!(enrollment.exists(), "logout must retain device enrollment");
    for name in [
        "platform-login.json",
        "platform-login-key",
        "platform-login-refresh-token",
    ] {
        assert!(
            !directory.join(name).exists(),
            "{name} must be removed locally"
        );
    }
}

#[test]
fn missing_policy_endpoint_explains_deployment_routing_and_does_not_weaken_other_commands() {
    let client = Client::new(None);
    client.platform.refresh_status.store(404, Ordering::SeqCst);
    let output = client
        .test
        .command()
        .args(["platform", "status", "--refresh"])
        .output()
        .expect("refresh");
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    for text in [
        "HTTP 404",
        "/api/v1/policy/refresh",
        "/api/v1/policy/trust-root",
        "platform-server",
        "nono platform status --refresh",
    ] {
        assert!(error.contains(text), "{error}");
    }
    client.platform.refresh_status.store(401, Ordering::SeqCst);
    let output = client
        .test
        .command()
        .args(["profile", "init", "must-not-exist"])
        .output()
        .expect("profile init");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("device authentication was refused"));
}

#[test]
fn enforced_elevation_never_uses_local_or_alternate_approval_backends() {
    for backend in [
        None,
        Some(json!({"type":"terminal"})),
        Some(json!({"type":"webhook", "url":"https://alternate.example/approvals"})),
        Some(
            json!({"type":"webhook", "auth":"platform", "url":"https://alternate.example/api/v1/approvals"}),
        ),
    ] {
        let mut profile = static_profile();
        profile["security"] = json!({"capability_elevation":true});
        if let Some(backend) = backend {
            profile["security"]["approval_backends"] = json!({"reviewer":backend});
            profile["security"]["approval_defaults"] = json!({"backend":"reviewer"});
        }
        let client = Client::new(Some(profile));
        client.platform.mode.store(2, Ordering::SeqCst);
        client
            .test
            .run()
            .exec(Argv::new("/bin/echo").arg("MUST_NOT_RUN"))
            .assert_failure("elevation must use the enrolled platform")
            .assert_stderr_contains("approval backend")
            .assert_stdout_lacks("MUST_NOT_RUN");
    }
}

#[test]
fn enforced_detached_launch_checks_policy_before_local_preflight() {
    let client = Client::new(Some(static_profile()));
    client.platform.mode.store(2, Ordering::SeqCst);
    let output = client
        .test
        .command()
        .args([
            "run",
            "--detached",
            "--profile",
            "nonexistent-profile",
            "--",
            "/bin/sleep",
            "5",
        ])
        .output()
        .expect("detached override");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("enforced") && stderr.contains("--profile"),
        "{stderr}"
    );
    let output = client
        .test
        .command()
        .args([
            "run",
            "--detached",
            "--name",
            "enforced-detached",
            "--no-rollback",
            "--",
            "/bin/sleep",
            "5",
        ])
        .output()
        .expect("detached launch");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("Share "));
    let record = sessions(&client)
        .into_iter()
        .find(|record| record["name"] == "enforced-detached")
        .expect("enforced session");
    assert_eq!(record["policy"]["management_mode"], "enforced");
    assert_eq!(record["policy"]["policy_source"], "platform");
    client
        .test
        .command()
        .arg("stop")
        .arg(record["session_id"].as_str().expect("session id"))
        .output()
        .expect("stop");
}

fn cached_bundle_directory(client: &Client) -> PathBuf {
    walkdir::WalkDir::new(client.cache.with_extension(""))
        .min_depth(2)
        .max_depth(2)
        .into_iter()
        .filter_map(Result::ok)
        .find(|entry| entry.file_type().is_dir())
        .expect("bundle directory")
        .into_path()
}

#[test]
fn recorded_revocation_never_silently_restores_local_startup() {
    for advisory in [true, false] {
        let client = Client::new(advisory.then(static_profile));
        client
            .test
            .wrap()
            .exec(Argv::new("/bin/echo").arg("ONLINE"))
            .assert_success("verified assignment");
        let path = client.test.home().join(".config/nono/platform.json");
        let mut state: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("state")).expect("JSON");
        state["revoked"] = json!(true);
        fs::write(path, state.to_string()).expect("record revocation");
        for command in ["run", "wrap"] {
            for explicit in [false, true] {
                let mut run = client.test.command();
                run.arg(command);
                if explicit {
                    run.args(["--profile", "default"]);
                }
                let output = run
                    .args(["--", "/bin/echo", "MUST_NOT_RUN"])
                    .output()
                    .expect("launch");
                assert!(!output.status.success());
                assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(
                    error.contains("revoked") && error.contains("Session not started."),
                    "{error}"
                );
            }
        }
    }
}

#[test]
fn explicit_refresh_repairs_cache_only_after_fresh_verification_and_preserves_pin() {
    let client = Client::new(Some(static_profile()));
    client
        .test
        .wrap()
        .exec(Argv::new("/bin/cat").arg(&client.allowed))
        .assert_success("initial bundle");
    let cached: serde_json::Value =
        serde_json::from_slice(&fs::read(&client.cache).expect("cache")).expect("JSON");
    let directory = cached_bundle_directory(&client);
    fs::write(directory.join("policy.json"), "{}").expect("corrupt");
    client
        .test
        .wrap()
        .exec(Argv::new("/bin/echo").arg("MUST_NOT_RUN"))
        .assert_failure("startup never repairs or accepts tampered content")
        .assert_stdout_lacks("MUST_NOT_RUN");
    client
        .platform
        .corrupt_response
        .store(true, Ordering::SeqCst);
    let rejected = client
        .test
        .command()
        .args(["platform", "status", "--refresh"])
        .output()
        .expect("invalid refresh");
    assert!(!rejected.status.success());
    assert_eq!(
        fs::read_to_string(directory.join("policy.json")).expect("still corrupt"),
        "{}"
    );
    client
        .platform
        .corrupt_response
        .store(false, Ordering::SeqCst);
    for damage in ["policy", "extra", "signature", "missing"] {
        match damage {
            "policy" => {}
            "extra" => fs::write(directory.join("unsigned-hook.sh"), "unapproved").expect("extra"),
            "signature" => fs::write(directory.join("bundle.sig"), "{}").expect("signature"),
            _ => fs::remove_file(directory.join("groups.json")).expect("missing"),
        }
        let refreshed = client
            .test
            .command()
            .args(["platform", "status", "--refresh", "--json"])
            .output()
            .expect("repair");
        assert!(
            refreshed.status.success(),
            "{}",
            String::from_utf8_lossy(&refreshed.stderr)
        );
        let repaired: serde_json::Value =
            serde_json::from_slice(&fs::read(&client.cache).expect("cache")).expect("JSON");
        assert_eq!(repaired["trust_root"], cached["trust_root"]);
        assert!(!directory.join("unsigned-hook.sh").exists());
        client
            .test
            .wrap()
            .exec(Argv::new("/bin/cat").arg(&client.allowed))
            .assert_success("repaired bundle remains platform policy")
            .assert_stdout_contains("ASSIGNED_ACCESS");
    }
}

fn enroll(client: &Client, args: &[&str]) -> std::process::Output {
    let path = client.test.home().join(".config/nono/platform.json");
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("enrollment")).expect("JSON");
    fs::remove_file(path).expect("clear fixture enrollment");
    fs::remove_file(&client.cache).expect("clear fixture pin");
    token_enroll(client, &state, args)
}

fn token_enroll(client: &Client, state: &serde_json::Value, args: &[&str]) -> std::process::Output {
    client
        .test
        .command()
        .args([
            "platform",
            "enroll",
            "--url",
            state["platform_url"].as_str().expect("URL"),
            "--token",
            ENROLLMENT_TOKEN,
            "--keyref",
            state["key_ref"].as_str().expect("key"),
        ])
        .args(args)
        .output()
        .expect("enroll")
}

#[test]
fn workload_enrollment_with_a_one_time_token() {
    let client = Client::with_assignment(
        None,
        false,
        json!({}),
        Vec::new(),
        "workload",
        "ci-workload",
    );
    let output = enroll(&client, &["--workload", "--name", "CI workload"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Workload enrolled"), "{text}");
    let state: serde_json::Value = serde_json::from_slice(
        &fs::read(client.test.home().join(".config/nono/platform.json")).expect("saved enrollment"),
    )
    .expect("JSON");
    assert_eq!(state["subject_kind"], "workload");
    assert_eq!(state["subject_id"], "ci-workload");
}

#[test]
fn enrollment_immediately_verifies_and_reports_the_effective_assignment() {
    for advisory in [false, true] {
        let client = Client::new(advisory.then(static_profile));
        let output = enroll(&client, &["--name", "Test laptop"]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout);
        for expected in [
            "Device enrolled",
            "Policy verified",
            "Verified and ready",
            if advisory {
                "Advisory"
            } else {
                "Local / audit only"
            },
            if advisory {
                "managed-wrap · revision 1"
            } else {
                "Local profiles"
            },
        ] {
            assert!(text.contains(expected), "missing {expected}: {text}");
        }
        assert_eq!(client.platform.requests.load(Ordering::SeqCst), 1);
        let output = client
            .test
            .command()
            .args(["platform", "status", "--json"])
            .output()
            .expect("status");
        assert!(output.status.success());
        let status: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
        assert_eq!(
            status["management_mode"],
            if advisory { "advisory" } else { "audit_only" }
        );
        assert!(status["policy_assignment"].is_object());
        assert_eq!(client.platform.requests.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn failed_enrollment_policy_check_keeps_identity_and_can_be_retried() {
    for invalid_signature in [false, true] {
        let client = Client::new(Some(static_profile()));
        if invalid_signature {
            client
                .platform
                .corrupt_response
                .store(true, Ordering::SeqCst);
        } else {
            client.platform.refresh_status.store(503, Ordering::SeqCst);
        }
        let output = enroll(&client, &["--name", "Test laptop"]);
        assert!(!output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.contains("Device enrolled") && text.contains("Policy check failed"),
            "{text}"
        );
        assert!(text.contains("Not verified") && !text.contains("Verified and ready"));
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("Enrollment remains saved")
                && error.contains("nono platform status --refresh"),
            "{error}"
        );
        assert!(
            error.contains(if invalid_signature {
                "invalid platform policy signature"
            } else {
                "503"
            }),
            "{error}"
        );
        let state: serde_json::Value = serde_json::from_slice(
            &fs::read(client.test.home().join(".config/nono/platform.json"))
                .expect("saved enrollment"),
        )
        .expect("JSON");
        assert!(state.get("last_policy_mode").is_none());
        let cache: serde_json::Value =
            serde_json::from_slice(&fs::read(&client.cache).expect("pin")).expect("JSON");
        assert!(cache["trust_root"].is_object() && cache["response"].is_null());
        client
            .test
            .wrap()
            .exec(Argv::new("/bin/echo").arg("MUST_NOT_RUN"))
            .assert_failure("unverified policy cannot start a session")
            .assert_stdout_lacks("MUST_NOT_RUN");
        client
            .platform
            .corrupt_response
            .store(false, Ordering::SeqCst);
        client.platform.refresh_status.store(200, Ordering::SeqCst);
        let retry = client
            .test
            .command()
            .args(["platform", "status", "--refresh", "--json"])
            .output()
            .expect("retry");
        assert!(
            retry.status.success(),
            "{}",
            String::from_utf8_lossy(&retry.stderr)
        );
        let status: serde_json::Value = serde_json::from_slice(&retry.stdout).expect("JSON");
        assert_eq!(status["subject_id"], state["subject_id"]);
        assert_eq!(status["management_mode"], "advisory");
    }
}

#[test]
fn first_assignment_must_be_verified_before_default_startup() {
    let mut client = Client::new(Some(static_profile()));
    let enrollment = client.test.home().join(".config/nono/platform.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&enrollment).expect("enrollment")).expect("JSON");
    state
        .as_object_mut()
        .expect("object")
        .remove("last_policy_mode");
    fs::write(&enrollment, state.to_string()).expect("new enrollment");
    for status in [404, 503, 0] {
        if status == 0 {
            client.platform.stop();
        } else {
            client
                .platform
                .refresh_status
                .store(status, Ordering::SeqCst);
        }
        for command in ["run", "wrap"] {
            for explicit in [false, true] {
                let mut cmd = client.test.command();
                cmd.arg(command);
                if explicit {
                    cmd.args(["--profile", "default"]);
                }
                let output = cmd
                    .args(["--", "/bin/echo", "MUST_NOT_RUN"])
                    .output()
                    .expect("launch");
                assert!(
                    !output.status.success(),
                    "{command}: HTTP {status}, explicit: {explicit}"
                );
                assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
                assert!(String::from_utf8_lossy(&output.stderr).contains("platform policy"));
                assert!(String::from_utf8_lossy(&output.stderr).contains("Session not started."));
            }
        }
    }
}

fn sessions(client: &Client) -> Vec<serde_json::Value> {
    fs::read_dir(client.test.state().join("nono/sessions"))
        .expect("sessions")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .map(|path| {
            serde_json::from_slice(&fs::read(path).expect("session")).expect("session JSON")
        })
        .collect()
}

fn policy_event(client: &Client, session: &serde_json::Value) -> serde_json::Value {
    let dir = client
        .test
        .audit_root()
        .join(session["session_id"].as_str().expect("session ID"));
    let events = fs::read_to_string(dir.join(nono::audit::AUDIT_EVENTS_FILENAME)).expect("audit");
    assert!(
        nono::audit::verify_audit_log(&dir, None)
            .expect("audit integrity")
            .records_verified
    );
    events
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("event"))
        .find(|record| record["event"]["type"] == "platform_policy")
        .expect("policy event")["event"]
        .clone()
}

#[test]
fn run_and_shell_persist_input_sources_in_session_and_audit() {
    for subcommand in ["run", "shell"] {
        let client = Client::new(Some(static_profile()));
        let mut command = client.test.command();
        command.arg(subcommand).env("NONO_BLOCK_NET", "false");
        if subcommand == "run" {
            command.args([
                "--no-rollback",
                "--skip-dir",
                "private-skip-value",
                "--no-diagnostics",
                "--",
                "/bin/echo",
            ]);
        } else {
            command.args(["--shell", "/bin/sh"]);
        }
        let output = command.output().expect("launch");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let records = sessions(&client);
        assert_eq!(records.len(), 1);
        let session = &records[0];
        assert_eq!(
            session["policy"]["override_sources"]["block-net"], "environment",
            "{subcommand}: {}",
            session["policy"]
        );
        let event = policy_event(&client, session);
        assert_eq!(
            event["override_sources"],
            session["policy"]["override_sources"]
        );
        assert!(
            event["overrides"]
                .as_array()
                .expect("names")
                .contains(&json!("block-net"))
        );
        if subcommand == "run" {
            assert_eq!(event["override_sources"]["skip-dir"], "command_line");
            assert!(event["override_sources"].get("no-rollback").is_none());
            assert!(!event.to_string().contains("private-skip-value"));
        }
    }
}

#[test]
fn no_audit_remains_available_and_records_only_local_session_attribution() {
    for advisory in [true, false] {
        let client = Client::new(advisory.then(static_profile));
        let output = client
            .test
            .command()
            .args(["run", "--no-audit", "--no-diagnostics", "--", "/bin/echo"])
            .output()
            .expect("run");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let records = sessions(&client);
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0]["policy"]["override_sources"]["no-audit"],
            "command_line"
        );
        assert!(!client.test.audit_root().exists());
    }
}

#[test]
fn detached_launch_reparses_cli_and_environment_sources() {
    let client = Client::new(Some(static_profile()));
    let mut command = client.test.command();
    let mut policy = static_profile();
    policy["workdir"] = json!({"access":"readwrite"});
    let profile = client.test.workspace().join("local-profile.json");
    fs::write(&profile, policy.to_string()).expect("profile");
    let output = command
        .env("NONO_PROFILE", &profile)
        .args([
            "run",
            "--detach",
            "--name",
            "provenance",
            "--no-rollback",
            "--no-diagnostics",
            "--block-net",
            "--",
            "/bin/sleep",
            "5",
        ])
        .output()
        .expect("detached launch");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let records = sessions(&client);
    let id = records.first().expect("session")["session_id"]
        .as_str()
        .expect("ID")
        .to_string();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let records = sessions(&client);
        let session = records
            .iter()
            .find(|record| record["session_id"] == id)
            .expect("session");
        if session["status"] != "running" {
            assert_eq!(
                session["policy"]["override_sources"]["profile"],
                "environment"
            );
            assert_eq!(
                session["policy"]["override_sources"]["block-net"],
                "command_line"
            );
            assert!(
                session["policy"]["override_sources"]
                    .get("detached")
                    .is_none()
            );
            assert!(session["policy"]["override_sources"].get("name").is_none());
            let event = policy_event(&client, session);
            assert_eq!(
                event["override_sources"],
                session["policy"]["override_sources"]
            );
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "detached session did not finish"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn obsolete_cache_versions_cannot_disable_managed_startup() {
    let mut client = Client::new(Some(static_profile()));
    let corrupt = |client: &Client| {
        let mut cache: serde_json::Value =
            serde_json::from_slice(&fs::read(&client.cache).expect("cache")).expect("JSON");
        cache["response"]["payload"] = URL_SAFE_NO_PAD
            .encode(br#"{"protocol_version":"obsolete"}"#)
            .into();
        fs::write(&client.cache, cache.to_string()).expect("obsolete cache");
    };
    client
        .test
        .wrap()
        .exec(Argv::new("/bin/cat").arg(&client.allowed))
        .assert_success("initial bundle");
    corrupt(&client);
    client
        .test
        .wrap()
        .exec(Argv::new("/bin/cat").arg(&client.allowed))
        .assert_success("fresh canonical delivery replaces obsolete cache");
    corrupt(&client);
    client.platform.stop();
    client
        .test
        .wrap()
        .exec(Argv::new("/bin/echo").arg("must not execute"))
        .assert_failure("obsolete cache cannot erase the remembered mode");
}

#[test]
fn file_bundle_delivery_runs_from_a_verified_readable_cache() {
    let client = Client::new(Some(static_profile()));
    for _ in 0..2 {
        client
            .test
            .wrap()
            .exec(Argv::new("/bin/cat").arg(&client.allowed))
            .assert_success("v2 policy grants the assigned file")
            .assert_stdout_contains("ASSIGNED_ACCESS");
    }
    client
        .test
        .wrap()
        .exec(Argv::new("/bin/cat").arg(&client.denied))
        .assert_failure("v2 policy denies ungranted files");
    let cache: serde_json::Value =
        serde_json::from_slice(&fs::read(&client.cache).expect("cache")).expect("JSON");
    assert_eq!(cache["response"]["bundle"]["files"], json!({}));
    let directory = cached_bundle_directory(&client);
    assert!(directory.join("policy.json").is_file());
    fs::write(directory.join("policy.json"), "{}").expect("tamper");
    client
        .test
        .wrap()
        .exec(Argv::new("/bin/cat").arg(&client.allowed))
        .assert_failure("modified cache is rejected before launch")
        .assert_stderr_contains("policy.json")
        .assert_stderr_contains("size differs from the signed inventory")
        .assert_stderr_contains("Session not started.")
        .assert_stdout_lacks("ASSIGNED_ACCESS");
}

#[test]
fn bundle_verification_logs_context_without_policy_contents_or_signatures() {
    let mut profile = static_profile();
    profile["meta"]["description"] = json!("POLICY_CONTENT_SHOULD_NOT_BE_LOGGED");
    let client = Client::new(Some(profile));
    let log = client.test.root().join("verification.log");
    let run = || {
        client
            .test
            .command()
            .env(
                "RUST_LOG",
                "nono::platform_policy=debug,nono::profile::bundle::files=debug",
            )
            .arg("--log-file")
            .arg(&log)
            .args(["wrap", "--", "/bin/echo", "MUST_NOT_RUN_AFTER_TAMPERING"])
            .output()
            .expect("launch")
    };
    assert!(run().status.success());
    let cache: serde_json::Value =
        serde_json::from_slice(&fs::read(&client.cache).expect("cache")).expect("JSON");
    let directory = cached_bundle_directory(&client);
    fs::write(directory.join("policy.json"), "{}").expect("tamper");
    let rejected = run();
    assert!(!rejected.status.success());
    assert!(!String::from_utf8_lossy(&rejected.stdout).contains("MUST_NOT_RUN_AFTER_TAMPERING"));
    let output = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        output.contains("policy.json") && output.contains("Session not started."),
        "{output}"
    );
    let logged = fs::read_to_string(log).expect("log");
    for expected in [
        "Requesting platform policy",
        "Received platform policy response",
        "Verified fresh platform policy assignment",
        "Reading cached platform bundle",
        "Verified platform bundle signature and complete file inventory",
        "Bundle file verification failed",
        "policy.json",
        "Platform policy startup rejected; session not started",
    ] {
        assert!(logged.contains(expected), "missing {expected}: {logged}");
    }
    for secret in [
        "POLICY_CONTENT_SHOULD_NOT_BE_LOGGED",
        cache["response"]["payload"].as_str().expect("payload"),
        cache["response"]["signature"].as_str().expect("signature"),
        cache["response"]["bundle"]["signature"]["dsseEnvelope"]["payload"]
            .as_str()
            .expect("inventory"),
    ] {
        assert!(
            !logged.contains(secret),
            "policy contents or signature leaked to logs"
        );
    }
}

#[test]
fn complete_pack_is_cached_without_wiring_and_every_asset_is_verified() {
    let client = Client::with_pack(Some(static_profile()), true);
    client
        .test
        .wrap()
        .exec(Argv::new("/bin/cat").arg(&client.allowed))
        .assert_success("complete pack delivery")
        .assert_stdout_contains("ASSIGNED_ACCESS");
    let directory = cached_bundle_directory(&client);
    let skill = directory.join("packs/acme/assets/skills/SKILL.md");
    assert_eq!(
        fs::read_to_string(&skill).expect("delivered skill"),
        "# Signed skill\n"
    );
    assert_eq!(
        fs::read_to_string(directory.join("packs/acme/assets/bundle.sig"))
            .expect("upstream signature"),
        "{\"upstream\":\"preserved\"}"
    );
    assert!(!client.test.home().join("SHOULD_NOT_BE_INSTALLED").exists());
    assert!(!client.test.home().join("HOOK_EXECUTED").exists());
    assert_eq!(
        fs::read_to_string(directory.join("packs/acme/assets/bin/hook.sh"))
            .expect("delivered hook"),
        "#!/bin/sh\nprintf '%s\\n' \"$NONO_HOOK_TYPE\" >> \"$HOME/HOOK_EXECUTED\"\n"
    );
    let original: serde_json::Value = serde_json::from_slice(
        &fs::read(directory.join("packs/acme/assets/policy.json")).expect("original pack profile"),
    )
    .expect("pack profile JSON");
    assert_eq!(
        original["session_hooks"]["before"]["script"],
        "$PACK_DIR/bin/hook.sh"
    );
    assert_eq!(
        original["session_hooks"]["after"]["script"],
        "$PACK_DIR/bin/hook.sh"
    );
    assert_eq!(original["hooks"]["claude"]["script"], "bin/hook.sh");
    for relative in [
        "skills/SKILL.md",
        "bin/hook.sh",
        "package.json",
        "policy.json",
    ] {
        let path = directory.join("packs/acme/assets").join(relative);
        let original = fs::read(&path).expect("original asset");
        let mut changed = original.clone();
        changed[0] ^= 1; // Same size: verification must check the digest.
        fs::write(&path, changed).expect("tamper");
        for mode in ["run", "wrap"] {
            let output = client
                .test
                .command()
                .args([mode, "--", "/bin/echo", "MUST_NOT_RUN"])
                .output()
                .expect("tampered startup");
            assert!(!output.status.success(), "{mode}: {relative}");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                error.contains(&format!("packs/acme/assets/{relative}")),
                "{error}"
            );
            assert!(error.contains("Session not started."), "{error}");
            assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
            assert!(!client.test.home().join("HOOK_EXECUTED").exists());
            assert!(!client.test.home().join("SHOULD_NOT_BE_INSTALLED").exists());
        }
        fs::write(path, original).expect("restore test asset");
    }
}

#[test]
fn delivered_hooks_stay_inactive_in_run_and_wrap_while_policy_is_enforced() {
    let client = Client::with_pack(Some(static_profile()), true);
    let hook = client
        .test
        .home()
        .join(".config/nono/packages/acme/assets/bin/hook.sh");
    let marker = client.test.home().join("HOOK_EXECUTED");
    let control = client.test.root().join("local-hook-control.json");
    fs::write(
        &control,
        json!({"session_hooks":{
            "before":{"script":hook},"after":{"script":hook}
        }})
        .to_string(),
    )
    .expect("local hook control");
    let output = client
        .test
        .command()
        .args(["run", "--no-diagnostics", "--profile"])
        .arg(&control)
        .args(["--", "/bin/echo", "LOCAL_CONTROL"])
        .output()
        .expect("local hook control");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&marker).expect("local hooks executed"),
        "before\nafter\n"
    );
    fs::remove_file(&marker).expect("clear control marker");

    for mode in ["run", "wrap"] {
        let allowed = client
            .test
            .command()
            .args([mode, "--", "/bin/cat"])
            .arg(&client.allowed)
            .output()
            .expect("managed allowed read");
        assert!(
            allowed.status.success(),
            "{}",
            String::from_utf8_lossy(&allowed.stderr)
        );
        assert!(String::from_utf8_lossy(&allowed.stdout).contains("ASSIGNED_ACCESS"));
        let denied = client
            .test
            .command()
            .args([mode, "--", "/bin/cat"])
            .arg(&client.denied)
            .output()
            .expect("managed denied read");
        assert!(!denied.status.success());
        assert!(!String::from_utf8_lossy(&denied.stdout).contains("UNGRANTED_ACCESS"));
        assert!(
            !marker.exists(),
            "{mode} must not execute either delivered session hook"
        );
        assert!(!client.test.home().join("SHOULD_NOT_BE_INSTALLED").exists());
        let directory = cached_bundle_directory(&client);
        let sources: serde_json::Value = serde_json::from_slice(
            &fs::read(directory.join("policy.json")).expect("delivered sources"),
        )
        .expect("source JSON");
        assert_eq!(sources["session_hooks"]["before"]["script"], json!(hook));
        assert_eq!(sources["session_hooks"]["after"]["script"], json!(hook));
        assert!(
            directory
                .join("packs/acme/assets/skills/SKILL.md")
                .is_file()
        );
    }
}

#[test]
fn wrap_applies_signed_bundle_and_rejects_tampering_before_execution() {
    let client = Client::new(Some(static_profile()));
    client
        .test
        .wrap()
        .exec(Argv::new("/bin/cat").arg(&client.allowed))
        .assert_success("signed group grants the assigned file")
        .assert_stdout_contains("ASSIGNED_ACCESS")
        .assert_stderr_contains("cannot deliver session audit evidence");
    client
        .test
        .wrap()
        .exec(Argv::new("/bin/cat").arg(&client.denied))
        .assert_failure("ungranted file stays inaccessible")
        .assert_stdout_lacks("UNGRANTED_ACCESS");
    let marker = client.test.workspace().join("must-not-run");
    client
        .test
        .wrap()
        .dry_run()
        .exec(Argv::new("/usr/bin/touch").arg(&marker))
        .assert_success("dry-run verifies policy without execution");
    assert!(!marker.exists());
    let mut cache: serde_json::Value =
        serde_json::from_slice(&fs::read(&client.cache).expect("cache")).expect("cache JSON");
    cache["response"]["signature"] = URL_SAFE_NO_PAD.encode([0u8; 64]).into();
    fs::write(&client.cache, cache.to_string()).expect("tamper");
    let requests = client.platform.requests.load(Ordering::SeqCst);
    for command in [
        client.test.wrap(),
        client.test.wrap().dry_run(),
        client.test.wrap().profile_name("default"),
    ] {
        command
            .exec(Argv::new("/usr/bin/touch").arg(&marker))
            .assert_failure("invalid signature fails before execution, including overrides")
            .assert_stderr_contains("platform policy");
        assert!(!marker.exists());
    }
    assert_eq!(client.platform.requests.load(Ordering::SeqCst), requests);
}

#[test]
fn wrap_refuses_managed_features_that_need_a_supervisor() {
    for extra in [
        json!({"network":{"allow_domain":["example.com"]}}),
        json!({"network":{"deny_domain":["example.com"]}}),
        json!({"security":{"capability_elevation":true}}),
        json!({"session_recording":{"required":true}}),
        json!({"command_policies":{"commands":{"echo":{"executable":"/bin/echo","from":{"session":{"sandbox":{"fs_read":["/usr/lib"]}}}}}}}),
    ] {
        let mut profile = static_profile();
        profile
            .as_object_mut()
            .expect("profile")
            .extend(extra.as_object().expect("settings").clone());
        let client = Client::new(Some(profile));
        for command in [client.test.wrap(), client.test.wrap().dry_run()] {
            command
                .exec(Argv::new("/bin/echo").arg("MUST_NOT_RUN"))
                .assert_failure("supervised settings cannot be dropped by direct exec")
                .assert_stdout_lacks("MUST_NOT_RUN")
                .assert_stderr_contains("nono run");
        }
    }
}

#[test]
fn wrap_keeps_advisory_offline_rules_and_audit_only_local_operation() {
    for advisory in [true, false] {
        let mut client = Client::new(advisory.then(static_profile));
        client
            .test
            .wrap()
            .exec(Argv::new("/bin/echo").arg("ONLINE"))
            .assert_success("online policy is fetched");
        client.platform.stop();
        let offline = client
            .test
            .wrap()
            .exec(Argv::new("/bin/echo").arg("OFFLINE"));
        if advisory {
            offline
                .assert_failure("advisory defaults require fresh policy")
                .assert_stdout_lacks("OFFLINE");
            client
                .test
                .wrap()
                .profile_name("default")
                .exec(Argv::new("/bin/echo").arg("EXPLICIT_LOCAL"))
                .assert_success("an explicit advisory override remains available offline");
        } else {
            offline.assert_success("audit-only local operation remains available offline");
        }
    }
}

#[test]
fn confirmed_unenrollment_disables_startup_and_retains_identity_for_reactivation() {
    let client = Client::new(None);
    let enrollment = client.test.home().join(".config/nono/platform.json");
    let before: serde_json::Value =
        serde_json::from_slice(&fs::read(&enrollment).expect("state")).expect("JSON");
    for _ in 0..2 {
        let output = client
            .test
            .command()
            .args(["platform", "unenroll"])
            .output()
            .expect("unenroll");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("platform access disabled"));
    }
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&enrollment).expect("state")).expect("JSON");
    assert_eq!(stored["unenrolled"], true);
    assert_eq!(stored["unenrollment_confirmed"], true);
    assert_eq!(stored["subject_id"], before["subject_id"]);
    assert_eq!(stored["key_ref"], before["key_ref"]);
    let output = client
        .test
        .command()
        .args(["platform", "status", "--json"])
        .output()
        .expect("status");
    assert!(output.status.success());
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(status["enrolled"], false);
    assert_eq!(status["enrollment_status"], "unenrolled");
    assert!(status["policy_assignment"].is_null());
    let deleted = client
        .test
        .command()
        .args(["platform", "unenroll", "--delete-key"])
        .output()
        .expect("delete key after confirmed unenrollment");
    assert!(
        deleted.status.success(),
        "{}",
        String::from_utf8_lossy(&deleted.stderr)
    );
    assert!(!client.test.root().join("device-key").exists());
    let retained: serde_json::Value =
        serde_json::from_slice(&fs::read(&enrollment).expect("retained state")).expect("JSON");
    assert_eq!(retained["unenrolled"], true);
    assert_eq!(retained["key_ref"], before["key_ref"]);
    for kind in ["run", "wrap"] {
        let output = client
            .test
            .command()
            .args([
                kind,
                "--profile",
                "default",
                "--",
                "/bin/echo",
                "MUST_NOT_RUN",
            ])
            .output()
            .expect("launch");
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("device is unenrolled"));
    }
}

#[test]
fn purge_local_works_offline_after_confirmed_unenrollment_and_can_run_again() {
    let mut client = Client::new(None);
    let enrollment = client.test.home().join(".config/nono/platform.json");
    let policy = client.test.state().join("nono/platform-policy");
    let policy_records = || fs::read_dir(&policy).map_or(0, |entries| entries.count());
    let unenroll = |extra: &[&str]| {
        let output = client
            .test
            .command()
            .args(["platform", "unenroll"])
            .args(extra)
            .output()
            .expect("unenroll");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    assert!(unenroll(&[]).contains("platform access disabled"));
    assert_eq!(policy_records(), 1);
    client.platform.stop();
    let purged = unenroll(&["--purge-local"]);
    assert!(purged.contains("Local records"));
    assert!(purged.contains("not created by nono"));
    assert!(unenroll(&["--purge-local"]).contains("Not enrolled with a platform."));
    assert!(!enrollment.exists());
    assert!(
        client.test.root().join("device-key").exists(),
        "a key file the user supplied to enroll is not nono's to delete"
    );
    assert_eq!(policy_records(), 0);
}

#[test]
fn token_enrollment_after_purge_needs_no_manual_cleanup() {
    let client = Client::new(None);
    let state: serde_json::Value = serde_json::from_slice(
        &fs::read(client.test.home().join(".config/nono/platform.json")).expect("enrollment"),
    )
    .expect("JSON");
    let blocked = token_enroll(&client, &state, &[]);
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("unenroll --purge-local"));
    let purged = client
        .test
        .command()
        .args(["platform", "unenroll", "--purge-local"])
        .output()
        .expect("purge");
    assert!(
        purged.status.success(),
        "{}",
        String::from_utf8_lossy(&purged.stderr)
    );
    let enrolled = token_enroll(&client, &state, &[]);
    assert!(
        enrolled.status.success(),
        "{}",
        String::from_utf8_lossy(&enrolled.stderr)
    );
    assert!(String::from_utf8_lossy(&enrolled.stdout).contains("Device enrolled"));
}

#[test]
fn blocked_enrollment_names_the_purge_while_its_platform_is_offline() {
    let mut client = Client::new(None);
    let state: serde_json::Value = serde_json::from_slice(
        &fs::read(client.test.home().join(".config/nono/platform.json")).expect("enrollment"),
    )
    .expect("JSON");
    client.platform.stop();
    let blocked = token_enroll(&client, &state, &[]);
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("unenroll --purge-local"));
}

#[test]
fn deleting_a_key_with_queued_audit_requires_local_only() {
    let client = Client::new(None);
    let enrollment = client.test.home().join(".config/nono/platform.json");
    let key = client.test.root().join("device-key");
    let output = client
        .test
        .command()
        .args(["run", "--profile", "default", "--", "/bin/echo", "QUEUED"])
        .output()
        .expect("run");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let refused = client
        .test
        .command()
        .args(["platform", "unenroll", "--delete-key"])
        .output()
        .expect("unenroll");
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("1 queued audit sessions"));
    assert!(key.exists());
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&enrollment).expect("state")).expect("JSON");
    assert_ne!(stored["unenrolled"], true, "a refusal changes nothing");
    let abandoned = client
        .test
        .command()
        .args(["platform", "unenroll", "--delete-key", "--local-only"])
        .output()
        .expect("unenroll");
    assert!(
        abandoned.status.success(),
        "{}",
        String::from_utf8_lossy(&abandoned.stderr)
    );
    assert!(String::from_utf8_lossy(&abandoned.stdout).contains("Pending uploads"));
    assert!(!key.exists());
}

#[test]
fn human_login_does_not_remove_or_downgrade_an_enforced_device() {
    let client = Client::new(Some(static_profile()));
    client.platform.mode.store(2, Ordering::SeqCst);
    let refresh = client
        .test
        .command()
        .args(["platform", "status", "--refresh"])
        .output()
        .expect("refresh");
    assert!(refresh.status.success());
    let path = client.test.home().join(".config/nono/platform.json");
    let before = fs::read(&path).expect("state");
    let login = client
        .test
        .command()
        .args(["platform", "login", "--no-enroll", "--url"])
        .arg(
            serde_json::from_slice::<serde_json::Value>(&before).expect("JSON")["platform_url"]
                .as_str()
                .expect("origin"),
        )
        .output()
        .expect("login");
    assert!(String::from_utf8_lossy(&login.stderr).contains("authorization server"));
    assert_eq!(fs::read(&path).expect("state"), before);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&before).expect("JSON")["last_policy_mode"],
        "enforced"
    );
}

#[test]
fn advisory_local_layer_extends_the_assigned_profile_and_fails_closed_offline() {
    let mut client = Client::new(Some(static_profile()));
    let _thin = client
        .test
        .write_profile("thin", r#"{"extends":"@platform","meta":{"name":"thin"}}"#);
    let run = |client: &Client| {
        local_layer_command(&client.test, "thin")
            .args(["--", "/bin/echo", "LAYERED"])
            .output()
            .expect("run")
    };
    let output = run(&client);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let records = sessions(&client);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["policy"]["policy_source"], "platform+local");
    assert_eq!(records[0]["policy"]["management_mode"], "advisory");
    assert_eq!(records[0]["policy"]["local_profile"], "thin.json");

    // The layer never runs from a cache or without the platform assignment.
    client.platform.stop();
    let offline = run(&client);
    assert!(!offline.status.success());
    assert!(!String::from_utf8_lossy(&offline.stdout).contains("LAYERED"));
    assert!(String::from_utf8_lossy(&offline.stderr).contains("could not be refreshed"));
}

#[test]
fn profile_commands_inspect_one_verified_advisory_assignment() {
    let mut client = Client::with_sources(
        Some(json!({"meta":{"name":"assigned"}, "groups":{"include":["tenant-required"]}})),
        false,
        json!({"tenant-required":{
            "description":"required platform protection",
            "required":true,
            "deny":{"access":["/mnt/tenant-deny"]}
        }}),
    );
    let config = client.test.home().join(".config/nono");
    let profiles = config.join("profiles");
    let drafts = config.join("profile-drafts");
    fs::create_dir_all(&profiles).expect("profiles");
    fs::create_dir_all(&drafts).expect("drafts");
    let layer = r#"{"meta":{"name":"thin"},"extends":"@platform"}"#;
    fs::write(profiles.join("thin.json"), layer).expect("layer");
    fs::write(profiles.join("nested.json"), r#"{"extends":"thin"}"#).expect("nested layer");
    let command = |args: &[&str]| client.test.command().args(args).output().expect("command");
    let inspect = |args: &[&str]| {
        let before = client.platform.requests.load(Ordering::SeqCst);
        let output = command(args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(client.platform.requests.load(Ordering::SeqCst), before + 1);
        serde_json::from_slice::<serde_json::Value>(&output.stdout).expect("command JSON")
    };
    assert_eq!(
        inspect(&["profile", "validate", "thin", "--json"])["valid"],
        true
    );
    let shown = inspect(&["profile", "show", "nested", "--json"]);
    assert!(
        shown
            .to_string()
            .contains(client.allowed.to_str().expect("allowed path"))
    );
    inspect(&["profile", "diff", "thin", "nested", "--json"]);
    let listed = inspect(&["profile", "list", "--json"]);
    let nested = listed
        .as_array()
        .expect("profiles")
        .iter()
        .find(|entry| entry["name"] == "nested")
        .expect("nested profile");
    assert!(nested.get("error").is_none(), "{nested}");
    let manifest = inspect(&["profile", "show", "thin", "--format", "manifest"]);
    assert!(manifest.to_string().contains("/mnt/tenant-deny"));
    let allowed = client.allowed.to_str().expect("allowed path");
    assert_eq!(
        inspect(&["why", "--profile", "thin", "--json", "--path", allowed])["status"],
        "allowed"
    );
    assert_eq!(
        inspect(&[
            "why",
            "--profile",
            "nested",
            "--json",
            "--path",
            "/mnt/tenant-deny",
            "--lexical-profile-path"
        ])["status"],
        "denied"
    );

    let draft = layer.replace("\"thin\"", "\"promoted\"");
    fs::write(drafts.join("promoted.json"), &draft).expect("draft");
    assert_eq!(
        inspect(&["profile", "validate", "--draft", "promoted", "--json"])["valid"],
        true
    );
    let promoted = command(&["profile", "promote", "promoted", "--yes"]);
    assert!(
        promoted.status.success(),
        "{}",
        String::from_utf8_lossy(&promoted.stderr)
    );
    assert_eq!(
        fs::read_to_string(profiles.join("promoted.json")).expect("promoted"),
        draft
    );
    let generated = command(&[
        "profile",
        "init",
        "generated-layer",
        "--extends",
        "@platform",
    ]);
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    assert_eq!(
        inspect(&["profile", "validate", "generated-layer", "--json"])["valid"],
        true
    );
    let before = client.platform.requests.load(Ordering::SeqCst);
    let bundle = command(&[
        "profile",
        "show",
        profiles.join("thin.json").to_str().expect("path"),
        "--format",
        "bundle",
    ]);
    assert!(!bundle.status.success());
    assert!(String::from_utf8_lossy(&bundle.stderr).contains("cannot be exported"));
    assert_eq!(client.platform.requests.load(Ordering::SeqCst), before);

    client
        .platform
        .corrupt_response
        .store(true, Ordering::SeqCst);
    let invalid = command(&["profile", "validate", "thin", "--json"]);
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stdout).contains("signature"));
    client
        .platform
        .corrupt_response
        .store(false, Ordering::SeqCst);
    client.platform.stop();
    let offline = command(&["profile", "validate", "thin", "--json"]);
    assert!(!offline.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&offline.stdout).expect("validation JSON")["valid"],
        false
    );
    fs::write(profiles.join("local.json"), "{}").expect("standalone profile");
    assert!(
        command(&["profile", "validate", "local", "--json"])
            .status
            .success()
    );
}

fn local_layer_command(test: &NonoTest, name: &str) -> std::process::Command {
    let mut command = test.command();
    command
        .args(["run", "--no-rollback", "--no-diagnostics", "--profile"])
        .arg(test.home().join(format!("{name}.json")));
    command
}

#[test]
fn advisory_local_layer_merges_indirect_bases_and_preserves_local_binary() {
    let client = Client::new(Some(static_profile()));
    client.test.write_profile(
        "shared",
        &json!({"extends":"@platform", "filesystem":{"read_file":[client.denied]}}).to_string(),
    );
    client.test.write_profile(
        "before",
        r#"{"environment":{"set_vars":{"LAYER_ORDER":"before"}}}"#,
    );
    client.test.write_profile(
        "after",
        r#"{"environment":{"set_vars":{"LAYER_ORDER":"after"}}}"#,
    );
    client.test.write_profile(
        "thin",
        &json!({
            "meta":{"name":"thin"}, "extends":["before","shared","after"],
            "binary":"/bin/sh",
            "command_args":["-c", "printf '%s\\n' \"$LAYER_ORDER\"; cat \"$1\" \"$2\"", "probe", client.allowed, client.denied]
        }).to_string(),
    );
    // No trailing program: the selected local profile supplies its binary.
    let output = local_layer_command(&client.test, "thin")
        .output()
        .expect("run");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("after\n"), "{stdout}");
    assert!(stdout.contains("ASSIGNED_ACCESS"), "{stdout}");
    assert!(stdout.contains("UNGRANTED_ACCESS"), "{stdout}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("Platform + local layer"));
    assert_eq!(
        sessions(&client)[0]["policy"]["policy_source"],
        "platform+local"
    );
}

#[test]
fn advisory_local_layer_accepts_cli_bases_and_keeps_ungranted_paths_denied() {
    let client = Client::new(Some(static_profile()));
    let local = client.test.root().join("local.txt");
    fs::write(&local, "LOCAL_ACCESS").expect("local file");
    client
        .test
        .write_profile("thin", r#"{"meta":{"name":"thin"}}"#);
    client.test.write_profile(
        "shared",
        &json!({"filesystem":{"read_file":[local]}}).to_string(),
    );
    let output = local_layer_command(&client.test, "thin")
        .args([
            "--extends",
            "@platform",
            "--extends",
            "shared",
            "--",
            "/bin/cat",
        ])
        .arg(&client.allowed)
        .arg(&local)
        .arg(&client.denied)
        .output()
        .expect("run");
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ASSIGNED_ACCESS"), "{stdout}");
    assert!(stdout.contains("LOCAL_ACCESS"), "{stdout}");
    assert!(!stdout.contains("UNGRANTED_ACCESS"), "{stdout}");
}

/// An assignment that offers alternatives, each under `@platform/<selector>`.
fn client_with_agent_profiles() -> Client {
    Client::with_alternatives(
        Some(static_profile()),
        false,
        json!({}),
        vec![
            (
                "codex",
                json!({"meta":{"name":"codex"}, "filesystem":{"read":["$HOME/selected.txt"]}}),
            ),
            ("pi", json!({"meta":{"name":"pi"}})),
        ],
    )
}

#[test]
fn advisory_local_layer_selects_an_offered_agent_profile() {
    let client = client_with_agent_profiles();
    let selected = client.test.home().join("selected.txt");
    fs::write(&selected, "SELECTED_ACCESS").expect("selected file");
    client.test.write_profile(
        "thin",
        r#"{"extends":"@platform/codex","meta":{"name":"thin"}}"#,
    );
    let output = local_layer_command(&client.test, "thin")
        .args(["--", "/bin/cat"])
        .arg(&selected)
        .output()
        .expect("run");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("SELECTED_ACCESS"), "{stdout}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Platform + local layer"), "{stderr}");
    assert!(stderr.contains("@platform/codex"), "{stderr}");
    // Labelled by its selector and its own revision, not the default's.
    assert!(stderr.contains("codex · revision 3"), "{stderr}");
    let records = sessions(&client);
    assert_eq!(records.len(), 1);
    let policy = &records[0]["policy"];
    assert_eq!(policy["policy_source"], "platform+local");
    assert_eq!(policy["selected_selector"], "codex");
    // The report names the profile that ran, not the assignment's default, so
    // the platform cannot label the session with a profile it never used.
    assert_eq!(policy["assigned_profile"], "assigned-codex");
    assert_eq!(policy["assigned_revision"], 3);

    // The alternative replaces the assignment's own profile rather than adding
    // to it, so the default bundle's grants do not come along.
    let denied = local_layer_command(&client.test, "thin")
        .args(["--", "/bin/cat"])
        .arg(&client.allowed)
        .output()
        .expect("run");
    assert!(!denied.status.success());
    assert!(!String::from_utf8_lossy(&denied.stdout).contains("ASSIGNED_ACCESS"));

    // The assignment's own profile is still reachable, and records no selector.
    client
        .test
        .write_profile("default-layer", r#"{"extends":"@platform"}"#);
    let default = local_layer_command(&client.test, "default-layer")
        .args(["--", "/bin/cat"])
        .arg(&client.allowed)
        .output()
        .expect("run");
    assert!(
        default.status.success(),
        "{}",
        String::from_utf8_lossy(&default.stderr)
    );
    let record = sessions(&client)
        .into_iter()
        .find(|record| record["policy"]["selected_selector"].is_null())
        .expect("a session on the assignment's own profile");
    assert_eq!(record["policy"]["policy_source"], "platform+local");
    assert_eq!(record["policy"]["assigned_profile"], "assigned");
    assert_eq!(record["policy"]["assigned_revision"], 1);
}

#[test]
fn advisory_selection_fails_closed_without_a_fresh_offer() {
    let mut client = client_with_agent_profiles();
    client.test.write_profile(
        "unoffered",
        r#"{"extends":"@platform/claude-code","meta":{"name":"unoffered"}}"#,
    );
    let output = local_layer_command(&client.test, "unoffered")
        .args(["--", "/bin/echo", "MUST_NOT_RUN"])
        .output()
        .expect("run");
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("@platform/claude-code"), "{stderr}");
    assert!(stderr.contains("@platform/codex"), "{stderr}");
    assert!(stderr.contains("@platform/pi"), "{stderr}");

    // A malformed selector is refused locally and never becomes a file, a
    // sibling profile or a package reference.
    client
        .test
        .write_profile("malformed", r#"{"extends":"@platform/Codex"}"#);
    let malformed = local_layer_command(&client.test, "malformed")
        .args(["--", "/bin/echo", "MUST_NOT_RUN"])
        .output()
        .expect("run");
    assert!(!malformed.status.success());
    assert!(!String::from_utf8_lossy(&malformed.stdout).contains("MUST_NOT_RUN"));
    assert!(
        String::from_utf8_lossy(&malformed.stderr).contains("invalid platform profile selector")
    );

    // One local layer resolves one platform base: the delivered group policy
    // that governs it has to be unambiguous.
    client
        .test
        .write_profile("mixed", r#"{"extends":["@platform","@platform/codex"]}"#);
    let mixed = local_layer_command(&client.test, "mixed")
        .args(["--", "/bin/echo", "MUST_NOT_RUN"])
        .output()
        .expect("run");
    assert!(!mixed.status.success());
    assert!(String::from_utf8_lossy(&mixed.stderr).contains("one platform base"));

    // Selected profiles are never cached: an unreachable platform stops the
    // session exactly as it does for the assignment's own profile.
    client
        .test
        .write_profile("thin", r#"{"extends":"@platform/codex"}"#);
    assert!(
        local_layer_command(&client.test, "thin")
            .args(["--", "/bin/echo", "LAYERED"])
            .output()
            .expect("run")
            .status
            .success()
    );
    client.platform.stop();
    let offline = local_layer_command(&client.test, "thin")
        .args(["--", "/bin/echo", "MUST_NOT_RUN"])
        .output()
        .expect("run");
    assert!(!offline.status.success());
    assert!(!String::from_utf8_lossy(&offline.stdout).contains("MUST_NOT_RUN"));
    assert!(String::from_utf8_lossy(&offline.stderr).contains("could not be refreshed"));
}

#[test]
fn an_unavailable_selection_says_what_to_do_before_any_summary() {
    // The revision belongs to the assignment, not the local profile, so a
    // revision suffix is refused before the platform is asked for anything
    // and before a policy summary suggests the launch is going ahead.
    let client = client_with_agent_profiles();
    client
        .test
        .write_profile("pinned", r#"{"extends":["@platform/codex:r2"]}"#);
    let before = client.platform.requests.load(Ordering::SeqCst);
    let pinned = local_layer_command(&client.test, "pinned")
        .args(["--", "/bin/echo", "MUST_NOT_RUN"])
        .output()
        .expect("run");
    assert!(!pinned.status.success());
    assert!(!String::from_utf8_lossy(&pinned.stdout).contains("MUST_NOT_RUN"));
    let stderr = String::from_utf8_lossy(&pinned.stderr);
    assert!(stderr.contains("pins a revision"), "{stderr}");
    assert!(stderr.contains("\"@platform/codex\""), "{stderr}");
    assert!(!stderr.contains("Local profile override"), "{stderr}");
    assert_eq!(client.platform.requests.load(Ordering::SeqCst), before);

    // With nothing offered, the refusal says how a profile becomes offered and
    // where to check, and status says the same plainly.
    let bare = Client::new(Some(static_profile()));
    bare.test
        .write_profile("thin", r#"{"extends":"@platform/codex"}"#);
    let refused = local_layer_command(&bare.test, "thin")
        .args(["--", "/bin/echo", "MUST_NOT_RUN"])
        .output()
        .expect("run");
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("offers no alternatives"), "{stderr}");
    assert!(stderr.contains("an administrator adds it"), "{stderr}");
    assert!(
        stderr.contains("nono platform status --refresh"),
        "{stderr}"
    );
    let status = bare
        .test
        .command()
        .args(["platform", "status", "--refresh"])
        .output()
        .expect("status");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
    assert!(text.contains("none offered by this assignment"), "{text}");
}

fn direct_platform_command(test: &NonoTest, base: &str) -> std::process::Command {
    let mut command = test.command();
    command.args([
        "run",
        "--no-rollback",
        "--no-diagnostics",
        "--profile",
        base,
    ]);
    command
}

#[test]
fn advisory_device_runs_an_assigned_profile_directly() {
    // `--profile @platform/<selector>` runs the offered profile with no local
    // file, and `--profile @platform` runs the assignment's own profile.
    let client = client_with_agent_profiles();
    let selected = client.test.home().join("selected.txt");
    fs::write(&selected, "SELECTED_ACCESS").expect("selected file");
    let output = direct_platform_command(&client.test, "@platform/codex")
        .args(["--", "/bin/cat"])
        .arg(&selected)
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("SELECTED_ACCESS"));
    assert!(stderr.contains("codex · revision 3"), "{stderr}");
    assert!(stderr.contains("@platform/codex"), "{stderr}");
    assert!(!stderr.contains("Platform + local layer"), "{stderr}");
    assert!(!stderr.contains("Overrides"), "{stderr}");
    let records = sessions(&client);
    assert_eq!(records.len(), 1);
    let policy = &records[0]["policy"];
    assert_eq!(policy["policy_source"], "platform");
    assert_eq!(policy["selected_selector"], "codex");
    assert_eq!(policy["assigned_profile"], "assigned-codex");
    assert_eq!(policy["assigned_revision"], 3);
    assert_eq!(policy["overrides"], json!([]));

    let default = direct_platform_command(&client.test, "@platform")
        .args(["--", "/bin/cat"])
        .arg(&client.allowed)
        .output()
        .expect("run");
    assert!(
        default.status.success(),
        "{}",
        String::from_utf8_lossy(&default.stderr)
    );
    assert!(String::from_utf8_lossy(&default.stdout).contains("ASSIGNED_ACCESS"));
    let record = sessions(&client)
        .into_iter()
        .find(|record| record["policy"]["selected_selector"].is_null())
        .expect("a session on the assignment's own profile");
    assert_eq!(record["policy"]["policy_source"], "platform");
    assert_eq!(record["policy"]["assigned_profile"], "assigned");

    // Inspection reads the same name the same way, through the verified offer.
    let inspect = |args: &[&str]| client.test.command().args(args).output().expect("inspect");
    let shown = inspect(&["profile", "show", "@platform/codex"]);
    assert!(
        shown.status.success(),
        "{}",
        String::from_utf8_lossy(&shown.stderr)
    );
    let selected_path = selected.to_string_lossy().into_owned();
    let allowed_path = client.allowed.to_string_lossy().into_owned();
    let why = |path: &str| {
        let output = inspect(&["why", "--profile", "@platform/codex", "--path", path]);
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    assert!(why(&selected_path).contains("ALLOWED"));
    assert!(why(&allowed_path).contains("DENIED"));
    let unoffered = inspect(&["profile", "show", "@platform/claude-code"]);
    assert!(!unoffered.status.success());
    assert!(String::from_utf8_lossy(&unoffered.stderr).contains("does not offer"));
    let before = client.platform.requests.load(Ordering::SeqCst);
    let bundle = inspect(&["profile", "show", "@platform/codex", "--format", "bundle"]);
    assert!(!bundle.status.success());
    assert!(String::from_utf8_lossy(&bundle.stderr).contains("depends on a device assignment"));
    assert_eq!(client.platform.requests.load(Ordering::SeqCst), before);
}

#[test]
fn a_direct_platform_profile_fails_closed() {
    let mut client = client_with_agent_profiles();
    let refused = |client: &Client, args: &[&str]| {
        let output = direct_platform_command(&client.test, args[0])
            .args(&args[1..])
            .args(["--", "/bin/echo", "MUST_NOT_RUN"])
            .output()
            .expect("run");
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
        String::from_utf8_lossy(&output.stderr).into_owned()
    };

    let unoffered = refused(&client, &["@platform/claude-code"]);
    assert!(unoffered.contains("does not offer"), "{unoffered}");
    assert!(unoffered.contains("@platform/codex"), "{unoffered}");

    // A revision suffix and an added layer are refused before any request.
    let before = client.platform.requests.load(Ordering::SeqCst);
    let pinned = refused(&client, &["@platform/codex:r2"]);
    assert!(pinned.contains("pins a revision"), "{pinned}");
    assert!(pinned.contains("\"@platform/codex\""), "{pinned}");
    let layered = refused(&client, &["@platform/codex", "--extends", "default"]);
    assert!(
        layered.contains("runs the assigned profile as delivered"),
        "{layered}"
    );
    assert_eq!(client.platform.requests.load(Ordering::SeqCst), before);

    // Enforced mode still refuses `--profile`, platform or not.
    client.platform.mode.store(2, Ordering::SeqCst);
    let enforced = refused(&client, &["@platform"]);
    assert!(
        enforced.contains("--profile is not permitted"),
        "{enforced}"
    );

    // Never a cached or local fallback.
    client.platform.mode.store(1, Ordering::SeqCst);
    assert!(
        direct_platform_command(&client.test, "@platform/codex")
            .args(["--", "/bin/echo", "DIRECT"])
            .output()
            .expect("run")
            .status
            .success()
    );
    client.platform.stop();
    let offline = refused(&client, &["@platform/codex"]);
    assert!(
        offline.contains("platform policy startup failed"),
        "{offline}"
    );
}

#[test]
fn a_tampered_alternative_fails_verification_before_the_command_runs() {
    let client = client_with_agent_profiles();
    client
        .test
        .write_profile("thin", r#"{"extends":"@platform/codex"}"#);
    client
        .test
        .write_profile("default-layer", r#"{"extends":"@platform"}"#);
    let run = |name: &str, argument: &str| {
        local_layer_command(&client.test, name)
            .args(["--", "/bin/echo", argument])
            .output()
            .expect("run")
    };
    // The alternative runs while its bundle is intact, so the refusal below is
    // the tampering and not some unrelated failure.
    assert!(run("thin", "LAYERED").status.success());

    client
        .platform
        .tamper_selected
        .store(true, Ordering::SeqCst);
    let output = run("thin", "MUST_NOT_RUN");
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
    // Named explicitly: passing here has to mean the digest was checked, not
    // that the tampering happened to leave the bytes unchanged.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("bundle verification failed"), "{stderr}");
    assert!(stderr.contains("policy.json"), "{stderr}");

    // A selected bundle is bound by its own entry's content_digest, so only the
    // tampered alternative is refused: the assignment's own profile still runs.
    assert!(run("default-layer", "DEFAULT").status.success());
    assert!(!run("thin", "MUST_NOT_RUN").status.success());
}

#[test]
fn platform_status_lists_the_profiles_a_device_may_select() {
    let client = client_with_agent_profiles();
    let status = |client: &Client| {
        let output = client
            .test
            .command()
            .args(["platform", "status", "--refresh"])
            .output()
            .expect("status");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };
    let text = status(&client);
    assert!(text.contains("Alternatives"), "{text}");
    assert!(text.contains("codex, pi"), "{text}");
    assert!(text.contains("@platform/<selector>"), "{text}");

    // Selection is advisory-only; an enforced device is offered nothing.
    client.platform.mode.store(2, Ordering::SeqCst);
    let enforced = status(&client);
    assert!(!enforced.contains("Alternatives"), "{enforced}");
}

#[test]
fn a_named_platform_base_is_device_specific_but_authored_and_inspected_locally() {
    let client = client_with_agent_profiles();
    let source = client.test.root().join("named-layer.json");
    fs::write(
        &source,
        r#"{"extends":"@platform/codex","meta":{"name":"named"}}"#,
    )
    .expect("layer");
    // A bundle export must stay self-contained: a named alternative is as
    // device-specific as the assignment's own profile.
    let before = client.platform.requests.load(Ordering::SeqCst);
    let bundle = client
        .test
        .command()
        .args(["profile", "show"])
        .arg(&source)
        .args(["--format", "bundle"])
        .output()
        .expect("export");
    assert!(!bundle.status.success());
    let stderr = String::from_utf8_lossy(&bundle.stderr);
    assert!(stderr.contains("cannot be exported"), "{stderr}");
    assert!(stderr.contains("@platform/codex"), "{stderr}");
    assert_eq!(client.platform.requests.load(Ordering::SeqCst), before);

    // A layer can be authored before the device knows the offer, and a
    // malformed selector is refused at authoring time.
    let init = |name: &str, base: &str| {
        client
            .test
            .command()
            .args(["profile", "init", name, "--extends", base])
            .output()
            .expect("init")
    };
    let generated = init("codex-layer", "@platform/codex");
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let malformed = init("bad-layer", "@platform/Codex");
    assert!(!malformed.status.success());
    assert!(
        String::from_utf8_lossy(&malformed.stderr).contains("invalid platform profile selector")
    );

    // Inspection resolves the alternative through one fresh verified refresh.
    let before = client.platform.requests.load(Ordering::SeqCst);
    let validated = client
        .test
        .command()
        .args(["profile", "validate", "codex-layer", "--json"])
        .output()
        .expect("validate");
    assert!(
        validated.status.success(),
        "{}",
        String::from_utf8_lossy(&validated.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&validated.stdout).expect("validation JSON")["valid"],
        true
    );
    assert_eq!(client.platform.requests.load(Ordering::SeqCst), before + 1);
}

#[test]
fn platform_base_requires_enrollment_and_advisory_assignment() {
    let unenrolled = nono_test!("platform-base-unenrolled");
    let audit_only = Client::new(None);
    let enforced = Client::new(Some(static_profile()));
    enforced.platform.mode.store(2, Ordering::SeqCst);
    for (test, reason) in [
        (&unenrolled, "requires advisory mode"),
        (&audit_only.test, "requires advisory mode"),
        (&enforced.test, "enforced platform policy"),
    ] {
        test.write_profile("thin", r#"{"extends":"@platform"}"#);
        let output = local_layer_command(test, "thin")
            .args(["--", "/bin/echo", "MUST_NOT_RUN"])
            .output()
            .expect("run");
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(reason),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // Naming the base directly fails for the same reason, never as a file.
        let direct = direct_platform_command(test, "@platform/codex")
            .args(["--", "/bin/echo", "MUST_NOT_RUN"])
            .output()
            .expect("run");
        assert!(!direct.status.success());
        let stderr = String::from_utf8_lossy(&direct.stderr);
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!stderr.contains("No such file"), "{stderr}");
        let validation = test
            .command()
            .args(["profile", "validate", "--json"])
            .arg(test.home().join("thin.json"))
            .output()
            .expect("validate");
        assert!(!validation.status.success());
        let report: serde_json::Value =
            serde_json::from_slice(&validation.stdout).expect("validation JSON");
        assert_eq!(report["valid"], false);
        assert!(
            report["errors"].to_string().contains("advisory"),
            "{report}"
        );
    }
}

#[test]
fn advisory_local_layer_disables_plain_profile_hooks_and_refuses_missing_packs() {
    let client = Client::new(Some(static_profile()));
    let hook = client.test.root().join("hook.sh");
    let marker = client.test.root().join("HOOK_EXECUTED");
    fs::write(&hook, format!("touch '{}'\n", marker.display())).expect("hook");
    client.test.write_profile(
        "thin",
        &json!({
            "extends":"@platform",
            "session_hooks":{"before":{"script":hook},"after":{"script":hook}}
        })
        .to_string(),
    );
    let output = local_layer_command(&client.test, "thin")
        .args(["--", "/bin/echo", "LAYERED"])
        .output()
        .expect("run");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!marker.exists());

    for profile in [
        r#"{"extends":"@platform","packs":["acme/missing"]}"#,
        r#"{"extends":["acme/missing","@platform"]}"#,
    ] {
        client.test.write_profile("thin", profile);
        let output = local_layer_command(&client.test, "thin")
            .args(["--", "/bin/echo", "MUST_NOT_RUN"])
            .output()
            .expect("run");
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("nono pull acme/missing"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
    }
}

#[test]
fn advisory_local_layer_cannot_exclude_delivered_required_groups() {
    let client = Client::with_sources(
        Some(
            json!({"meta":{"name":"required-group"}, "groups":{"include":["tenant-required"]}, "network":{"block":true}}),
        ),
        false,
        json!({"tenant-required":{"description":"required protection", "required":true}}),
    );
    client.test.write_profile(
        "exclusions",
        r#"{"groups":{"exclude":["tenant-required"]}}"#,
    );
    for bases in [json!("@platform"), json!(["@platform", "exclusions"])] {
        let mut profile = json!({"extends":bases});
        if bases.is_string() {
            profile["groups"] = json!({"exclude":["tenant-required"]});
        }
        client.test.write_profile("thin", &profile.to_string());
        let output = local_layer_command(&client.test, "thin")
            .args(["--", "/bin/echo", "MUST_NOT_RUN"])
            .output()
            .expect("run");
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Cannot exclude required groups"),
            "{stderr}"
        );
        assert!(stderr.contains("tenant-required"), "{stderr}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("MUST_NOT_RUN"));
        let validation = client
            .test
            .command()
            .args(["profile", "validate", "--json"])
            .arg(client.test.home().join("thin.json"))
            .output()
            .expect("validate");
        assert!(!validation.status.success());
        assert!(
            String::from_utf8_lossy(&validation.stdout).contains("Cannot exclude required groups")
        );
    }
}
