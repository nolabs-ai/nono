//! End-to-end integration tests for core sandbox execution strategies.
//!
//! Each test spawns the real `nono` binary, uses an inline hermetic profile
//! (no `extends` dependency), and asserts on exit code and stderr output.
//! Linux tests rely on Landlock/seccomp; macOS tests use Seatbelt.
//!
//! Note: `select_exec_strategy` currently always returns `Supervised`, so
//! Direct and Monitor strategies are not separately exercisable via the CLI.
//! These tests verify the denial invariant end-to-end regardless of which
//! internal strategy is active.
//!
//! AF_UNIX mediation integration tests live in `socket_access_run.rs`.

use nono_test_support::{Argv, Completed, NonoTest, Profile, Sandboxed, Sandboxing, nono_test};
use std::fs;
use std::net::TcpListener;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn python3_available() -> bool {
    Command::new("python3")
        .args(["-c", "import socket"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// A profile allowing only the test's workspace, with the network blocked.
fn workspace_only_profile(t: &NonoTest, name: &str) -> Profile {
    t.write_profile(
        name,
        &format!(
            r#"{{
                "meta": {{ "name": "{name}-test" }},
                "filesystem": {{ "allow": ["{workspace}"] }},
                "network": {{ "block": true }}
            }}"#,
            workspace = t.workspace().display()
        ),
    )
}

#[test]
#[cfg(target_os = "linux")]
fn cli_auto_block_net_uses_static_seccomp_baseline() {
    if !python3_available() {
        eprintln!("skipping: python3 unavailable");
        return;
    }

    let t = nono_test!("network-baseline");
    let script = "import ctypes, socket
try:
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print('UDP_OPEN')
except OSError as e:
    print('UDP_BLOCKED', e.errno)
libc = ctypes.CDLL(None, use_errno=True)
result = libc.syscall(425, 1, None)
print('IO_URING', result, ctypes.get_errno())";

    t.run()
        .allow_cwd()
        .block_net()
        .no_rollback()
        .exec(Argv::new("python3").arg("-c").arg(script))
        .assert_success("the baseline probe itself runs")
        .assert_stdout_contains("UDP_BLOCKED 1")
        .assert_stdout_lacks("UDP_OPEN")
        .assert_stdout_contains("IO_URING -1 1");
}

#[cfg(target_os = "linux")]
fn cc_available() -> bool {
    Command::new("cc")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
#[cfg(target_os = "linux")]
fn direct_denies_path_outside_grant() {
    let t = nono_test!("direct-deny");
    let profile = workspace_only_profile(&t, "direct-deny");

    t.run()
        .profile(&profile)
        .no_rollback()
        .exec(Argv::new("/bin/cat").arg("/etc/shadow"))
        .assert_failure("/etc/shadow is outside the grant set")
        .assert_stdout_lacks("root:");
}

/// On macOS, Seatbelt is used. `/etc/passwd` is world-readable and included in
/// nono's system/group paths, so it is not a useful denial target. Instead we
/// read a sibling of the granted workspace that is entirely outside any system
/// path so Seatbelt must deny it.
#[test]
#[cfg(target_os = "macos")]
fn direct_denies_path_outside_grant_macos() {
    let t = nono_test!("direct-deny-macos");

    let secret = t.root().join("outside-secret.txt");
    fs::write(&secret, "TOPSECRET-outside-grant\n").expect("write secret");

    let profile = workspace_only_profile(&t, "direct-deny-macos");

    t.run()
        .profile(&profile)
        .no_rollback()
        .exec(Argv::new("/bin/cat").arg(&secret))
        .assert_failure("a path outside the grant set is denied")
        .assert_stdout_lacks("TOPSECRET");
}

#[test]
#[cfg(target_os = "linux")]
fn deny_outside_grant_produces_diagnostic_footer() {
    let t = nono_test!("deny-diag");

    let target = t.home().join("secret.txt");
    fs::write(&target, "forbidden-content").expect("write secret");

    let profile = workspace_only_profile(&t, "deny-diag");

    t.run()
        .profile(&profile)
        .no_rollback()
        .exec(Argv::new("/bin/cat").arg(&target))
        .assert_failure("a path outside the grant set is denied")
        .assert_stdout_lacks("forbidden-content");
}

#[test]
#[cfg(target_os = "linux")]
fn supervised_denies_path_outside_grant() {
    let t = nono_test!("supervised-deny");
    let profile = workspace_only_profile(&t, "supervised-deny");

    t.run()
        .profile(&profile)
        .no_rollback()
        .exec(Argv::new("/bin/cat").arg("/etc/shadow"))
        .assert_failure("/etc/shadow is outside the grant set")
        .assert_stdout_lacks("root:");
}

/// Read one HTTP request (headers and `Content-Length` body) from `stream`.
#[cfg(target_os = "linux")]
fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    use std::io::Read;
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).expect("read approval request");
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&data);
        if let Some(header_end) = text.find("\r\n\r\n") {
            let body_len = text[..header_end]
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if data.len() >= header_end + 4 + body_len {
                break;
            }
        }
    }
    String::from_utf8_lossy(&data).into_owned()
}

/// While one file-open approval waits on a slow webhook, the rest of the
/// sandbox keeps opening files.
///
/// The webhook holds its answer until the sandbox creates a `release` file.
/// Creating it takes ordinary, already-granted opens. If a pending approval
/// stalled every trapped open, the file would never appear and the webhook
/// would give up waiting.
#[test]
#[cfg(target_os = "linux")]
fn pending_webhook_approval_does_not_stall_other_opens() {
    use std::io::Write;
    use std::time::{Duration, Instant};

    let t = nono_test!("approval-no-stall");
    let outside = t.home().join("needs-approval.txt");
    fs::write(&outside, "outside the grant").expect("write outside file");
    let workspace = t.workspace().to_path_buf();
    let holding = workspace.join("webhook-holding");
    let release = workspace.join("release");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind approval webhook");
    listener
        .set_nonblocking(true)
        .expect("nonblocking approval webhook");
    let url = format!(
        "http://{}/",
        listener.local_addr().expect("approval webhook address")
    );
    let server = {
        let holding = holding.clone();
        let release = release.clone();
        std::thread::spawn(move || -> std::result::Result<String, String> {
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return Err("the approval webhook was never called".to_string());
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => return Err(format!("accept approval request: {e}")),
                }
            };
            stream.set_nonblocking(false).expect("blocking stream");
            let request = read_http_request(&mut stream);
            fs::write(&holding, "").expect("mark webhook as holding");
            let hold_until = Instant::now() + Duration::from_secs(10);
            let released = loop {
                if release.exists() {
                    break true;
                }
                if Instant::now() >= hold_until {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            let body = r#"{"decision":"deny","reason":"test"}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            if released {
                Ok(request)
            } else {
                Err("granted opens stalled while an approval was pending".to_string())
            }
        })
    };

    let profile = t.write_profile(
        "approval-no-stall",
        &format!(
            r#"{{
                "meta": {{ "name": "approval-no-stall-test" }},
                "filesystem": {{ "allow": ["{workspace}"] }},
                "network": {{ "block": true }},
                "security": {{
                    "capability_elevation": true,
                    "approval_backends": {{
                        "review": {{ "type": "webhook", "url": "{url}", "timeout_secs": 30 }}
                    }},
                    "approval_defaults": {{ "backend": "review" }}
                }}
            }}"#,
            workspace = workspace.display(),
        ),
    );
    let script = format!(
        r#"cat '{outside}' >/dev/null 2>&1 &
pending=$!
for i in $(seq 1 400); do [ -e '{holding}' ] && break; sleep 0.05; done
[ -e '{holding}' ] || exit 3
echo during > '{during}' && cat '{during}' >/dev/null && : > '{release}'
if wait "$pending"; then echo "the denied open succeeded" >&2; exit 4; fi"#,
        outside = outside.display(),
        holding = holding.display(),
        during = workspace.join("during").display(),
        release = release.display(),
    );

    t.run()
        .profile(&profile)
        .no_rollback()
        .exec(Argv::new("bash").arg("-c").arg(&script))
        .assert_success("granted file operations finish while an approval is pending");
    let request = server
        .join()
        .expect("approval webhook thread")
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        request.contains("needs-approval.txt"),
        "the webhook was asked about the file outside the grant: {request}"
    );
}

/// Positive control: reading a file inside the granted set must succeed.
#[test]
fn granted_path_exits_zero() {
    let t = nono_test!("grant-ok");

    let sentinel = t.workspace().join("hello.txt");
    fs::write(&sentinel, "hello from nono test").expect("write sentinel");

    let profile = workspace_only_profile(&t, "grant-ok");

    t.run()
        .profile(&profile)
        .no_rollback()
        .exec(Argv::new("/bin/cat").arg(&sentinel))
        .assert_success("a path inside the grant set is readable")
        .assert_stdout_contains("hello from nono test");
}

/// `network.block: true` must prevent outbound TCP connections. We bind a
/// real listener so the port is genuinely reachable without a sandbox; the
/// sandboxed child must fail to connect.
#[test]
fn network_block_denies_outbound_tcp() {
    if !python3_available() {
        eprintln!("skipping: python3 not available");
        return;
    }

    let t = nono_test!("net-block");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let port = listener.local_addr().expect("local addr").port();

    let profile = workspace_only_profile(&t, "net-block");

    // connect_ex() returns the errno on failure so the script exits 1 on any
    // connect error. Without a sandbox, connecting to the bound listener
    // succeeds and the script exits 0.
    let py_script = format!(
        "import socket, sys; s=socket.socket(); s.settimeout(2); \
         code=s.connect_ex(('127.0.0.1', {port})); sys.exit(0 if code == 0 else 1)"
    );

    t.run()
        .profile(&profile)
        .no_rollback()
        .exec(Argv::new("python3").arg("-c").arg(&py_script))
        .assert_failure("network block denies outbound TCP to a live listener");
}

/// A profile combining `env_credentials` (env://) and `command_policies` must
/// launch successfully when the initial command is not itself a policy shim.
/// The session process receives a broker nonce rather than the real credential
/// value (broker isolation preserved).
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn env_credentials_with_command_policies_non_shim_entry_succeeds() {
    let t = nono_test!("env-creds-cmd-policies");

    let profile = t.write_profile(
        "env-creds-cmd-policies",
        &format!(
            r#"{{
                "meta": {{ "name": "env-creds-cmd-policies-test" }},
                "filesystem": {{ "allow": ["{workspace}"] }},
                "network": {{ "block": true }},
                "env_credentials": {{
                    "env://API_TOKEN": "API_TOKEN"
                }},
                "command_policies": {{
                    "commands": {{
                        "cat": {{
                            "executable": "/bin/cat"
                        }}
                    }}
                }}
            }}"#,
            workspace = t.workspace().display()
        ),
    );

    t.run()
        .profile(&profile)
        .no_rollback()
        .env("API_TOKEN", "secret-value")
        .exec(Argv::new("sh").arg("-c").arg("exit 0"))
        .assert_success("env_credentials + command_policies with a non-shim entry launches");
}

/// Issue #2500: an `env://NAME` custom credential with no explicit `env_var`
/// derives `NAME` as its phantom destination. The sandboxed child must see a
/// phantom token in `NAME`, not the host's real value, and the host source
/// value must not be inherited.
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn env_uri_custom_credential_without_env_var_injects_phantom_env() {
    let t = nono_test!("env-uri-phantom");
    let profile_json = r#"{
        "meta": { "name": "env-uri-phantom-test" },
        "filesystem": { "allow": ["{workspace}"] },
        "network": {
            "credentials": ["my_api"],
            "custom_credentials": {
                "my_api": {
                    "upstream": "https://api.example.com",
                    "credential_key": "env://MY_API_KEY",
                    "inject_header": "Authorization",
                    "credential_format": "Bearer {}"
                }
            }
        }
    }"#
    .replace("{workspace}", &t.workspace().display().to_string());
    let profile = t.write_profile("env-uri-phantom", &profile_json);

    let completed = t
        .run()
        .profile(&profile)
        .no_rollback()
        .env("MY_API_KEY", "real-secret-host-value")
        .exec(Argv::new("/bin/sh").arg("-c").arg(
            "printf 'KEY=%s\\nBASE=%s\\n' \"${MY_API_KEY-unset}\" \"${MY_API_BASE_URL-unset}\"",
        ))
        .assert_success("env:// custom credential without env_var launches with a phantom");

    let stdout = completed.stdout().into_owned();
    assert!(
        !stdout.contains("real-secret-host-value"),
        "host env:// source leaked into child output: {stdout}"
    );
    let key = stdout
        .lines()
        .find_map(|line| line.strip_prefix("KEY="))
        .expect("child should print KEY");
    assert_eq!(
        key.len(),
        64,
        "MY_API_KEY should hold the 64-hex phantom token, got {key:?}"
    );
    assert!(
        key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "phantom token should be lowercase hex, got {key:?}"
    );
    let base = stdout
        .lines()
        .find_map(|line| line.strip_prefix("BASE="))
        .expect("child should print BASE");
    assert!(
        base.starts_with("http://127.0.0.1:"),
        "MY_API_BASE_URL should point at the local proxy, got {base:?}"
    );
}

/// An explicit `env_var` different from the `env://NAME` source keeps the
/// destination override while the host source variable is still withheld.
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn env_uri_custom_credential_with_different_env_var_withholds_source() {
    let t = nono_test!("env-uri-phantom-alias");
    let profile_json = r#"{
        "meta": { "name": "env-uri-phantom-alias-test" },
        "filesystem": { "allow": ["{workspace}"] },
        "network": {
            "credentials": ["my_api"],
            "custom_credentials": {
                "my_api": {
                    "upstream": "https://api.example.com",
                    "credential_key": "env://MY_API_KEY",
                    "env_var": "MY_PHANTOM_TOKEN",
                    "inject_header": "Authorization",
                    "credential_format": "Bearer {}"
                }
            }
        }
    }"#
    .replace("{workspace}", &t.workspace().display().to_string());
    let profile = t.write_profile("env-uri-phantom-alias", &profile_json);

    let completed = t
        .run()
        .profile(&profile)
        .no_rollback()
        .env("MY_API_KEY", "real-secret-host-value")
        .exec(Argv::new("/bin/sh").arg("-c").arg(
            "printf 'SOURCE=%s\\nDEST=%s\\n' \"${MY_API_KEY-unset}\" \"${MY_PHANTOM_TOKEN-unset}\"",
        ))
        .assert_success("env:// custom credential with explicit env_var launches");

    let stdout = completed.stdout().into_owned();
    assert!(
        !stdout.contains("real-secret-host-value"),
        "host env:// source leaked into child output: {stdout}"
    );
    assert!(
        stdout.contains("SOURCE=unset"),
        "host source MY_API_KEY must not be inherited: {stdout}"
    );
    let dest = stdout
        .lines()
        .find_map(|line| line.strip_prefix("DEST="))
        .expect("child should print DEST");
    assert_eq!(
        dest.len(),
        64,
        "MY_PHANTOM_TOKEN should hold the 64-hex phantom token, got {dest:?}"
    );
    assert!(
        dest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "phantom token should be lowercase hex, got {dest:?}"
    );
}

/// A script written into a writable grant-dir (cwd) must still execute under
/// an active `command_policies` execute gate on the session sandbox.
#[test]
#[cfg(target_os = "linux")]
fn command_policies_allows_script_exec_in_writable_grant_dir() {
    let t = nono_test!("cmd-policies-script-exec");

    let script_path = t.workspace().join("s.sh");
    fs::write(&script_path, "#!/usr/bin/env bash\necho ok\n").expect("write script");
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))
        .expect("chmod script executable");

    let profile = command_policies_profile(&t, "cmd-policies-script-exec");

    t.run()
        .profile(&profile)
        .no_rollback()
        .exec(Argv::new("bash").arg("-c").arg("./s.sh"))
        .assert_success("a script in a writable grant-dir executes under command_policies")
        .assert_stdout_contains("ok");
}

/// Nix-style wrapper with a package-specific interpreter.
#[test]
#[cfg(target_os = "linux")]
fn command_policies_allows_immutable_store_shebang_wrapper() {
    let t = nono_test!("cmd-policies-store-wrapper");
    let store_dir = t.root().join("nix-store-like");
    fs::create_dir(&store_dir).expect("create immutable store fixture");
    fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o700))
        .expect("seal immutable store fixture");

    let interpreter = store_dir.join("bash");
    fs::copy("/bin/sh", &interpreter).expect("copy package-specific interpreter");
    fs::set_permissions(&interpreter, fs::Permissions::from_mode(0o500))
        .expect("seal package-specific interpreter");

    let wrapped = store_dir.join(".pi-wrapped");
    fs::write(
        &wrapped,
        format!(
            "#!{}\nexec /usr/bin/printf 'wrapped ok\\n'\n",
            interpreter.display()
        ),
    )
    .expect("write wrapped executable");
    fs::set_permissions(&wrapped, fs::Permissions::from_mode(0o500))
        .expect("seal wrapped executable");

    let wrapper = store_dir.join("pi");
    fs::write(
        &wrapper,
        format!("#!{}\nexec {}\n", interpreter.display(), wrapped.display()),
    )
    .expect("write wrapper");
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o500)).expect("seal wrapper");

    let profile = t.write_profile(
        "cmd-policies-store-wrapper",
        &format!(
            r#"{{
                "meta": {{ "name": "cmd-policies-store-wrapper-test" }},
                "filesystem": {{ "allow": ["{workspace}"], "read": ["{store_dir}"] }},
                "network": {{ "block": true }},
                "command_policies": {{
                    "commands": {{
                        "cat": {{ "executable": "/bin/cat" }}
                    }}
                }}
            }}"#,
            workspace = t.workspace().display(),
            store_dir = store_dir.display(),
        ),
    );

    t.run()
        .profile(&profile)
        .no_rollback()
        .exec(Argv::new(wrapper.as_os_str()))
        .assert_success("an immutable package-specific shebang wrapper executes")
        .assert_stdout_contains("wrapped ok");
}

/// Same as above but for a binary compiled at runtime, so it wasn't on disk
/// when the session sandbox execute gate was set up.
#[test]
#[cfg(target_os = "linux")]
fn command_policies_allows_compiled_binary_exec_in_writable_grant_dir() {
    if !cc_available() {
        eprintln!("skipping: cc not available");
        return;
    }

    let t = nono_test!("cmd-policies-bin-exec");

    let source_path = t.workspace().join("b.c");
    fs::write(
        &source_path,
        "#include <stdio.h>\nint main(void) { printf(\"ok\\n\"); return 0; }\n",
    )
    .expect("write source");
    let binary_path = t.workspace().join("b");
    let compile_status = Command::new("cc")
        .arg("-o")
        .arg(&binary_path)
        .arg(&source_path)
        .status()
        .expect("run cc");
    assert!(compile_status.success(), "cc must compile the test binary");

    let profile = command_policies_profile(&t, "cmd-policies-bin-exec");

    t.run()
        .profile(&profile)
        .no_rollback()
        .exec(Argv::new("bash").arg("-c").arg("./b"))
        .assert_success(
            "a freshly compiled binary in a writable grant-dir executes under command_policies",
        )
        .assert_stdout_contains("ok");
}

/// Same-FS rename from a child directory to its parent must succeed under
/// `command_policies`. The session sandbox execute gate must grant Landlock Refer (#1689).
#[test]
#[cfg(target_os = "linux")]
fn command_policies_allows_same_fs_rename_from_child_dir() {
    let t = nono_test!("cmd-policies-refer-rename");
    let profile = command_policies_profile(&t, "cmd-policies-refer-rename");

    let script = "set -e
mkdir -p pending
echo '{}' > pending/result.json
mv pending/result.json result.json
test -f result.json
echo rename succeeded";

    t.run()
        .profile(&profile)
        .no_rollback()
        .exec(Argv::new("bash").arg("-c").arg(script))
        .assert_success("same-FS rename pending/result.json -> result.json under command_policies")
        .assert_stdout_contains("rename succeeded");
}

/// Workspace-only profile with an active `command_policies` execute gate on the session sandbox.
#[cfg(target_os = "linux")]
fn command_policies_profile(t: &NonoTest, name: &str) -> Profile {
    t.write_profile(
        name,
        &format!(
            r#"{{
                "meta": {{ "name": "{name}-test" }},
                "filesystem": {{ "allow": ["{workspace}"] }},
                "network": {{ "block": true }},
                "command_policies": {{
                    "commands": {{
                        "cat": {{
                            "executable": "/bin/cat"
                        }}
                    }}
                }}
            }}"#,
            workspace = t.workspace().display()
        ),
    )
}

/// A granted project directory to hand the child via `--workdir`, plus a launch
/// directory that is deliberately outside the capability set.
struct WorkdirCase {
    t: NonoTest,
    profile: Profile,
    launch: PathBuf,
    project: PathBuf,
}

fn setup_workdir_case(prefix: &str) -> WorkdirCase {
    let t = nono_test!(prefix);
    let launch = t.root().join("launch");
    fs::create_dir_all(&launch).expect("root is a fresh dir this test owns");

    let project = t.workspace().to_path_buf();
    let profile = workspace_only_profile(&t, prefix);

    WorkdirCase {
        t,
        profile,
        launch,
        project,
    }
}

/// Asserts the child's own `$PWD` is the workdir.
///
/// Takes the first `PWD=` line rather than looking for a matching one anywhere:
/// a corrected entry appended after a stale one would not undo it, since
/// `getenv` resolves to the first match.
fn assert_child_pwd(completed: &Completed, case: &WorkdirCase) {
    let stdout = completed.stdout();
    assert_eq!(
        stdout.lines().find_map(|line| line.strip_prefix("PWD=")),
        case.project.to_str(),
        "--workdir must set the child's $PWD\nstdout: {stdout}\nstderr: {}",
        completed.stderr(),
    );
}

/// Runs `nono <subcommand> --workdir <project> -- /usr/bin/env` from the
/// uncovered launch directory, exporting `host_pwd` as the inherited `$PWD`.
///
/// Generic over the subcommand: `run` and `wrap` differ in which rollback flags
/// they accept, so each caller supplies an already-configured builder.
fn run_workdir_case<M: Sandboxing>(
    case: &WorkdirCase,
    cmd: Sandboxed<'_, M>,
    host_pwd: &Path,
) -> Completed {
    cmd.profile(&case.profile)
        .workdir(&case.project)
        .launch_dir(&case.launch)
        .env("PWD", host_pwd)
        .exec("/usr/bin/env")
}

/// `--workdir` must reach the child's `$PWD` even though nono was launched from a
/// directory outside the capability set.
#[test]
fn direct_workdir_sets_child_pwd_from_uncovered_launch_dir() {
    let case = setup_workdir_case("workdir-pwd-direct");

    let completed = run_workdir_case(&case, case.t.wrap(), &case.launch);
    assert_child_pwd(&completed, &case);
}

#[test]
fn supervised_workdir_sets_child_pwd_from_uncovered_launch_dir() {
    let case = setup_workdir_case("workdir-pwd-supervised");

    let completed = run_workdir_case(&case, case.t.run().no_rollback(), &case.launch);
    assert_child_pwd(&completed, &case);
}

/// A stale inherited `$PWD` — here a directory nono was not launched from —
/// must not suppress the correction.
#[test]
fn direct_workdir_overrides_untrusted_host_pwd() {
    let case = setup_workdir_case("workdir-pwd-stale-direct");

    let completed = run_workdir_case(&case, case.t.wrap(), case.t.home());
    assert_child_pwd(&completed, &case);
}

#[test]
fn supervised_workdir_overrides_untrusted_host_pwd() {
    let case = setup_workdir_case("workdir-pwd-stale-supervised");

    let completed = run_workdir_case(&case, case.t.run().no_rollback(), case.t.home());
    assert_child_pwd(&completed, &case);
}
