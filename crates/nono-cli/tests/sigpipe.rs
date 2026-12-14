#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::os::unix::process::ExitStatusExt;
use std::process::Command;

fn nono_with_closed_stdout(args: &[&str]) -> std::process::Output {
    let (reader, writer) = nix::unistd::pipe().expect("create stdout pipe");
    drop(reader);

    Command::new(env!("CARGO_BIN_EXE_nono"))
        .args(args)
        .stdout(writer)
        .output()
        .expect("run nono")
}

#[test]
fn profile_output_exits_quietly_when_stdout_pipe_is_closed() {
    for args in [
        &["profile", "list"][..],
        &["profile", "groups", "system_read_linux_core"][..],
        &["profile", "validate", "default"][..],
    ] {
        let output = nono_with_closed_stdout(args);
        assert_eq!(
            output.status.signal(),
            Some(nix::libc::SIGPIPE),
            "expected {args:?} to terminate on SIGPIPE, got {:?} with stderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("panicked"),
            "{args:?} emitted a panic for a closed stdout pipe"
        );
    }
}
