//! Runtime enforcement tests for pseudo-terminals on Linux.
//!
//! `/dev/pts` holds the terminals of every session of the user. The default
//! groups must leave those of other sessions out of reach, while a session keeps
//! its own terminal, by name too.
#![cfg(target_os = "linux")]

use nix::pty::openpty;
use nono_test_support::{Argv, nono_test};
use std::process::Stdio;

/// Tries to open `$1` for reading, then for writing.
const OPEN: &str = r#"(exec 3<"$1") && echo READ; (exec 3>"$1") && echo WRITE; echo END"#;

#[test]
fn another_sessions_terminal_is_denied_by_default() {
    let t = nono_test!("foreign-terminal");
    let other = openpty(None, None).expect("PTY");
    let path = nix::unistd::ttyname(&other.slave).expect("terminal name");

    t.run()
        .allow_cwd()
        .exec(Argv::new("sh").arg("-c").arg(OPEN).arg("sh").arg(&path))
        .assert_success("the shell runs")
        .assert_stdout_contains("END")
        .assert_stdout_lacks("READ")
        .assert_stdout_lacks("WRITE");
}

#[test]
fn an_explicit_grant_opens_the_terminals() {
    let t = nono_test!("foreign-terminal-allowed");
    let other = openpty(None, None).expect("PTY");
    let path = nix::unistd::ttyname(&other.slave).expect("terminal name");

    t.run()
        .allow_cwd()
        .allow("/dev/pts")
        .exec(Argv::new("sh").arg("-c").arg(OPEN).arg("sh").arg(&path))
        .assert_success("the shell runs")
        .assert_stdout_contains("READ")
        .assert_stdout_contains("WRITE");
}

#[test]
fn a_session_opens_its_own_terminal_by_name() {
    let t = nono_test!("own-terminal");
    let own = openpty(None, None).expect("PTY");

    let status = t
        .command()
        .args(["run", "--silent", "--allow-cwd", "--", "sh", "-c"])
        .arg(r#"(exec 3<"$(tty)") && (exec 3>"$(tty)")"#)
        .stdin(Stdio::from(own.slave.try_clone().expect("stdin")))
        .stdout(Stdio::from(own.slave.try_clone().expect("stdout")))
        .stderr(Stdio::from(own.slave))
        .status()
        .expect("nono runs");

    assert!(status.success(), "the session cannot open it: {status}");
}
