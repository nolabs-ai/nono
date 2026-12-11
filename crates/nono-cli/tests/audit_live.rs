#![allow(clippy::unwrap_used)]

use nono::audit::{AUDIT_EVENTS_FILENAME, AuditRecorder};
use nono_test_support::nono_test;
use serde_json::Value;
use std::fs;

#[test]
fn live_verification_checks_only_complete_records_before_finalization() {
    let t = nono_test!("audit-live");
    let session_id = "20261211-120000-12345";
    let dir = t.audit_root().join(session_id);
    fs::create_dir_all(&dir).unwrap();
    let mut recorder = AuditRecorder::new(dir.clone()).unwrap();
    let verify = || {
        t.command()
            .args(["audit", "verify", session_id, "--live", "--json"])
            .output()
            .unwrap()
    };
    let verified_json = || {
        let output = verify();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };

    assert_eq!(verified_json()["status"], "awaiting_records");
    recorder
        .record_session_started("2026-12-11T12:00:00Z".into(), vec!["job".into()])
        .unwrap();
    let first = verified_json();
    assert_eq!(first["status"], "prefix_consistent");
    assert_eq!(first["event_count"], 1);
    assert!(first["chain_head"].is_string());

    let log = dir.join(AUDIT_EVENTS_FILENAME);
    let first_record = fs::read(&log).unwrap();
    recorder
        .record_session_ended("2026-12-11T12:01:00Z".into(), 0)
        .unwrap();
    let full_log = fs::read(&log).unwrap();
    fs::write(&log, &full_log[..full_log.len() - 1]).unwrap();
    assert_eq!(verified_json(), first);

    fs::write(&log, full_log).unwrap();
    let final_prefix = verified_json();
    assert_eq!(final_prefix["event_count"], 2);
    assert_ne!(final_prefix["chain_head"], first["chain_head"]);

    let mut malformed_log = first_record;
    malformed_log.extend_from_slice(b"{\n");
    fs::write(&log, malformed_log).unwrap();
    let output = verify();
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("line 2"));
}

#[test]
fn live_verification_rejects_a_symlinked_event_log() {
    let t = nono_test!("audit-live-symlink");
    let session_id = "20261211-120001-12345";
    let dir = t.audit_root().join(session_id);
    fs::create_dir_all(&dir).unwrap();
    let other_dir = t.audit_root().join("other");
    fs::create_dir(&other_dir).unwrap();
    let mut recorder = AuditRecorder::new(other_dir.clone()).unwrap();
    recorder
        .record_session_started("2026-12-11T12:00:01Z".into(), vec!["other".into()])
        .unwrap();
    std::os::unix::fs::symlink(
        other_dir.join(AUDIT_EVENTS_FILENAME),
        dir.join(AUDIT_EVENTS_FILENAME),
    )
    .unwrap();

    let output = t
        .command()
        .args(["audit", "verify", session_id, "--live", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty());
}
