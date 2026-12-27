//! Binary tests for `ckms audit verify` (`--prev-hash`, `--checkpoint-key`, `--tsa-ca`); no
//! server needed. The `--tsa-ca` token check is covered by a unit test in
//! `cosmian_kms_cli_actions` (it needs a test time-stamp authority).

use std::{io::Write as _, path::Path};

use cosmian_kms_cli_actions::reexport::cosmian_kms_client::reexport::cosmian_kms_access::audit::{
    AuditEvent, AuditResult, CHECKPOINT_OPERATION, CheckpointDetails, audit_now,
    checkpoint_message, compute_row_hash,
};
use openssl::{
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    sign::Signer,
};

use crate::tests::utils::ckms_bin;

fn event(id: i64, operation: &str, details: Option<String>, prev_hash: [u8; 32]) -> AuditEvent {
    let mut event = AuditEvent {
        id,
        timestamp: audit_now(),
        operation: operation.to_owned(),
        user: "test-user".to_owned(),
        object_uid: None,
        algorithm: None,
        client_ip: None,
        result: AuditResult::Success,
        duration_ms: 1,
        request_id: None,
        details,
        prev_hash,
        row_hash: [0_u8; 32],
    };
    event.row_hash = compute_row_hash(&event);
    event
}

/// Writes `events` to `path` as JSONL.
fn write_events(path: &Path, events: &[AuditEvent]) {
    let mut file = std::fs::File::create(path).expect("create chain file");
    for event in events {
        writeln!(file, "{}", serde_json::to_string(event).expect("serialize")).expect("write");
    }
}

/// A valid `n`-event chain.
fn chain(n: i64) -> Vec<AuditEvent> {
    let mut events: Vec<AuditEvent> = Vec::new();
    for id in 0..n {
        let prev = events.last().map_or([0_u8; 32], |e| e.row_hash);
        events.push(event(id, &format!("Op{id}"), None, prev));
    }
    events
}

/// A chain of `n` events followed by a checkpoint of the last one signed by `signer`.
fn chain_with_checkpoint(n: i64, signer: &PKey<Private>) -> Vec<AuditEvent> {
    let mut events = chain(n);
    append_checkpoint(&mut events, signer);
    events
}

/// Appends a checkpoint of the current last event, signed by `signer`.
fn append_checkpoint(events: &mut Vec<AuditEvent>, signer: &PKey<Private>) {
    let head = events.last().expect("non-empty").clone();
    let signature = Signer::new(MessageDigest::sha256(), signer)
        .and_then(|mut s| s.sign_oneshot_to_vec(&checkpoint_message(head.id, &head.row_hash)))
        .expect("sign");
    let details = CheckpointDetails {
        version: 1,
        head_id: head.id,
        head_hash: head.row_hash,
        signature,
        timestamp_token: None,
        timestamp_error: None,
    };
    events.push(event(
        head.id + 1,
        CHECKPOINT_OPERATION,
        Some(serde_json::to_string(&details).expect("serialize")),
        head.row_hash,
    ));
}

fn ec_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("curve");
    PKey::from_ec_key(EcKey::generate(&group).expect("generate")).expect("pkey")
}

fn verify(path: &Path, extra: &[&std::ffi::OsStr]) -> std::process::Output {
    let mut cmd = ckms_bin();
    cmd.args(["audit", "verify", "--path"])
        .arg(path)
        .args(extra);
    cmd.output().expect("run ckms")
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn os(s: &str) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(s)
}

/// A rotated segment verifies only when `--prev-hash` carries the predecessor's hash;
/// malformed values and a directory source are rejected.
#[test]
fn test_audit_verify_prev_hash() {
    let dir = tempfile::tempdir().expect("tempdir");
    let events = chain(4);
    let segment = dir.path().join("segment.jsonl");
    write_events(&segment, &events[2..]);

    let output = verify(&segment, &[]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("CHAIN BROKEN"), "{output:?}");

    let good = hex::encode(events[1].row_hash);
    let output = verify(&segment, &[os("--prev-hash"), os(&good)]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("chain OK: 2 events"),
        "{output:?}"
    );

    let wrong = hex::encode([7_u8; 32]);
    let output = verify(&segment, &[os("--prev-hash"), os(&wrong)]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("CHAIN BROKEN"), "{output:?}");

    let output = verify(&segment, &[os("--prev-hash"), os("abcd")]);
    assert!(stderr(&output).contains("64 hex"), "{output:?}");
    let output = verify(&segment, &[os("--prev-hash"), os("not-hex")]);
    assert!(stderr(&output).contains("not valid hex"), "{output:?}");

    let output = verify(dir.path(), &[os("--prev-hash"), os(&good)]);
    assert!(
        stderr(&output).contains("applies to a single --path file only"),
        "{output:?}"
    );
}

/// `--checkpoint-key` accepts a checkpoint signed by that key, and rejects one signed by
/// another key and a `--tsa-ca` given without it.
#[test]
fn test_audit_verify_checkpoint_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = ec_key();
    let key_path = dir.path().join("key.pem");
    std::fs::write(&key_path, key.public_key_to_pem().expect("pem")).expect("write key");

    let genuine = dir.path().join("genuine.jsonl");
    write_events(&genuine, &chain_with_checkpoint(3, &key));
    let output = verify(&genuine, &[os("--checkpoint-key"), key_path.as_os_str()]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 checkpoint verified"),
        "{output:?}"
    );

    let forged = dir.path().join("forged.jsonl");
    write_events(&forged, &chain_with_checkpoint(3, &ec_key()));
    let output = verify(&forged, &[os("--checkpoint-key"), key_path.as_os_str()]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("signature does not match"),
        "{output:?}"
    );

    let output = verify(&genuine, &[os("--tsa-ca"), key_path.as_os_str()]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--checkpoint-key"), "{output:?}");
}

/// A log that lived through a signing-key rotation verifies with every key repeated on
/// `--checkpoint-key`, and not with the old key alone.
#[test]
fn test_audit_verify_checkpoint_key_rotation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (old, new) = (ec_key(), ec_key());
    let (old_path, new_path) = (dir.path().join("old.pem"), dir.path().join("new.pem"));
    std::fs::write(&old_path, old.public_key_to_pem().expect("pem")).expect("write key");
    std::fs::write(&new_path, new.public_key_to_pem().expect("pem")).expect("write key");

    let mut events = chain_with_checkpoint(3, &old);
    append_checkpoint(&mut events, &new);
    let log = dir.path().join("rotated.jsonl");
    write_events(&log, &events);

    let both = [
        os("--checkpoint-key"),
        old_path.as_os_str(),
        os("--checkpoint-key"),
        new_path.as_os_str(),
    ];
    let output = verify(&log, &both);
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("2 checkpoints verified"),
        "{output:?}"
    );

    let output = verify(&log, &[os("--checkpoint-key"), old_path.as_os_str()]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("does not match any --checkpoint-key"),
        "{output:?}"
    );
}
