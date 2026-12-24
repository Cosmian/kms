//! Integration tests for `ckms sym keys create-split-key` and
//! `ckms sym keys join-split-key`.
//!
//! These tests exercise the CLI layer end-to-end via the built `ckms` binary
//! against an in-process test KMS server.

use test_kms_server::start_default_test_kms_server;

use crate::{
    error::result::CosmianResult,
    tests::{
        symmetric::create_key::create_symmetric_key,
        utils::{extract_uids::extract_uid, owner_config, run_ckms, run_ckms_expect_error},
    },
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Split `source_uid` into `total_parts` shares via `ckms sym keys create-split-key`.
///
/// Returns the list of share UIDs printed by the server (one per line, raw).
/// `extra_args` are appended after the base command args.
pub(crate) fn create_split_key(
    cli_conf_path: &str,
    source_uid: &str,
    total_parts: u32,
    extra_args: &[&str],
) -> CosmianResult<Vec<String>> {
    let parts_str = total_parts.to_string();
    let mut args = vec![
        "sym",
        "keys",
        "create-split-key",
        "--key-id",
        source_uid,
        "--total-parts",
        &parts_str,
    ];
    args.extend_from_slice(extra_args);
    let stdout = run_ckms(cli_conf_path, &args)?;
    // The server prints each share UID on its own line (raw, no label) after
    // the summary line "Key … successfully split into N share(s)".
    let share_uids: Vec<String> = stdout
        .lines()
        .filter(|l| l.contains('#'))
        .map(str::trim)
        .map(str::to_owned)
        .collect();
    Ok(share_uids)
}

/// Reconstruct a key from `share_uids` via `ckms sym keys join-split-key`.
///
/// Returns the reconstructed key UID.
/// `extra_args` are appended after the share UIDs.
pub(crate) fn join_split_key(
    cli_conf_path: &str,
    share_uids: &[String],
    extra_args: &[&str],
) -> CosmianResult<String> {
    let mut args = vec!["sym", "keys", "join-split-key"];
    for uid in share_uids {
        args.push(uid.as_str());
    }
    args.extend_from_slice(extra_args);
    let stdout = run_ckms(cli_conf_path, &args)?;
    let uid = extract_uid(&stdout, "Reconstructed key UID").ok_or_else(|| {
        crate::error::CosmianError::Default(format!(
            "failed to extract reconstructed key UID from output: {stdout}"
        ))
    })?;
    Ok(uid.to_owned())
}

// ─── Tests ───────────────────────────────────────────────────────────────────

/// SK-1: Default 2-of-2 split and roundtrip reconstruction.
#[tokio::test]
async fn test_create_split_key_2_of_2_and_join() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    // Create source key
    let key_id = create_symmetric_key(&conf, &[])?;

    // Split into 2 shares (default)
    let shares = create_split_key(&conf, &key_id, 2, &[])?;
    assert_eq!(shares.len(), 2, "expected 2 share UIDs, got: {shares:?}");

    // Verify share UIDs follow the `<source>#<part>` naming convention
    let uid0 = shares.first().expect("expected at least one share UID");
    let uid1 = shares.get(1).expect("expected at least two share UIDs");
    assert!(
        uid0.contains('#'),
        "share UID[0] should contain '#': {uid0}"
    );
    assert!(
        uid1.contains('#'),
        "share UID[1] should contain '#': {uid1}"
    );

    // Reconstruct from both shares
    let reconstructed_uid = join_split_key(&conf, &shares, &[])?;
    assert!(
        !reconstructed_uid.is_empty(),
        "reconstructed key UID must not be empty"
    );

    Ok(())
}

/// SK-2: Split into 3 shares, reconstruct from all three.
#[tokio::test]
async fn test_create_split_key_3_of_3_and_join() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let key_id = create_symmetric_key(&conf, &[])?;
    let shares = create_split_key(&conf, &key_id, 3, &[])?;
    assert_eq!(shares.len(), 3, "expected 3 shares, got: {shares:?}");

    let reconstructed_uid = join_split_key(&conf, &shares, &[])?;
    assert_ne!(reconstructed_uid, "");

    Ok(())
}

/// SK-3: Attempting to join with only a subset of shares must fail.
///
/// XOR n-of-n requires ALL shares; providing fewer must be rejected.
#[tokio::test]
async fn test_join_split_key_with_missing_share_fails() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let key_id = create_symmetric_key(&conf, &[])?;
    let shares = create_split_key(&conf, &key_id, 3, &[])?;
    assert_eq!(shares.len(), 3);

    // Provide only 2 of the 3 required shares — use .get() to avoid indexing_slicing.
    let first_share = shares.first().expect("at least one share");
    let second_share = shares.get(1).expect("at least two shares");
    let stderr = run_ckms_expect_error(
        &conf,
        &["sym", "keys", "join-split-key", first_share, second_share],
    )?;
    assert!(
        stderr.contains("3 shares") || stderr.contains("requires all"),
        "expected n-of-n error, got: {stderr}"
    );

    Ok(())
}

/// SK-4: Polynomial methods the server does not implement (GF(2^8), GF(2^16)) are
/// rejected by the CLI — NOT silently mapped to XOR.
#[tokio::test]
async fn test_create_split_key_unsupported_polynomial_method_is_rejected() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let key_id = create_symmetric_key(&conf, &[])?;
    let stderr = run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "keys",
            "create-split-key",
            "--key-id",
            &key_id,
            "--method",
            "polynomial-gf216",
        ],
    )?;
    assert!(
        stderr.contains("invalid value 'polynomial-gf216'")
            && stderr.contains("[possible values: xor, polynomial-prime-field"),
        "expected method rejection, got: {stderr}"
    );

    // GF(2^8) sharing was dropped in favour of the prime-field method.
    let stderr = run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "keys",
            "create-split-key",
            "--key-id",
            &key_id,
            "--method",
            "polynomial-gf28",
        ],
    )?;
    assert!(
        stderr.contains("invalid value 'polynomial-gf28'"),
        "expected method rejection, got: {stderr}"
    );

    Ok(())
}

/// SK-4b: Shamir 2-of-3 via `--parts`/`--threshold`: any 2 shares rebuild the key,
/// and fewer than the threshold are refused.
#[tokio::test]
async fn test_create_split_key_shamir_2_of_3_and_join() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let key_id = create_symmetric_key(&conf, &[])?;
    // `--threshold` below the share count selects Shamir sharing without `--method`.
    let shares = create_split_key(&conf, &key_id, 3, &["--threshold", "2"])?;
    assert_eq!(shares.len(), 3, "expected 3 shares, got: {shares:?}");

    for pair in [[0, 1], [0, 2], [1, 2]] {
        let subset: Vec<String> = pair
            .iter()
            .filter_map(|&i| shares.get(i).cloned())
            .collect();
        join_split_key(&conf, &subset, &[])?;
    }
    join_split_key(&conf, &shares, &[])?;

    // 3-of-5 explicitly with `--method polynomial-prime-field`: two shares are not enough.
    let other_key_id = create_symmetric_key(&conf, &[])?;
    let shares = create_split_key(
        &conf,
        &other_key_id,
        5,
        &["--threshold", "3", "--method", "polynomial-prime-field"],
    )?;
    let first = shares.first().expect("at least one share");
    let second = shares.get(1).expect("at least two shares");
    let stderr = run_ckms_expect_error(&conf, &["sym", "keys", "join-split-key", first, second])?;
    assert!(
        stderr.contains("requires between 3 and 5"),
        "expected threshold error, got: {stderr}"
    );

    // The `--parts` alias, the `-t` short flag and the long method name.
    let third_key_id = create_symmetric_key(&conf, &[])?;
    let stdout = run_ckms(
        &conf,
        &[
            "sym",
            "keys",
            "create-split-key",
            "--key-id",
            &third_key_id,
            "--parts",
            "3",
            "-t",
            "2",
            "--method",
            "polynomial-sharing-prime-field",
        ],
    )?;
    assert!(
        stdout.contains("any 2 of them reconstruct the key"),
        "unexpected summary: {stdout}"
    );

    Ok(())
}

/// SK-4c: XOR is n-of-n; an explicit XOR with a lower threshold is refused.
#[tokio::test]
async fn test_create_split_key_xor_with_threshold_below_parts_fails() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let key_id = create_symmetric_key(&conf, &[])?;
    let stderr = run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "keys",
            "create-split-key",
            "--key-id",
            &key_id,
            "--total-parts",
            "3",
            "--threshold",
            "2",
            "--method",
            "xor",
        ],
    )?;
    assert!(
        stderr.contains("XOR split_key_method requires threshold"),
        "expected XOR threshold error, got: {stderr}"
    );

    Ok(())
}

/// SK-5: `create-split-key` without `--key-id` must fail with a usage error.
#[tokio::test]
async fn test_create_split_key_missing_key_id_fails() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let stderr = run_ckms_expect_error(
        &conf,
        &["sym", "keys", "create-split-key", "--total-parts", "2"],
    )?;
    assert!(
        stderr.contains("required") || stderr.contains("key-id") || stderr.contains("error"),
        "expected missing --key-id error, got: {stderr}"
    );

    Ok(())
}

/// SK-6: `join-split-key` with a non-existent share UID must fail.
#[tokio::test]
async fn test_join_split_key_nonexistent_share_fails() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let stderr = run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "keys",
            "join-split-key",
            "nonexistent-uid-1",
            "nonexistent-uid-2",
        ],
    )?;
    assert!(
        stderr.contains("not found") || stderr.contains("error") || stderr.contains("ItemNotFound"),
        "expected not-found error, got: {stderr}"
    );

    Ok(())
}

/// A Sensitive key must not be split: the shares would hold its plaintext (issue #1490).
#[tokio::test]
async fn test_split_sensitive_key_refused() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let key_id = create_symmetric_key(&conf, &["--sensitive"])?;
    let stderr = run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "keys",
            "create-split-key",
            "--key-id",
            &key_id,
            "--total-parts",
            "2",
        ],
    )?;
    assert!(
        stderr.to_lowercase().contains("sensitive"),
        "expected a Sensitive denial, got: {stderr}"
    );
    Ok(())
}

/// `-m` and `-o` accept their values case-insensitively (and `-o` its aliases) and reject the
/// others at argument-parsing time.
#[tokio::test]
async fn test_split_and_join_value_spellings() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let key_id = create_symmetric_key(&conf, &[])?;
    let shares = create_split_key(&conf, &key_id, 2, &["-m", "XOR"])?;
    assert_eq!(shares.len(), 2, "expected 2 share UIDs, got: {shares:?}");

    for object_type in [
        "symmetric-key",
        "symmetric_key",
        "SYMMETRIC_KEY",
        "symmetrickey",
        "sym",
        "Sym",
    ] {
        let uid = join_split_key(&conf, &shares, &["-o", object_type])?;
        assert!(!uid.is_empty(), "-o {object_type}");
    }
    // The server may refuse to join symmetric shares into another object type; only the
    // acceptance of the spelling by the CLI is under test.
    for object_type in [
        "secret-data",
        "secret_data",
        "secretdata",
        "secret",
        "SECRET",
    ] {
        let mut args = vec!["sym", "keys", "join-split-key"];
        args.extend(shares.iter().map(String::as_str));
        args.extend(["-o", object_type]);
        let outcome = run_ckms(&conf, &args);
        let message = match &outcome {
            Ok(stdout) => stdout.clone(),
            Err(e) => e.to_string(),
        };
        assert!(
            !message.contains("invalid value"),
            "-o {object_type}: {message}"
        );
    }

    let stderr = run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "keys",
            "create-split-key",
            "--key-id",
            &key_id,
            "-m",
            "bogus",
        ],
    )?;
    assert!(stderr.contains("invalid value 'bogus'"), "{stderr}");
    let mut args = vec!["sym", "keys", "join-split-key"];
    args.extend(shares.iter().map(String::as_str));
    args.extend(["-o", "bogus"]);
    let stderr = run_ckms_expect_error(&conf, &args)?;
    assert!(stderr.contains("invalid value 'bogus'"), "{stderr}");
    Ok(())
}
