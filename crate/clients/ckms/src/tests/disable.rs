//! `ckms sym keys disable|enable`: the reversible key kill-switch (issue #1363).

use cosmian_kms_cli_actions::reexport::cosmian_kms_client::reexport::cosmian_kms_client_utils::symmetric_utils::DataEncryptionAlgorithm;
use cosmian_logger::log_init;
use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;

use crate::{
    error::result::CosmianResult,
    tests::{
        symmetric::{create_key::create_symmetric_key, encrypt_decrypt::encrypt},
        utils::{owner_config, run_ckms, run_ckms_expect_error},
    },
};

/// `Ok(())` when `sym encrypt` succeeds, `Err(stderr)` when the server refuses it.
fn try_encrypt(conf: &str, key_id: &str) -> Result<(), String> {
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let input = dir.path().join("plain.bin");
    std::fs::write(&input, b"kill-switch").map_err(|e| e.to_string())?;
    encrypt(
        conf,
        &input.to_string_lossy(),
        key_id,
        DataEncryptionAlgorithm::AesGcm,
        None,
        None,
        None,
    )
    .map_err(|e| e.to_string())
}

#[cfg(feature = "non-fips")]
const FAMILIES: [&str; 4] = ["rsa", "ec", "pqc", "cc"];
#[cfg(not(feature = "non-fips"))]
const FAMILIES: [&str; 3] = ["rsa", "ec", "pqc"];

#[tokio::test]
async fn test_disable_enable_by_key_id() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let key_id = create_symmetric_key(&conf, &[])?;
    try_encrypt(&conf, &key_id).expect("an enabled key encrypts");

    let out = run_ckms(&conf, &["sym", "keys", "disable", "--key-id", &key_id])?;
    assert!(out.contains(&key_id), "{out}");
    let refused = try_encrypt(&conf, &key_id).expect_err("a disabled key must not encrypt");
    assert!(refused.contains("disabled"), "{refused}");

    run_ckms(&conf, &["sym", "keys", "enable", "--key-id", &key_id])?;
    try_encrypt(&conf, &key_id).expect("an enabled key encrypts again");
    Ok(())
}

#[tokio::test]
async fn test_disable_enable_by_tag_is_bulk() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let tag = format!("killswitch-{}", std::process::id());
    let first = create_symmetric_key(&conf, &["--tag", &tag])?;
    let second = create_symmetric_key(&conf, &["--tag", &tag])?;
    let untagged = create_symmetric_key(&conf, &[])?;

    run_ckms(&conf, &["sym", "keys", "disable", "--tag", &tag])?;
    assert!(try_encrypt(&conf, &first).is_err());
    assert!(try_encrypt(&conf, &second).is_err());
    try_encrypt(&conf, &untagged).expect("an untagged key is not frozen");

    run_ckms(&conf, &["sym", "keys", "enable", "--tag", &tag])?;
    try_encrypt(&conf, &first).expect("enabled again");
    try_encrypt(&conf, &second).expect("enabled again");
    Ok(())
}

#[tokio::test]
async fn test_disable_requires_a_target() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    for action in ["disable", "enable"] {
        let stderr = run_ckms_expect_error(&conf, &["sym", "keys", action])?;
        assert!(stderr.contains("--key-id"), "{stderr}");
    }
    // The other key families expose the same subcommands.
    for family in FAMILIES {
        for action in ["disable", "enable"] {
            let stderr = run_ckms_expect_error(&conf, &[family, "keys", action])?;
            assert!(stderr.contains("--key-id"), "{family} {action}: {stderr}");
        }
    }
    Ok(())
}
