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
async fn test_disable_rejects_unknown_key_and_both_targets() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    for action in ["disable", "enable"] {
        let stderr =
            run_ckms_expect_error(&conf, &["sym", "keys", action, "-k", "no-such-key-1363"])?;
        assert!(stderr.contains("no object found"), "{action}: {stderr}");
        let stderr =
            run_ckms_expect_error(&conf, &["sym", "keys", action, "-k", "some-key", "-t", "x"])?;
        assert!(stderr.contains("cannot be used with"), "{action}: {stderr}");
    }
    // The short flags select the same key as the long ones.
    let key_id = create_symmetric_key(&conf, &[])?;
    run_ckms(&conf, &["sym", "keys", "disable", "-k", &key_id])?;
    assert!(try_encrypt(&conf, &key_id).is_err());
    run_ckms(&conf, &["sym", "keys", "enable", "-k", &key_id])?;
    try_encrypt(&conf, &key_id).expect("enabled again");
    Ok(())
}

/// With a Crypto Officer list configured, an Operator may neither disable nor enable.
#[cfg(feature = "non-fips")]
#[serial_test::serial]
#[tokio::test]
async fn test_disable_requires_the_crypto_officer_role() -> CosmianResult<()> {
    use test_kms_server::start_default_test_kms_server_with_crypto_officer_users;

    use crate::tests::utils::load_client_config;

    log_init(None);
    let ctx = start_default_test_kms_server_with_crypto_officer_users(vec![
        "owner.client@acme.com".to_owned(),
        "user.client@acme.com".to_owned(),
    ])
    .await;
    let co_conf = load_client_config("cert_owner.toml", ctx);
    let operator_conf = load_client_config("cert_server.toml", ctx); // kmserver.acme.com
    let key_id = create_symmetric_key(&co_conf, &[])?;
    for action in ["disable", "enable"] {
        let stderr =
            run_ckms_expect_error(&operator_conf, &["sym", "keys", action, "-k", &key_id])?;
        assert!(
            stderr.contains("only a Crypto Officer"),
            "{action}: {stderr}"
        );
    }
    run_ckms(&co_conf, &["sym", "keys", "disable", "-k", &key_id])?;
    run_ckms(&co_conf, &["sym", "keys", "enable", "-k", &key_id])?;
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
