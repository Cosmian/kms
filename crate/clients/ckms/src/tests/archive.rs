//! `ckms archive` / `ckms recover`: KMIP Archive and Recover (issue #1873). Archive only sets
//! the Archive Date: the object keeps its State and stays usable.

use cosmian_kms_cli_actions::reexport::cosmian_kms_client::reexport::cosmian_kms_client_utils::symmetric_utils::DataEncryptionAlgorithm;
use cosmian_logger::log_init;
use tempfile::TempDir;
use test_kms_server::{start_default_test_kms_server, start_default_test_kms_server_with_cert_auth};

use crate::{
    error::result::CosmianResult,
    tests::{
        shared::{destroy, revoke},
        symmetric::{create_key::create_symmetric_key, encrypt_decrypt::encrypt},
        utils::{load_client_config, owner_config, run_ckms, run_ckms_expect_error},
    },
};

/// The `ArchiveDate` attribute line of `ckms attributes get`, if any.
fn archive_date(conf: &str, id: &str) -> CosmianResult<Option<String>> {
    let out = run_ckms(conf, &["attributes", "get", "-i", id, "-a", "ArchiveDate"])?;
    Ok(out
        .lines()
        .find(|line| line.contains("ArchiveDate"))
        .map(str::to_owned))
}

#[tokio::test]
async fn test_archive_recover_by_id() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let key_id = create_symmetric_key(&conf, &[])?;
    assert_eq!(archive_date(&conf, &key_id)?, None);

    let out = run_ckms(&conf, &["archive", "--id", &key_id])?;
    assert!(
        out.contains("Successfully archived") && out.contains(&key_id),
        "{out}"
    );
    assert!(archive_date(&conf, &key_id)?.is_some(), "no ArchiveDate");

    // Archive is not a State: the key is still Active and usable.
    let state = run_ckms(&conf, &["attributes", "get", "-i", &key_id, "-a", "State"])?;
    assert!(state.contains("\"State\": \"Active\""), "{state}");
    let dir = TempDir::new()?;
    let input = dir.path().join("plain.bin");
    std::fs::write(&input, b"archived but on-line")?;
    encrypt(
        &conf,
        &input.to_string_lossy(),
        &key_id,
        DataEncryptionAlgorithm::AesGcm,
        None,
        None,
        None,
    )?;
    let located = run_ckms(&conf, &["locate"])?;
    assert!(
        located.contains(&key_id),
        "an archived key is still located"
    );

    let out = run_ckms(&conf, &["recover", "-i", &key_id])?;
    assert!(
        out.contains("Successfully recovered") && out.contains(&key_id),
        "{out}"
    );
    assert_eq!(archive_date(&conf, &key_id)?, None);

    // Recover of an object that is not archived succeeds unchanged.
    run_ckms(&conf, &["recover", "-i", &key_id])?;
    assert_eq!(archive_date(&conf, &key_id)?, None);
    Ok(())
}

#[tokio::test]
async fn test_archive_by_tag() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let tag = format!("archive-tag-{}", std::process::id());
    let key_id = create_symmetric_key(&conf, &["--tag", &tag])?;
    let out = run_ckms(&conf, &["archive", "--tag", &tag])?;
    assert!(out.contains(&key_id), "{out}");
    assert!(archive_date(&conf, &key_id)?.is_some(), "no ArchiveDate");
    run_ckms(&conf, &["recover", "-t", &tag])?;
    assert_eq!(archive_date(&conf, &key_id)?, None);
    Ok(())
}

#[tokio::test]
async fn test_archive_twice_is_object_archived() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let key_id = create_symmetric_key(&conf, &[])?;
    run_ckms(&conf, &["archive", "-i", &key_id])?;
    let stderr = run_ckms_expect_error(&conf, &["archive", "-i", &key_id])?;
    assert!(stderr.contains("Object_Archived"), "{stderr}");
    Ok(())
}

#[tokio::test]
async fn test_archive_destroyed_is_item_not_found() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let key_id = create_symmetric_key(&conf, &[])?;
    revoke(&conf, "sym", &key_id, "archive test")?;
    destroy(&conf, "sym", &key_id, false)?;
    for action in ["archive", "recover"] {
        let stderr = run_ckms_expect_error(&conf, &[action, "-i", &key_id])?;
        assert!(
            stderr.contains("Item not found") && stderr.contains("is destroyed"),
            "{action}: {stderr}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_archive_rejects_bad_targets() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    for action in ["archive", "recover"] {
        let stderr = run_ckms_expect_error(&conf, &[action])?;
        assert!(
            stderr.contains("Either --id or one or more --tag"),
            "{action}: {stderr}"
        );
        let stderr = run_ckms_expect_error(&conf, &[action, "-i", "x", "-t", "y"])?;
        assert!(stderr.contains("cannot be used with"), "{action}: {stderr}");
        let stderr = run_ckms_expect_error(&conf, &[action, "-i", "no-such-object-1873"])?;
        assert!(stderr.contains("Object_Not_Found"), "{action}: {stderr}");
        run_ckms_expect_error(&conf, &[action, "-i", ""])?;
    }
    Ok(())
}

/// A per-object grant is not enough: only the owner (or a Crypto Officer) may archive.
#[tokio::test]
async fn test_archive_by_non_owner_is_denied() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server_with_cert_auth().await;
    let owner_conf = load_client_config("cert_owner.toml", ctx);
    let user_conf = load_client_config("cert_user.toml", ctx);
    let key_id = create_symmetric_key(&owner_conf, &[])?;
    run_ckms(
        &owner_conf,
        &[
            "access-rights",
            "grant",
            "user.client@acme.com",
            "get",
            "--object-uid",
            &key_id,
        ],
    )?;
    for action in ["archive", "recover"] {
        let stderr = run_ckms_expect_error(&user_conf, &[action, "-i", &key_id])?;
        assert!(
            stderr.contains("Access denied")
                && stderr.contains("only the owner or a Crypto Officer"),
            "{action}: {stderr}"
        );
    }
    run_ckms(&owner_conf, &["archive", "-i", &key_id])?;
    run_ckms(&owner_conf, &["recover", "-i", &key_id])?;
    Ok(())
}
