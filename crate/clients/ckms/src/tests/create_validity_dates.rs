//! `--activation-date` / `--deactivation-date` on object creation commands.

use std::time::{SystemTime, UNIX_EPOCH};

use cosmian_kms_cli_actions::reexport::cosmian_kms_client::{
    cosmian_kmip::kmip_2_1::kmip_types::Tag,
    reexport::cosmian_kms_client_utils::symmetric_utils::DataEncryptionAlgorithm,
};
use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;

use crate::{
    error::{CosmianError, result::CosmianResult},
    tests::{
        attributes::test_set_attribute::get_attributes,
        symmetric::{create_key::create_symmetric_key, encrypt_decrypt::encrypt},
        utils::{
            extract_uids::{extract_private_key, extract_public_key, extract_uid},
            owner_config, run_ckms, run_ckms_expect_error,
        },
    },
};

const ONE_DAY: i64 = 86_400;

fn now() -> CosmianResult<i64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| CosmianError::Default(e.to_string()))?
        .as_secs();
    i64::try_from(secs).map_err(|e| CosmianError::Default(e.to_string()))
}

/// The stored `ActivationDate` (milliseconds in `attributes get`) is the requested one:
/// proves the date survived the create or import request, on the exact object `id`.
fn assert_activation_date(conf: &str, id: &str, expected_secs: i64) -> CosmianResult<()> {
    let attributes = get_attributes(conf, id)?;
    assert_eq!(
        attributes
            .get(Tag::ActivationDate.to_string())
            .and_then(serde_json::Value::as_i64),
        Some(expected_secs * 1000),
        "unexpected ActivationDate in {attributes}"
    );
    Ok(())
}

/// Encrypting with `key_id` must be refused; the error must name `state`.
fn assert_encrypt_refused(conf: &str, key_id: &str, state: &str) -> CosmianResult<()> {
    let tmp_dir = TempDir::new()?;
    let out = tmp_dir.path().join("refused.enc");
    match encrypt(
        conf,
        "../../../test_data/plain.txt",
        key_id,
        DataEncryptionAlgorithm::AesGcm,
        None,
        out.to_str(),
        None,
    ) {
        Err(CosmianError::Default(msg)) => assert!(
            msg.to_ascii_lowercase()
                .replace(['-', '_'], "")
                .contains(state),
            "refusal must name the {state} state: {msg}"
        ),
        other => panic!("encrypt must be refused on a {state} key, got {other:?}"),
    }
    Ok(())
}

#[tokio::test]
async fn test_sym_key_future_activation_is_pre_active() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let activation = now()? + ONE_DAY;

    let key_id = create_symmetric_key(&conf, &["--activation-date", &activation.to_string()])?;

    assert_activation_date(&conf, &key_id, activation)?;
    assert_encrypt_refused(&conf, &key_id, "preactive")
}

#[tokio::test]
async fn test_sym_key_from_bytes_future_activation_is_pre_active() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let activation = now()? + ONE_DAY;

    // import path: `import_object_request` stamps activation = now unless overridden
    let key_id = create_symmetric_key(
        &conf,
        &[
            "--bytes-b64",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "--activation-date",
            &activation.to_string(),
        ],
    )?;

    assert_activation_date(&conf, &key_id, activation)?;
    assert_encrypt_refused(&conf, &key_id, "preactive")
}

#[tokio::test]
async fn test_sym_key_past_deactivation_is_deactivated() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let deactivation = now()? - ONE_DAY;

    let key_id = create_symmetric_key(&conf, &["--deactivation-date", &deactivation.to_string()])?;

    let attributes = get_attributes(&conf, &key_id)?;
    assert_eq!(
        attributes
            .get(Tag::DeactivationDate.to_string())
            .and_then(serde_json::Value::as_i64),
        Some(deactivation * 1000),
        "unexpected DeactivationDate in {attributes}"
    );
    assert_encrypt_refused(&conf, &key_id, "deactivated")
}

/// The server reads key-specific attributes first: both halves must carry the date.
#[tokio::test]
async fn test_rsa_key_pair_future_activation_applies_to_both_halves() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let activation = now()? + ONE_DAY;

    let stdout = run_ckms(
        &conf,
        &[
            "rsa",
            "keys",
            "create",
            "--size_in_bits",
            "2048",
            "--activation-date",
            &activation.to_string(),
        ],
    )?;
    for id in [extract_private_key(&stdout), extract_public_key(&stdout)] {
        let id = id.ok_or_else(|| CosmianError::Default("missing key id".to_owned()))?;
        assert_activation_date(&conf, id, activation)?;
    }
    Ok(())
}

#[tokio::test]
async fn test_secret_data_import_path_honours_activation_date() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let activation = now()? + ONE_DAY;

    let stdout = run_ckms(
        &conf,
        &[
            "secret-data",
            "create",
            "--value",
            "s3cret",
            "--activation-date",
            &activation.to_string(),
        ],
    )?;
    let id = extract_uid(&stdout, "Unique identifier")
        .ok_or_else(|| CosmianError::Default("missing secret id".to_owned()))?;
    assert_activation_date(&conf, id, activation)
}

#[tokio::test]
async fn test_non_numeric_validity_date_is_rejected() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let stderr = run_ckms_expect_error(
        &conf,
        &["sym", "keys", "create", "--activation-date", "tomorrow"],
    )?;
    assert!(stderr.contains("--activation-date"), "{stderr}");
    Ok(())
}

/// The Covercrypt master key pair builder only fills the common attributes (access structure):
/// adding the dates must neither lose the access structure nor shadow it.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_covercrypt_master_key_pair_keeps_access_structure() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let activation = now()? + ONE_DAY;

    let stdout = run_ckms(
        &conf,
        &[
            "cc",
            "keys",
            "create-master-key-pair",
            "--specification",
            "../../../test_data/access_structure_specifications.json",
            "--activation-date",
            &activation.to_string(),
        ],
    )?;
    let private_id = extract_private_key(&stdout)
        .ok_or_else(|| CosmianError::Default("missing private key id".to_owned()))?;
    let public_id = extract_public_key(&stdout)
        .ok_or_else(|| CosmianError::Default("missing public key id".to_owned()))?;
    assert_activation_date(&conf, public_id, activation)?;
    assert_activation_date(&conf, private_id, activation)?;

    // only possible when the access structure reached the server
    let user_key = run_ckms(
        &conf,
        &[
            "cc",
            "keys",
            "create-user-key",
            private_id,
            "(Department::MKG || Department::FIN) && Security Level::Top Secret",
        ],
    )?;
    assert!(extract_uid(&user_key, "Unique identifier").is_some());
    Ok(())
}
