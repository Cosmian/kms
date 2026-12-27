use cosmian_kms_cli_actions::reexport::cosmian_kms_client::cosmian_kmip::kmip_2_1::kmip_types::Tag;
use serde_json::Value;
use tempfile::NamedTempFile;
use test_kms_server::start_default_test_kms_server;

use super::SUB_COMMAND;
use crate::{
    config::CKMS_CONF_ENV,
    error::{CosmianError, result::CosmianResult},
    tests::utils::{
        ckms_bin,
        extract_uids::{extract_private_key, extract_public_key},
        owner_config, recover_cmd_logs,
    },
};

pub(crate) fn create_ec_key_pair(
    cli_conf_path: &str,
    curve: &str,
    tags: &[&str],
    sensitive: bool,
) -> CosmianResult<(String, String)> {
    create_ec_key_pair_with_args(cli_conf_path, curve, tags, sensitive, &[])
}

fn create_ec_key_pair_with_args(
    cli_conf_path: &str,
    curve: &str,
    tags: &[&str],
    sensitive: bool,
    extra_args: &[&str],
) -> CosmianResult<(String, String)> {
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);

    let mut args = vec!["keys", "create", "--curve", curve];
    // add tags
    for tag in tags {
        args.push("--tag");
        args.push(tag);
    }
    if sensitive {
        args.push("--sensitive");
    }
    args.extend_from_slice(extra_args);
    cmd.arg(SUB_COMMAND).args(args);

    let output = recover_cmd_logs(&mut cmd);
    if output.status.success() {
        let master_keys_output = std::str::from_utf8(&output.stdout)?;
        assert!(master_keys_output.contains("Private key unique identifier:"));
        assert!(master_keys_output.contains("Public key unique identifier:"));
        let master_private_key_id = extract_private_key(master_keys_output)
            .ok_or_else(|| {
                CosmianError::Default("failed extracting the master private key".to_owned())
            })?
            .to_owned();
        let master_public_key_id = extract_public_key(master_keys_output)
            .ok_or_else(|| {
                CosmianError::Default("failed extracting the master public key".to_owned())
            })?
            .to_owned();
        return Ok((master_private_key_id, master_public_key_id));
    }

    Err(CosmianError::Default(
        std::str::from_utf8(&output.stderr)?.to_owned(),
    ))
}

#[tokio::test]
pub(crate) async fn test_create_key_pair() -> CosmianResult<()> {
    // from specs
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    create_ec_key_pair(
        &owner_client_conf_path,
        "nist-p256",
        &["tag1", "tag2"],
        false,
    )?;
    Ok(())
}

/// Without `--curve`, the key pair is created on NIST P-384 (P-256 is legacy).
#[tokio::test]
pub(crate) async fn test_create_key_pair_default_curve_is_p384() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, &conf)
        .arg(SUB_COMMAND)
        .args(["keys", "create"]);
    let output = recover_cmd_logs(&mut cmd);
    assert!(output.status.success());
    let private_key_id = extract_private_key(std::str::from_utf8(&output.stdout)?)
        .ok_or_else(|| CosmianError::Default("failed extracting the private key".to_owned()))?
        .to_owned();

    let attributes_file = tempfile::NamedTempFile::new()?.into_temp_path();
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, &conf)
        .args(["attributes", "get", "--id"]);
    cmd.arg(&private_key_id)
        .arg("--output-file")
        .arg(&attributes_file);
    assert!(recover_cmd_logs(&mut cmd).status.success());

    let attributes = std::fs::read_to_string(&attributes_file)?;
    assert!(
        attributes.contains("P384"),
        "unexpected curve: {attributes}"
    );
    Ok(())
}

/// Return the `CryptographicAlgorithm` attribute of an object, as reported by `ckms attributes get`.
fn get_cryptographic_algorithm(cli_conf_path: &str, key_id: &str) -> CosmianResult<String> {
    let output_file = NamedTempFile::new()?.into_temp_path();
    let output_path = output_file.to_string_lossy().to_string();
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);
    cmd.arg("attributes")
        .args(["get", "--id", key_id, "--output-file", &output_path]);
    let output = recover_cmd_logs(&mut cmd);
    if !output.status.success() {
        return Err(CosmianError::Default(
            std::str::from_utf8(&output.stderr)?.to_owned(),
        ));
    }
    let json: Value = serde_json::from_str(&std::fs::read_to_string(&output_file)?)?;
    json[&Tag::CryptographicAlgorithm.to_string()]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| CosmianError::Default(format!("no CryptographicAlgorithm in {json}")))
}

#[tokio::test]
pub(crate) async fn test_create_key_pair_usage() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    for (usage, expected) in [("key-agreement", "ECDH"), ("sign", "ECDSA")] {
        let (private_key_id, _) =
            create_ec_key_pair_with_args(&conf, "nist-p256", &[], false, &["--usage", usage])?;
        assert_eq!(
            get_cryptographic_algorithm(&conf, &private_key_id)?,
            expected
        );
    }
    // without --usage: sign and key agreement, as before the flag existed
    let (private_key_id, _) = create_ec_key_pair_with_args(&conf, "nist-p256", &[], false, &[])?;
    assert_eq!(get_cryptographic_algorithm(&conf, &private_key_id)?, "EC");

    // Ed25519 cannot do key agreement: build_algorithm rejects it.
    let err =
        create_ec_key_pair_with_args(&conf, "ed25519", &[], false, &["--usage", "key-agreement"])
            .err()
            .ok_or_else(|| CosmianError::Default("ed25519 key agreement should fail".to_owned()))?;
    assert!(
        err.to_string().contains("key agreement"),
        "unexpected error: {err}"
    );
    Ok(())
}
