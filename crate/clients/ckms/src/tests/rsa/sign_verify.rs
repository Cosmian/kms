use std::{fs, path::PathBuf};

use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;

use super::SUB_COMMAND;
use crate::{
    config::CKMS_CONF_ENV,
    error::{CosmianError, result::CosmianResult},
    tests::{
        rsa::create_key_pair::{RsaKeyPairOptions, create_rsa_key_pair},
        utils::{ckms_bin, owner_config, recover_cmd_logs},
    },
};

/// Sign a file using RSA keys via CLI
fn rsa_sign(
    cli_conf_path: &str,
    input_file: &str,
    key_id: &str,
    output_file: Option<&str>,
    digested: bool,
) -> CosmianResult<()> {
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);

    let mut args = vec!["sign", input_file, "--key-id", key_id];
    if digested {
        args.push("--digested");
    }
    if let Some(output_file) = output_file {
        args.push("-o");
        args.push(output_file);
    }

    cmd.arg(SUB_COMMAND).args(args);
    let output = recover_cmd_logs(&mut cmd);
    if output.status.success() {
        let stdout = std::str::from_utf8(&output.stdout)?;
        assert!(stdout.contains("Signature written to"));
        return Ok(());
    }

    Err(CosmianError::Default(
        std::str::from_utf8(&output.stderr)?.to_owned(),
    ))
}

/// Verify a signature using RSA keys via CLI
fn rsa_sign_verify(
    cli_conf_path: &str,
    data_file: &str,
    signature_file: &str,
    key_id: &str,
    digested: bool,
) -> CosmianResult<()> {
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);

    let mut args = vec!["sign-verify", data_file, signature_file, "--key-id", key_id];
    if digested {
        args.push("--digested");
    }

    cmd.arg(SUB_COMMAND).args(args);
    let output = recover_cmd_logs(&mut cmd);
    if output.status.success() {
        let stdout = std::str::from_utf8(&output.stdout)?;
        assert!(stdout.contains("Signature verification is Valid"));
        return Ok(());
    }

    Err(CosmianError::Default(
        std::str::from_utf8(&output.stderr)?.to_owned(),
    ))
}

#[tokio::test]
async fn rsa_digested_sign_verify_cli() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    // create a temp dir
    let tmp_dir = TempDir::new()?;
    let tmp_path = tmp_dir.path();

    let input_file = PathBuf::from("../../../test_data/plain.txt");
    let data = std::fs::read(&input_file)?;

    let (private_key_id, public_key_id) =
        create_rsa_key_pair(&owner_client_conf_path, &RsaKeyPairOptions::default())?;

    // `--digested` signs with the hash the digest length names (#1679): SHA-384 and SHA-512
    // digests are not refused as mismatching a forced SHA-256.
    let digests = [
        ("sha256", openssl::sha::sha256(&data).to_vec()),
        ("sha384", openssl::sha::sha384(&data).to_vec()),
        ("sha512", openssl::sha::sha512(&data).to_vec()),
    ];
    for (name, digest) in digests {
        let digest_file = tmp_path.join(format!("plain.{name}"));
        let sig_file = tmp_path.join(format!("plain.{name}.rs.sig"));
        std::fs::write(&digest_file, digest)?;

        // Sign digested input
        fs::remove_file(&sig_file).ok();
        rsa_sign(
            &owner_client_conf_path,
            digest_file.to_str().unwrap(),
            &private_key_id,
            Some(sig_file.to_str().unwrap()),
            true,
        )?;
        assert!(sig_file.exists(), "{name}");

        // Verify digested input
        rsa_sign_verify(
            &owner_client_conf_path,
            digest_file.to_str().unwrap(),
            sig_file.to_str().unwrap(),
            &public_key_id,
            true,
        )?;
    }

    Ok(())
}
