//! `ckms pqc keys import -f hss-lms-pub` and `ckms pqc sign-verify` with HSS/LMS keys
//! (NIST SP 800-208, RFC 8554 Appendix F Test Case 1). The KMS verifies only.

use std::path::Path;

use cosmian_kms_cli_actions::reexport::{
    cosmian_kms_client::reexport::cosmian_kms_client_utils::import_utils::ImportKeyFormat,
    cosmian_kms_crypto::kat_vectors::{HssLmsVerifyGroup, hss_lms_verify_groups},
};
use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;

use super::SUB_COMMAND;
use crate::{
    error::{CosmianError, result::CosmianResult},
    tests::{
        shared::{ImportKeyParams, import_key},
        utils::owner_config,
    },
};

/// RFC 8554 Appendix F Test Case 1: HSS `L = 2`, SHA-256/256.
fn rfc8554_tc1() -> CosmianResult<HssLmsVerifyGroup> {
    hss_lms_verify_groups()?
        .into_iter()
        .find(|g| g.parameter_set == "HSS L=2 Test Case 1")
        .ok_or_else(|| CosmianError::Default("RFC 8554 Test Case 1 not found".to_owned()))
}

fn import_hss_lms_public_key(conf: &str, key_file: &Path) -> CosmianResult<String> {
    import_key(ImportKeyParams {
        cli_conf_path: conf.to_owned(),
        sub_command: SUB_COMMAND.to_owned(),
        key_file: key_file.to_string_lossy().into_owned(),
        key_format: Some(ImportKeyFormat::HssLmsPub),
        ..Default::default()
    })
}

/// Malformed keys are refused by the server's parser, before any OpenSSL call.
#[tokio::test]
async fn test_pqc_hss_lms_import_rejects_malformed_keys_ckms() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let tmp = TempDir::new()?;

    // L = 9 is out of the 1..8 range of RFC 8554 section 6
    let mut nine_levels = rfc8554_tc1()?.public_key;
    if let Some(levels) = nine_levels.get_mut(..4) {
        levels.copy_from_slice(&9_u32.to_be_bytes());
    }
    // a DER SubjectPublicKeyInfo is not an HSS public key
    let spki = hex::decode(
        "302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )?;
    for (name, bytes, expected) in [
        ("L = 9", nine_levels, "levels"),
        ("Ed25519 SPKI", spki, "HSS/LMS public key"),
        ("empty", Vec::new(), "HSS/LMS public key"),
    ] {
        let key_file = tmp.path().join("bad.pub");
        std::fs::write(&key_file, &bytes)?;
        let error = import_hss_lms_public_key(&conf, &key_file)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains(expected), "{name}: {error}");
    }
    Ok(())
}

/// Importing a valid key and verifying need OpenSSL's LMS, which the vcpkg OpenSSL of Windows
/// builds lacks.
#[cfg(not(target_os = "windows"))]
mod verification {
    use super::{super::pqc_sign_verify, *};

    /// `ckms pqc sign-verify`: the printed validity, or the error output.
    fn sign_verify(
        conf: &str,
        data: &Path,
        signature: &Path,
        key_id: &str,
    ) -> CosmianResult<String> {
        pqc_sign_verify(
            conf,
            data.to_str().unwrap_or_default(),
            signature.to_str().unwrap_or_default(),
            key_id,
        )
    }

    #[tokio::test]
    async fn test_pqc_hss_lms_import_and_verify_ckms() -> CosmianResult<()> {
        let ctx = start_default_test_kms_server().await;
        let conf = owner_config(ctx);
        let tmp = TempDir::new()?;

        let group = rfc8554_tc1()?;
        let test = group
            .tests
            .first()
            .ok_or_else(|| CosmianError::Default("no RFC 8554 signature".to_owned()))?;
        let key_file = tmp.path().join("tc1.pub");
        let data_file = tmp.path().join("tc1.msg");
        let signature_file = tmp.path().join("tc1.sig");
        std::fs::write(&key_file, &group.public_key)?;
        std::fs::write(&data_file, &test.msg)?;
        std::fs::write(&signature_file, &test.sig)?;

        let key_id = import_hss_lms_public_key(&conf, &key_file)?;
        assert_eq!(
            sign_verify(&conf, &data_file, &signature_file, &key_id)?,
            "Signature verification is Valid"
        );

        // one flipped bit in the signature
        let mut tampered = test.sig.clone();
        if let Some(byte) = tampered.get_mut(100) {
            *byte ^= 1;
        }
        let tampered_file = tmp.path().join("tampered.sig");
        std::fs::write(&tampered_file, &tampered)?;
        assert_eq!(
            sign_verify(&conf, &data_file, &tampered_file, &key_id)?,
            "Signature verification is Invalid"
        );

        // an empty signature file is a failed verification, not an error
        let empty_file = tmp.path().join("empty.sig");
        std::fs::write(&empty_file, [])?;
        assert_eq!(
            sign_verify(&conf, &data_file, &empty_file, &key_id)?,
            "Signature verification is Invalid"
        );
        Ok(())
    }
}
