//! `ckms` writes every output to a temporary file renamed over the destination: a failed command
//! leaves the previous output (or none), a hard-linked output never touches the input, and a
//! symlinked output is refused.

use std::{fs, path::Path, time::Duration};

use cosmian_kms_cli_actions::{
    actions::symmetric::KeyEncryptionAlgorithm,
    reexport::cosmian_kms_client::reexport::cosmian_kms_client_utils::symmetric_utils::DataEncryptionAlgorithm,
};
use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;

use crate::{
    config::CKMS_CONF_ENV,
    error::{CosmianError, result::CosmianResult},
    tests::{
        symmetric::{SUB_COMMAND, create_key::create_symmetric_key, encrypt_decrypt::decrypt},
        utils::{ckms_bin, owner_config},
    },
};

const PLAINTEXT: &[u8] = b"the plaintext that must never be left half written";

/// Names in `dir`, sorted: proves no temporary file is left behind.
fn entries(dir: &Path) -> CosmianResult<Vec<String>> {
    let mut names = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    Ok(names)
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("UTF-8 test path")
}

/// Client-side (KEM/DEM) encryption: the DEK is wrapped server side with RFC 5649, the data is
/// encrypted locally with AES-GCM.
///
/// Bounded in time: an in-place regression makes `sym encrypt` read the input inode it is
/// appending to, which never ends and fills the disk instead of failing.
fn client_side_encrypt(conf: &str, kek: &str, input: &Path, output: &Path) -> CosmianResult<()> {
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, conf).arg(SUB_COMMAND).args([
        "encrypt",
        path_str(input),
        "--key-id",
        kek,
        "-d",
        &DataEncryptionAlgorithm::AesGcm.to_string(),
        "-e",
        &KeyEncryptionAlgorithm::RFC5649.to_string(),
        "-o",
        path_str(output),
    ]);
    let result = assert_cmd::Command::from_std(cmd)
        .timeout(Duration::from_secs(120))
        .output()?;
    if result.status.success() {
        return Ok(());
    }
    Err(CosmianError::Default(
        String::from_utf8_lossy(&result.stderr).into_owned(),
    ))
}

fn client_side_decrypt(conf: &str, kek: &str, input: &Path, output: &Path) -> CosmianResult<()> {
    decrypt(
        conf,
        path_str(input),
        kek,
        DataEncryptionAlgorithm::AesGcm,
        Some(KeyEncryptionAlgorithm::RFC5649),
        Some(path_str(output)),
        None,
    )
}

async fn setup() -> CosmianResult<(String, String, TempDir)> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let kek = create_symmetric_key(&conf, &["--algorithm", "aes", "--number-of-bits", "256"])?;
    Ok((conf, kek, TempDir::new()?))
}

#[tokio::test]
async fn test_failed_decrypt_leaves_the_previous_output() -> CosmianResult<()> {
    let (conf, kek, dir) = setup().await?;
    let plain = dir.path().join("plain");
    let enc = dir.path().join("plain.enc");
    let out = dir.path().join("out");
    fs::write(&plain, PLAINTEXT)?;
    client_side_encrypt(&conf, &kek, &plain, &enc)?;

    // Positive: an existing output is replaced by the plaintext.
    fs::write(&out, b"previous")?;
    client_side_decrypt(&conf, &kek, &enc, &out)?;
    assert_eq!(fs::read(&out)?, PLAINTEXT);

    // Negative: the tag check fails after the plaintext was streamed out.
    let mut bytes = fs::read(&enc)?;
    *bytes.last_mut().expect("non-empty ciphertext") ^= 0xff;
    fs::write(&enc, bytes)?;
    fs::write(&out, b"previous")?;
    assert!(client_side_decrypt(&conf, &kek, &enc, &out).is_err());
    assert_eq!(fs::read(&out)?, b"previous");

    let absent = dir.path().join("absent");
    assert!(client_side_decrypt(&conf, &kek, &enc, &absent).is_err());
    assert!(!absent.exists());
    assert_eq!(entries(dir.path())?, ["out", "plain", "plain.enc"]);
    Ok(())
}

#[tokio::test]
async fn test_hard_linked_output_keeps_the_input() -> CosmianResult<()> {
    let (conf, kek, dir) = setup().await?;
    let plain = dir.path().join("plain");
    let enc = dir.path().join("plain.enc");
    let recovered = dir.path().join("recovered");
    fs::write(&plain, PLAINTEXT)?;
    fs::hard_link(&plain, &enc)?;

    client_side_encrypt(&conf, &kek, &plain, &enc)?;
    assert_eq!(fs::read(&plain)?, PLAINTEXT);
    client_side_decrypt(&conf, &kek, &enc, &recovered)?;
    assert_eq!(fs::read(&recovered)?, PLAINTEXT);

    // Edge: the output is the input path itself: it is replaced by a ciphertext that decrypts back.
    client_side_encrypt(&conf, &kek, &plain, &plain)?;
    assert_ne!(fs::read(&plain)?, PLAINTEXT);
    client_side_decrypt(&conf, &kek, &plain, &recovered)?;
    assert_eq!(fs::read(&recovered)?, PLAINTEXT);
    assert_eq!(entries(dir.path())?, ["plain", "plain.enc", "recovered"]);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn test_symlinked_output_is_refused() -> CosmianResult<()> {
    let (conf, kek, dir) = setup().await?;
    let plain = dir.path().join("plain");
    let enc = dir.path().join("plain.enc");
    let target = dir.path().join("target");
    let link = dir.path().join("link");
    fs::write(&plain, PLAINTEXT)?;
    client_side_encrypt(&conf, &kek, &plain, &enc)?;
    fs::write(&target, b"target")?;
    std::os::unix::fs::symlink(&target, &link)?;

    for result in [
        client_side_decrypt(&conf, &kek, &enc, &link),
        client_side_encrypt(&conf, &kek, &plain, &link),
    ] {
        let err = result
            .expect_err("a symlinked output must be refused")
            .to_string();
        assert!(err.contains("is a symbolic link"), "{err}");
    }
    assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
    assert_eq!(fs::read(&target)?, b"target");
    assert_eq!(
        entries(dir.path())?,
        ["link", "plain", "plain.enc", "target"]
    );
    Ok(())
}

#[cfg(all(unix, feature = "non-fips"))]
#[tokio::test]
async fn test_rsa_decrypt_refuses_a_symlinked_output() -> CosmianResult<()> {
    use cosmian_kms_cli_actions::reexport::cosmian_kms_client::reexport::cosmian_kms_client_utils::rsa_utils::{
        HashFn, RsaEncryptionAlgorithm,
    };

    use crate::tests::rsa::{
        create_key_pair::{RsaKeyPairOptions, create_rsa_key_pair},
        encrypt_decrypt::{decrypt as rsa_decrypt, encrypt as rsa_encrypt},
    };

    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let dir = TempDir::new()?;
    let (private_key_id, public_key_id) =
        create_rsa_key_pair(&conf, &RsaKeyPairOptions::default())?;
    let plain = dir.path().join("plain");
    let enc = dir.path().join("plain.enc");
    let target = dir.path().join("target");
    let link = dir.path().join("link");
    fs::write(&plain, PLAINTEXT)?;
    rsa_encrypt(
        &conf,
        &[path_str(&plain)],
        &public_key_id,
        RsaEncryptionAlgorithm::CkmRsaPkcsOaep,
        Some(HashFn::Sha256),
        Some(path_str(&enc)),
        None,
    );
    fs::write(&target, b"target")?;
    std::os::unix::fs::symlink(&target, &link)?;

    let err = rsa_decrypt(
        &conf,
        path_str(&enc),
        &private_key_id,
        RsaEncryptionAlgorithm::CkmRsaPkcsOaep,
        Some(HashFn::Sha256),
        Some(path_str(&link)),
        None,
    )
    .expect_err("a symlinked output must be refused")
    .to_string();
    assert!(err.contains("is a symbolic link"), "{err}");
    assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
    assert_eq!(fs::read(&target)?, b"target");
    Ok(())
}
