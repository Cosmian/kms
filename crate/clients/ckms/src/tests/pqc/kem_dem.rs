//! `ckms pqc encrypt` / `ckms pqc decrypt`: KEM encapsulation on the KMS + AES-256-GCM locally.

use std::path::Path;

use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;

use super::{create_pqc_key_pair, pqc_encapsulate};
use crate::{
    error::result::CosmianResult,
    tests::utils::{owner_config, run_ckms},
};

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// Encrypt `plaintext` under the public key, decrypt with the private key, compare.
fn round_trip(cli_conf_path: &str, algorithm: &str, plaintext: &[u8]) -> CosmianResult<()> {
    let tmp = TempDir::new()?;
    let input = tmp.path().join("data.bin");
    let encrypted = tmp.path().join("data.kemdem");
    let decrypted = tmp.path().join("data.out");
    std::fs::write(&input, plaintext)?;
    let (dk_id, ek_id) = create_pqc_key_pair(cli_conf_path, algorithm, &[])?;

    run_ckms(
        cli_conf_path,
        &[
            "pqc",
            "encrypt",
            path(&input),
            "--key-id",
            &ek_id,
            "-o",
            path(&encrypted),
        ],
    )?;
    let blob = std::fs::read(&encrypted)?;
    assert_eq!(blob.first(), Some(&1), "{algorithm}: format version");

    run_ckms(
        cli_conf_path,
        &[
            "pqc",
            "decrypt",
            path(&encrypted),
            "--key-id",
            &dk_id,
            "-o",
            path(&decrypted),
        ],
    )?;
    assert_eq!(std::fs::read(&decrypted)?, plaintext, "{algorithm}");
    Ok(())
}

#[tokio::test]
async fn test_pqc_encrypt_decrypt_ml_kem_and_x25519_ml_kem_768() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    for algorithm in [
        "ml-kem-512",
        "ml-kem-768",
        "ml-kem-1024",
        "x25519-ml-kem-768",
    ] {
        round_trip(&conf, algorithm, b"Post-quantum file encryption")?;
    }
    // edge: an empty file
    round_trip(&conf, "ml-kem-768", b"")?;
    Ok(())
}

// X448MLKEM1024 and ConfigurableKEM are not served by the OpenSSL FIPS provider.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_pqc_encrypt_decrypt_non_fips_kems() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    for algorithm in ["x448-ml-kem-1024", "ml-kem-768-p256"] {
        round_trip(&conf, algorithm, b"Post-quantum file encryption")?;
    }
    Ok(())
}

/// By tags, with the default output names: the input extension replaced by `enc`, then `plain`.
#[tokio::test]
async fn test_pqc_encrypt_decrypt_by_tag_default_outputs() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let tmp = TempDir::new()?;
    let input = tmp.path().join("report.txt");
    std::fs::write(&input, b"tagged")?;
    let tag = format!("kem-dem-{}", uuid::Uuid::new_v4());
    create_pqc_key_pair(&conf, "ml-kem-768", &[&tag])?;

    run_ckms(
        &conf,
        &[
            "pqc",
            "encrypt",
            path(&input),
            "--tag",
            &tag,
            "--tag",
            "_pk",
        ],
    )?;
    let encrypted = tmp.path().join("report.enc");
    run_ckms(
        &conf,
        &[
            "pqc",
            "decrypt",
            path(&encrypted),
            "--tag",
            &tag,
            "--tag",
            "_sk",
        ],
    )?;
    assert_eq!(std::fs::read(tmp.path().join("report.plain"))?, b"tagged");
    Ok(())
}

#[tokio::test]
async fn test_pqc_decrypt_refuses_wrong_key_and_altered_files() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let tmp = TempDir::new()?;
    let input = tmp.path().join("data.txt");
    let encrypted = tmp.path().join("data.enc");
    let decrypted = tmp.path().join("data.plain");
    std::fs::write(&input, b"secret")?;
    let (dk_id, ek_id) = create_pqc_key_pair(&conf, "ml-kem-768", &[])?;
    let (other_dk_id, _) = create_pqc_key_pair(&conf, "ml-kem-768", &[])?;
    run_ckms(&conf, &["pqc", "encrypt", path(&input), "--key-id", &ek_id])?;
    let decrypt = |file: &Path, key: &str| {
        run_ckms(
            &conf,
            &[
                "pqc",
                "decrypt",
                path(file),
                "--key-id",
                key,
                "-o",
                path(&decrypted),
            ],
        )
    };

    // another private key: ML-KEM implicit rejection gives another secret, the tag check fails
    let err = decrypt(&encrypted, &other_dk_id).unwrap_err().to_string();
    assert!(err.contains("wrong private key or altered data"), "{err}");
    assert!(!decrypted.exists(), "no plaintext file on failure");

    // one flipped bit in the tag
    let mut blob = std::fs::read(&encrypted)?;
    *blob.last_mut().unwrap() ^= 1;
    let altered = tmp.path().join("altered.enc");
    std::fs::write(&altered, &blob)?;
    let err = decrypt(&altered, &dk_id).unwrap_err().to_string();
    assert!(err.contains("wrong private key or altered data"), "{err}");

    // a raw encapsulation from `pqc encapsulate` is not a KEM-DEM file
    let encapsulation = tmp.path().join("encapsulation.bin");
    pqc_encapsulate(&conf, &ek_id, &encapsulation)?;
    decrypt(&encapsulation, &dk_id).unwrap_err();

    // an empty file
    let empty = tmp.path().join("empty.enc");
    std::fs::write(&empty, b"")?;
    let err = decrypt(&empty, &dk_id).unwrap_err().to_string();
    assert!(err.contains("truncated"), "{err}");

    // decrypting with the public key, encrypting with the private key: the KMS refuses
    decrypt(&encrypted, &ek_id).unwrap_err();
    // an output over the input is refused before any KMS call; the input stays intact
    let blob = std::fs::read(&encrypted)?;
    let err = run_ckms(
        &conf,
        &[
            "pqc",
            "decrypt",
            path(&encrypted),
            "--key-id",
            &dk_id,
            "-o",
            path(&encrypted),
        ],
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("is the input file"), "{err}");
    assert_eq!(std::fs::read(&encrypted)?, blob);
    run_ckms(&conf, &["pqc", "encrypt", path(&input), "--key-id", &dk_id]).unwrap_err();

    assert!(!decrypted.exists(), "no plaintext file on failure");
    decrypt(&encrypted, &dk_id)?;
    assert_eq!(std::fs::read(&decrypted)?, b"secret");
    Ok(())
}

#[tokio::test]
async fn test_pqc_encrypt_argument_errors() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let tmp = TempDir::new()?;
    let input = tmp.path().join("data.txt");
    std::fs::write(&input, b"x")?;

    let err = run_ckms(&conf, &["pqc", "encrypt", path(&input)])
        .unwrap_err()
        .to_string();
    assert!(err.contains("--key-id or one or more --tag"), "{err}");

    let missing = tmp.path().join("missing.txt");
    let err = run_ckms(
        &conf,
        &["pqc", "encrypt", path(&missing), "--key-id", "any"],
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("Cannot read bytes"), "{err}");

    // the default output of `x.enc` is `x.enc` itself: refused, the input stays intact
    let enc_input = tmp.path().join("data.enc");
    std::fs::write(&enc_input, b"keep me")?;
    let err = run_ckms(
        &conf,
        &["pqc", "encrypt", path(&enc_input), "--key-id", "any"],
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("is the input file"), "{err}");
    assert_eq!(std::fs::read(&enc_input)?, b"keep me");

    // the pre-split `pqc encrypt` (now `pqc encapsulate`) syntax fails loudly: FILE is required
    let out = tmp.path().join("encapsulation.bin");
    let err = run_ckms(
        &conf,
        &["pqc", "encrypt", "--key-id", "any", "-o", path(&out)],
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("<FILE>"), "{err}");
    assert!(!out.exists());
    Ok(())
}
