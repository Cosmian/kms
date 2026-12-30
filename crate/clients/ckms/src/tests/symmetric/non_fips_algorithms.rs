//! Camellia, ARIA and SM4: key creation and server-side encryption (non-FIPS only).

use cosmian_kms_cli_actions::{
    actions::symmetric::KeyEncryptionAlgorithm,
    reexport::cosmian_kms_client::{
        cosmian_kmip::kmip_2_1::kmip_types::Tag,
        reexport::cosmian_kms_client_utils::symmetric_utils::DataEncryptionAlgorithm,
    },
};
use serde_json::Value;
use test_kms_server::start_default_test_kms_server;

use crate::{
    error::result::CosmianResult,
    tests::{
        derive_key::derive_key_tests::create_derivable_symmetric_key_with_client,
        symmetric::{
            create_key::create_symmetric_key,
            encrypt_decrypt::{encrypt, run_encrypt_decrypt_test},
        },
        utils::{owner_config, run_ckms, run_ckms_expect_error},
    },
};

/// Create a key with `args` and check its stored algorithm and length.
fn assert_key(conf: &str, args: &[&str], algorithm: &str, bits: u64) -> CosmianResult<()> {
    assert_attrs(conf, &create_symmetric_key(conf, args)?, algorithm, bits)
}

/// Check the stored algorithm and length of key `uid`.
fn assert_attrs(conf: &str, uid: &str, algorithm: &str, bits: u64) -> CosmianResult<()> {
    let file = tempfile::NamedTempFile::new()?.into_temp_path();
    let path = file.to_string_lossy().to_string();
    run_ckms(
        conf,
        &["attributes", "get", "--id", uid, "--output-file", &path],
    )?;
    let json: Value = serde_json::from_str(&std::fs::read_to_string(&file)?)?;
    assert_eq!(
        json[&Tag::CryptographicAlgorithm.to_string()],
        algorithm,
        "{json}"
    );
    assert_eq!(json[&Tag::CryptographicLength.to_string()], bits, "{json}");
    Ok(())
}

#[tokio::test]
async fn test_create_camellia_aria_sm4_keys() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    // Defaults: 256 bits for Camellia/ARIA, 128 for SM4 (its only size).
    assert_key(&conf, &["--algorithm", "camellia"], "Camellia", 256)?;
    assert_key(&conf, &["--algorithm", "aria"], "ARIA", 256)?;
    assert_key(&conf, &["--algorithm", "sm4"], "SM4", 128)?;
    // Explicit lengths, including the ARIA 128/192 edges.
    for (bits, n) in [("128", 128), ("192", 192)] {
        assert_key(
            &conf,
            &["--algorithm", "aria", "--number-of-bits", bits],
            "ARIA",
            n,
        )?;
        assert_key(
            &conf,
            &["--algorithm", "camellia", "--number-of-bits", bits],
            "Camellia",
            n,
        )?;
    }
    assert_key(
        &conf,
        &["--algorithm", "sm4", "--number-of-bits", "128"],
        "SM4",
        128,
    )?;
    Ok(())
}

#[tokio::test]
async fn test_create_sm4_256_bits_rejected() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let stderr = run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "keys",
            "create",
            "--algorithm",
            "sm4",
            "--number-of-bits",
            "256",
        ],
    )?;
    assert!(stderr.contains("Invalid_Attribute_Value"), "{stderr}");
    Ok(())
}

#[tokio::test]
async fn test_camellia_aria_sm4_server_side_round_trip() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    for (algorithm, bits, dea) in [
        ("camellia", "256", DataEncryptionAlgorithm::CamelliaCbc),
        ("aria", "256", DataEncryptionAlgorithm::AriaCbc),
        ("aria", "128", DataEncryptionAlgorithm::AriaGcm),
        ("aria", "192", DataEncryptionAlgorithm::AriaGcm),
        ("sm4", "128", DataEncryptionAlgorithm::Sm4Cbc),
    ] {
        let key_id =
            create_symmetric_key(&conf, &["--algorithm", algorithm, "--number-of-bits", bits])?;
        run_encrypt_decrypt_test(&conf, &key_id, dea, None, 0)?;
    }
    Ok(())
}

#[tokio::test]
async fn test_server_side_only_algorithm_refused_client_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let kek = create_symmetric_key(&conf, &[])?;
    let tmp_dir = tempfile::TempDir::new()?;
    let out = tmp_dir.path().join("plain.enc");
    let err = encrypt(
        &conf,
        "../../../test_data/plain.txt",
        &kek,
        DataEncryptionAlgorithm::AriaGcm,
        Some(KeyEncryptionAlgorithm::RFC5649),
        Some(out.to_str().unwrap()),
        None,
    )
    .expect_err("client-side ARIA must be refused");
    assert!(err.to_string().contains("server-side only"), "{err}");
    assert!(!out.exists());
    Ok(())
}

#[tokio::test]
async fn test_derive_camellia_sm4_keys() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let base =
        create_derivable_symmetric_key_with_client(&ctx.get_owner_client(), vec![], None).await?;
    let conf = owner_config(ctx);
    let salt = "0123456789abcdef0123456789abcdef";
    for (algorithm, method, length, expected, bits) in [
        ("camellia", "PBKDF2", "256", "Camellia", 256),
        ("sm4", "HKDF", "128", "SM4", 128),
    ] {
        let derived = uuid::Uuid::new_v4().to_string();
        run_ckms(
            &conf,
            &[
                "derive-key",
                "--key-id",
                &base,
                "--algorithm",
                algorithm,
                "--length",
                length,
                "--derivation-method",
                method,
                "--salt",
                salt,
                "--derived-key-id",
                &derived,
            ],
        )?;
        assert_attrs(&conf, &derived, expected, bits)?;
    }
    // SM4 is 128-bit only: the default derived length (256) is refused.
    let stderr = run_ckms_expect_error(
        &conf,
        &[
            "derive-key",
            "--key-id",
            &base,
            "--algorithm",
            "sm4",
            "--salt",
            salt,
        ],
    )?;
    assert!(stderr.contains("Invalid_Attribute_Value"), "{stderr}");
    Ok(())
}

#[tokio::test]
async fn test_camellia_key_refuses_default_aes_gcm() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let key_id = create_symmetric_key(&conf, &["--algorithm", "camellia"])?;
    let tmp_dir = tempfile::TempDir::new()?;
    let out = tmp_dir.path().join("plain.enc");
    let stderr = run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "encrypt",
            "-k",
            &key_id,
            "-o",
            out.to_str().unwrap_or_default(),
            "../../../test_data/plain.txt",
        ],
    )?;
    assert!(stderr.contains("Bad_Cryptographic_Parameters"), "{stderr}");
    Ok(())
}
