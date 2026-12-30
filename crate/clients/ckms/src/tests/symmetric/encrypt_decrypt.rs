use std::{fs, path::PathBuf};

use cosmian_kms_cli_actions::{
    actions::symmetric::{DecryptAction, EncryptAction, KeyEncryptionAlgorithm},
    reexport::cosmian_kms_client::{
        read_bytes_from_file,
        reexport::cosmian_kms_client_utils::symmetric_utils::DataEncryptionAlgorithm,
    },
};
use cosmian_logger::log_init;
use strum::IntoEnumIterator;
use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;

use super::SUB_COMMAND;
use crate::{
    config::CKMS_CONF_ENV,
    error::{CosmianError, result::CosmianResult},
    tests::{
        shared::revoke,
        symmetric::create_key::create_symmetric_key,
        utils::{ckms_bin, owner_config, recover_cmd_logs},
    },
};

/// Encrypts a file using the given symmetric key and access policy.
pub(crate) fn encrypt(
    cli_conf_path: &str,
    input_file: &str,
    symmetric_key_id: &str,
    data_encryption_algorithm: DataEncryptionAlgorithm,
    key_encryption_algorithm: Option<KeyEncryptionAlgorithm>,
    output_file: Option<&str>,
    authentication_data: Option<&str>,
) -> CosmianResult<()> {
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);

    let mut args = vec![
        "encrypt".to_owned(),
        input_file.to_owned(),
        "--key-id".to_owned(),
        symmetric_key_id.to_owned(),
        "-d".to_owned(),
        data_encryption_algorithm.to_string(),
    ];
    if let Some(key_encryption_algorithm) = key_encryption_algorithm {
        args.push("-e".to_owned());
        args.push(key_encryption_algorithm.to_string());
    }
    if let Some(output_file) = output_file {
        args.push("-o".to_owned());
        args.push(output_file.to_owned());
    }
    if let Some(authentication_data) = authentication_data {
        args.push("-a".to_owned());
        args.push(authentication_data.to_owned());
    }
    cmd.arg(SUB_COMMAND).args(args);
    let output = recover_cmd_logs(&mut cmd);
    if output.status.success() {
        return Ok(());
    }
    Err(CosmianError::Default(
        std::str::from_utf8(&output.stderr)?.to_owned(),
    ))
}

/// Decrypt a file using the given symmetric key
pub(crate) fn decrypt(
    cli_conf_path: &str,
    input_file: &str,
    symmetric_key_id: &str,
    data_encryption_algorithm: DataEncryptionAlgorithm,
    key_encryption_algorithm: Option<KeyEncryptionAlgorithm>,
    output_file: Option<&str>,
    authentication_data: Option<&str>,
) -> CosmianResult<()> {
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);

    let mut args = vec![
        "decrypt".to_owned(),
        input_file.to_owned(),
        "--key-id".to_owned(),
        symmetric_key_id.to_owned(),
        "-d".to_owned(),
        data_encryption_algorithm.to_string(),
    ];
    if let Some(key_encryption_algorithm) = key_encryption_algorithm {
        args.push("-e".to_owned());
        args.push(key_encryption_algorithm.to_string());
    }
    if let Some(output_file) = output_file {
        args.push("-o".to_owned());
        args.push(output_file.to_owned());
    }
    if let Some(authentication_data) = authentication_data {
        args.push("-a".to_owned());
        args.push(authentication_data.to_owned());
    }
    cmd.arg(SUB_COMMAND).args(args);
    let output = recover_cmd_logs(&mut cmd);
    if output.status.success() {
        return Ok(());
    }
    Err(CosmianError::Default(
        std::str::from_utf8(&output.stderr)?.to_owned(),
    ))
}

pub(crate) fn run_encrypt_decrypt_test(
    cli_conf_path: &str,
    key_id: &str,
    data_encryption_algorithm: DataEncryptionAlgorithm,
    key_encryption_algorithm: Option<KeyEncryptionAlgorithm>,
    encryption_overhead: u64,
) -> CosmianResult<()> {
    // create a temp dir
    let tmp_dir = TempDir::new()?;
    let tmp_path = tmp_dir.path();

    let input_file = PathBuf::from("../../../test_data/plain.txt");
    let output_file = tmp_path.join("plain.enc");
    let recovered_file = tmp_path.join("plain.txt");

    fs::remove_file(&output_file).ok();
    if output_file.exists() {
        return Err(CosmianError::Default(format!(
            "Output file {} could not be removed",
            output_file.to_str().unwrap()
        )));
    }

    encrypt(
        cli_conf_path,
        input_file.to_str().unwrap(),
        key_id,
        data_encryption_algorithm,
        key_encryption_algorithm,
        Some(output_file.to_str().unwrap()),
        Some(&hex::encode(b"myid")),
    )?;

    if encryption_overhead != 0 {
        assert_eq!(
            fs::metadata(output_file.clone())?.len(),
            fs::metadata(input_file.clone())?.len() + encryption_overhead
        );
    }

    // the user key should be able to decrypt the file
    decrypt(
        cli_conf_path,
        output_file.to_str().unwrap(),
        key_id,
        data_encryption_algorithm,
        key_encryption_algorithm,
        Some(recovered_file.to_str().unwrap()),
        Some(&hex::encode(b"myid")),
    )?;
    if !recovered_file.exists() {
        return Err(CosmianError::Default(format!(
            "Recovered file {} does not exist",
            recovered_file.to_str().unwrap()
        )));
    }

    let original_content = read_bytes_from_file(&input_file)?;
    let recovered_content = read_bytes_from_file(&recovered_file)?;
    if original_content != recovered_content {
        return Err(CosmianError::Default(format!(
            "Recovered content in file {} does not match the original file content {}",
            recovered_file.to_str().unwrap(),
            input_file.to_str().unwrap()
        )));
    }

    Ok(())
}

/// A decrypted file is readable by its owner only.
#[cfg(unix)]
#[tokio::test]
async fn test_decrypted_file_is_owner_only() -> CosmianResult<()> {
    use std::os::unix::fs::PermissionsExt;

    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);
    let dek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "256"],
    )?;
    let tmp_dir = TempDir::new()?;
    let enc = tmp_dir.path().join("plain.enc");
    let plain = tmp_dir.path().join("plain.txt");
    encrypt(
        &owner_client_conf_path,
        "../../../test_data/plain.txt",
        &dek,
        DataEncryptionAlgorithm::AesGcm,
        None,
        Some(enc.to_str().unwrap()),
        None,
    )?;
    decrypt(
        &owner_client_conf_path,
        enc.to_str().unwrap(),
        &dek,
        DataEncryptionAlgorithm::AesGcm,
        None,
        Some(plain.to_str().unwrap()),
        None,
    )?;
    assert_eq!(fs::metadata(&plain)?.permissions().mode() & 0o777, 0o600);
    Ok(())
}

#[tokio::test]
async fn test_aes_gcm_server_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);
    let dek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "256"],
    )?;
    run_encrypt_decrypt_test(
        &owner_client_conf_path,
        &dek,
        DataEncryptionAlgorithm::AesGcm,
        None,
        12 /* nonce */  + 16, // tag
    )
}

#[tokio::test]
async fn test_aes_cbc_server_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    let dek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "256"],
    )?;
    run_encrypt_decrypt_test(
        &owner_client_conf_path,
        &dek,
        DataEncryptionAlgorithm::AesCbc,
        None,
        8 /* padding */ + 16, // iv
    )
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_aes_xts_server_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    let dek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "512"],
    )?;
    run_encrypt_decrypt_test(
        &owner_client_conf_path,
        &dek,
        DataEncryptionAlgorithm::AesXts,
        None,
        16, // tweak
    )
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_aes_gcm_siv_server_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    let dek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "256"],
    )?;
    run_encrypt_decrypt_test(
        &owner_client_conf_path,
        &dek,
        DataEncryptionAlgorithm::AesGcmSiv,
        None,
        12 /* nonce */ + 16, // ag
    )
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_chacha20_poly1305_server_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    let dek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "chacha20", "--number-of-bits", "256"],
    )?;
    run_encrypt_decrypt_test(
        &owner_client_conf_path,
        &dek,
        DataEncryptionAlgorithm::Chacha20Poly1305,
        None,
        12 /* nonce */ + 16, // ag
    )
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_encrypt_decrypt_with_tags() -> CosmianResult<()> {
    // create a temp dir
    let tmp_dir = TempDir::new()?;
    let tmp_path = tmp_dir.path();

    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    // A symmetric key is bound to its algorithm: ChaCha20-Poly1305 needs a ChaCha20 key.
    let key_id = create_symmetric_key(
        &owner_client_conf_path,
        &["--tag", "tag_sym", "--algorithm", "chacha20"],
    )?;

    let input_file = PathBuf::from("../../../test_data/plain.txt");
    let output_file = tmp_path.join("plain.enc");
    let recovered_file = tmp_path.join("plain.txt");

    fs::remove_file(&output_file).ok();
    if output_file.exists() {
        return Err(CosmianError::Default(format!(
            "Output file {} could not be removed",
            output_file.to_str().unwrap()
        )));
    }

    encrypt(
        &owner_client_conf_path,
        input_file.to_str().unwrap(),
        &key_id,
        DataEncryptionAlgorithm::Chacha20Poly1305,
        None,
        Some(output_file.to_str().unwrap()),
        Some(&hex::encode(b"myid")),
    )?;

    // the user key should be able to decrypt the file
    decrypt(
        &owner_client_conf_path,
        output_file.to_str().unwrap(),
        &key_id,
        DataEncryptionAlgorithm::Chacha20Poly1305,
        None,
        Some(recovered_file.to_str().unwrap()),
        Some(&hex::encode(b"myid")),
    )?;
    if !recovered_file.exists() {
        return Err(CosmianError::Default(format!(
            "Recovered file {} does not exist",
            recovered_file.to_str().unwrap()
        )));
    }

    let original_content = read_bytes_from_file(&input_file)?;
    let recovered_content = read_bytes_from_file(&recovered_file)?;
    if original_content != recovered_content {
        return Err(CosmianError::Default(format!(
            "Recovered content in file {} does not match the original file content {}",
            recovered_file.to_str().unwrap(),
            input_file.to_str().unwrap()
        )));
    }

    Ok(())
}

/// KMIP 2.1 §4.57: hybrid encryption wraps a new DEK with the KEK, which a revoked
/// (Deactivated) KEK must not do; it still decapsulates what it encrypted before.
#[tokio::test]
async fn test_hybrid_encryption_refuses_a_revoked_kek() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);
    let tmp_dir = TempDir::new()?;
    let input_file = "../../../test_data/plain.txt";
    let encrypted_file = tmp_dir.path().join("plain.enc");
    let encrypted_file = encrypted_file.to_str().unwrap();
    let recovered_file = tmp_dir.path().join("plain.txt");

    let kek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "256"],
    )?;
    let encrypt_with_kek = |output_file: &str| {
        encrypt(
            &owner_client_conf_path,
            input_file,
            &kek,
            DataEncryptionAlgorithm::AesGcm,
            Some(KeyEncryptionAlgorithm::AesGcm),
            Some(output_file),
            None,
        )
    };
    encrypt_with_kek(encrypted_file)?;

    revoke(&owner_client_conf_path, SUB_COMMAND, &kek, "test")?;
    decrypt(
        &owner_client_conf_path,
        encrypted_file,
        &kek,
        DataEncryptionAlgorithm::AesGcm,
        Some(KeyEncryptionAlgorithm::AesGcm),
        Some(recovered_file.to_str().unwrap()),
        None,
    )?;
    assert_eq!(fs::read(&recovered_file)?, fs::read(input_file)?);

    let err = encrypt_with_kek(tmp_dir.path().join("again.enc").to_str().unwrap()).unwrap_err();
    assert!(err.to_string().contains("Deactivated"), "{err}");
    Ok(())
}

#[tokio::test]
async fn test_aes_gcm_aes_gcm_client_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    let kek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "256"],
    )?;
    run_encrypt_decrypt_test(
        &owner_client_conf_path,
        &kek,
        DataEncryptionAlgorithm::AesGcm,
        Some(KeyEncryptionAlgorithm::AesGcm),
        12 + 32 + 16 /* encapsulation size */
            + 1 /* encapsulation len leb128 */
            + 12 /* nonce */  + 16, // ag
    )
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_aes_gcm_aes_xts_client_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    let kek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "256"],
    )?;
    run_encrypt_decrypt_test(
        &owner_client_conf_path,
        &kek,
        DataEncryptionAlgorithm::AesXts,
        Some(KeyEncryptionAlgorithm::AesGcm),
        12 + 64 + 16 /* encapsulation size */
            + 1 /* encapsulation len leb128 */
            + 16, // tweak
    )
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_aes_gcm_chacha20_client_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    let kek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "256"],
    )?;
    run_encrypt_decrypt_test(
        &owner_client_conf_path,
        &kek,
        DataEncryptionAlgorithm::Chacha20Poly1305,
        Some(KeyEncryptionAlgorithm::AesGcm),
        12 + 32 + 16 /* encapsulation size */
            + 1 /* encapsulation len leb128 */
            + 12 /* nonce */  + 16, // ag
    )
}

#[tokio::test]
async fn test_rfc5649_aes_gcm_client_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    let kek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "256"],
    )?;
    run_encrypt_decrypt_test(
        &owner_client_conf_path,
        &kek,
        DataEncryptionAlgorithm::AesGcm,
        Some(KeyEncryptionAlgorithm::RFC5649),
        8 + 32 /* encapsulation size */
            + 1 /* encapsulation len leb128 */
            + 12 /* nonce */ + 16, // tag
    )
}

#[tokio::test]
async fn test_client_side_encryption_with_buffer() -> CosmianResult<()> {
    log_init(option_env!("RUST_LOG"));
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    let kek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "256"],
    )?;

    let kms_rest_client = ctx.get_owner_client();
    // Generate an ephemeral key (DEK) and wrap it with the KEK.
    let (dek, encapsulation) = EncryptAction::default()
        .server_side_kem_encapsulation(
            kms_rest_client.clone(),
            &kek,
            KeyEncryptionAlgorithm::RFC5649,
            DataEncryptionAlgorithm::AesGcm,
        )
        .await?;

    for size in [0, 1, 16, 64, 256, 1024, 4096, 16384] {
        let plaintext: Vec<u8> = vec![0; size];
        for dea in DataEncryptionAlgorithm::iter() {
            // XTS has no client-side flow (and is not in the FIPS build)
            if dea.to_string() == "aes-xts" || dea.is_server_side_only() {
                continue;
            }
            let ciphertext = EncryptAction::default().client_side_encrypt_with_buffer(
                &dek,
                &encapsulation,
                dea,
                None,
                &plaintext,
                Some(hex::encode(b"my_auth_data").into_bytes()),
            )?;

            let cleartext = DecryptAction::default()
                .client_side_decrypt_with_buffer(
                    &kms_rest_client,
                    dea,
                    &kek,
                    &ciphertext,
                    Some(hex::encode(b"my_auth_data").into_bytes()),
                )
                .await?;

            assert_eq!(cleartext, plaintext);
        }
    }

    Ok(())
}

/// Server-side AES-CTR, CFB, OFB and CCM: the file is IV/nonce || ciphertext || tag.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_aes_ctr_cfb_ofb_ccm_server_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);
    for bits in ["128", "256"] {
        let dek = create_symmetric_key(
            &owner_client_conf_path,
            &["--algorithm", "aes", "--number-of-bits", bits],
        )?;
        for (algorithm, overhead) in [
            (DataEncryptionAlgorithm::AesCtr, 16),
            (DataEncryptionAlgorithm::AesCfb, 16),
            (DataEncryptionAlgorithm::AesOfb, 16),
            (
                DataEncryptionAlgorithm::AesCcm,
                12 /* nonce */ + 16, // tag
            ),
        ] {
            run_encrypt_decrypt_test(&owner_client_conf_path, &dek, algorithm, None, overhead)?;
        }
    }
    Ok(())
}

/// Client-side AES-CTR, CFB and OFB with an RFC 5649-wrapped DEK.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_rfc5649_aes_ctr_cfb_ofb_client_side() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);
    let kek = create_symmetric_key(
        &owner_client_conf_path,
        &["--algorithm", "aes", "--number-of-bits", "256"],
    )?;
    for algorithm in [
        DataEncryptionAlgorithm::AesCtr,
        DataEncryptionAlgorithm::AesCfb,
        DataEncryptionAlgorithm::AesOfb,
    ] {
        run_encrypt_decrypt_test(
            &owner_client_conf_path,
            &kek,
            algorithm,
            Some(KeyEncryptionAlgorithm::RFC5649),
            8 + 32 /* wrapped DEK */ + 1 /* encapsulation len leb128 */ + 16, // IV
        )?;
    }
    Ok(())
}

/// Wrong inputs fail with a clean error, never a panic, and leave no output file.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_aes_ctr_ccm_refusals() -> CosmianResult<()> {
    use crate::tests::utils::{run_ckms, run_ckms_expect_error};

    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let key = create_symmetric_key(&conf, &["--algorithm", "aes", "--number-of-bits", "256"])?;
    let tmp_dir = TempDir::new()?;
    let out = tmp_dir.path().join("out.enc");
    let out_str = out.to_str().unwrap();
    let plain = "../../../test_data/plain.txt";
    let nonce_12 = "000102030405060708090a0b";
    let expect_error = |args: &[&str], needle: &str| -> CosmianResult<()> {
        let stderr = run_ckms_expect_error(&conf, args)?;
        assert!(stderr.contains(needle), "{args:?}: {stderr}");
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
        assert!(!out.exists(), "{args:?} left {out_str}");
        Ok(())
    };
    // Server side: a 12-byte IV is not an AES-CTR counter block.
    expect_error(
        &[
            SUB_COMMAND,
            "encrypt",
            plain,
            "-k",
            &key,
            "-d",
            "aes-ctr",
            "-n",
            nonce_12,
            "-o",
            out_str,
        ],
        "invalid IV/nonce length",
    )?;
    // Client side: the same nonce is refused by the stream cipher.
    expect_error(
        &[
            SUB_COMMAND,
            "encrypt",
            plain,
            "-k",
            &key,
            "-d",
            "aes-ctr",
            "-e",
            "rfc5649",
            "-n",
            nonce_12,
            "-o",
            out_str,
        ],
        "16-byte IV",
    )?;
    // Client side: CCM cannot stream a file.
    expect_error(
        &[
            SUB_COMMAND,
            "encrypt",
            plain,
            "-k",
            &key,
            "-d",
            "aes-ccm",
            "-e",
            "rfc5649",
            "-o",
            out_str,
        ],
        "not supported as a stream cipher",
    )?;

    // CCM authenticates the AAD and the ciphertext.
    let aad = hex::encode(b"myid");
    run_ckms(
        &conf,
        &[
            SUB_COMMAND,
            "encrypt",
            plain,
            "-k",
            &key,
            "-d",
            "aes-ccm",
            "-a",
            &aad,
            "-o",
            out_str,
        ],
    )?;
    let dec = tmp_dir.path().join("out.dec");
    let dec_str = dec.to_str().unwrap();
    let stderr = run_ckms_expect_error(
        &conf,
        &[
            SUB_COMMAND,
            "decrypt",
            out_str,
            "-k",
            &key,
            "-d",
            "aes-ccm",
            "-o",
            dec_str,
        ],
    )?;
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(!dec.exists(), "CCM decrypt without the AAD left {dec_str}");
    let mut tampered = fs::read(&out)?;
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    fs::write(&out, &tampered)?;
    let stderr = run_ckms_expect_error(
        &conf,
        &[
            SUB_COMMAND,
            "decrypt",
            out_str,
            "-k",
            &key,
            "-d",
            "aes-ccm",
            "-a",
            &aad,
            "-o",
            dec_str,
        ],
    )?;
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(!dec.exists());
    Ok(())
}

/// The FIPS build of ckms does not offer the non-FIPS modes.
#[cfg(not(feature = "non-fips"))]
#[tokio::test]
async fn test_fips_ckms_refuses_ctr_cfb_ofb_ccm() -> CosmianResult<()> {
    use crate::tests::utils::run_ckms_expect_error;

    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    for mode in ["aes-ctr", "aes-cfb", "aes-ofb", "aes-ccm"] {
        let stderr = run_ckms_expect_error(
            &conf,
            &[
                SUB_COMMAND,
                "encrypt",
                "../../../test_data/plain.txt",
                "-k",
                "any",
                "-d",
                mode,
            ],
        )?;
        assert!(stderr.contains("invalid value"), "{mode}: {stderr}");
    }
    Ok(())
}

/// Server side with a caller IV: the server does not echo it, ckms still writes it to the file.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_aes_ctr_server_side_caller_nonce() -> CosmianResult<()> {
    use crate::tests::utils::run_ckms;

    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let key = create_symmetric_key(&conf, &["--algorithm", "aes", "--number-of-bits", "256"])?;
    let tmp_dir = TempDir::new()?;
    let enc = tmp_dir.path().join("plain.enc");
    let dec = tmp_dir.path().join("plain.dec");
    let plain = "../../../test_data/plain.txt";
    let nonce = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    run_ckms(
        &conf,
        &[
            SUB_COMMAND,
            "encrypt",
            plain,
            "-k",
            &key,
            "-d",
            "aes-ctr",
            "-n",
            nonce,
            "-o",
            enc.to_str().unwrap(),
        ],
    )?;
    let encrypted = fs::read(&enc)?;
    assert_eq!(hex::encode(&encrypted[..16]), nonce);
    assert_eq!(encrypted.len(), fs::read(plain)?.len() + 16);
    run_ckms(
        &conf,
        &[
            SUB_COMMAND,
            "decrypt",
            enc.to_str().unwrap(),
            "-k",
            &key,
            "-d",
            "aes-ctr",
            "-o",
            dec.to_str().unwrap(),
        ],
    )?;
    assert_eq!(fs::read(&dec)?, fs::read(plain)?);
    Ok(())
}
