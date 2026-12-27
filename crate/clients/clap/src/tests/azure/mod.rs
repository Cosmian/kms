use std::fs;

use base64::Engine;
use cosmian_kms_client::{ExportObjectParams, export_object};
use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;

use crate::{
    actions::{
        azure::byok::{ExportByokAction, ImportKekAction},
        rsa::keys::create_key_pair::CreateKeyPairAction as CreateRsaKeyPairAction,
        symmetric::keys::create_key::CreateKeyAction,
    },
    error::{KmsCliError, result::KmsCliResult},
    tests::shared::{
        openssl_utils::{generate_rsa_keypair, rsa_aes_key_wrap_sha1_unwrap},
        revoke_key,
    },
};

/// KMIP 2.1 §4.57: a BYOK export hands the key to Azure Key Vault, where it protects new
/// data, so a revoked (Deactivated) key is refused.
#[tokio::test]
async fn test_azure_byok_export_refuses_a_revoked_key() -> KmsCliResult<()> {
    let ctx = start_default_test_kms_server().await;
    let kms_client = ctx.get_owner_client();
    let tmp_dir = TempDir::new()?;

    let kek_pem_path = tmp_dir.path().join("kek_pub.pem");
    let (_private_key, public_key) = generate_rsa_keypair()?;
    let public_key_pem = public_key
        .public_key_to_pem()
        .map_err(|e| KmsCliError::Default(format!("Failed to serialize public key PEM: {e}")))?;
    fs::write(&kek_pem_path, &public_key_pem)?;
    let kek_id = Box::pin(
        ImportKekAction {
            kek_file: kek_pem_path,
            kid: "https://unit.test/keys/KEK/revoked-wrapped-key".to_owned(),
            key_id: None,
        }
        .run(kms_client.clone()),
    )
    .await?;

    let sym_key_id = CreateKeyAction {
        number_of_bits: Some(256),
        ..CreateKeyAction::default()
    }
    .run(kms_client.clone())
    .await?
    .to_string();
    revoke_key(kms_client.clone(), &sym_key_id).await?;

    let err = ExportByokAction {
        wrapped_key_id: sym_key_id,
        kek_id: kek_id.to_string(),
        byok_file: Some(tmp_dir.path().join("out.byok")),
    }
    .run(kms_client)
    .await
    .unwrap_err();
    assert!(err.to_string().contains("is not Active"), "{err}");
    Ok(())
}

#[tokio::test]
async fn test_azure_byok_import_kek_then_export_byok() -> KmsCliResult<()> {
    // 1. Instantiate a default KMS server
    let ctx = start_default_test_kms_server().await;
    let kms_client = ctx.get_owner_client();

    let tmp_dir = TempDir::new()?;
    let kek_pem_path = tmp_dir.path().join("kek_pub.pem");

    // 2. Generate an RSA key pair locally, write the public key in PKCS#8 PEM, then import it as Azure KEK
    let (private_key, public_key) = generate_rsa_keypair()?;
    let public_key_pem = public_key
        .public_key_to_pem()
        .map_err(|e| KmsCliError::Default(format!("Failed to serialize public key PEM: {e}")))?;
    fs::write(&kek_pem_path, &public_key_pem)?;

    let kid = "https://unit.test/keys/KEK/00000000000000000000000000000000".to_owned();
    let imported_kek_id = Box::pin(
        ImportKekAction {
            kek_file: kek_pem_path,
            kid: kid.clone(),
            key_id: None,
        }
        .run(kms_client.clone()),
    )
    .await?;

    // The import action writes to stdout and does not return the imported id; locate it via tag.
    // Tag is `kid:<kid>`.

    // 3. Generate a symmetric key and run ExportByokAction using it as wrapped_key_id
    let sym_key_id = CreateKeyAction {
        number_of_bits: Some(256),
        tags: vec!["test".to_owned()],
        ..CreateKeyAction::default()
    }
    .run(kms_client.clone())
    .await?
    .to_string();
    // for later verification
    let (_, cosmian_key_material, _) =
        export_object(&kms_client, &sym_key_id, ExportObjectParams::default()).await?;
    let original_key_bytes = cosmian_key_material.key_block()?.key_bytes()?;

    let byok_file = tmp_dir.path().join("out.byok");

    ExportByokAction {
        wrapped_key_id: sym_key_id,
        kek_id: imported_kek_id.to_string(),
        byok_file: Some(byok_file.clone()),
    }
    .run(kms_client)
    .await?;

    // 4. Post-export verifications

    // Assert byok file written
    let byok_contents = std::fs::read_to_string(&byok_file)?;
    assert!(byok_contents.contains("\"ciphertext\""));
    assert!(byok_contents.contains("\"kid\""));

    // Unwrap and verify the key matches original (via helper function)
    let json: serde_json::Value = serde_json::from_str(&byok_contents)?;
    let ciphertext_b64url = json["ciphertext"]
        .as_str()
        .ok_or("Missing 'ciphertext' field in BYOK JSON")
        .unwrap();

    // Decode BASE64URL first
    let ciphertext = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(ciphertext_b64url)
        .map_err(|e| KmsCliError::Default(format!("Failed to decode BASE64URL: {e}")))?;

    // now unwrap
    let unwrapped_key_bytes = rsa_aes_key_wrap_sha1_unwrap(&ciphertext, &private_key).unwrap();

    assert_eq!(
        unwrapped_key_bytes,
        original_key_bytes.to_vec(),
        "Unwrapped key should match original"
    );

    Ok(())
}

/// Azure expects a private key as PKCS#8, whatever format the KMS stores it in.
#[tokio::test]
async fn test_azure_byok_export_rsa_private_key_is_pkcs8() -> KmsCliResult<()> {
    let ctx = start_default_test_kms_server().await;
    let kms_client = ctx.get_owner_client();
    let tmp_dir = TempDir::new()?;
    let kek_pem_path = tmp_dir.path().join("kek_pub.pem");
    let (kek_private_key, kek_public_key) = generate_rsa_keypair()?;
    fs::write(
        &kek_pem_path,
        kek_public_key.public_key_to_pem().map_err(|e| {
            KmsCliError::Default(format!("Failed to serialize public key PEM: {e}"))
        })?,
    )?;
    let kek_id = Box::pin(
        ImportKekAction {
            kek_file: kek_pem_path,
            kid: "https://unit.test/keys/KEK/00000000000000000000000000000001".to_owned(),
            key_id: None,
        }
        .run(kms_client.clone()),
    )
    .await?;

    let (private_key_id, _) = CreateRsaKeyPairAction {
        key_size: 2048,
        ..Default::default()
    }
    .run(kms_client.clone())
    .await?;
    let byok_file = tmp_dir.path().join("rsa.byok");
    ExportByokAction {
        wrapped_key_id: private_key_id.to_string(),
        kek_id: kek_id.to_string(),
        byok_file: Some(byok_file.clone()),
    }
    .run(kms_client)
    .await?;

    let json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&byok_file)?)?;
    let ciphertext = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(json["ciphertext"].as_str().unwrap_or_default())
        .map_err(|e| KmsCliError::Default(format!("Failed to decode BASE64URL: {e}")))?;
    let unwrapped = rsa_aes_key_wrap_sha1_unwrap(&ciphertext, &kek_private_key).unwrap();
    openssl::pkey::PKey::private_key_from_pkcs8(&unwrapped)
        .map_err(|e| KmsCliError::Default(format!("the wrapped key is not PKCS#8: {e}")))?;
    Ok(())
}
