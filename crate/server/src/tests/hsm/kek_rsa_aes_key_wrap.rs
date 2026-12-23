//! An HSM RSA key encryption key with `rsa-aes-key-wrap` keeps the AES key material out of the
//! KMS to HSM channel (`Crypt2Pay` and Utimaco tasks; also part of `test_hsm_all`). A first phase
//! wraps a key with plain RSA-OAEP, then the startup migration to `rsa-aes-key-wrap` re-wraps it.

use std::sync::Arc;

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::PaddingMethod,
    kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_data_structures::KeyValue,
        kmip_operations::ReKey,
        kmip_types::{CryptographicAlgorithm, UniqueIdentifier},
        requests::symmetric_key_create_request,
    },
};
use cosmian_logger::info;
use uuid::Uuid;

use crate::{
    core::{KMS, wrapping::rewrap_with_rsa_aes_key_wrap},
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::{
        hsm::{
            EMPTY_TAGS, create_sensitive_key_pair, delete_all_keys, hsm_clap_config,
            symmetric_dek::{symmetric_decrypt, symmetric_encrypt},
            test_helpers::get_hsm_model,
        },
        test_utils::{get_tmp_sqlite_path, test_kms_with_config},
    },
};

const DATA: &[u8] = b"kek wrap test";

/// Models whose server tests cannot use an `rsa-aes-key-wrap` HSM RSA KEK: no RSA-OAEP
/// `C_Encrypt`/`C_Decrypt` (`SoftHSM2`, and the Idemia simulator on a `SoftHSM2` backend).
const NO_RSA_OAEP: [&str; 2] = ["softhsm2", "idemia_sphere"];

/// Why this HSM model cannot run the test, if it cannot. `None` model = the Utimaco default.
fn skip_reason() -> Option<&'static str> {
    let model = get_hsm_model();
    let model = model.as_deref().unwrap_or("utimaco");
    NO_RSA_OAEP
        .contains(&model)
        .then_some("the HSM has no RSA-OAEP C_Encrypt/C_Decrypt")
}

/// Stored wrapping UID, wrapping padding and wrapped-key length of `uid`.
async fn stored_wrapping(
    kms: &Arc<KMS>,
    uid: &str,
) -> KResult<(Option<String>, Option<PaddingMethod>, usize)> {
    let owm = kms
        .database
        .retrieve_object_arc(uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.to_owned()))?;
    let key_block = owm.object().key_block()?;
    let info = key_block
        .key_wrapping_data
        .as_ref()
        .and_then(|data| data.encryption_key_information.as_ref());
    Ok((
        info.and_then(|i| i.unique_identifier.as_str().map(str::to_owned)),
        info.and_then(|i| i.cryptographic_parameters.as_ref())
            .and_then(|p| p.padding_method),
        match &key_block.key_value {
            Some(KeyValue::ByteString(bytes)) => bytes.len(),
            _ => {
                return Err(KmsError::Default(
                    "the stored key is not a wrapped byte string".to_owned(),
                ));
            }
        },
    ))
}

async fn create_aes_key(kms: &Arc<KMS>, owner: &str) -> KResult<String> {
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    Ok(kms
        .create(request, &UserId::from(owner))
        .await?
        .unique_identifier
        .to_string())
}

pub(super) async fn test_rsa_aes_key_wrap_kek() -> KResult<()> {
    if let Some(reason) = skip_reason() {
        info!("rsa-aes-key-wrap KEK test skipped: {reason}");
        return Ok(());
    }
    let owner = Uuid::new_v4().to_string();
    let kek_uuid = Uuid::new_v4();
    let sqlite_path = get_tmp_sqlite_path();
    let config = |disable_unwrapped_cache: bool| -> KResult<_> {
        let mut conf = hsm_clap_config(&owner, Some(kek_uuid))?;
        conf.db.sqlite_path = sqlite_path.clone();
        conf.key_encryption_key_wrapping_algorithm = Some("rsa-aes-key-wrap".to_owned());
        conf.db.disable_unwrapped_cache = disable_unwrapped_cache;
        Ok(conf)
    };

    // the unwrapped cache is disabled: every use goes through the HSM
    let conf = config(true)?;
    let kek_uid = conf
        .key_encryption_key
        .clone()
        .ok_or_else(|| KmsError::Default("Missing KEK".to_owned()))?;

    // phase 0: a row wrapped with plain RSA-OAEP, before `rsa-aes-key-wrap` is enabled
    let mut legacy = hsm_clap_config(&owner, Some(kek_uuid))?;
    legacy.db.sqlite_path = sqlite_path.clone();
    legacy.db.disable_unwrapped_cache = true;
    legacy.key_encryption_key_wrapping_algorithm = Some("rsa-oaep".to_owned());
    let kms = test_kms_with_config(legacy).await?;
    create_sensitive_key_pair(&kek_uid, &owner, &kms).await?;
    let legacy_uid = create_aes_key(&kms, &owner).await?;
    let legacy_ct = symmetric_encrypt(&legacy_uid, &owner, &kms, DATA).await?;
    let (_, padding, _) = stored_wrapping(&kms, &legacy_uid).await?;
    assert_ne!(padding, Some(PaddingMethod::None), "plain RSA-OAEP before");
    drop(kms);

    let kms = test_kms_with_config(conf).await?;
    // the startup migration: the plain RSA-OAEP row becomes `c ‖ wk`, and still decrypts
    rewrap_with_rsa_aes_key_wrap(&kms).await?;
    let (_, padding, len) = stored_wrapping(&kms, &legacy_uid).await?;
    assert_eq!(padding, Some(PaddingMethod::None));
    assert!(len > 2048 / 8, "re-wrapped key is {len} bytes");
    assert_eq!(
        symmetric_decrypt(&legacy_uid, &owner, &kms, &legacy_ct).await?,
        DATA
    );
    let uid = create_aes_key(&kms, &owner).await?;
    let (wrapping_uid, padding, len) = stored_wrapping(&kms, &uid).await?;
    assert_eq!(wrapping_uid.as_deref(), Some(kek_uid.as_str()));
    assert_eq!(padding, Some(PaddingMethod::None));
    // an OAEP block plus the AES-KWP wrapped key: only the ephemeral key went to the HSM
    assert!(len > 2048 / 8, "stored wrapped key is {len} bytes");

    let ciphertext = symmetric_encrypt(&uid, &owner, &kms, DATA).await?;
    assert_eq!(
        symmetric_decrypt(&uid, &owner, &kms, &ciphertext).await?,
        DATA
    );

    // rotation by the KMS
    let new_uid = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                ..ReKey::default()
            },
            &UserId::from(owner.as_str()),
        )
        .await?
        .unique_identifier
        .to_string();
    let (_, padding, _) = stored_wrapping(&kms, &new_uid).await?;
    assert_eq!(padding, Some(PaddingMethod::None));
    let new_ciphertext = symmetric_encrypt(&new_uid, &owner, &kms, DATA).await?;
    assert_eq!(
        symmetric_decrypt(&new_uid, &owner, &kms, &new_ciphertext).await?,
        DATA
    );

    // restart with the unwrapped cache enabled: the old key still decrypts, the new one encrypts
    drop(kms);
    let kms = test_kms_with_config(config(false)?).await?;
    assert_eq!(
        symmetric_decrypt(&uid, &owner, &kms, &ciphertext).await?,
        DATA
    );
    for _ in 0..2 {
        let ct = symmetric_encrypt(&new_uid, &owner, &kms, DATA).await?;
        assert_eq!(symmetric_decrypt(&new_uid, &owner, &kms, &ct).await?, DATA);
    }

    delete_all_keys(&owner, &kms).await?;
    Ok(())
}
