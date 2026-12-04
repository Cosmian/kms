//! Option A: an HSM RSA key encryption key with `rsa-aes-key-wrap` keeps the AES key material
//! out of the KMS to HSM channel, and with `key_encryption_key_transport_key` the transport
//! value as well (`mise run test:hsm:crypt2pay`, `mise run test:hsm:crypt2pay-simulator`).

use std::sync::Arc;

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::PaddingMethod,
    kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_data_structures::KeyValue,
        kmip_operations::ReKey,
        kmip_types::{CryptographicAlgorithm, RecommendedCurve, UniqueIdentifier},
        requests::{EcKeyUsage, create_ec_key_pair_request, symmetric_key_create_request},
    },
};
use uuid::Uuid;

use crate::{
    core::{KMS, wrapping::ensure_kek_wrapping},
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::{
        hsm::{
            EMPTY_TAGS, create_key_pair, delete_all_keys, hsm_clap_config,
            symmetric_dek::{symmetric_decrypt, symmetric_encrypt},
        },
        test_utils::{get_tmp_sqlite_path, test_kms_with_config},
    },
};

const DATA: &[u8] = b"kek wrap test";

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

/// `transport`: also configure `key_encryption_key_transport_key` with an ECDH key created
/// through KMIP (`CreateKeyPair` with algorithm `ECDH`, hence `CKA_DERIVE`) on the KEK slot.
pub(super) async fn test_rsa_aes_key_wrap_kek(transport: bool) -> KResult<()> {
    let owner = Uuid::new_v4().to_string();
    let kek_uuid = Uuid::new_v4();
    let transport_uuid = Uuid::new_v4();
    let sqlite_path = get_tmp_sqlite_path();
    let config = |disable_unwrapped_cache: bool| -> KResult<_> {
        let mut conf = hsm_clap_config(&owner, Some(kek_uuid))?;
        conf.db.sqlite_path = sqlite_path.clone();
        conf.key_encryption_key_wrapping_algorithm = Some("rsa-aes-key-wrap".to_owned());
        conf.db.disable_unwrapped_cache = disable_unwrapped_cache;
        if transport {
            let slot = conf
                .key_encryption_key
                .as_deref()
                .and_then(|kek| kek.rsplit_once("::"))
                .map(|(slot, _)| slot.to_owned())
                .ok_or_else(|| KmsError::Default("Missing KEK".to_owned()))?;
            conf.key_encryption_key_transport_key = Some(format!("{slot}::{transport_uuid}"));
        }
        Ok(conf)
    };

    // the unwrapped cache is disabled: every use goes through the HSM
    let conf = config(true)?;
    let kek_uid = conf
        .key_encryption_key
        .clone()
        .ok_or_else(|| KmsError::Default("Missing KEK".to_owned()))?;
    let transport_uid = conf.key_encryption_key_transport_key.clone();
    let kms = test_kms_with_config(conf).await?;
    create_key_pair(&kek_uid, &owner, &kms).await?;
    if let Some(transport_uid) = &transport_uid {
        let request = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            Some(UniqueIdentifier::TextString(transport_uid.clone())),
            EMPTY_TAGS,
            RecommendedCurve::P256,
            EcKeyUsage::KeyAgreement,
            true,
            None,
        )?;
        kms.create_key_pair(request, &UserId::from(owner.as_str()))
            .await?;
        // the startup probe: one transport round trip through the HSM
        ensure_kek_wrapping(&kms).await?;
    }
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

    // rotation by the KMS, without the CGDC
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
