//! An HSM EC P-256 key encryption key with `ecdh-aes-key-wrap` keeps both the AES key material and
//! its wrapping value `T` out of the KMS to HSM channel: the KMS wraps with an ephemeral ECDH, and
//! at a cache miss the HSM re-derives `T` (`C_DeriveKey`) and returns it AES-KW wrapped
//! (`C_WrapKey`). Needs `CKM_ECDH1_DERIVE` with `CKD_SHA256_KDF`, an extractable derived key and
//! `CKM_AES_KEY_WRAP` (`Crypt2Pay` and Utimaco tasks; also part of `test_hsm_all`).

use std::sync::Arc;

use cosmian_kms_interfaces::as_hsm_uid;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::{
            extra::tagging::VENDOR_ID_COSMIAN,
            kmip_data_structures::KeyValue,
            kmip_operations::{Get, Operation, ReKey},
            kmip_types::{
                CryptographicAlgorithm, LinkType, LinkedObjectIdentifier, RecommendedCurve,
                UniqueIdentifier,
            },
            requests::{
                EcKeyUsage, create_ec_key_pair_request, create_rsa_key_pair_request,
                import_object_request, symmetric_key_create_request,
            },
        },
    },
    cosmian_kms_crypto::openssl::kmip_public_key_to_openssl,
};
use cosmian_logger::info;
use uuid::Uuid;

use crate::{
    core::{KMS, wrapping::ensure_kek_wrapping},
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::{
        hsm::{
            EMPTY_TAGS, bpce_jose, delete_all_keys, hsm_clap_config, send_message,
            symmetric_dek::{symmetric_decrypt, symmetric_encrypt},
            test_helpers::get_hsm_model,
        },
        test_utils::{self, get_tmp_sqlite_path, test_kms_with_config},
    },
};

const DATA: &[u8] = b"kek wrap test";

/// Length of the uncompressed P-256 point `e_pk` that opens a stored value.
const E_PK_LENGTH: usize = 65;

/// Models whose token refuses the ECDH KEK scheme: an extractable derived AES key or
/// `CKD_SHA256_KDF` on `C_DeriveKey`, or `CKM_AES_KEY_WRAP`. Filled from failing runs, with the
/// PKCS#11 return code in a comment.
///
/// `SoftHSM2`: `C_DeriveKey` fails with `CKR_MECHANISM_PARAM_INVALID` (0x71). The Idemia simulator
/// runs on a `SoftHSM2` backend.
const NO_ECDH_KEK: [&str; 2] = ["softhsm2", "idemia_sphere"];

/// Why this HSM model cannot run the test, if it cannot. `None` model = the Utimaco default.
fn skip_reason() -> Option<&'static str> {
    let model = get_hsm_model();
    let model = model.as_deref().unwrap_or("utimaco");
    NO_ECDH_KEK
        .contains(&model)
        .then_some("the HSM refuses the ECDH key encryption key scheme")
}

/// Stored wrapping UID, wrapping algorithm and wrapped-key length of `uid`.
async fn stored_wrapping(
    kms: &Arc<KMS>,
    uid: &str,
) -> KResult<(Option<String>, Option<CryptographicAlgorithm>, usize)> {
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
            .and_then(|p| p.cryptographic_algorithm),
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

pub(super) async fn test_ecdh_kek() -> KResult<()> {
    if let Some(reason) = skip_reason() {
        info!("ecdh-aes-key-wrap KEK test skipped: {reason}");
        return Ok(());
    }
    let owner = Uuid::new_v4().to_string();
    let kek_uuid = Uuid::new_v4();
    let sqlite_path = get_tmp_sqlite_path();
    let config = |disable_unwrapped_cache: bool| -> KResult<_> {
        let mut conf = hsm_clap_config(&owner, Some(kek_uuid))?;
        conf.db.sqlite_path = sqlite_path.clone();
        conf.key_encryption_key_wrapping_algorithm = Some("ecdh-aes-key-wrap".to_owned());
        conf.db.disable_unwrapped_cache = disable_unwrapped_cache;
        Ok(conf)
    };

    // the unwrapped cache is disabled: every use goes through the HSM
    let conf = config(true)?;
    let kek_uid = conf
        .key_encryption_key
        .clone()
        .ok_or_else(|| KmsError::Default("Missing KEK".to_owned()))?;
    let kms = test_kms_with_config(conf).await?;

    // the KEK: an EC P-256 key with `CKA_DERIVE`, created through KMIP
    let request = create_ec_key_pair_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(kek_uid.clone())),
        EMPTY_TAGS,
        RecommendedCurve::P256,
        EcKeyUsage::KeyAgreement,
        true,
        None,
    )?;
    kms.create_key_pair(request, &UserId::from(owner.as_str()))
        .await?;
    // the startup probe: one wrap and one HSM unwrap
    ensure_kek_wrapping(&kms).await?;

    let uid = create_aes_key(&kms, &owner).await?;
    let (wrapping_uid, algorithm, len) = stored_wrapping(&kms, &uid).await?;
    assert_eq!(wrapping_uid.as_deref(), Some(kek_uid.as_str()));
    assert_eq!(algorithm, Some(CryptographicAlgorithm::ECDH));
    assert!(len > E_PK_LENGTH, "stored wrapped key is {len} bytes");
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
    let (_, algorithm, len) = stored_wrapping(&kms, &new_uid).await?;
    assert_eq!(algorithm, Some(CryptographicAlgorithm::ECDH));
    assert!(len > E_PK_LENGTH, "stored wrapped key is {len} bytes");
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
    Box::pin(jose_scenarios()).await?;
    Ok(())
}

/// Models whose token has no RSA-OAEP `C_UnwrapKey` (`rsa.supports_oaep_key_wrap` is false), which
/// the JWE CEK recovery of BPCE scenario 2 needs.
const NO_RSA_OAEP_UNWRAP: [&str; 1] = ["smartcardhsm"];

/// BPCE JOSE scenarios 1 and 2 with `ecdh-aes-key-wrap`: the public keys are KEK-wrapped in the
/// database, and the HSM RSA private key releases a JWE CEK only AES-KW wrapped under an
/// ECDH-derived key.
async fn jose_scenarios() -> KResult<()> {
    let model = get_hsm_model();
    if NO_RSA_OAEP_UNWRAP.contains(&model.as_deref().unwrap_or("utimaco")) {
        info!("ecdh-aes-key-wrap JOSE scenarios skipped: the HSM has no RSA-OAEP C_UnwrapKey");
        return Ok(());
    }
    // unauthenticated in-process requests run as the default user ("admin"), the only owner
    // whose keys the JWKS lists
    let owner = "admin";
    let mut conf = hsm_clap_config(owner, Some(Uuid::new_v4()))?;
    conf.db.sqlite_path = get_tmp_sqlite_path();
    conf.google_cse_config.enable = false;
    conf.key_encryption_key_wrapping_algorithm = Some("ecdh-aes-key-wrap".to_owned());
    let slot = conf.hsm.hsm_slot[0];
    let kek_uid = conf
        .key_encryption_key
        .clone()
        .ok_or_else(|| KmsError::Default("Missing KEK".to_owned()))?;
    let kms = Box::pin(test_utils::test_kms_with_google_cse(conf)).await;
    let app = test_utils::test_app_with_kms(kms.clone(), None).await;

    let request = create_ec_key_pair_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(kek_uid)),
        EMPTY_TAGS,
        RecommendedCurve::P256,
        EcKeyUsage::KeyAgreement,
        true,
        None,
    )?;
    kms.create_key_pair(request, &UserId::from(owner)).await?;
    ensure_kek_wrapping(&kms).await?;

    // ── Scenario 1: Kpub_Estreem imported, CEK = KMS key Ksym wrapped under it ──
    let estreem_kid = bpce_jose::scenario_1(&app, &kms, owner).await?;
    let (_, algorithm, _) = stored_wrapping(&kms, &estreem_kid).await?;
    assert_eq!(algorithm, Some(CryptographicAlgorithm::ECDH));

    // ── Scenario 2: the DB copy Kpub_id of a sensitive HSM RSA public key, linked to Kpriv ──
    let sk = as_hsm_uid!(slot, Uuid::new_v4());
    let request = create_rsa_key_pair_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(sk.clone())),
        EMPTY_TAGS,
        2048,
        true,
        None,
    )?;
    send_message(
        kms.clone(),
        owner,
        vec![Operation::CreateKeyPair(Box::new(request))],
    )
    .await?;
    let hsm_public = kms
        .get(
            Get::new(
                UniqueIdentifier::TextString(format!("{sk}_pk")),
                false,
                None,
                None,
            ),
            &UserId::from(owner),
        )
        .await?
        .object;
    let public_key = kmip_public_key_to_openssl(&hsm_public)?;
    let mut attributes = hsm_public.attributes().cloned().unwrap_or_default();
    attributes.cryptographic_usage_mask = Some(CryptographicUsageMask::Encrypt);
    attributes.set_link(
        LinkType::PrivateKeyLink,
        LinkedObjectIdentifier::TextString(sk.clone()),
    );
    let kpub_id = format!("kpub-{}", Uuid::new_v4());
    kms.import(
        import_object_request(
            VENDOR_ID_COSMIAN,
            Some(kpub_id.clone()),
            hsm_public,
            Some(attributes),
            false,
            false,
            ["jwks"],
        )?,
        &UserId::from(owner),
    )
    .await?;
    let (_, algorithm, _) = stored_wrapping(&kms, &kpub_id).await?;
    assert_eq!(algorithm, Some(CryptographicAlgorithm::ECDH));
    bpce_jose::scenario_2(&app, &kms, &kpub_id, &public_key).await?;

    delete_all_keys(owner, &kms).await?;
    Ok(())
}
