use std::{ops::Add, sync::Arc};

use cosmian_kms_client_utils::reexport::cosmian_kmip::kmip_2_1::{
    extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
    kmip_attributes::Attributes,
    kmip_objects::{Object, ObjectType},
    kmip_operations::{Export, Import},
    requests::create_rsa_key_pair_request,
};
use cosmian_kms_interfaces::as_hsm_uid;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::{
        kmip_messages::{
            RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
            ResponseMessageBatchItemVersioned,
        },
        kmip_types::{
            CryptographicUsageMask, ProtocolVersion, ResultStatusEnumeration, RevocationReason,
            RevocationReasonCode,
        },
    },
    kmip_2_1::{
        kmip_messages::RequestMessageBatchItem,
        kmip_operations::{Destroy, Locate, Operation, Revoke},
        kmip_types::{CryptographicAlgorithm, UniqueIdentifier},
        requests::symmetric_key_create_request,
    },
};
use cosmian_logger::{debug, info, log_init};
use uuid::Uuid;

const EMPTY_TAGS: [&str; 0] = [];

use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::extra::tagging::VENDOR_ID_COSMIAN;

use crate::{
    config::ClapConfig,
    core::KMS,
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::{
        hsm::test_helpers::{
            get_hsm_model, get_hsm_password, get_hsm_slot_id, hsm_cannot_generate_gcm_iv,
            hsm_rejects_raw_signing_mechanisms,
        },
        test_utils::https_clap_config,
    },
};

#[cfg(feature = "non-fips")]
mod ec_dek;
mod eddsa_sign;
mod export_key_bytes;
mod fake_hsm_authz;
#[cfg(feature = "non-fips")]
mod fake_hsm_hss;
mod fake_hsm_rotation;
mod hybrid_kem_dek;
mod issues;
mod jose_decrypt;
mod jose_scenarios;
mod kek_ecdh;
mod kek_rsa_aes_key_wrap;
mod kek_wrap_modes;
mod key_distribution;
mod multi_hsm;
mod non_extractable_key_bytes;
mod permissions;
mod reload;
mod rotation;
mod rsa_dek;
mod search;
mod secret_data_dek;
mod ssh_ca;
mod sshd;
mod sub_ca;
mod symmetric_dek;
pub(crate) mod test_helpers;
#[cfg(feature = "non-fips")]
mod transport_key;

/// The HSM simulator does not like tests in parallel,
/// so we run them sequentially from here
#[tokio::test]
#[ignore = "Requires a working HSM setup"]
async fn test_hsm_all() {
    log_init(option_env!("RUST_LOG"));
    info!("HSM: find");
    Box::pin(search::test_object_search()).await.unwrap();

    info!("HSM: export_key_bytes");
    Box::pin(export_key_bytes::test_hsm_export_key_bytes())
        .await
        .unwrap();
    info!("HSM: default_key_is_not_sensitive");
    Box::pin(export_key_bytes::test_hsm_default_key_is_not_sensitive())
        .await
        .unwrap();
    info!("HSM: non_extractable_key_bytes");
    Box::pin(non_extractable_key_bytes::test_hsm_non_extractable_key_bytes())
        .await
        .unwrap();
    info!("HSM: wrapped_symmetric_dek");
    // Box::pin are needed to conform to clippy::large_futures lint
    Box::pin(symmetric_dek::test_wrapped_symmetric_dek())
        .await
        .unwrap();
    info!("HSM: kek_wrap_modes");
    Box::pin(kek_wrap_modes::test_hsm_kek_wrap_modes())
        .await
        .expect("HSM kek_wrap_modes suite failed");
    info!("HSM: rsa_aes_key_wrap_kek (and its migration from rsa-oaep)");
    Box::pin(kek_rsa_aes_key_wrap::test_rsa_aes_key_wrap_kek())
        .await
        .expect("HSM rsa-aes-key-wrap KEK failed");
    info!("HSM: ecdh_kek");
    Box::pin(kek_ecdh::test_ecdh_kek())
        .await
        .expect("HSM ecdh-aes-key-wrap KEK failed");
    info!("HSM: wrapped_secret_data");
    Box::pin(secret_data_dek::test_wrapped_secret_data())
        .await
        .unwrap();
    info!("HSM: wrapped_rsa_dek");
    Box::pin(rsa_dek::test_wrapped_rsa_dek()).await.unwrap();
    #[cfg(feature = "non-fips")]
    {
        info!("HSM: wrapped_ec_dek");
        Box::pin(ec_dek::test_wrapped_ec_dek()).await.unwrap();
    }
    info!("HSM: eddsa_sign");
    Box::pin(eddsa_sign::test_hsm_eddsa_sign()).await.unwrap();
    info!("HSM: hybrid_kem_lifecycle");
    Box::pin(hybrid_kem_dek::test_hybrid_kem_lifecycle())
        .await
        .unwrap();
    info!("HSM: hybrid_kem_ttlv_wrapped_import");
    Box::pin(hybrid_kem_dek::test_ttlv_wrapped_kem_import())
        .await
        .unwrap();
    info!("HSM: hybrid_kem_client_wrapped_import");
    Box::pin(hybrid_kem_dek::test_client_wrapped_kem_import())
        .await
        .unwrap();

    info!("HSM: non_admin_kek_wrapping (issue #761)");
    Box::pin(issues::test_non_admin_kek_wrapping())
        .await
        .unwrap();
    info!("HSM: server_side_unwrap (issue #762)");
    Box::pin(issues::test_server_side_unwrap()).await.unwrap();
    info!("HSM: destroy_type_guard (issue #763)");
    Box::pin(issues::test_hsm_destroy_type_guard())
        .await
        .unwrap();
    info!("HSM: modify_attribute_sensitive_key (issue #933)");
    Box::pin(issues::test_hsm_modify_attribute_sensitive_key())
        .await
        .unwrap();
    info!("HSM: locate_name_filter_does_not_leak_kek (issue #935)");
    Box::pin(issues::test_hsm_locate_name_filter_does_not_leak_kek())
        .await
        .unwrap();
    info!("HSM: key_distribution_unsupported (models other than Kryoptic and Proteccio)");
    Box::pin(key_distribution::test_hsm_key_distribution_unsupported())
        .await
        .unwrap();

    // The sub-CA tests sign with an RSA HSM root through raw `CKM_RSA_PKCS`, and the EC sub-CA
    // through raw `CKM_ECDSA`: a FIPS-mode token rejects both at use (it only accepts the
    // hash-and-sign `CKM_ECDSA_SHA*` / `CKM_SHA*_RSA_PKCS` forms).
    if hsm_rejects_raw_signing_mechanisms() {
        info!(
            "HSM: sub_ca, sub_ca_ec and sub_ca_ed25519 skipped (the token rejects raw CKM_RSA_PKCS and CKM_ECDSA in FIPS mode)"
        );
    } else {
        info!("HSM: sub_ca (CSR, certify and CRL with a non-extractable key)");
        Box::pin(sub_ca::test_hsm_sub_ca()).await.unwrap();

        info!("HSM: sub_ca_ec (ECDSA P-256 and P-384 HSM sub-CA: CSR, certify and CRL)");
        Box::pin(sub_ca::test_hsm_sub_ca_ec()).await.unwrap();

        // The Ed25519 sub-CA is certified by the same RSA HSM root.
        info!("HSM: sub_ca_ed25519 (CSR, certify and CRL with an Ed25519 HSM key)");
        Box::pin(sub_ca::test_hsm_sub_ca_ed25519()).await.unwrap();
    }

    // Windows has no OpenSSH `sshd` (the test authenticates against a real `sshd -i`): a
    // limitation of the host, not of the HSM.
    #[cfg(not(target_os = "windows"))]
    {
        info!("HSM: ssh_ca (OpenSSH certificates signed by a non-extractable CA key)");
        Box::pin(ssh_ca::test_hsm_ssh_ca()).await.unwrap();
    }

    info!("HSM: permissions (32 scenarios)");
    Box::pin(permissions::test_hsm_permissions()).await.unwrap();

    // SoftHSM2 2.6.1 rejects CKM_RSA_PKCS_OAEP with explicit mechanism parameters
    // (CKR_ARGUMENTS_BAD), so the RSA-OAEP decrypt oracle cannot be exercised there. The Idemia
    // HSM Simulator (SoftHSM2 2.7.0 backend) returns the same CKR_ARGUMENTS_BAD on C_DecryptInit.
    if matches!(
        get_hsm_model().as_deref(),
        Some("softhsm2" | "idemia_sphere")
    ) {
        info!("HSM: jose_decrypt skipped (the backend does not support RSA-OAEP decrypt)");
    } else {
        info!("HSM: jose_decrypt");
        Box::pin(jose_decrypt::test_jose_hsm_decryption())
            .await
            .unwrap();
    }

    // Last: it creates and removes its own keys, and its scheduler pass must not meet keys of
    // other scenarios.
    info!("HSM: keyset rotation (AES, RSA key pair, scheduler)");
    Box::pin(rotation::test_hsm_keyset_rotation())
        .await
        .unwrap();
}

/// HSM configuration reload (issue #1794), standalone: it reconfigures the HSM shared by every
/// test server of the process. Needs the tokens `HSM_SLOT_ID`, `HSM_SLOT_ID_2`, `HSM_SLOT_ID_3`.
#[tokio::test]
#[ignore = "Requires three SoftHSM2 tokens"]
async fn test_hsm_reload() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    Box::pin(reload::test_hsm_config_reload()).await
}

/// JOSE flow A against the HSM (runs standalone via `mise run test:hsm:jose`).
#[tokio::test]
#[ignore = "Requires a working HSM setup"]
async fn test_hsm_jose() {
    log_init(option_env!("RUST_LOG"));
    Box::pin(jose_decrypt::test_jose_hsm_decryption())
        .await
        .unwrap();
}

/// Keyset rotation (re-key, retirement, scheduler) against the HSM, standalone.
#[tokio::test]
#[ignore = "Requires a working HSM setup"]
async fn test_hsm_keyset_rotation() {
    log_init(option_env!("RUST_LOG"));
    Box::pin(rotation::test_hsm_keyset_rotation())
        .await
        .unwrap();
}

/// SSH CA flow against the HSM, standalone.
#[tokio::test]
#[ignore = "Requires a working HSM setup"]
async fn test_hsm_ssh_ca() {
    log_init(option_env!("RUST_LOG"));
    Box::pin(ssh_ca::test_hsm_ssh_ca()).await.unwrap();
}

/// `rsa-aes-key-wrap` HSM RSA KEK, standalone (`Crypt2Pay` and Utimaco tasks; also part of
/// `test_hsm_all`).
#[tokio::test]
#[ignore = "Requires a working HSM setup"]
async fn test_hsm_rsa_aes_key_wrap_kek() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    Box::pin(kek_rsa_aes_key_wrap::test_rsa_aes_key_wrap_kek()).await
}

/// `ecdh-aes-key-wrap` HSM EC KEK: needs `CKM_ECDH1_DERIVE` with `CKD_SHA256_KDF`, an extractable
/// derived key and `CKM_AES_KEY_WRAP`; skipped where `kek_ecdh::skip_reason` says so (`Crypt2Pay`
/// and Utimaco tasks; also part of `test_hsm_all`).
#[tokio::test]
#[ignore = "Requires a working HSM setup"]
async fn test_hsm_ecdh_kek() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    Box::pin(kek_ecdh::test_ecdh_kek()).await
}

/// `hsm_transport_key` is an RSA certificate whose public key is loaded in the
/// HSM. Needs `HSM_TRANSPORT_KEY_DIR`, filled by the vendor loader's `provision_transport_key` test. Non-FIPS
/// only: the test builds a PKCS#12, whose MAC needs PKCS12KDF.
#[cfg(feature = "non-fips")]
#[tokio::test]
#[ignore = "Requires a working HSM setup"]
async fn test_hsm_transport_key_certificate() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    Box::pin(transport_key::test_transport_key_certificate()).await
}

fn hsm_clap_config(owner: &str, kek_id: Option<Uuid>) -> KResult<ClapConfig> {
    let mut clap_config = https_clap_config();
    let model: Option<String> = get_hsm_model();
    let unwrapped_model = model.unwrap_or_else(|| "default".to_owned());

    if unwrapped_model == "default" {
        // For backwards compatible with existing tests.
        clap_config.hsm.hsm_model = "utimaco".to_owned();
        clap_config.hsm.hsm_admin = vec![owner.to_owned()];
        clap_config.hsm.hsm_slot = vec![0];
        clap_config.hsm.hsm_password = vec!["12345678".to_owned().into()];
    } else {
        let user_password = get_hsm_password()?;
        let slot = get_hsm_slot_id()?;
        clap_config.hsm.hsm_admin = vec![owner.to_owned()];
        clap_config.hsm.hsm_slot = vec![slot];
        clap_config.hsm.hsm_password = vec![user_password.into()];
        if unwrapped_model == "utimaco" {
            clap_config.hsm.hsm_model = "utimaco".to_owned();
        } else if unwrapped_model == "softhsm2" {
            clap_config.hsm.hsm_model = "softhsm2".to_owned();
        } else if unwrapped_model == "smartcardhsm" {
            clap_config.hsm.hsm_model = "smartcardhsm".to_owned();
        } else if unwrapped_model == "proteccio" {
            clap_config.hsm.hsm_model = "proteccio".to_owned();
        } else if unwrapped_model == "crypt2pay" {
            clap_config.hsm.hsm_model = "crypt2pay".to_owned();
        } else if unwrapped_model == "kryoptic" {
            clap_config.hsm.hsm_model = "kryoptic".to_owned();
        } else if unwrapped_model == "aws_cloudhsm" {
            clap_config.hsm.hsm_model = "aws_cloudhsm".to_owned();
        } else if unwrapped_model == "azure_cloud_hsm" {
            clap_config.hsm.hsm_model = "azure_cloud_hsm".to_owned();
        } else if unwrapped_model == "idemia_sphere" {
            clap_config.hsm.hsm_model = "idemia_sphere".to_owned();
        } else if unwrapped_model == "other" {
            clap_config.hsm.hsm_model = "other".to_owned();
        } else {
            return Err(KmsError::Default(
                "The provided HSM model is unknown".to_owned(),
            ));
        }
    }
    info!("Configured HSM tests for {unwrapped_model}");

    if let Some(kek_id) = kek_id {
        clap_config.key_encryption_key = Some(as_hsm_uid!(clap_config.hsm.hsm_slot[0], kek_id));
        if hsm_cannot_generate_gcm_iv() {
            // The default KEK wrapping is AES-GCM, which this HSM cannot seal in a FIPS build.
            clap_config.key_encryption_key_wrapping_algorithm =
                Some("aes-key-wrap-padding".to_owned());
        }
    }

    Ok(clap_config)
}

async fn create_kek(kek_uid: &str, owner: &str, kms: &Arc<KMS>) -> KResult<()> {
    create_sym_key_with_sensitivity(kek_uid, owner, kms, true).await
}

async fn create_sym_key(key_uid: &str, owner: &str, kms: &Arc<KMS>) -> KResult<()> {
    create_sym_key_with_sensitivity(key_uid, owner, kms, false).await
}

async fn create_sym_key_with_sensitivity(
    key_uid: &str,
    owner: &str,
    kms: &Arc<KMS>,
    sensitive: bool,
) -> KResult<()> {
    let mut create_request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(key_uid.to_owned())),
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        sensitive,
        None,
    )?;
    create_request.attributes.sensitive = Some(sensitive);
    let response = send_message(
        kms.clone(),
        owner,
        vec![Operation::Create(Box::new(create_request))],
    )
    .await?;
    let Operation::CreateResponse(create_response) = &response[0] else {
        return Err(KmsError::ServerError("invalid response".to_owned()));
    };
    assert_eq!(
        create_response.unique_identifier,
        UniqueIdentifier::TextString(key_uid.to_owned())
    );
    Ok(())
}

async fn create_key_pair(key_uid: &str, owner: &str, kms: &Arc<KMS>) -> KResult<()> {
    create_key_pair_with_sensitivity(key_uid, owner, kms, false).await
}

async fn create_sensitive_key_pair(key_uid: &str, owner: &str, kms: &Arc<KMS>) -> KResult<()> {
    create_key_pair_with_sensitivity(key_uid, owner, kms, true).await
}

async fn create_key_pair_with_sensitivity(
    key_uid: &str,
    owner: &str,
    kms: &Arc<KMS>,
    sensitive: bool,
) -> KResult<()> {
    // create the key encryption key
    let mut create_request = create_rsa_key_pair_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(key_uid.to_owned())),
        EMPTY_TAGS,
        2048,
        sensitive,
        None,
    )?;
    if let Some(private_key_attributes) = create_request.private_key_attributes.as_mut() {
        private_key_attributes.sensitive = Some(sensitive);
    }
    let response = send_message(
        kms.clone(),
        owner,
        vec![Operation::CreateKeyPair(Box::from(create_request))],
    )
    .await?;
    let Operation::CreateKeyPairResponse(create_response) = &response[0] else {
        return Err(KmsError::ServerError("invalid response".to_owned()));
    };
    assert_eq!(
        create_response.private_key_unique_identifier,
        UniqueIdentifier::TextString(key_uid.to_owned())
    );
    assert_eq!(
        create_response.public_key_unique_identifier,
        UniqueIdentifier::TextString(key_uid.to_owned().add(SYSTEM_TAG_PUBLIC_KEY))
    );
    Ok(())
}

async fn locate_keys(
    owner: &str,
    kms: &Arc<KMS>,
    attributes: Option<Attributes>,
) -> KResult<Vec<UniqueIdentifier>> {
    let locate_request = Locate {
        attributes: attributes.unwrap_or_default(),
        ..Default::default()
    };
    // create the key encryption key
    let response = send_message(
        kms.clone(),
        owner,
        vec![Operation::Locate(Box::new(locate_request))],
    )
    .await?;
    let Operation::LocateResponse(locate_response) = &response[0] else {
        return Err(KmsError::ServerError("invalid response".to_owned()));
    };
    Ok(locate_response
        .unique_identifier
        .clone()
        .unwrap_or_default())
}

async fn import_object(
    kms: &Arc<KMS>,
    owner: &str,
    object_id: &str,
    object: &Object,
    object_type: ObjectType,
    // FIPS builds give an imported key no mask of its own: a wrapped object carries its
    // attributes encrypted, so the caller states the mask when it must be usable.
    usage_mask: Option<CryptographicUsageMask>,
) -> KResult<UniqueIdentifier> {
    let import_request = Import {
        unique_identifier: UniqueIdentifier::TextString(object_id.to_owned()),
        object_type,
        attributes: Attributes {
            object_type: Some(object_type),
            cryptographic_usage_mask: usage_mask,
            ..Default::default()
        },
        replace_existing: None,
        key_wrap_type: None,
        object: object.clone(),
    };

    let create_response = kms.import(import_request, &UserId::from(owner)).await?;
    Ok(create_response.unique_identifier)
}

async fn export_object(kms: &Arc<KMS>, owner: &str, object_id: &str) -> KResult<Object> {
    let export_request = Export {
        unique_identifier: Some(UniqueIdentifier::TextString(object_id.to_owned())),
        ..Default::default()
    };

    let export_response = kms.export(export_request, &UserId::from(owner)).await?;
    Ok(export_response.object)
}

async fn delete_key(key_uid: &str, owner: &str, kms: &Arc<KMS>) -> KResult<()> {
    let destroy_request = Destroy {
        unique_identifier: Some(UniqueIdentifier::TextString(key_uid.to_owned())),
        remove: true,
        cascade: true,
        expected_object_type: None,
    };
    let response = send_message(
        kms.clone(),
        owner,
        vec![Operation::Destroy(destroy_request)],
    )
    .await?;
    let Operation::DestroyResponse(destroy_response) = &response[0] else {
        return Err(KmsError::ServerError("invalid response".to_owned()));
    };
    assert_eq!(
        destroy_response.unique_identifier,
        UniqueIdentifier::TextString(key_uid.to_owned())
    );
    Ok(())
}

async fn delete_all_keys(owner: &str, kms: &Arc<KMS>) -> KResult<()> {
    let found_keys = locate_keys(owner, kms, None).await?;
    debug!("Found {} keys. Removing...", found_keys.len());
    for found_key in found_keys {
        let Some(key_string) = found_key.as_str() else {
            continue;
        };
        // HSM slot state persists across test runs: keys may have been created by a
        // different owner UUID in a previous run.
        if let Err(e) = delete_key(key_string, owner, kms).await {
            debug!("Could not delete key {key_string} (may belong to a different owner): {e}");
        }
    }
    Ok(())
}

async fn revoke_key(key_uid: &str, owner: &str, kms: &Arc<KMS>) -> KResult<()> {
    let revoke_request = Revoke {
        unique_identifier: Some(UniqueIdentifier::TextString(key_uid.to_owned())),
        revocation_reason: RevocationReason {
            // Keys here are never activated; only a compromise revoke is valid from PreActive.
            revocation_reason_code: RevocationReasonCode::KeyCompromise,
            revocation_message: Some("revoke".to_owned()),
        },
        compromise_occurrence_date: None,
        cascade: true,
    };
    let response =
        send_message(kms.clone(), owner, vec![Operation::Revoke(revoke_request)]).await?;
    let Operation::RevokeResponse(revoke_response) = &response[0] else {
        return Err(KmsError::ServerError("invalid response".to_owned()));
    };
    assert_eq!(
        revoke_response.unique_identifier,
        UniqueIdentifier::TextString(key_uid.to_owned())
    );
    Ok(())
}

async fn send_message(
    kms: Arc<KMS>,
    owner: &str,
    operations: Vec<Operation>,
) -> KResult<Vec<Operation>> {
    let num_ops = i32::try_from(operations.len())?;
    let request = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            maximum_response_size: Some(9999),
            batch_count: num_ops,
            ..Default::default()
        },
        batch_item: operations
            .into_iter()
            .map(|op| {
                RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(op)))
            })
            .collect(),
    };

    let response = kms.message(request, &UserId::from(owner)).await?;
    assert_eq!(response.response_header.batch_count, num_ops);

    response
        .batch_item
        .into_iter()
        .map(|bi| {
            let ResponseMessageBatchItemVersioned::V21(bi) = bi else {
                return Err(KmsError::ServerError("invalid response".to_owned()));
            };
            if bi.result_status != ResultStatusEnumeration::Success {
                return Err(KmsError::ServerError(format!(
                    "operation failed: reason={:?}, message={:?}",
                    bi.result_reason, bi.result_message
                )));
            }
            bi.response_payload
                .ok_or_else(|| KmsError::ServerError("operation not found".to_owned()))
        })
        .collect::<KResult<Vec<Operation>>>()
}

/// HSM key distribution (issue #1715: master key, SP 800-108 derivation, wrapped import,
/// renewal), standalone: it needs its own process, because the HSM library opens the slots of the
/// first KMS it serves and `test_hsm_all` has already opened only the first one.
#[tokio::test]
#[ignore = "Requires a working HSM setup"]
async fn test_hsm_key_distribution() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    Box::pin(key_distribution::test_hsm_key_distribution()).await
}
