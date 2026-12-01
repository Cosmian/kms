#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::AlternativeName;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::{
    AlternativeNameType, CryptographicUsageMask,
};
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::{
    kmip_messages::{
        RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
        ResponseMessageBatchItemVersioned,
    },
    kmip_types::{ErrorReason, ProtocolVersion, ResultStatusEnumeration},
};
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::extra::tagging::VENDOR_ID_COSMIAN;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_messages::RequestMessageBatchItem;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::{
    CreateKeyPairResponse, CreateResponse, EncryptResponse,
};
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::UniqueIdentifier;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::requests::{
    EcKeyUsage, create_ec_key_pair_request,
};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, HashingAlgorithm, PaddingMethod},
    kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::{Create, Encrypt, Hash, Operation},
        kmip_types::{
            CryptographicAlgorithm, CryptographicDomainParameters, CryptographicParameters,
            DigitalSignatureAlgorithm, RecommendedCurve,
        },
    },
};
use strum::IntoEnumIterator;

#[cfg(feature = "non-fips")]
use super::helpers::{
    assert_constraint_violation, create_aes_key_with_size, https_clap_config_opts,
};
use super::helpers::{
    assert_policy_denied, enforce, params_with_allowlists, params_with_default_policy,
};
#[cfg(feature = "non-fips")]
use crate::tests::test_utils::{post_2_1, post_kmip_json, test_app_with_clap_config};

#[test]
fn default_policy_allows_aes_gcm_encrypt_params() {
    let params = params_with_default_policy();

    let op = Operation::Encrypt(Box::new(Encrypt {
        unique_identifier: None,
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::GCM),
            padding_method: None,
            hashing_algorithm: None,
            digital_signature_algorithm: None,
            ..Default::default()
        }),
        data: None,
        i_v_counter_nonce: None,
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
        authenticated_encryption_additional_data: None,
    }));

    enforce(&params, "Encrypt", &op).expect("AES-GCM should be allowed by default policy");
}

#[cfg(feature = "non-fips")]
#[actix_web::test]
async fn e2e_default_policy_allows_aes_gcm_encrypt_params() {
    let mut conf = https_clap_config_opts(None);
    conf.kmip_policy.policy_id = Some("DEFAULT".to_owned());
    let app = Box::pin(test_app_with_clap_config(conf)).await;

    let key_uid = create_aes_key_with_size(&app, "e2e-aes-gcm", 256)
        .await
        .expect("create AES key should succeed");

    let req = Operation::Encrypt(Box::new(Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(key_uid)),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::GCM),
            ..Default::default()
        }),
        data: Some(b"hello".to_vec().into()),
        ..Default::default()
    }));

    let _resp: EncryptResponse = post_2_1(&app, &req)
        .await
        .expect("AES-GCM encrypt should be allowed by default policy");
}

#[test]
fn default_policy_denies_deprecated_algorithm_des() {
    let params = params_with_default_policy();

    let op = Operation::Create(Box::new(Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::DES),
            cryptographic_length: Some(56),
            ..Default::default()
        },
        protection_storage_masks: None,
    }));

    assert_policy_denied(enforce(&params, "Create", &op));
}

#[cfg(feature = "non-fips")]
#[actix_web::test]
async fn e2e_default_policy_denies_deprecated_algorithm_des() {
    let mut conf = https_clap_config_opts(None);
    conf.kmip_policy.policy_id = Some("DEFAULT".to_owned());
    let app = Box::pin(test_app_with_clap_config(conf)).await;

    let req = Operation::Create(Box::new(Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::DES),
            cryptographic_length: Some(56),
            ..Default::default()
        },
        protection_storage_masks: None,
    }));

    let _err = post_2_1::<_, _, CreateResponse, _>(&app, &req)
        .await
        .unwrap_err();
}

#[test]
fn default_policy_denies_aes_invalid_key_size() {
    let params = params_with_default_policy();

    let op = Operation::Create(Box::new(Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(64),
            ..Default::default()
        },
        protection_storage_masks: None,
    }));

    assert_policy_denied(enforce(&params, "Create", &op));
}

#[cfg(feature = "non-fips")]
#[actix_web::test]
async fn e2e_default_policy_denies_aes_invalid_key_size() {
    let mut conf = https_clap_config_opts(None);
    conf.kmip_policy.policy_id = Some("DEFAULT".to_owned());
    let app = Box::pin(test_app_with_clap_config(conf)).await;

    let req = Operation::Create(Box::new(Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(64),
            ..Default::default()
        },
        protection_storage_masks: None,
    }));

    let err = post_2_1::<_, _, CreateResponse, _>(&app, &req)
        .await
        .unwrap_err();
    assert_constraint_violation(err);
}

#[test]
fn aes_key_sizes_allowlist_denies_non_standard_size() {
    let mut conf = crate::config::ClapConfig::default();
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.aes_key_sizes = Some(vec![
        crate::config::AesKeySize::Aes128,
        crate::config::AesKeySize::Aes192,
        crate::config::AesKeySize::Aes256,
    ]);
    let params = params_with_allowlists(conf);

    let op = Operation::Create(Box::new(Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(320),
            ..Default::default()
        },
        protection_storage_masks: None,
    }));

    assert_policy_denied(enforce(&params, "Create", &op));
}

#[test]
fn default_policy_denies_rsa_too_small() {
    let params = params_with_default_policy();

    let op = Operation::Create(Box::new(Create {
        object_type: ObjectType::PublicKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            cryptographic_length: Some(1024),
            ..Default::default()
        },
        protection_storage_masks: None,
    }));

    assert_policy_denied(enforce(&params, "Create", &op));
}

#[test]
fn rsa_key_sizes_allowlist_denies_non_standard_size() {
    let mut conf = crate::config::ClapConfig::default();
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.rsa_key_sizes = Some(vec![
        crate::config::RsaKeySize::Rsa2048,
        crate::config::RsaKeySize::Rsa3072,
        crate::config::RsaKeySize::Rsa4096,
    ]);
    let params = params_with_allowlists(conf);

    let op = Operation::Create(Box::new(Create {
        object_type: ObjectType::PublicKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            cryptographic_length: Some(3073),
            ..Default::default()
        },
        protection_storage_masks: None,
    }));

    assert_policy_denied(enforce(&params, "Create", &op));
}

#[test]
fn default_policy_denies_disallowed_block_cipher_mode_ecb() {
    let mut conf = crate::config::ClapConfig::default();
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.block_cipher_modes = Some(vec![BlockCipherMode::GCM]);
    let params = params_with_allowlists(conf);

    let op = Operation::Encrypt(Box::new(Encrypt {
        unique_identifier: None,
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::ECB),
            ..Default::default()
        }),
        data: None,
        i_v_counter_nonce: None,
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
        authenticated_encryption_additional_data: None,
    }));

    assert_policy_denied(enforce(&params, "Encrypt", &op));
}

#[cfg(feature = "non-fips")]
#[actix_web::test]
async fn e2e_default_policy_denies_disallowed_block_cipher_mode_ecb() {
    let mut conf = https_clap_config_opts(None);
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.block_cipher_modes = Some(vec![BlockCipherMode::GCM]);
    let app = Box::pin(test_app_with_clap_config(conf)).await;

    let key_uid = create_aes_key_with_size(&app, "e2e-aes-ecb", 256)
        .await
        .expect("create AES key should succeed");

    let req = Operation::Encrypt(Box::new(Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(key_uid)),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::ECB),
            ..Default::default()
        }),
        data: Some(b"hello".to_vec().into()),
        ..Default::default()
    }));

    let err = post_2_1::<_, _, EncryptResponse, _>(&app, &req)
        .await
        .unwrap_err();
    assert_constraint_violation(err);
}

#[cfg(feature = "non-fips")]
#[actix_web::test]
async fn e2e_message_policy_denies_disallowed_block_cipher_mode_ecb() {
    let mut conf = https_clap_config_opts(None);
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.block_cipher_modes = Some(vec![BlockCipherMode::GCM]);
    let app = Box::pin(test_app_with_clap_config(conf)).await;

    let key_uid = create_aes_key_with_size(&app, "e2e-message-aes-ecb", 256)
        .await
        .expect("create AES key should succeed");
    let request = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem::new(Operation::Encrypt(Box::new(Encrypt {
                unique_identifier: Some(UniqueIdentifier::TextString(key_uid)),
                cryptographic_parameters: Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    block_cipher_mode: Some(BlockCipherMode::ECB),
                    ..Default::default()
                }),
                data: Some(b"hello".to_vec().into()),
                ..Default::default()
            }))),
        ))],
    };

    let response = post_kmip_json(&app, &request)
        .await
        .expect("message request should produce a KMIP response");
    let Some(ResponseMessageBatchItemVersioned::V21(item)) = response.batch_item.first() else {
        panic!("expected a KMIP 2.1 batch response");
    };
    assert_eq!(item.result_status, ResultStatusEnumeration::OperationFailed);
    assert_eq!(item.result_reason, Some(ErrorReason::Constraint_Violation));
}

#[test]
fn default_policy_allows_signature_algorithm_rsa_sha256() {
    let params = params_with_default_policy();

    let op = Operation::Create(Box::new(Create {
        object_type: ObjectType::PrivateKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            cryptographic_length: Some(3072),
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            ..Default::default()
        },
        protection_storage_masks: None,
    }));

    enforce(&params, "Create", &op)
        .expect("RSA+SHA256 signature algorithm should be allowed by default policy");
}

#[cfg(feature = "non-fips")]
#[actix_web::test]
async fn e2e_default_policy_allows_signature_algorithm_rsa_sha256() {
    default_policy_allows_signature_algorithm_rsa_sha256();
}

#[test]
fn default_policy_allows_curve_p256() {
    let params = params_with_default_policy();

    let op = Operation::Create(Box::new(Create {
        object_type: ObjectType::PublicKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::EC),
            cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                recommended_curve: Some(RecommendedCurve::P256),
                ..Default::default()
            }),
            ..Default::default()
        },
        protection_storage_masks: None,
    }));

    enforce(&params, "Create", &op).expect("P256 should be allowed by default policy");
}

#[cfg(feature = "non-fips")]
#[actix_web::test]
async fn e2e_default_policy_allows_curve_p256() {
    let mut conf = https_clap_config_opts(None);
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.curves = Some(vec![RecommendedCurve::P256]);
    conf.kmip_policy.allowlists.algorithms = Some(vec![
        CryptographicAlgorithm::EC,
        CryptographicAlgorithm::ECDH,
    ]);
    let app = Box::pin(test_app_with_clap_config(conf)).await;

    let create_kp = create_ec_key_pair_request(
        VENDOR_ID_COSMIAN,
        None,
        ["e2e-curve-p256"],
        RecommendedCurve::P256,
        EcKeyUsage::SignAndKeyAgreement,
        false,
        None,
    )
    .expect("create_ec_key_pair_request should build");
    let _resp: CreateKeyPairResponse = post_2_1(&app, &create_kp)
        .await
        .expect("P256 keypair creation should be allowed by curve allowlist");
}

#[test]
fn default_policy_denies_padding_method_none_allowed_list() {
    let mut conf = crate::config::ClapConfig::default();
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.padding_methods = Some(vec![PaddingMethod::PKCS5]);
    let params = params_with_allowlists(conf);

    let op = Operation::Encrypt(Box::new(Encrypt {
        unique_identifier: None,
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::OAEP),
            ..Default::default()
        }),
        data: Some(b"hello".to_vec().into()),
        i_v_counter_nonce: None,
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
        authenticated_encryption_additional_data: None,
    }));

    assert_policy_denied(enforce(&params, "Encrypt", &op));
}

#[cfg(feature = "non-fips")]
#[actix_web::test]
async fn e2e_default_policy_denies_padding_method_none_allowed_list() {
    let mut conf = https_clap_config_opts(None);
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.padding_methods = Some(vec![PaddingMethod::PKCS5]);
    let app = Box::pin(test_app_with_clap_config(conf)).await;

    let key_uid = create_aes_key_with_size(&app, "e2e-padding-deny", 256)
        .await
        .expect("create AES key should succeed");

    let req = Operation::Encrypt(Box::new(Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(key_uid)),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::OAEP),
            ..Default::default()
        }),
        data: Some(b"hello".to_vec().into()),
        ..Default::default()
    }));

    let err = post_2_1::<_, _, EncryptResponse, _>(&app, &req)
        .await
        .unwrap_err();
    assert_constraint_violation(err);
}

#[test]
fn enforced_policy_with_empty_allowlists_denies_all_operations() {
    let mut conf = crate::config::ClapConfig::default();
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());

    conf.kmip_policy.allowlists.algorithms = Some(vec![]);
    conf.kmip_policy.allowlists.hashes = Some(vec![]);
    conf.kmip_policy.allowlists.signature_algorithms = Some(vec![]);
    conf.kmip_policy.allowlists.curves = Some(vec![]);
    conf.kmip_policy.allowlists.block_cipher_modes = Some(vec![]);
    conf.kmip_policy.allowlists.padding_methods = Some(vec![]);
    conf.kmip_policy.allowlists.mgf_hashes = Some(vec![]);

    let params = params_with_allowlists(conf);

    for alg in CryptographicAlgorithm::iter() {
        let create = Operation::Create(Box::new(Create {
            object_type: ObjectType::SymmetricKey,
            attributes: Attributes {
                cryptographic_algorithm: Some(alg),
                cryptographic_length: Some(256),
                ..Default::default()
            },
            protection_storage_masks: None,
        }));
        assert_policy_denied(enforce(&params, "Create", &create));
    }

    let encrypt = Operation::Encrypt(Box::new(Encrypt {
        unique_identifier: None,
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::GCM),
            ..Default::default()
        }),
        data: None,
        i_v_counter_nonce: None,
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
        authenticated_encryption_additional_data: None,
    }));
    assert_policy_denied(enforce(&params, "Encrypt", &encrypt));

    let hash = Operation::Hash(Hash {
        cryptographic_parameters: CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..Default::default()
        },
        data: None,
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
    });
    assert_policy_denied(enforce(&params, "Hash", &hash));
}

// Helpers used by e2e_export_wrapping
#[cfg(feature = "non-fips")]
fn _create_aes_key_request_for_export(tag: &str) -> Operation {
    Operation::Create(Box::new(Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::WrapKey | CryptographicUsageMask::Encrypt,
            ),
            alternative_name: Some(AlternativeName {
                alternative_name_type: AlternativeNameType::UninterpretedTextString,
                alternative_name_value: tag.to_owned(),
            }),
            ..Default::default()
        },
        protection_storage_masks: None,
    }))
}

/// `Get` may carry a Key Wrapping Specification, like `Export`: its algorithm parameters
/// are checked against the policy.
///
/// Guards: #1500 R-07
#[test]
fn default_policy_denies_get_with_disallowed_wrapping_params() {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_data_structures::KeyWrappingSpecification,
        kmip_operations::Get,
        kmip_types::{EncryptionKeyInformation, UniqueIdentifier},
    };

    let params = params_with_default_policy();
    let get = |algorithm| {
        Operation::Get(Get {
            unique_identifier: Some(UniqueIdentifier::TextString("target".to_owned())),
            key_wrapping_specification: Some(KeyWrappingSpecification {
                encryption_key_information: Some(EncryptionKeyInformation {
                    unique_identifier: UniqueIdentifier::TextString("w".to_owned()),
                    cryptographic_parameters: Some(CryptographicParameters {
                        cryptographic_algorithm: Some(algorithm),
                        ..Default::default()
                    }),
                }),
                ..Default::default()
            }),
            ..Default::default()
        })
    };
    assert_policy_denied(enforce(&params, "Get", &get(CryptographicAlgorithm::DES)));
    enforce(&params, "Get", &get(CryptographicAlgorithm::AES)).expect("AES is allowed");
}
