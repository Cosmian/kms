use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::HashingAlgorithm,
    kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::{Create, Hash, Operation},
        kmip_types::{CryptographicAlgorithm, CryptographicParameters},
        requests::{create_pqc_key_pair_request, create_rsa_key_pair_request},
    },
};

use super::helpers::{
    assert_policy_denied, enforce, params_with_default_policy, params_with_pqc_policy,
};

fn create_aes(bits: i32) -> Operation {
    Operation::Create(Box::new(Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(bits),
            ..Default::default()
        },
        protection_storage_masks: None,
    }))
}

fn create_pqc(algorithm: CryptographicAlgorithm) -> Operation {
    Operation::CreateKeyPair(Box::new(
        create_pqc_key_pair_request(VENDOR_ID_COSMIAN, ["t"], algorithm, false)
            .expect("PQC key pair request should build"),
    ))
}

#[test]
fn pqc_policy_requires_aes_256() {
    let params = params_with_pqc_policy();
    assert_policy_denied(enforce(&params, "Create", &create_aes(128)));
    enforce(&params, "Create", &create_aes(256)).expect("AES-256 is allowed by PQC");
}

#[test]
fn pqc_policy_denies_rsa() {
    let params = params_with_pqc_policy();
    let op = Operation::CreateKeyPair(Box::new(
        create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, ["t"], 4096, false, None)
            .expect("RSA key pair request should build"),
    ));
    assert_policy_denied(enforce(&params, "CreateKeyPair", &op));
}

#[test]
fn pqc_policy_allows_category_3_and_above_pqc_keys() {
    let params = params_with_pqc_policy();
    for alg in [
        CryptographicAlgorithm::MLKEM_768,
        CryptographicAlgorithm::X25519MLKEM768,
        CryptographicAlgorithm::MLDSA_65,
        CryptographicAlgorithm::SLHDSA_SHAKE_256f,
    ] {
        enforce(&params, "CreateKeyPair", &create_pqc(alg))
            .unwrap_or_else(|e| panic!("PQC policy should allow {alg}: {e:?}"));
    }
    assert_policy_denied(enforce(
        &params,
        "CreateKeyPair",
        &create_pqc(CryptographicAlgorithm::MLKEM_512),
    ));
}

#[test]
fn pqc_policy_denies_sha256() {
    let params = params_with_pqc_policy();
    let hash = Operation::Hash(Hash {
        cryptographic_parameters: CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..Default::default()
        },
        ..Default::default()
    });
    assert_policy_denied(enforce(&params, "Hash", &hash));
}

/// SLH-DSA used to fall through to "Algorithm out of policy scope" under every enforced policy.
#[test]
fn default_policy_allows_slh_dsa() {
    let params = params_with_default_policy();
    enforce(
        &params,
        "CreateKeyPair",
        &create_pqc(CryptographicAlgorithm::SLHDSA_SHA2_128s),
    )
    .expect("DEFAULT policy should allow SLH-DSA");
}

#[cfg(feature = "non-fips")]
#[actix_web::test]
async fn pqc_preset_allows_ml_dsa_and_slh_dsa_sign() {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_operations::{CreateKeyPairResponse, Sign, SignResponse},
        kmip_types::UniqueIdentifier,
    };

    use crate::tests::test_utils::{https_clap_config_opts, post_2_1, test_app_with_clap_config};

    let mut conf = https_clap_config_opts(None);
    conf.kmip_policy.policy_id = Some("PQC".to_owned());
    let app = Box::pin(test_app_with_clap_config(conf)).await;

    for alg in [
        CryptographicAlgorithm::MLDSA_65,
        CryptographicAlgorithm::SLHDSA_SHAKE_256f,
    ] {
        let create = create_pqc_key_pair_request(VENDOR_ID_COSMIAN, ["pqc-preset"], alg, false)
            .expect("PQC key pair request should build");
        let created: CreateKeyPairResponse = post_2_1(&app, &create)
            .await
            .unwrap_or_else(|e| panic!("create {alg} under PQC policy: {e:?}"));
        let sk_uid = created
            .private_key_unique_identifier
            .as_str()
            .expect("private key uid should be a string")
            .to_owned();
        let sign = Operation::Sign(Sign {
            unique_identifier: Some(UniqueIdentifier::TextString(sk_uid)),
            cryptographic_parameters: None,
            data: Some(b"hello".to_vec().into()),
            ..Default::default()
        });
        post_2_1::<_, _, SignResponse, _>(&app, &sign)
            .await
            .unwrap_or_else(|e| panic!("sign with {alg} under PQC policy: {e:?}"));
    }
}

/// An SLH-DSA public key (right length, arbitrary bytes) built from its SPKI: the last byte of
/// the OID selects the parameter set (`...3.4.3.20` is SLH-DSA-SHA2-128s, `...3.4.3.24` is
/// SLH-DSA-SHA2-256s).
fn slh_dsa_public_key(
    oid_last_byte: u8,
    key_len: usize,
) -> openssl::pkey::PKey<openssl::pkey::Public> {
    let mut bit_string = vec![0x03, u8::try_from(key_len + 1).unwrap(), 0x00];
    bit_string.extend(vec![0x42; key_len]);
    let algorithm = [
        0x30,
        0x0B,
        0x06,
        0x09,
        0x60,
        0x86,
        0x48,
        0x01,
        0x65,
        0x03,
        0x04,
        0x03,
        oid_last_byte,
    ];
    let mut der = vec![
        0x30,
        u8::try_from(algorithm.len() + bit_string.len()).unwrap(),
    ];
    der.extend(algorithm);
    der.extend(bit_string);
    openssl::pkey::PKey::public_key_from_der(&der).unwrap()
}

/// Certify from an SLH-DSA key is identified by its SPKI algorithm, then judged by the policy.
#[test]
fn slh_dsa_public_key_is_identified_by_spki() {
    use crate::core::operations::algorithm_policy::enforce_kmip_algorithm_policy_for_public_key;

    let enforce_for =
        |params, key| enforce_kmip_algorithm_policy_for_public_key(params, "Certify", key, None);
    let sha2_128s = slh_dsa_public_key(0x14, 32);
    let sha2_256s = slh_dsa_public_key(0x18, 64);

    let default_policy = params_with_default_policy();
    let pqc_policy = params_with_pqc_policy();
    enforce_for(&default_policy, &sha2_128s).unwrap();
    assert_policy_denied(enforce_for(&pqc_policy, &sha2_128s));
    enforce_for(&pqc_policy, &sha2_256s).unwrap();
}

/// HSS/LMS (SP 800-208) public-key import passes the `DEFAULT` and `PQC` presets, and is denied
/// by a custom allowlist that does not list it.
#[cfg(feature = "non-fips")]
#[test]
fn presets_allow_hss_lms_import_and_custom_allowlist_denies_it() {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
        kmip_objects::{Object, PublicKey},
        kmip_operations::Import,
        kmip_types::{KeyFormatType, UniqueIdentifier},
    };
    use zeroize::Zeroizing;

    use super::helpers::params_with_allowlists;

    let import = Operation::Import(Box::new(Import {
        unique_identifier: UniqueIdentifier::TextString(String::new()),
        object_type: ObjectType::PublicKey,
        replace_existing: None,
        key_wrap_type: None,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::HSS_LMS),
            ..Default::default()
        },
        object: Object::PublicKey(PublicKey {
            key_block: KeyBlock {
                key_format_type: KeyFormatType::Raw,
                key_compression_type: None,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(Zeroizing::new(vec![0; 60]).into()),
                    attributes: None,
                }),
                cryptographic_algorithm: Some(CryptographicAlgorithm::HSS_LMS),
                cryptographic_length: Some(256),
                key_wrapping_data: None,
            },
        }),
    }));
    enforce(&params_with_default_policy(), "Import", &import)
        .expect("DEFAULT policy should allow HSS/LMS");
    enforce(&params_with_pqc_policy(), "Import", &import).expect("PQC policy should allow HSS/LMS");

    let mut conf = crate::config::ClapConfig::default();
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.algorithms = Some(vec![CryptographicAlgorithm::MLDSA_65]);
    assert_policy_denied(enforce(&params_with_allowlists(conf), "Import", &import));
}

/// A `ConfigurableKEM` key with only a classical component must not pass the `PQC` policy.
#[cfg(feature = "non-fips")]
#[test]
fn pqc_policy_denies_a_classical_only_configurable_kem() {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::RecommendedCurve;

    use crate::core::operations::algorithm_policy::enforce_kmip_algorithm_policy_for_kem_components;

    assert_policy_denied(enforce_kmip_algorithm_policy_for_kem_components(
        &params_with_pqc_policy(),
        "Encrypt",
        "uid",
        (Some(RecommendedCurve::P256), None),
    ));
}

/// Over a real `PQC` server, classical key creation is refused with a policy error while the
/// AES-256 control request is accepted.
#[cfg(feature = "non-fips")]
#[actix_web::test]
async fn pqc_preset_denies_rsa_and_aes_128_creation_over_the_wire() {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::{
        CreateKeyPairResponse, CreateResponse,
    };

    use crate::tests::test_utils::{https_clap_config_opts, post_2_1, test_app_with_clap_config};

    let mut conf = https_clap_config_opts(None);
    conf.kmip_policy.policy_id = Some("PQC".to_owned());
    let app = Box::pin(test_app_with_clap_config(conf)).await;

    let rsa = create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, ["t"], 4096, false, None)
        .expect("RSA key pair request should build");
    let err = post_2_1::<_, _, CreateKeyPairResponse, _>(&app, &rsa)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("Constraint_Violation"),
        "RSA under PQC: {err:?}"
    );

    let Operation::Create(aes_128) = create_aes(128) else {
        panic!("create_aes builds a Create");
    };
    let err = post_2_1::<_, _, CreateResponse, _>(&app, &*aes_128)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("Constraint_Violation"),
        "AES-128 under PQC: {err:?}"
    );

    let Operation::Create(aes_256) = create_aes(256) else {
        panic!("create_aes builds a Create");
    };
    post_2_1::<_, _, CreateResponse, _>(&app, &*aes_256)
        .await
        .expect("AES-256 is accepted by PQC");
}
