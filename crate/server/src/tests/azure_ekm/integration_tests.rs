use std::{collections::HashSet, sync::Arc};

use actix_web::{body::to_bytes, web::Data};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cosmian_kms_client_utils::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{CryptographicUsageMask, RevocationReason, RevocationReasonCode},
    kmip_2_1::{
        extra::tagging::EMPTY_TAGS,
        kmip_attributes::Attributes,
        kmip_operations::{ReKey, ReKeyKeyPair, Revoke},
        kmip_types::{CryptographicAlgorithm, LinkType, LinkedObjectIdentifier, UniqueIdentifier},
        requests::{
            create_rsa_key_pair_request, create_symmetric_key_kmip_object, import_object_request,
            symmetric_key_create_request,
        },
    },
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::{KmipOperation, extra::tagging::VENDOR_ID_COSMIAN},
    cosmian_kms_crypto::{
        crypto::KmsRng, reexport::cosmian_crypto_core::reexport::rand_core::RngCore,
    },
    cosmian_kms_interfaces::AtomicOperation,
};
use cosmian_logger::{log_init, warn};

use crate::{
    core::KMS,
    middlewares::UserId,
    result::KResult,
    routes::azure_ekm::{
        error::AzureEkmErrorReply,
        handlers::{get_key_metadata_handler, unwrap_key_handler, wrap_key_handler},
        models::{RequestContext, UnwrapKeyRequest, WrapAlgorithm, WrapKeyRequest},
    },
    tests::test_utils::test_kms,
};

#[tokio::test]
async fn test_wrap_unwrap_error_cases() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    // INFO: I will take care of this one by adding the new code
    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");

    // Test 1: Invalid Base64 URL encoding
    let req = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .unwrap();
    let create_response = kms.create(req, &owner).await.unwrap();
    let aes_kek_id = create_response.unique_identifier.to_string();

    // Test invalid base64url - contains invalid characters
    let invalid_wrap_request = WrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("test-invalid-base64".to_owned()),
            correlation_id: "test-invalid-corr".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg: WrapAlgorithm::A256KW,
        value: "This!is@not#valid$base64url%".to_owned(), // Invalid characters
    };

    let wrap_result = wrap_key_handler(&kms, &aes_kek_id, &owner, invalid_wrap_request).await;
    assert!(
        wrap_result.is_err(),
        "Wrap operation should fail with invalid base64url input"
    );

    // Test 2: Algorithm mismatch - Use AES key with RSA algorithm
    // we already created an AES KEK above
    let plaintext = hex::decode("00112233445566778899AABBCCDDEEFF").expect("valid hex");
    let algorithm_mismatch_request = WrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("test-algorithm-mismatch".to_owned()),
            correlation_id: "test-mismatch-corr".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg: WrapAlgorithm::RsaOaep256, // AES algorithm
        value: URL_SAFE_NO_PAD.encode(&plaintext),
    };

    let mismatch_result =
        wrap_key_handler(&kms, &aes_kek_id, &owner, algorithm_mismatch_request).await;

    assert!(
        mismatch_result.is_err(),
        "Wrap operation should fail when asking for a key that uses the wrong algorithm"
    );
    if let Err(e) = mismatch_result {
        // Check that error message indicates algorithm mismatch
        let error_msg = format!("{e:?}");
        assert!(
            error_msg.contains("algorithm")
                || error_msg.contains("Algorithm")
                || error_msg.contains("mismatch")
                || error_msg.contains("incompatible"),
            "Error should mention algorithm mismatch: {error_msg}"
        );
    }

    // Test 3: Non-existent key ID
    let nonexistent_key_id = "I-DO-NOT-EXIST-12345";
    let nonexistent_key_request = WrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("test-nonexistent-key".to_owned()),
            correlation_id: "test-nonexistent-corr".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg: WrapAlgorithm::A256KW,
        value: URL_SAFE_NO_PAD.encode(&plaintext),
    };

    let nonexistent_result =
        wrap_key_handler(&kms, nonexistent_key_id, &owner, nonexistent_key_request).await;

    assert!(
        nonexistent_result.is_err(),
        "Wrap operation should fail with non-existent key ID"
    );

    // Test 4: Empty values
    let empty_value_request = WrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("test-empty-value".to_owned()),
            correlation_id: "test-empty-corr".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg: WrapAlgorithm::A256KW,
        value: String::new(), // Empty string
    };

    let empty_result = wrap_key_handler(&kms, &aes_kek_id, &owner, empty_value_request).await;
    assert!(
        empty_result.is_err(),
        "Wrap operation should fail with empty value"
    );

    // Test 5: Invalid AES key size (spec only mentions 256 bits for A256KW/P)
    for al in [WrapAlgorithm::A256KW, WrapAlgorithm::A256KWP] {
        let invalid_key_sizes = [128, 192]; // bits
        for &size in &invalid_key_sizes {
            let req = symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                size,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )
            .unwrap();
            let create_response = kms.create(req, &owner).await.unwrap();
            let aes_kek_id = create_response.unique_identifier.to_string();

            let invalid_size_request = WrapKeyRequest {
                request_context: RequestContext {
                    request_id: Some(format!("test-invalid-key-size-{size:?}")),
                    correlation_id: format!("test-invalid-size-corr-{size:?}"),
                    pool_name: "test-pool".to_owned(),
                },
                alg: al.clone(),
                value: URL_SAFE_NO_PAD.encode(&plaintext),
            };

            let invalid_size_result =
                wrap_key_handler(&kms, &aes_kek_id, &owner, invalid_size_request).await;

            assert!(
                invalid_size_result.is_err(),
                "Wrap operation should fail with invalid key size: {size} bits"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_wrap_unwrap_roundtrip_aes256_kw() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");

    // RFC 3394 Section 4.6: Wrap 256 bits of Key Data with a 256-bit KEK
    let rfc_kek_bytes =
        hex::decode("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
            .expect("valid hex");

    let rfc_plaintext_unwrapped_input =
        hex::decode("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
            .expect("valid hex");

    let rfc_expected_wrapped = hex::decode(
        "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21",
    )
    .expect("valid hex");

    let kek_attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
        ),
        ..Default::default()
    };

    let kek_object =
        create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &rfc_kek_bytes, &kek_attributes)?;

    // Use the helper function to create import request
    let import_request = import_object_request(
        VENDOR_ID_COSMIAN,
        Some("rfc3394-test-kek".to_owned()),
        kek_object,
        Some(kek_attributes),
        false,
        true,
        EMPTY_TAGS,
    )?;

    let import_response = kms.import(import_request, &owner).await?;
    let kek_id = import_response.unique_identifier.to_string();

    let wrap_request = WrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("test-aes-wrap".to_owned()),
            correlation_id: "test-aes-corr".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg: WrapAlgorithm::A256KW,
        value: URL_SAFE_NO_PAD.encode(&rfc_plaintext_unwrapped_input),
    };

    let wrap_response = wrap_key_handler(&kms, &kek_id, &owner, wrap_request)
        .await
        .unwrap();
    let decoded_wrapped_key = URL_SAFE_NO_PAD.decode(&wrap_response.value)?;

    assert_eq!(
        decoded_wrapped_key, rfc_expected_wrapped,
        "Wrapped output must match RFC 3394 Section 4.6 test vector"
    );

    // Test unwrap operation (round-trip verification)
    let unwrap_request = UnwrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("rfc3394-unwrap-test".to_owned()),
            correlation_id: "rfc3394-unwrap".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg: WrapAlgorithm::A256KW,
        value: wrap_response.value, // Use our wrapped result
    };

    let unwrap_response = unwrap_key_handler(&kms, &kek_id, &owner, unwrap_request)
        .await
        .unwrap();
    let unwrapped = URL_SAFE_NO_PAD.decode(&unwrap_response.value)?;

    assert_eq!(
        unwrapped, rfc_plaintext_unwrapped_input,
        "Unwrapped key must match original RFC plaintext"
    );

    Ok(())
}

#[tokio::test]
async fn test_wrap_unwrap_roundtrip_aes256_kwp() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");

    // For info, the rfc document has no test vector with a 256-bit KEK, so we generate our own
    for _ in 0..5 {
        let mut rng = KmsRng::new().seeded_csrng()?;
        let mut rfc_kek_bytes = vec![0_u8; 32];
        rng.fill_bytes(&mut rfc_kek_bytes);

        // aes256_kwp can handle any plaintext size (unlike KW which requires multiples of 8 bytes)
        // we'll re-run multiple times to make sure sizes are handled correctly
        let plaintext_len = 8 + (usize::try_from(rng.next_u32() % 256).expect("fits usize"));
        let mut rfc_plaintext_unwrapped_input = vec![0_u8; plaintext_len];
        rng.fill_bytes(&mut rfc_plaintext_unwrapped_input);

        let kek_attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | { CryptographicUsageMask::Decrypt },
            ),
            ..Default::default()
        };

        let kek_object =
            create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &rfc_kek_bytes, &kek_attributes)?;

        // Use the helper function to create import request
        let import_request = import_object_request(
            VENDOR_ID_COSMIAN,
            Some("test-kek".to_owned()),
            kek_object,
            Some(kek_attributes),
            false,
            true,
            EMPTY_TAGS,
        )
        .unwrap();

        let import_response = kms.import(import_request, &owner).await?;
        let kek_id = import_response.unique_identifier.to_string();

        let wrap_request = WrapKeyRequest {
            request_context: RequestContext {
                request_id: Some("test-rsa-wrap".to_owned()),
                correlation_id: "test-rsa-corr".to_owned(),
                pool_name: "test-pool".to_owned(),
            },
            alg: WrapAlgorithm::A256KWP,
            value: URL_SAFE_NO_PAD.encode(&rfc_plaintext_unwrapped_input),
        };

        let wrap_response = wrap_key_handler(&kms, &kek_id, &owner, wrap_request)
            .await
            .unwrap();

        // Test unwrap operation (round-trip verification)
        let unwrap_request = UnwrapKeyRequest {
            request_context: RequestContext {
                request_id: Some("unwrap-test".to_owned()),
                correlation_id: "unwrap".to_owned(),
                pool_name: "test-pool".to_owned(),
            },
            alg: WrapAlgorithm::A256KWP,
            value: wrap_response.value, // Use our wrapped result
        };

        let unwrap_response = unwrap_key_handler(&kms, &kek_id, &owner, unwrap_request)
            .await
            .unwrap();
        let unwrapped = URL_SAFE_NO_PAD.decode(&unwrap_response.value)?;

        assert_eq!(
            unwrapped, rfc_plaintext_unwrapped_input,
            "Unwrapped key must match original RFC plaintext"
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_wrap_unwrap_roundtrip_rsa_oaep_256() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");

    let create_keys = kms
        .create_key_pair(
            create_rsa_key_pair_request(
                VENDOR_ID_COSMIAN,
                None,
                Vec::<String>::new(),
                2048,
                false,
                None,
            )?,
            &owner,
        )
        .await?;
    let key_id_private = create_keys.private_key_unique_identifier.to_string();
    warn!(
        "Created RSA key pair with Private Key ID: {}",
        key_id_private
    );

    let mut rng = KmsRng::new().seeded_csrng()?;
    let plaintext_len = 1 + usize::try_from(rng.next_u32()).unwrap_or_default() % 190; // OAEP with SHA-256 and 2048-bit key max
    let mut valid_random_plaintext = vec![0_u8; plaintext_len];
    rng.fill_bytes(&mut valid_random_plaintext);

    // Wrap with public key
    let wrap_request = WrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("test-rsa-wrap".to_owned()),
            correlation_id: "test-rsa-corr".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg: WrapAlgorithm::RsaOaep256,
        value: URL_SAFE_NO_PAD.encode(&valid_random_plaintext),
    };

    let wrap_response = wrap_key_handler(&kms, &key_id_private, &owner, wrap_request)
        .await
        .unwrap();

    assert!(
        URL_SAFE_NO_PAD.decode(&wrap_response.value).is_ok(),
        "Result should be base 64 encoded data"
    );

    // Test unwrap operation (round-trip verification)
    let unwrap_request = UnwrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("rfc3394-unwrap-test".to_owned()),
            correlation_id: "rfc3394-unwrap".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg: WrapAlgorithm::RsaOaep256,
        value: wrap_response.value, // Use our wrapped result
    };

    let unwrap_response = unwrap_key_handler(&kms, &key_id_private, &owner, unwrap_request)
        .await
        .unwrap();
    let unwrapped = URL_SAFE_NO_PAD.decode(&unwrap_response.value)?;

    assert_eq!(
        unwrapped, valid_random_plaintext,
        "Unwrapped test must match original plaintext"
    );

    Ok(())
}

/// Only `Active` keys can wrap (a never-activated `PreActive` key is refused with
/// `KeyDisabled`); once `Compromised` a key can no longer wrap but can still unwrap data
/// that was protected earlier.
#[tokio::test]
async fn test_wrap_unwrap_respects_key_state() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");

    let create = |activate: bool| -> KResult<_> {
        let mut request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        if !activate {
            request.attributes.activation_date = None;
        }
        Ok(request)
    };
    let pre_active_kek_id = kms
        .create(create(false)?, &owner)
        .await?
        .unique_identifier
        .to_string();
    let kek_id = kms
        .create(create(true)?, &owner)
        .await?
        .unique_identifier
        .to_string();

    let plaintext = hex::decode("00112233445566778899AABBCCDDEEFF").expect("valid hex");
    let wrap = |kms: Arc<KMS>, owner: UserId, kek_id: String, value: String| async move {
        wrap_key_handler(
            &kms,
            &kek_id,
            &owner,
            WrapKeyRequest {
                request_context: RequestContext {
                    request_id: Some("test-state-wrap".to_owned()),
                    correlation_id: "test-state-wrap-corr".to_owned(),
                    pool_name: "test-pool".to_owned(),
                },
                alg: WrapAlgorithm::A256KWP,
                value,
            },
        )
        .await
    };

    // A key that was never activated (`PreActive`) is refused with a clear `KeyDisabled`
    // reply (the KMIP Encrypt operation only accepts `Active` keys).
    let refused_pre_active = wrap(
        kms.clone(),
        owner.clone(),
        pre_active_kek_id,
        URL_SAFE_NO_PAD.encode(&plaintext),
    )
    .await
    .expect_err("a PreActive key must not wrap");
    assert!(
        refused_pre_active.to_string().contains("KeyDisabled"),
        "unexpected error: {refused_pre_active}"
    );

    // Active key: wrap works.
    let wrapped = wrap(
        kms.clone(),
        owner.clone(),
        kek_id.clone(),
        URL_SAFE_NO_PAD.encode(&plaintext),
    )
    .await
    .expect("an Active key must be usable for wrap");

    // Compromised key: wrap is refused, unwrap still works.
    kms.revoke(
        Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(kek_id.clone())),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::KeyCompromise,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: false,
        },
        &owner,
    )
    .await?;

    let refused = wrap(
        kms.clone(),
        owner.clone(),
        kek_id.clone(),
        URL_SAFE_NO_PAD.encode(&plaintext),
    )
    .await
    .expect_err("a Compromised key must not wrap");
    assert!(
        refused.to_string().contains("KeyDisabled"),
        "unexpected error: {refused}"
    );

    let unwrapped = unwrap_key_handler(
        &kms,
        &kek_id,
        &owner,
        UnwrapKeyRequest {
            request_context: RequestContext {
                request_id: Some("test-state-unwrap".to_owned()),
                correlation_id: "test-state-unwrap-corr".to_owned(),
                pool_name: "test-pool".to_owned(),
            },
            alg: WrapAlgorithm::A256KWP,
            value: wrapped.value,
        },
    )
    .await
    .expect("a Compromised key must still unwrap");
    assert_eq!(URL_SAFE_NO_PAD.decode(&unwrapped.value)?, plaintext);
    Ok(())
}

/// A deactivated key is refused with `KeyDisabled` (HTTP 403), not a generic internal
/// error: EKM refuses `Deactivated` keys itself before the wrap/unwrap.
#[tokio::test]
async fn test_wrap_unwrap_refuse_deactivated_key_with_key_disabled() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");
    let kek_id = kms
        .create(
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?,
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    let value =
        URL_SAFE_NO_PAD.encode(hex::decode("00112233445566778899AABBCCDDEEFF").expect("hex"));
    let request_context = || RequestContext {
        request_id: Some("test-deactivated".to_owned()),
        correlation_id: "test-deactivated-corr".to_owned(),
        pool_name: "test-pool".to_owned(),
    };

    let wrapped = wrap_key_handler(
        &kms,
        &kek_id,
        &owner,
        WrapKeyRequest {
            request_context: request_context(),
            alg: WrapAlgorithm::A256KWP,
            value: value.clone(),
        },
    )
    .await
    .expect("an Active key must be usable for wrap");

    kms.revoke(
        Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(kek_id.clone())),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: false,
        },
        &owner,
    )
    .await?;

    let wrap_err = wrap_key_handler(
        &kms,
        &kek_id,
        &owner,
        WrapKeyRequest {
            request_context: request_context(),
            alg: WrapAlgorithm::A256KWP,
            value,
        },
    )
    .await
    .expect_err("a Deactivated key must not wrap");
    assert!(
        wrap_err.to_string().contains("KeyDisabled"),
        "unexpected error: {wrap_err}"
    );

    let unwrap_err = unwrap_key_handler(
        &kms,
        &kek_id,
        &owner,
        UnwrapKeyRequest {
            request_context: request_context(),
            alg: WrapAlgorithm::A256KWP,
            value: wrapped.value,
        },
    )
    .await
    .expect_err("EKM refuses a Deactivated key for unwrap");
    assert!(
        unwrap_err.to_string().contains("KeyDisabled"),
        "unexpected error: {unwrap_err}"
    );
    Ok(())
}

fn wrap_request(alg: WrapAlgorithm, plaintext: &[u8]) -> WrapKeyRequest {
    WrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("test-rekey".to_owned()),
            correlation_id: "test-rekey-corr".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg,
        value: URL_SAFE_NO_PAD.encode(plaintext),
    }
}

fn unwrap_request(alg: WrapAlgorithm, wrapped: String) -> UnwrapKeyRequest {
    UnwrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("test-rekey".to_owned()),
            correlation_id: "test-rekey-corr".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg,
        value: wrapped,
    }
}

/// Azure keeps calling the id it registered: after Re-Key, wrap must use the new generation
/// and unwrap must still open data wrapped by any older generation, for a grantee that was
/// only ever granted the registered key.
#[tokio::test]
async fn test_wrap_unwrap_follow_rekey_aes() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");
    let grantee = UserId::from("mhsm.managedhsmclient.azure.net");
    let kek_id = kms
        .create(
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?,
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    kms.database
        .grant_operations(
            &kek_id,
            &grantee,
            HashSet::from([
                KmipOperation::Get,
                KmipOperation::Encrypt,
                KmipOperation::Decrypt,
            ]),
        )
        .await?;

    let alg = WrapAlgorithm::A256KW;
    let dek1 = [0x11_u8; 16];
    let dek2 = [0x22_u8; 16];
    let wrapped1 = wrap_key_handler(&kms, &kek_id, &grantee, wrap_request(alg.clone(), &dek1))
        .await
        .expect("wrap before Re-Key")
        .value;

    let new_uid = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(kek_id.clone())),
                ..ReKey::default()
            },
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    assert_ne!(new_uid, kek_id);

    let wrapped2 = wrap_key_handler(&kms, &kek_id, &grantee, wrap_request(alg.clone(), &dek2))
        .await
        .expect("wrap through the registered id after Re-Key")
        .value;
    // Wrapped by the new generation: the owner can open it through the new id directly.
    let direct = unwrap_key_handler(
        &kms,
        &new_uid,
        &owner,
        unwrap_request(alg.clone(), wrapped2.clone()),
    )
    .await
    .expect("new generation must open the new wrap");
    assert_eq!(URL_SAFE_NO_PAD.decode(direct.value)?, dek2);

    // Second hop, then both generations' wraps still open through the registered id.
    kms.rekey(
        ReKey {
            unique_identifier: Some(UniqueIdentifier::TextString(new_uid)),
            ..ReKey::default()
        },
        &owner,
    )
    .await?;
    for (wrapped, expected) in [(wrapped1, dek1), (wrapped2, dek2)] {
        let unwrapped = unwrap_key_handler(
            &kms,
            &kek_id,
            &grantee,
            unwrap_request(alg.clone(), wrapped),
        )
        .await
        .expect("unwrap through the registered id after two Re-Keys");
        assert_eq!(URL_SAFE_NO_PAD.decode(unwrapped.value)?, expected);
    }

    let stranger = UserId::from("ekm_stranger");
    let err = wrap_key_handler(&kms, &kek_id, &stranger, wrap_request(alg, &dek1))
        .await
        .expect_err("a user without grant must not use the lineage");
    assert!(err.to_string().contains("KeyNotFound"), "unexpected: {err}");
    Ok(())
}

/// A `ReplacementObjectLink` planted by a client towards another key of the owner (no
/// `ReplacedObjectLink` back, unlike a Re-Key successor) must not make the EKM routes run
/// Encrypt/Decrypt on that key: the grantee holds no right on it.
#[tokio::test]
async fn test_forged_replacement_link_is_not_followed() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");
    let grantee = UserId::from("mhsm.managedhsmclient.azure.net");
    let mut uids = Vec::new();
    for _ in 0..2 {
        uids.push(
            kms.create(
                symmetric_key_create_request(
                    VENDOR_ID_COSMIAN,
                    None,
                    256,
                    CryptographicAlgorithm::AES,
                    EMPTY_TAGS,
                    false,
                    None,
                )?,
                &owner,
            )
            .await?
            .unique_identifier
            .to_string(),
        );
    }
    let (registered, other) = (uids[0].clone(), uids[1].clone());
    kms.database
        .grant_operations(
            &registered,
            &grantee,
            HashSet::from([
                KmipOperation::Get,
                KmipOperation::Encrypt,
                KmipOperation::Decrypt,
            ]),
        )
        .await?;

    // Forge the link on the registered key towards the owner's other key.
    let owm = kms
        .database
        .retrieve_object_arc(&registered)
        .await?
        .expect("registered key");
    let mut attributes = owm.attributes().clone();
    attributes.set_link(
        LinkType::ReplacementObjectLink,
        LinkedObjectIdentifier::TextString(other.clone()),
    );
    kms.database
        .atomic(
            &owner,
            &[AtomicOperation::UpdateObject((
                registered.clone(),
                owm.object().clone(),
                attributes,
                None,
            ))],
        )
        .await?;

    let alg = WrapAlgorithm::A256KW;
    let dek = [0x33_u8; 16];
    let wrapped = wrap_key_handler(&kms, &registered, &grantee, wrap_request(alg.clone(), &dek))
        .await
        .expect("wrap through the registered key")
        .value;
    // Wrapped by the registered key itself, never by the forged link target.
    let direct = unwrap_key_handler(
        &kms,
        &registered,
        &owner,
        unwrap_request(alg.clone(), wrapped.clone()),
    )
    .await
    .expect("the registered key must open its own wrap");
    assert_eq!(URL_SAFE_NO_PAD.decode(direct.value)?, dek);
    unwrap_key_handler(&kms, &other, &owner, unwrap_request(alg, wrapped))
        .await
        .expect_err("the forged target must not have wrapped the DEK");
    Ok(())
}

#[tokio::test]
async fn test_wrap_unwrap_follow_rekey_rsa_key_pair() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");
    let private_id = kms
        .create_key_pair(
            create_rsa_key_pair_request(
                VENDOR_ID_COSMIAN,
                None,
                Vec::<String>::new(),
                2048,
                false,
                None,
            )?,
            &owner,
        )
        .await?
        .private_key_unique_identifier
        .to_string();

    let alg = WrapAlgorithm::RsaOaep256;
    let dek1 = [0x33_u8; 32];
    let dek2 = [0x44_u8; 32];
    let wrapped1 = wrap_key_handler(&kms, &private_id, &owner, wrap_request(alg.clone(), &dek1))
        .await
        .expect("wrap before Re-Key Key Pair")
        .value;

    kms.rekey_keypair(
        ReKeyKeyPair {
            private_key_unique_identifier: Some(UniqueIdentifier::TextString(private_id.clone())),
            ..ReKeyKeyPair::default()
        },
        &owner,
    )
    .await?;

    let wrapped2 = wrap_key_handler(&kms, &private_id, &owner, wrap_request(alg.clone(), &dek2))
        .await
        .expect("wrap through the registered id after Re-Key Key Pair")
        .value;
    for (wrapped, expected) in [(wrapped1, dek1), (wrapped2, dek2)] {
        let unwrapped = unwrap_key_handler(
            &kms,
            &private_id,
            &owner,
            unwrap_request(alg.clone(), wrapped),
        )
        .await
        .expect("unwrap through the registered id after Re-Key Key Pair");
        assert_eq!(URL_SAFE_NO_PAD.decode(unwrapped.value)?, expected);
    }
    Ok(())
}

/// A caller that holds a grant on the key but not every needed operation (wrap needs `Get`,
/// which also acts as a wildcard for the other operations) is told it is unauthorized, whereas a caller without any grant gets `KeyNotFound` (no existence leak).
#[tokio::test]
async fn test_wrap_with_partial_grant_is_unauthorized() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");
    let grantee = UserId::from("ekm_encrypt_only");
    let kek_id = kms
        .create(
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?,
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    kms.database
        .grant_operations(&kek_id, &grantee, HashSet::from([KmipOperation::Encrypt]))
        .await?;

    let err = wrap_key_handler(
        &kms,
        &kek_id,
        &grantee,
        wrap_request(WrapAlgorithm::A256KW, &[0x55_u8; 16]),
    )
    .await
    .expect_err("a grantee without Get must not wrap");
    assert!(
        err.to_string().contains("Unauthorized"),
        "unexpected: {err}"
    );
    Ok(())
}

/// `/metadata` called with the registered id reports the newest generation's public key
/// after Re-Key Key Pair, for a grantee that only holds a grant on the registered key.
#[tokio::test]
async fn test_metadata_follows_rekey_rsa_key_pair() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");
    let grantee = UserId::from("mhsm.managedhsmclient.azure.net");
    let private_id = kms
        .create_key_pair(
            create_rsa_key_pair_request(
                VENDOR_ID_COSMIAN,
                None,
                Vec::<String>::new(),
                2048,
                false,
                None,
            )?,
            &owner,
        )
        .await?
        .private_key_unique_identifier
        .to_string();
    kms.database
        .grant_operations(&private_id, &grantee, HashSet::from([KmipOperation::Get]))
        .await?;

    let metadata_modulus = |key: String, user: UserId| {
        let kms = Data::from(kms.clone());
        async move {
            let response = get_key_metadata_handler(key, user, kms).await?;
            assert!(
                response.status().is_success(),
                "status: {}",
                response.status()
            );
            let body = to_bytes(response.into_body())
                .await
                .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
            let json: serde_json::Value = serde_json::from_slice(&body)?;
            KResult::Ok(json["n"].as_str().unwrap_or_default().to_owned())
        }
    };

    let before = metadata_modulus(private_id.clone(), grantee.clone()).await?;
    assert_ne!(before, "");

    let new_private_id = kms
        .rekey_keypair(
            ReKeyKeyPair {
                private_key_unique_identifier: Some(UniqueIdentifier::TextString(
                    private_id.clone(),
                )),
                ..ReKeyKeyPair::default()
            },
            &owner,
        )
        .await?
        .private_key_unique_identifier
        .to_string();

    let after = metadata_modulus(private_id, grantee).await?;
    let new_generation = metadata_modulus(new_private_id, owner).await?;
    assert_ne!(after, before, "the modulus must be the rotated key's");
    assert_eq!(after, new_generation);
    Ok(())
}

/// Wrap `value` (base64url) with the KEK `key` as `user`; returns the wrapped base64url value.
async fn ekm_wrap(
    kms: &KMS,
    user: &UserId,
    key: &str,
    alg: &WrapAlgorithm,
    value: &str,
) -> Result<String, AzureEkmErrorReply> {
    let request = WrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("test-ekm-wrap".to_owned()),
            correlation_id: "test-ekm-wrap-corr".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg: alg.clone(),
        value: value.to_owned(),
    };
    wrap_key_handler(kms, key, user, request)
        .await
        .map(|response| response.value)
}

/// Unwrap `value` (base64url) with the KEK `key` as `user`; returns the DEK base64url value.
async fn ekm_unwrap(
    kms: &KMS,
    user: &UserId,
    key: &str,
    alg: &WrapAlgorithm,
    value: &str,
) -> Result<String, AzureEkmErrorReply> {
    let request = UnwrapKeyRequest {
        request_context: RequestContext {
            request_id: Some("test-ekm-unwrap".to_owned()),
            correlation_id: "test-ekm-unwrap-corr".to_owned(),
            pool_name: "test-pool".to_owned(),
        },
        alg: alg.clone(),
        value: value.to_owned(),
    };
    unwrap_key_handler(kms, key, user, request)
        .await
        .map(|response| response.value)
}

#[tokio::test]
async fn test_rekey_ekm_keyset_mints_azure_valid_uids() -> KResult<()> {
    use cosmian_kms_access::access::Access;
    use cosmian_kms_client_utils::reexport::cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attribute,
        kmip_operations::{Destroy, SetAttribute},
        kmip_types::RotateName,
    };

    use crate::{
        core::operations::{rekey, rekey_keypair},
        routes::azure_ekm::{AZURE_EKM_SYSTEM_TAG, validate_key_name},
    };

    log_init(option_env!("RUST_LOG"));
    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");

    // 1. AES named keyset bound via /metadata: gen-1 and gen-2 must be Azure-valid (no '@')
    //    and keep resolving via `name@latest` while inheriting `_azure_ekm`. Sensitive KEKs
    //    must work: EKM never exports key material.
    let aes_keyset = "ekm-aes-keyset";
    kms.create(
        symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            Some(UniqueIdentifier::TextString(aes_keyset.to_owned())),
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            true,
            None,
        )?,
        &owner,
    )
    .await?;
    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(aes_keyset.to_owned())),
            new_attribute: Attribute::RotateName(RotateName::text(aes_keyset)),
        },
        &owner,
    )
    .await?;

    let meta_resp = get_key_metadata_handler(
        aes_keyset.to_owned(),
        owner.clone(),
        Data::from(Arc::clone(&kms)),
    )
    .await?;
    assert!(meta_resp.status().is_success());
    assert!(
        kms.database
            .retrieve_tags(aes_keyset)
            .await?
            .contains(AZURE_EKM_SYSTEM_TAG)
    );
    assert!(
        kms.database
            .retrieve_object_uncached(aes_keyset)
            .await?
            .expect("the keyset is stored")
            .attributes()
            .get_tags(VENDOR_ID_COSMIAN)
            .contains(AZURE_EKM_SYSTEM_TAG),
        "the tag copy in the stored attributes follows the index"
    );
    let mhsm = "contoso.managedhsmclient.azure.net";
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(aes_keyset.to_owned())),
            user_id: mhsm.to_owned(),
            operation_types: vec![KmipOperation::Get, KmipOperation::Encrypt],
        },
        &owner,
    )
    .await?;
    // Managed HSM (granted `get` only through the grant above) wraps and unwraps with it.
    let mhsm_user = UserId::from(mhsm);
    let dek = URL_SAFE_NO_PAD.encode(b"0123456789abcdef");
    let wrapped = ekm_wrap(&kms, &mhsm_user, aes_keyset, &WrapAlgorithm::A256KWP, &dek)
        .await
        .expect("a sensitive AES KEK wraps");
    assert_eq!(
        ekm_unwrap(
            &kms,
            &mhsm_user,
            aes_keyset,
            &WrapAlgorithm::A256KWP,
            &wrapped
        )
        .await
        .expect("a sensitive AES KEK unwraps"),
        dek
    );
    let gen1 = Box::pin(rekey(
        &kms,
        ReKey {
            unique_identifier: Some(UniqueIdentifier::TextString(aes_keyset.to_owned())),
            ..Default::default()
        },
        &owner,
    ))
    .await?
    .unique_identifier
    .to_string();
    assert!(validate_key_name(&gen1).is_ok(), "gen1='{gen1}'");
    assert!(
        kms.database
            .retrieve_tags(&gen1)
            .await?
            .contains(AZURE_EKM_SYSTEM_TAG)
    );

    let gen2 = Box::pin(rekey(
        &kms,
        ReKey {
            unique_identifier: Some(UniqueIdentifier::TextString(format!("{aes_keyset}@latest"))),
            ..Default::default()
        },
        &owner,
    ))
    .await?
    .unique_identifier
    .to_string();
    assert!(validate_key_name(&gen2).is_ok(), "gen2='{gen2}'");
    assert!(
        kms.database
            .retrieve_tags(&gen2)
            .await?
            .contains(AZURE_EKM_SYSTEM_TAG)
    );

    // 1b. The rotation-retired gen-0 cannot be destroyed until it is explicitly revoked.
    let destroy_gen0 = || Destroy {
        unique_identifier: Some(UniqueIdentifier::TextString(aes_keyset.to_owned())),
        ..Default::default()
    };
    let err = Box::pin(kms.destroy(destroy_gen0(), &owner))
        .await
        .expect_err("a retired Azure EKM key must not be destroyed unrevoked");
    assert!(err.to_string().contains("bound to Azure EKM"), "{err}");
    Box::pin(kms.revoke(
        Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(aes_keyset.to_owned())),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: false,
        },
        &owner,
    ))
    .await?;
    Box::pin(kms.destroy(destroy_gen0(), &owner)).await?;

    // 2. Idle legacy RSA keyset identified only by a `*.managedhsmclient.azure.net` grant
    //    (before any post-upgrade /metadata call) also mints an Azure-valid private-key UID.
    let rsa_keyset = "ekm-rsa-keyset";
    kms.create_key_pair(
        create_rsa_key_pair_request(
            VENDOR_ID_COSMIAN,
            Some(UniqueIdentifier::TextString(rsa_keyset.to_owned())),
            EMPTY_TAGS,
            2048,
            true,
            None,
        )?,
        &owner,
    )
    .await?;
    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(rsa_keyset.to_owned())),
            new_attribute: Attribute::RotateName(RotateName::text(rsa_keyset)),
        },
        &owner,
    )
    .await?;
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(rsa_keyset.to_owned())),
            user_id: mhsm.to_owned(),
            operation_types: vec![KmipOperation::Get, KmipOperation::Decrypt],
        },
        &owner,
    )
    .await?;

    let rsa_gen1 = Box::pin(rekey_keypair(
        &kms,
        ReKeyKeyPair {
            private_key_unique_identifier: Some(UniqueIdentifier::TextString(
                rsa_keyset.to_owned(),
            )),
            ..ReKeyKeyPair::default()
        },
        &owner,
    ))
    .await?;
    let new_sk_uid = rsa_gen1.private_key_unique_identifier.to_string();
    let new_pk_uid = rsa_gen1.public_key_unique_identifier.to_string();
    assert!(validate_key_name(&new_sk_uid).is_ok(), "sk='{new_sk_uid}'");
    assert_eq!(new_pk_uid, format!("{new_sk_uid}_pk"));
    assert!(
        kms.database
            .retrieve_tags(&new_sk_uid)
            .await?
            .contains(AZURE_EKM_SYSTEM_TAG)
    );
    // A sensitive RSA KEK, granted on the registered private key only, serves metadata, wrap and
    // unwrap through that id with the newest key pair.
    assert!(
        get_key_metadata_handler(
            rsa_keyset.to_owned(),
            mhsm_user.clone(),
            Data::from(Arc::clone(&kms)),
        )
        .await?
        .status()
        .is_success()
    );
    let wrapped = ekm_wrap(
        &kms,
        &mhsm_user,
        rsa_keyset,
        &WrapAlgorithm::RsaOaep256,
        &dek,
    )
    .await
    .expect("a sensitive RSA KEK wraps");
    assert_eq!(
        ekm_unwrap(
            &kms,
            &mhsm_user,
            rsa_keyset,
            &WrapAlgorithm::RsaOaep256,
            &wrapped
        )
        .await
        .expect("a sensitive RSA KEK unwraps"),
        dek
    );

    // 3. A keyset rotated before the tag existed: the head `legacy@1` holds Azure's data
    //    but has neither the tag nor a grant. Serving a request through the registered id
    //    must mark it, so that its own rotation is Azure-valid.
    let legacy = "ekm-legacy-keyset";
    kms.create(
        symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            Some(UniqueIdentifier::TextString(legacy.to_owned())),
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?,
        &owner,
    )
    .await?;
    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(legacy.to_owned())),
            new_attribute: Attribute::RotateName(RotateName::text(legacy)),
        },
        &owner,
    )
    .await?;
    let rekey_latest = || ReKey {
        unique_identifier: Some(UniqueIdentifier::TextString(format!("{legacy}@latest"))),
        ..Default::default()
    };
    let legacy_head = Box::pin(rekey(&kms, rekey_latest(), &owner))
        .await?
        .unique_identifier
        .to_string();
    assert_eq!(legacy_head, format!("{legacy}@1"));
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(legacy.to_owned())),
            user_id: mhsm.to_owned(),
            operation_types: vec![KmipOperation::Get, KmipOperation::Encrypt],
        },
        &owner,
    )
    .await?;
    ekm_wrap(&kms, &mhsm_user, legacy, &WrapAlgorithm::A256KWP, &dek)
        .await
        .expect("the registered id wraps with the head");
    assert!(
        kms.database
            .retrieve_tags(&legacy_head)
            .await?
            .contains(AZURE_EKM_SYSTEM_TAG)
    );
    let next = Box::pin(rekey(&kms, rekey_latest(), &owner))
        .await?
        .unique_identifier
        .to_string();
    assert!(validate_key_name(&next).is_ok(), "next='{next}'");
    Ok(())
}

/// Step 5 (#1544): `_azure_ekm` system marker integrity for AES and RSA keys across
/// client forgery attempts, KMIP attribute updates, and replace-mode `Import` (without
/// duplicating #1552/#1540/#1541 rotation/destruction ownership).
#[tokio::test]
async fn test_azure_ekm_system_marker_integrity_aes_and_rsa_across_replace_and_attributes()
-> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::{
            extra::tagging::{SYSTEM_TAG_PRIVATE_KEY, SYSTEM_TAG_SYMMETRIC_KEY, VENDOR_ATTR_TAG},
            kmip_attributes::{Attribute, Attributes},
            kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
            kmip_objects::{Object, ObjectType, SymmetricKey},
            kmip_operations::{Create, DeleteAttribute, SetAttribute},
            kmip_types::{
                AttributeReference, CryptographicAlgorithm, KeyFormatType, VendorAttribute,
                VendorAttributeReference, VendorAttributeValue,
            },
            requests::{import_object_request, symmetric_key_create_request},
        },
    };

    let kms = test_kms().await?;
    let owner = UserId::from("ekm_marker_owner");

    // 1. Clients cannot forge `_azure_ekm` on AES Create or RSA CreateKeyPair.
    let bad_aes = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        ["_azure_ekm"],
        false,
        None,
    )?;
    assert!(
        kms.create(bad_aes, &owner).await.is_err(),
        "client Create must reject `_azure_ekm`"
    );
    let bad_rsa =
        create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, ["_azure_ekm"], 2048, false, None)?;
    assert!(
        kms.create_key_pair(bad_rsa, &owner).await.is_err(),
        "client CreateKeyPair must reject `_azure_ekm`"
    );

    // 2. AES key carrying `_azure_ekm` keeps the marker across KMIP SetAttribute,
    //    DeleteAttribute refusal on `(vendor_id, "tag")`, and replace-mode Import.
    let aes_uid = kms
        .create(
            Create {
                object_type: ObjectType::SymmetricKey,
                attributes: Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    cryptographic_length: Some(256),
                    cryptographic_usage_mask: Some(
                        CryptographicUsageMask::WrapKey | CryptographicUsageMask::UnwrapKey,
                    ),
                    key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
                    object_type: Some(ObjectType::SymmetricKey),
                    ..Attributes::default()
                },
                protection_storage_masks: None,
            },
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    kms.update_tags(&aes_uid, |tags| tags.insert("_azure_ekm".to_owned()))
        .await?;

    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(aes_uid.clone())),
            new_attribute: Attribute::VendorAttribute(VendorAttribute {
                vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                attribute_name: "x-ekm-note".to_owned(),
                attribute_value: VendorAttributeValue::TextString("bound".to_owned()),
            }),
        },
        &owner,
    )
    .await?;
    assert!(
        kms.database
            .retrieve_tags(&aes_uid)
            .await?
            .contains("_azure_ekm")
    );

    let _del_err = kms
        .delete_attribute(
            DeleteAttribute {
                unique_identifier: Some(UniqueIdentifier::TextString(aes_uid.clone())),
                current_attribute: None,
                attribute_references: Some(vec![AttributeReference::Vendor(
                    VendorAttributeReference {
                        vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                        attribute_name: VENDOR_ATTR_TAG.to_owned(),
                    },
                )]),
            },
            &owner,
        )
        .await
        .expect_err("DeleteAttribute with no user tags must fail without removing _azure_ekm");
    assert!(
        kms.database
            .retrieve_tags(&aes_uid)
            .await?
            .contains("_azure_ekm")
    );

    let replacement_aes = Object::SymmetricKey(SymmetricKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::TransparentSymmetricKey,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentSymmetricKey {
                    key: vec![0xAB_u8; 32].into(),
                },
                attributes: None,
            }),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            key_wrapping_data: None,
        },
    });
    kms.import(
        import_object_request(
            VENDOR_ID_COSMIAN,
            Some(aes_uid.clone()),
            replacement_aes,
            Some(Attributes {
                object_type: Some(ObjectType::SymmetricKey),
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::WrapKey | CryptographicUsageMask::UnwrapKey,
                ),
                ..Attributes::default()
            }),
            false,
            true,
            ["replaced-aes"],
        )?,
        &owner,
    )
    .await?;
    let aes_tags = kms.database.retrieve_tags(&aes_uid).await?;
    assert!(aes_tags.contains("_azure_ekm"));
    assert!(aes_tags.contains(SYSTEM_TAG_SYMMETRIC_KEY));
    assert!(aes_tags.contains("replaced-aes"));

    // 3. RSA private key carrying `_azure_ekm` preserves the marker across SetAttribute
    //    and replace-mode Import.
    let rsa_pair = kms
        .create_key_pair(
            create_rsa_key_pair_request(
                VENDOR_ID_COSMIAN,
                None,
                Vec::<String>::new(),
                2048,
                false,
                None,
            )?,
            &owner,
        )
        .await?;
    let rsa_sk_uid = rsa_pair.private_key_unique_identifier.to_string();
    kms.update_tags(&rsa_sk_uid, |tags| tags.insert("_azure_ekm".to_owned()))
        .await?;
    let rsa_owm = kms
        .database
        .retrieve_object(&rsa_sk_uid)
        .await?
        .expect("RSA private key exists");

    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(rsa_sk_uid.clone())),
            new_attribute: Attribute::VendorAttribute(VendorAttribute {
                vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                attribute_name: "x-ekm-note".to_owned(),
                attribute_value: VendorAttributeValue::TextString("bound-rsa".to_owned()),
            }),
        },
        &owner,
    )
    .await?;
    assert!(
        kms.database
            .retrieve_tags(&rsa_sk_uid)
            .await?
            .contains("_azure_ekm")
    );

    kms.import(
        import_object_request(
            VENDOR_ID_COSMIAN,
            Some(rsa_sk_uid.clone()),
            rsa_owm.object().clone(),
            Some(rsa_owm.attributes().clone()),
            false,
            true,
            ["replaced-rsa"],
        )?,
        &owner,
    )
    .await?;
    let rsa_tags = kms.database.retrieve_tags(&rsa_sk_uid).await?;
    assert!(rsa_tags.contains("_azure_ekm"));
    assert!(rsa_tags.contains(SYSTEM_TAG_PRIVATE_KEY));
    assert!(rsa_tags.contains("replaced-rsa"));

    Ok(())
}

/// Issue #1363: a key disabled by the kill-switch is refused with `KeyDisabled` by wrap and
/// unwrap, and works again (same ciphertext) once enabled.
#[tokio::test]
async fn test_wrap_unwrap_refuse_admin_disabled_key_until_enabled() -> KResult<()> {
    use crate::core::operations::disable_key::{KeyDisableRequest, set_keys_disabled};

    log_init(option_env!("RUST_LOG"));
    let kms = test_kms().await?;
    let owner = UserId::from("ekm_owner");
    let kek_id = kms
        .create(
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?,
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    let value =
        URL_SAFE_NO_PAD.encode(hex::decode("00112233445566778899AABBCCDDEEFF").expect("hex"));
    let request_context = || RequestContext {
        request_id: Some("test-disabled".to_owned()),
        correlation_id: "test-disabled-corr".to_owned(),
        pool_name: "test-pool".to_owned(),
    };
    let wrap = || WrapKeyRequest {
        request_context: request_context(),
        alg: WrapAlgorithm::A256KWP,
        value: value.clone(),
    };
    let toggle = |disabled| {
        set_keys_disabled(
            &kms,
            KeyDisableRequest {
                unique_identifier: Some(kek_id.clone()),
                tags: None,
            },
            disabled,
            &owner,
        )
    };

    let wrapped = wrap_key_handler(&kms, &kek_id, &owner, wrap())
        .await
        .expect("an enabled key wraps");
    toggle(true).await?;

    let wrap_err = wrap_key_handler(&kms, &kek_id, &owner, wrap())
        .await
        .expect_err("a disabled key must not wrap");
    assert!(wrap_err.to_string().contains("KeyDisabled"), "{wrap_err}");
    let unwrap_request = || UnwrapKeyRequest {
        request_context: request_context(),
        alg: WrapAlgorithm::A256KWP,
        value: wrapped.value.clone(),
    };
    let unwrap_err = unwrap_key_handler(&kms, &kek_id, &owner, unwrap_request())
        .await
        .expect_err("a disabled key must not unwrap");
    assert!(
        unwrap_err.to_string().contains("KeyDisabled"),
        "{unwrap_err}"
    );

    toggle(false).await?;
    let unwrapped = unwrap_key_handler(&kms, &kek_id, &owner, unwrap_request())
        .await
        .expect("an enabled key unwraps");
    assert_eq!(unwrapped.value, value);
    Ok(())
}
