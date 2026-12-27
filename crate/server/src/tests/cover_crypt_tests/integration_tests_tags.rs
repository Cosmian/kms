use cosmian_kms_client_utils::cover_crypt_utils::{
    build_create_covercrypt_master_keypair_request, build_create_covercrypt_usk_request,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{RevocationReason, RevocationReasonCode},
        kmip_2_1::{
            extra::tagging::VENDOR_ID_COSMIAN,
            kmip_operations::{
                CreateKeyPairResponse, CreateResponse, DecryptResponse, Destroy, DestroyResponse,
                EncryptResponse, ReKeyKeyPairResponse, Revoke, RevokeResponse,
            },
            kmip_types::UniqueIdentifier,
            requests::{decrypt_request, encrypt_request},
        },
    },
    cosmian_kms_crypto::crypto::cover_crypt::{
        attributes::RekeyEditAction, kmip_requests::build_rekey_keypair_request,
    },
};

use crate::{
    result::{KResult, KResultHelper},
    tests::test_utils,
};

#[tokio::test]
async fn test_re_key_with_tags() -> KResult<()> {
    let app = test_utils::test_app(None).await;
    // create Key Pair
    let mkp_tag = "mkp";
    let mkp_json_tag = serde_json::to_string(&[mkp_tag.to_owned()])?;
    let access_structure = r#"{"Security Level::<":["Protected","Confidential","Top Secret::+"],"Department":["RnD","HR","MKG","FIN"]}"#;

    let create_key_pair = build_create_covercrypt_master_keypair_request(
        VENDOR_ID_COSMIAN,
        access_structure,
        [mkp_tag],
        false,
        None,
    )?;
    let create_key_pair_response: CreateKeyPairResponse =
        test_utils::post_2_1(&app, &create_key_pair).await?;

    cosmian_logger::log_init(None);
    let private_key_unique_identifier = &create_key_pair_response.private_key_unique_identifier;
    let public_key_unique_identifier = &create_key_pair_response.public_key_unique_identifier;

    // Re_key all key pairs with matching access policy
    let request = build_rekey_keypair_request(
        VENDOR_ID_COSMIAN,
        &mkp_json_tag,
        &RekeyEditAction::RekeyAccessPolicy("Department::MKG".to_owned()),
    )?;
    let rekey_keypair_response: ReKeyKeyPairResponse = test_utils::post_2_1(&app, &request).await?;
    assert_eq!(
        &rekey_keypair_response.private_key_unique_identifier,
        private_key_unique_identifier
    );
    assert_eq!(
        &rekey_keypair_response.public_key_unique_identifier,
        public_key_unique_identifier
    );

    // Encrypt with the re-keyed public key
    let authentication_data = b"cc the uid".to_vec();
    let data = "Voilà voilà".as_bytes();
    let encryption_policy = "Security Level::Confidential && Department::MKG";
    let request = encrypt_request(
        &mkp_json_tag,
        Some(encryption_policy.to_owned()),
        data.to_vec(),
        Some(authentication_data.clone()),
        None,
        None,
    )?;
    let encrypt_response: EncryptResponse = test_utils::post_2_1(&app, &request).await?;
    let _encrypted_data = encrypt_response
        .data
        .expect("There should be encrypted data")
        .to_vec();

    Ok(())
}

#[tokio::test]
async fn integration_tests_with_tags() -> KResult<()> {
    cosmian_logger::log_init(None);

    let app = test_utils::test_app(None).await;
    // create Key Pair
    let mkp_tag = "mkp";
    let mkp_json_tag = serde_json::to_string(&[mkp_tag.to_owned()])?;
    let access_structure = r#"{"Security Level::<":["Protected","Confidential","Top Secret::+"],"Department":["RnD","HR","MKG","FIN"]}"#;

    let create_key_pair = build_create_covercrypt_master_keypair_request(
        VENDOR_ID_COSMIAN,
        access_structure,
        [mkp_tag],
        false,
        None,
    )?;
    let create_key_pair_response: CreateKeyPairResponse =
        test_utils::post_2_1(&app, &create_key_pair).await?;

    let private_key_unique_identifier = &create_key_pair_response.private_key_unique_identifier;
    let public_key_unique_identifier = &create_key_pair_response.public_key_unique_identifier;

    // Encrypt
    let authentication_data = b"cc the uid".to_vec();
    let data = b"Confidential MKG Data";
    let encryption_policy = "Security Level::Confidential && Department::MKG";

    let request = encrypt_request(
        &mkp_json_tag,
        Some(encryption_policy.to_owned()),
        data.to_vec(),
        None,
        Some(authentication_data.clone()),
        None,
    )?;

    let encrypt_response: EncryptResponse = test_utils::post_2_1(&app, request).await?;
    let encrypted_data = encrypt_response
        .data
        .expect("There should be encrypted data")
        .to_vec();

    // Create a user decryption key
    let udk_tag = "udk";
    let udk_json_tag = serde_json::to_string(&[udk_tag.to_owned()])?;
    let access_policy = "(Department::MKG || Department::FIN) && Security Level::Top Secret";
    let request = build_create_covercrypt_usk_request(
        VENDOR_ID_COSMIAN,
        access_policy,
        &private_key_unique_identifier.to_string(),
        [udk_tag],
        false,
        None,
    )?;
    let _create_response: CreateResponse = test_utils::post_2_1(&app, request).await?;
    // let user_decryption_key_identifier = &create_response.unique_identifier;

    // decrypt
    let request = decrypt_request(
        &udk_json_tag,
        None,
        encrypted_data,
        None,
        Some(authentication_data.clone()),
        None,
    );
    let decrypt_response: DecryptResponse = test_utils::post_2_1(&app, request).await?;

    let decrypted_data = decrypt_response
        .data
        .context("There should be decrypted data")?;

    assert_eq!(data, &**decrypted_data);

    // revocation

    // Encrypt
    let authentication_data = b"cc the uid".to_vec();
    let data = "Voilà voilà".as_bytes();
    let encryption_policy = "Security Level::Confidential && Department::MKG";

    let request = encrypt_request(
        &mkp_json_tag,
        Some(encryption_policy.to_owned()),
        data.to_vec(),
        None,
        Some(authentication_data.clone()),
        None,
    )?;
    let encrypt_response: EncryptResponse = test_utils::post_2_1(&app, &request).await?;
    let encrypted_data = encrypt_response
        .data
        .expect("There should be encrypted data")
        .to_vec();

    // Create a user decryption key
    let udk1_tag = "udk1";
    let udk1_json_tag = serde_json::to_string(&[udk1_tag.to_owned()])?;
    let access_policy = "(Department::MKG || Department::FIN) && Security Level::Confidential";
    let request = build_create_covercrypt_usk_request(
        VENDOR_ID_COSMIAN,
        access_policy,
        &private_key_unique_identifier.to_string(),
        [udk1_tag],
        false,
        None,
    )?;
    let _create_response: CreateResponse = test_utils::post_2_1(&app, &request).await?;

    // Create another user decryption key
    let udk2_tag = "udk2";
    let udk2_json_tag = serde_json::to_string(&[udk2_tag.to_owned()])?;
    let access_policy = "Department::MKG && Security Level::Confidential";
    let request = build_create_covercrypt_usk_request(
        VENDOR_ID_COSMIAN,
        access_policy,
        &private_key_unique_identifier.to_string(),
        [udk2_tag],
        false,
        None,
    )?;
    let _create_response2: CreateResponse = test_utils::post_2_1(&app, &request).await?;

    // test user1 can decrypt
    let request = decrypt_request(
        &udk1_json_tag,
        None,
        encrypted_data.clone(),
        None,
        Some(authentication_data.clone()),
        None,
    );
    let decrypt_response: DecryptResponse = test_utils::post_2_1(&app, &request).await?;

    let decrypted_data = decrypt_response
        .data
        .context("There should be decrypted data")?;

    assert_eq!(data, &*decrypted_data);

    // test user2 can decrypt
    let request = decrypt_request(
        &udk2_json_tag,
        None,
        encrypted_data,
        None,
        Some(authentication_data.clone()),
        None,
    );
    let decrypt_response: DecryptResponse = test_utils::post_2_1(&app, &request).await?;

    let decrypted_data = decrypt_response
        .data
        .context("There should be decrypted data")?;

    assert_eq!(data, &*decrypted_data);

    // Revoke key of user 1
    let _revoke_response: RevokeResponse = test_utils::post_2_1(
        &app,
        &Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(udk1_json_tag.clone())),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::AffiliationChanged,
                revocation_message: Some("Revocation test".to_owned()),
            },
            compromise_occurrence_date: None,
            cascade: true,
        },
    )
    .await?;

    // Rekey all key pairs with matching access policy
    let request = build_rekey_keypair_request(
        VENDOR_ID_COSMIAN,
        &mkp_json_tag,
        &RekeyEditAction::RekeyAccessPolicy("Department::MKG".to_owned()),
    )?;
    let rekey_keypair_response: ReKeyKeyPairResponse = test_utils::post_2_1(&app, &request).await?;
    assert_eq!(
        &rekey_keypair_response.private_key_unique_identifier,
        private_key_unique_identifier
    );
    assert_eq!(
        &rekey_keypair_response.public_key_unique_identifier,
        public_key_unique_identifier
    );

    // ReEncrypt with same ABE attribute (which has been previously incremented)
    let authentication_data = b"cc the uid".to_vec();
    let data = "Voilà voilà".as_bytes();
    let encryption_policy = "Security Level::Confidential && Department::MKG";
    let request = encrypt_request(
        &mkp_json_tag,
        Some(encryption_policy.to_owned()),
        data.to_vec(),
        None,
        Some(authentication_data.clone()),
        None,
    )?;
    let encrypt_response: EncryptResponse = test_utils::post_2_1(&app, &request).await?;
    let encrypted_data = encrypt_response
        .data
        .expect("There should be encrypted data")
        .to_vec();

    // Make sure first user decryption key cannot decrypt new encrypted message (message being encrypted with new `MKG` value)
    let request = decrypt_request(
        &udk1_json_tag,
        None,
        encrypted_data.clone(),
        None,
        Some(authentication_data.clone()),
        None,
    );
    let post_ttlv_decrypt: KResult<DecryptResponse> = test_utils::post_2_1(&app, &request).await;
    post_ttlv_decrypt.unwrap_err();

    // decrypt
    let request = decrypt_request(
        &udk2_json_tag,
        None,
        encrypted_data,
        None,
        Some(authentication_data.clone()),
        None,
    );
    let decrypt_response: DecryptResponse = test_utils::post_2_1(&app, &request).await?;
    let decrypted_data = decrypt_response
        .data
        .context("There should be decrypted data")?;
    assert_eq!(data, &*decrypted_data);

    // Destroy user decryption key
    let request = Destroy {
        unique_identifier: Some(UniqueIdentifier::TextString(udk1_json_tag.clone())),
        remove: false,
        cascade: true,
        expected_object_type: None,
    };
    let destroy_response: DestroyResponse = test_utils::post_2_1(&app, &request).await?;
    assert_eq!(
        &udk1_json_tag,
        &destroy_response
            .unique_identifier
            .as_str()
            .context("There should be a unique identifier in the destroy response")?
    );

    Ok(())
}

/// Creating a user key re-imports the master secret key: its tags must come from the tag
/// index, not from a stale JSON copy in the stored attributes.
///
/// Guards: Cosmian/kms#1632
#[tokio::test]
async fn user_key_creation_keeps_indexed_master_key_tags() -> KResult<()> {
    let kms = test_utils::test_kms().await?;
    let user = crate::middlewares::UserId::from("cc_stale_tags@example.com");
    let access_structure = r#"{"Department":["RnD","HR"]}"#;
    let pair = kms
        .create_key_pair(
            build_create_covercrypt_master_keypair_request(
                VENDOR_ID_COSMIAN,
                access_structure,
                ["mkp"],
                false,
                None,
            )?,
            &user,
        )
        .await?;
    let msk_uid = pair.private_key_unique_identifier.to_string();

    // Index the tag `added` while the attributes keep their old copy (`mkp`, `_sk`).
    let msk = kms
        .database
        .retrieve_object(&msk_uid)
        .await?
        .expect("master secret key");
    let mut tags = kms.database.retrieve_tags(&msk_uid).await?;
    tags.insert("added".to_owned());
    kms.database
        .update_object(&msk_uid, msk.object(), msk.attributes(), Some(&tags))
        .await?;

    kms.create(
        build_create_covercrypt_usk_request(
            VENDOR_ID_COSMIAN,
            "Department::RnD",
            &msk_uid,
            ["usk"],
            false,
            None,
        )?,
        &user,
    )
    .await?;

    let tags = kms.database.retrieve_tags(&msk_uid).await?;
    for expected in ["mkp", "added", "_sk"] {
        assert!(tags.contains(expected), "{expected} missing from {tags:?}");
    }
    Ok(())
}

/// Re-keying a Covercrypt master key pair re-imports the master keys and the user keys: their
/// tags must come from the tag index, not from a stale JSON copy.
///
/// Guards: Cosmian/kms#1632
#[tokio::test]
async fn covercrypt_rekey_keeps_indexed_tags() -> KResult<()> {
    let kms = test_utils::test_kms().await?;
    let user = crate::middlewares::UserId::from("cc_rekey_stale_tags@example.com");
    let pair = kms
        .create_key_pair(
            build_create_covercrypt_master_keypair_request(
                VENDOR_ID_COSMIAN,
                r#"{"Department":["RnD","HR"]}"#,
                ["mkp-rekey"],
                false,
                None,
            )?,
            &user,
        )
        .await?;
    let msk_uid = pair.private_key_unique_identifier.to_string();
    let mpk_uid = pair.public_key_unique_identifier.to_string();
    let usk_uid = kms
        .create(
            build_create_covercrypt_usk_request(
                VENDOR_ID_COSMIAN,
                "Department::RnD",
                &msk_uid,
                ["usk-rekey"],
                false,
                None,
            )?,
            &user,
        )
        .await?
        .unique_identifier
        .to_string();
    for uid in [&msk_uid, &mpk_uid, &usk_uid] {
        let owm = kms
            .database
            .retrieve_object(uid)
            .await?
            .expect("stored key");
        let mut tags = kms.database.retrieve_tags(uid).await?;
        tags.insert("added".to_owned());
        kms.database
            .update_object(uid, owm.object(), owm.attributes(), Some(&tags))
            .await?;
    }
    kms.rekey_keypair(
        build_rekey_keypair_request(
            VENDOR_ID_COSMIAN,
            &msk_uid,
            &RekeyEditAction::RekeyAccessPolicy("Department::RnD".to_owned()),
        )?,
        &user,
    )
    .await?;
    for uid in [&msk_uid, &mpk_uid, &usk_uid] {
        let tags = kms.database.retrieve_tags(uid).await?;
        assert!(tags.contains("added"), "added missing from {uid}: {tags:?}");
    }
    Ok(())
}
