//! Reversible key disable / emergency kill-switch (issue #1363): a disabled key is refused by
//! every cryptographic use, stays readable as metadata, and works again once enabled.

use std::sync::Arc;

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{
        CryptographicUsageMask, ErrorReason, HashingAlgorithm, KeyWrapType, PaddingMethod, State,
    },
    kmip_2_1::{
        KmipOperation,
        extra::{
            VENDOR_ATTR_DISABLED,
            tagging::{EMPTY_TAGS, SYSTEM_TAG_DISABLED, VENDOR_ID_COSMIAN},
        },
        kmip_attributes::{Attribute, Attributes},
        kmip_data_structures::{DerivationParameters, KeyWrappingSpecification},
        kmip_objects::ObjectType,
        kmip_operations::{
            Certify, CreateSplitKey, Decrypt, DeriveKey, Encrypt, Export, Get, GetAttributes,
            Import, JoinSplitKey, Locate, MAC, SetAttribute, Sign,
        },
        kmip_types::{
            CertificateAttributes, CryptographicAlgorithm, CryptographicParameters,
            DerivationMethod, EncodingOption, EncryptionKeyInformation, SplitKeyMethod,
            UniqueIdentifier, VendorAttribute, VendorAttributeValue, WrappingMethod,
        },
        requests::{
            create_derivation_object_request, create_rsa_key_pair_request,
            symmetric_key_create_request,
        },
    },
};

use crate::{
    core::{
        KMS,
        operations::disable_key::{KeyDisableRequest, set_keys_disabled},
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{https_clap_config, test_kms, test_kms_with_config},
};

const OWNER: &str = "disable_owner@example.com";

async fn create_key(
    kms: &KMS,
    algorithm: CryptographicAlgorithm,
    tags: &[&str],
) -> KResult<UniqueIdentifier> {
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        algorithm,
        tags.iter().copied(),
        false,
        None,
    )
    .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
    Ok(kms
        .create(request, &UserId::from(OWNER))
        .await?
        .unique_identifier)
}

async fn set_disabled(
    kms: &KMS,
    uid: &UniqueIdentifier,
    disabled: bool,
    user: &str,
) -> KResult<Vec<String>> {
    Ok(set_keys_disabled(
        kms,
        KeyDisableRequest {
            unique_identifier: Some(uid.to_string()),
            tags: None,
        },
        disabled,
        &UserId::from(user),
    )
    .await?
    .unique_identifiers)
}

fn is_disabled_error<T>(result: &KResult<T>) -> bool {
    matches!(
        result,
        Err(KmsError::Kmip21Error(
            ErrorReason::Wrong_Key_Lifecycle_State,
            msg
        )) if msg.contains("disabled")
    )
}

fn aes_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        ..Default::default()
    }
}

fn encrypt_request(uid: &UniqueIdentifier) -> Encrypt {
    Encrypt {
        unique_identifier: Some(uid.clone()),
        cryptographic_parameters: Some(aes_params()),
        data: Some(b"kill-switch".to_vec().into()),
        ..Default::default()
    }
}

fn get_request(uid: &UniqueIdentifier) -> Get {
    Get {
        unique_identifier: Some(uid.clone()),
        ..Default::default()
    }
}

/// Every operation that uses the key is refused while it is disabled and works again after
/// enable; the key material is untouched and the flag is visible and persisted.
#[tokio::test]
async fn disabled_key_is_refused_by_every_operation_and_works_again_after_enable() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from(OWNER);
    let key = create_key(&kms, CryptographicAlgorithm::AES, &["kill-me"]).await?;
    let mac_key = create_key(&kms, CryptographicAlgorithm::SHA3256, &[]).await?;
    let other = create_key(&kms, CryptographicAlgorithm::AES, &[]).await?;

    let encrypted = kms.encrypt(encrypt_request(&key), &owner).await?;
    let material_before = kms
        .get(get_request(&key), &owner)
        .await?
        .object
        .key_block()?
        .key_bytes()?
        .to_vec();
    let decrypt_request = || Decrypt {
        unique_identifier: Some(key.clone()),
        cryptographic_parameters: Some(aes_params()),
        data: encrypted.data.as_ref().map(|d| d.to_vec()),
        i_v_counter_nonce: encrypted.i_v_counter_nonce.clone(),
        authenticated_encryption_tag: encrypted.authenticated_encryption_tag.clone(),
        ..Default::default()
    };
    let mac_request = || MAC {
        unique_identifier: Some(mac_key.clone()),
        cryptographic_parameters: Some(CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA3256),
            ..Default::default()
        }),
        data: Some(b"mac me".to_vec()),
        ..Default::default()
    };
    // Wrapping `other` with `key` is a use of `key`.
    let export_wrapped = || Export {
        unique_identifier: Some(other.clone()),
        key_wrapping_specification: Some(KeyWrappingSpecification {
            wrapping_method: WrappingMethod::Encrypt,
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: key.clone(),
                cryptographic_parameters: None,
            }),
            encoding_option: Some(EncodingOption::NoEncoding),
            ..KeyWrappingSpecification::default()
        }),
        ..Default::default()
    };
    kms.mac(mac_request(), &owner).await?;
    kms.export(export_wrapped(), &owner).await?;

    // ── disable ──────────────────────────────────────────────────────────────
    assert_eq!(
        set_disabled(&kms, &key, true, OWNER).await?,
        [key.to_string()]
    );
    set_disabled(&kms, &mac_key, true, OWNER).await?;

    assert!(is_disabled_error(
        &kms.encrypt(encrypt_request(&key), &owner).await
    ));
    assert!(is_disabled_error(
        &kms.decrypt(decrypt_request(), &owner).await
    ));
    assert!(is_disabled_error(&kms.mac(mac_request(), &owner).await));
    assert!(is_disabled_error(&kms.get(get_request(&key), &owner).await));
    assert!(is_disabled_error(
        &kms.export(
            Export {
                unique_identifier: Some(key.clone()),
                ..Default::default()
            },
            &owner
        )
        .await
    ));
    assert!(is_disabled_error(
        &kms.export(export_wrapped(), &owner).await
    ));

    // Metadata stays readable, shows the flag, and `Locate` by system tag lists the key.
    let attributes = kms
        .get_attributes(
            GetAttributes {
                unique_identifier: Some(key.clone()),
                attribute_reference: None,
            },
            &owner,
        )
        .await?
        .attributes;
    assert!(attributes.is_disabled());
    assert_eq!(attributes.state, Some(State::Active), "state is untouched");
    let mut locate_attributes = Attributes::default();
    locate_attributes.set_tags(VENDOR_ID_COSMIAN, [SYSTEM_TAG_DISABLED])?;
    let located = kms
        .locate(
            Locate {
                attributes: locate_attributes,
                ..Default::default()
            },
            &owner,
        )
        .await?
        .unique_identifier
        .unwrap_or_default();
    assert!(located.contains(&key) && located.contains(&mac_key) && !located.contains(&other));
    // The flag is persisted, not cached state.
    let stored = kms
        .database
        .retrieve_object_uncached(&key.to_string())
        .await?
        .expect("key exists");
    assert!(stored.is_disabled());
    assert!(
        stored
            .attributes()
            .get_tags(VENDOR_ID_COSMIAN)
            .contains(SYSTEM_TAG_DISABLED),
        "the tag copy in the stored attributes follows the index"
    );

    // ── enable ───────────────────────────────────────────────────────────────
    set_disabled(&kms, &key, false, OWNER).await?;
    set_disabled(&kms, &mac_key, false, OWNER).await?;
    let decrypted = kms.decrypt(decrypt_request(), &owner).await?;
    assert_eq!(
        decrypted.data.as_ref().map(|d| d.to_vec()),
        Some(b"kill-switch".to_vec())
    );
    kms.encrypt(encrypt_request(&key), &owner).await?;
    kms.mac(mac_request(), &owner).await?;
    kms.export(export_wrapped(), &owner).await?;
    let material_after = kms
        .get(get_request(&key), &owner)
        .await?
        .object
        .key_block()?
        .key_bytes()?
        .to_vec();
    assert_eq!(
        material_before, material_after,
        "disable must not alter the key material"
    );
    Ok(())
}

/// Bulk kill-switch: one call disables every key carrying the tags and nothing else.
#[tokio::test]
async fn disable_by_tag_freezes_every_tagged_key_only() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from(OWNER);
    let first = create_key(&kms, CryptographicAlgorithm::AES, &["fleet", "a"]).await?;
    let second = create_key(&kms, CryptographicAlgorithm::AES, &["fleet", "b"]).await?;
    let untouched = create_key(&kms, CryptographicAlgorithm::AES, &["other"]).await?;

    let mut done = set_keys_disabled(
        &kms,
        KeyDisableRequest {
            unique_identifier: None,
            tags: Some(vec!["fleet".to_owned()]),
        },
        true,
        &owner,
    )
    .await?
    .unique_identifiers;
    done.sort();
    let mut expected = vec![first.to_string(), second.to_string()];
    expected.sort();
    assert_eq!(done, expected);

    assert!(is_disabled_error(
        &kms.encrypt(encrypt_request(&first), &owner).await
    ));
    assert!(is_disabled_error(
        &kms.encrypt(encrypt_request(&second), &owner).await
    ));
    // A tag-addressed use is refused too.
    let by_tag = Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(r#"["a"]"#.to_owned())),
        ..encrypt_request(&first)
    };
    assert!(is_disabled_error(&kms.encrypt(by_tag, &owner).await));
    kms.encrypt(encrypt_request(&untouched), &owner).await?;

    // Neither a request without target nor one with both is accepted.
    for (unique_identifier, tags) in [
        (None, None),
        (Some("x".to_owned()), Some(vec!["fleet".to_owned()])),
    ] {
        let result = set_keys_disabled(
            &kms,
            KeyDisableRequest {
                unique_identifier,
                tags,
            },
            true,
            &owner,
        )
        .await;
        assert!(
            matches!(result, Err(KmsError::InvalidRequest(_))),
            "{result:?}"
        );
    }

    set_keys_disabled(
        &kms,
        KeyDisableRequest {
            unique_identifier: None,
            tags: Some(vec!["fleet".to_owned()]),
        },
        false,
        &owner,
    )
    .await?;
    kms.encrypt(encrypt_request(&first), &owner).await?;
    kms.encrypt(encrypt_request(&second), &owner).await?;
    Ok(())
}

/// A caller that cannot act on the key is told it does not exist, and cannot unfreeze it.
#[tokio::test]
async fn disable_and_enable_require_authority_over_the_key() -> KResult<()> {
    let kms = test_kms().await?;
    let key = create_key(&kms, CryptographicAlgorithm::AES, &[]).await?;
    let intruder = "disable_intruder@example.com";

    let refused = set_disabled(&kms, &key, true, intruder).await;
    assert!(
        matches!(refused, Err(KmsError::ItemNotFound(_))),
        "{refused:?}"
    );
    kms.encrypt(encrypt_request(&key), &UserId::from(OWNER))
        .await?;

    set_disabled(&kms, &key, true, OWNER).await?;
    let refused = set_disabled(&kms, &key, false, intruder).await;
    assert!(
        matches!(refused, Err(KmsError::ItemNotFound(_))),
        "{refused:?}"
    );
    assert!(is_disabled_error(
        &kms.encrypt(encrypt_request(&key), &UserId::from(OWNER))
            .await
    ));
    Ok(())
}

/// With a Crypto Officer configured, only an active Crypto Officer may disable or enable; the
/// officer reaches keys it does not own (ownership bypass).
#[tokio::test]
async fn only_a_crypto_officer_may_disable_when_one_is_configured() -> KResult<()> {
    let mut config = https_clap_config();
    config.roles.crypto_officer_users = Some(vec!["officer@example.com".to_owned()]);
    let kms: Arc<KMS> = test_kms_with_config(config).await?;
    // Only the default user may create without being an officer.
    let owner = kms.params.default_username.clone();
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
    let key = kms
        .create(request, &UserId::from(owner.as_str()))
        .await?
        .unique_identifier;

    // The owner is not the officer.
    let refused = set_disabled(&kms, &key, true, &owner).await;
    assert!(
        matches!(refused, Err(KmsError::Unauthorized(_))),
        "{refused:?}"
    );
    kms.encrypt(encrypt_request(&key), &UserId::from(owner.as_str()))
        .await?;

    set_disabled(&kms, &key, true, "officer@example.com").await?;
    assert!(is_disabled_error(
        &kms.encrypt(encrypt_request(&key), &UserId::from(owner.as_str()))
            .await
    ));
    // The owner cannot undo the officer's freeze.
    let refused = set_disabled(&kms, &key, false, &owner).await;
    assert!(
        matches!(refused, Err(KmsError::Unauthorized(_))),
        "{refused:?}"
    );

    set_disabled(&kms, &key, false, "officer@example.com").await?;
    kms.encrypt(encrypt_request(&key), &UserId::from(owner.as_str()))
        .await?;
    Ok(())
}

/// The flag is server-owned: a client can neither set it nor smuggle it in through `SetAttribute`.
#[tokio::test]
async fn clients_cannot_write_the_disabled_flag() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from(OWNER);
    let key = create_key(&kms, CryptographicAlgorithm::AES, &[]).await?;
    let flag = |value| {
        Attribute::VendorAttribute(VendorAttribute {
            vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
            attribute_name: VENDOR_ATTR_DISABLED.to_owned(),
            attribute_value: VendorAttributeValue::Boolean(value),
        })
    };
    let result = kms
        .set_attribute(
            SetAttribute {
                unique_identifier: Some(key.clone()),
                new_attribute: flag(true),
            },
            &owner,
        )
        .await;
    assert!(result.is_err(), "a client set the kill-switch flag");

    // An officer's freeze cannot be cleared the same way.
    set_disabled(&kms, &key, true, OWNER).await?;
    let result = kms
        .set_attribute(
            SetAttribute {
                unique_identifier: Some(key.clone()),
                new_attribute: flag(false),
            },
            &owner,
        )
        .await;
    assert!(result.is_err(), "a client cleared the kill-switch flag");
    assert!(is_disabled_error(
        &kms.encrypt(encrypt_request(&key), &owner).await
    ));
    Ok(())
}

/// Sign (private key) and unwrap-on-Get (wrapping key) are refused too, and work after enable.
#[tokio::test]
async fn disabled_signing_and_unwrapping_keys_are_refused() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from(OWNER);

    // Sign with a disabled private key.
    let pair = kms
        .create_key_pair(
            create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)
                .map_err(|e| KmsError::InvalidRequest(e.to_string()))?,
            &owner,
        )
        .await?;
    let private_key = pair.private_key_unique_identifier;
    let sign = || Sign {
        unique_identifier: Some(private_key.clone()),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::PSS),
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..Default::default()
        }),
        data: Some(b"sign me".to_vec().into()),
        ..Default::default()
    };
    kms.sign(sign(), &owner).await?;
    set_disabled(&kms, &private_key, true, OWNER).await?;
    assert!(is_disabled_error(&kms.sign(sign(), &owner).await));
    set_disabled(&kms, &private_key, false, OWNER).await?;
    kms.sign(sign(), &owner).await?;

    // Unwrap: a key stored wrapped is unwrapped by `Get` with the wrapping key.
    let wrapping_key = create_key(&kms, CryptographicAlgorithm::AES, &[]).await?;
    let wrapped = kms
        .create(
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                Some(&wrapping_key.to_string()),
            )
            .map_err(|e| KmsError::InvalidRequest(e.to_string()))?,
            &owner,
        )
        .await?
        .unique_identifier;
    let get_unwrapped = || Get {
        unique_identifier: Some(wrapped.clone()),
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        ..Default::default()
    };
    kms.get(get_unwrapped(), &owner).await?;
    set_disabled(&kms, &wrapping_key, true, OWNER).await?;
    assert!(is_disabled_error(&kms.get(get_unwrapped(), &owner).await));
    set_disabled(&kms, &wrapping_key, false, OWNER).await?;
    kms.get(get_unwrapped(), &owner).await?;
    Ok(())
}

/// Cluster: a key disabled through one instance is refused by the other instance sharing the
/// database, within the object-cache revalidation interval (2 s), and usable again after enable.
#[tokio::test]
async fn disable_reaches_another_instance_sharing_the_database() -> KResult<()> {
    let first = https_clap_config();
    let mut second = https_clap_config();
    second.db.sqlite_path = first.db.sqlite_path.clone();
    let instance_a = test_kms_with_config(first).await?;
    let instance_b = test_kms_with_config(second).await?;
    let owner = UserId::from(OWNER);
    let key = create_key(&instance_a, CryptographicAlgorithm::AES, &[]).await?;

    // Warm the cache of instance A, then freeze the key through instance B.
    instance_a.encrypt(encrypt_request(&key), &owner).await?;
    set_disabled(&instance_b, &key, true, OWNER).await?;
    // Outlast instance A's object-cache DEFAULT_REVALIDATION_INTERVAL (2 s) so it re-reads the state.
    tokio::time::sleep(std::time::Duration::from_millis(2_200)).await;
    assert!(is_disabled_error(
        &instance_a.encrypt(encrypt_request(&key), &owner).await
    ));

    set_disabled(&instance_b, &key, false, OWNER).await?;
    tokio::time::sleep(std::time::Duration::from_millis(2_200)).await;
    instance_a.encrypt(encrypt_request(&key), &owner).await?;
    Ok(())
}

/// A delegate holding only `Revoke` may freeze a key but never lift the freeze (owner only);
/// the owner can re-enable.
#[tokio::test]
async fn a_revoke_delegate_cannot_lift_a_freeze() -> KResult<()> {
    let kms = test_kms().await?;
    let key = create_key(&kms, CryptographicAlgorithm::AES, &[]).await?;
    let delegate = "disable_delegate@example.com";
    kms.grant_access(
        &cosmian_kms_access::access::Access {
            unique_identifier: Some(key.clone()),
            user_id: delegate.to_owned(),
            operation_types: vec![KmipOperation::Revoke],
        },
        &UserId::from(OWNER),
    )
    .await?;

    set_disabled(&kms, &key, true, delegate).await?;
    let refused = set_disabled(&kms, &key, false, delegate).await;
    assert!(
        matches!(refused, Err(KmsError::ItemNotFound(_))),
        "{refused:?}"
    );
    set_disabled(&kms, &key, false, OWNER).await?;
    kms.encrypt(encrypt_request(&key), &UserId::from(OWNER))
        .await?;
    Ok(())
}

/// Replacing a disabled object through `Import` (`replace_existing`) would rewrite its attributes
/// and tags and silently lift the disable: it is refused, and allowed again after enable.
#[tokio::test]
async fn import_cannot_replace_a_disabled_key() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from(OWNER);
    let key = create_key(&kms, CryptographicAlgorithm::AES, &[]).await?;
    let object = kms.get(get_request(&key), &owner).await?.object;
    let replace = || Import {
        unique_identifier: key.clone(),
        object_type: ObjectType::SymmetricKey,
        replace_existing: Some(true),
        key_wrap_type: None,
        attributes: Attributes {
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
        object: object.clone(),
    };

    set_disabled(&kms, &key, true, OWNER).await?;
    assert!(is_disabled_error(&kms.import(replace(), &owner).await));
    assert!(is_disabled_error(
        &kms.encrypt(encrypt_request(&key), &owner).await
    ));

    set_disabled(&kms, &key, false, OWNER).await?;
    kms.import(replace(), &owner).await?;
    Ok(())
}

/// Shares made before the disable cannot rebuild the disabled key as a new, enabled key.
#[tokio::test]
async fn disabled_key_cannot_be_rebuilt_from_its_shares_until_enabled() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from(OWNER);
    let key = create_key(&kms, CryptographicAlgorithm::AES, &[]).await?;
    let shares = Box::pin(kms.create_split_key(
        CreateSplitKey {
            object_type: ObjectType::SymmetricKey,
            unique_identifier: Some(key.clone()),
            split_key_parts: 2,
            split_key_threshold: 2,
            split_key_method: SplitKeyMethod::XOR,
            prime_field_size: None,
            attributes: None,
            protection_storage_masks: None,
        },
        &owner,
    ))
    .await?
    .unique_identifier;
    let join = || JoinSplitKey {
        unique_identifier: shares.clone(),
        object_type: ObjectType::SymmetricKey,
        secret_data_type: None,
        attributes: None,
        protection_storage_masks: None,
    };

    set_disabled(&kms, &key, true, OWNER).await?;
    assert!(is_disabled_error(&kms.join_split_key(join(), &owner).await));

    set_disabled(&kms, &key, false, OWNER).await?;
    kms.join_split_key(join(), &owner).await?;
    Ok(())
}

/// `DeriveKey` checks the kill-switch on its base key outside the shared retrieve path.
#[tokio::test]
async fn derive_key_refuses_a_disabled_base_key_until_enabled() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from(OWNER);
    let base = kms
        .create(
            create_derivation_object_request(ObjectType::SymmetricKey)
                .map_err(|e| KmsError::InvalidRequest(e.to_string()))?,
            &owner,
        )
        .await?
        .unique_identifier;
    let derive = || {
        DeriveKey::new_single_base(
            ObjectType::SymmetricKey,
            base.clone(),
            DerivationMethod::HKDF,
            DerivationParameters {
                cryptographic_parameters: Some(CryptographicParameters {
                    hashing_algorithm: Some(HashingAlgorithm::SHA256),
                    ..CryptographicParameters::default()
                }),
                initialization_vector: None,
                derivation_data: Some(b"kill-switch info".to_vec().into()),
                salt: Some(b"kill-switch salt".to_vec().into()),
                iteration_count: None,
            },
            Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
                object_type: Some(ObjectType::SymmetricKey),
                ..Attributes::default()
            },
        )
    };

    set_disabled(&kms, &base, true, OWNER).await?;
    assert!(is_disabled_error(&kms.derive_key(derive(), &owner).await));

    set_disabled(&kms, &base, false, OWNER).await?;
    kms.derive_key(derive(), &owner).await?;
    Ok(())
}

/// `Certify` over an existing disabled object is refused (it would overwrite the object and
/// lift the disable), and the object stays disabled.
#[tokio::test]
async fn certify_over_a_disabled_object_is_refused() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from(OWNER);
    let key = create_key(&kms, CryptographicAlgorithm::AES, &[]).await?;
    set_disabled(&kms, &key, true, OWNER).await?;

    let result = kms
        .certify(
            Certify {
                attributes: Some(Attributes {
                    unique_identifier: Some(key.clone()),
                    cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                    cryptographic_length: Some(2048),
                    certificate_attributes: Some(Box::new(
                        CertificateAttributes::parse_subject_line("CN=kill-switch certify")?,
                    )),
                    ..Attributes::default()
                }),
                ..Certify::default()
            },
            &owner,
        )
        .await;
    assert!(is_disabled_error(&result), "{result:?}");
    let owm = kms
        .database
        .retrieve_object(&key.to_string())
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(key.to_string()))?;
    assert!(owm.is_disabled());
    Ok(())
}
