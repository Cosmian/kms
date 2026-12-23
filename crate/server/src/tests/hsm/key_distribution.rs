//! Issue #1715: HSM master key, in-HSM SP 800-108 derivation, wrapped distribution and renewal.
//!
//! The ceremony that provisions the distribution KEK `KEK_S` is out of band. Kryoptic (the CI
//! token) gets it from its loader crate and MUST have `HSM_SLOT_ID_2`: the test fails, it never
//! skips, when that second slot is missing. Any other model runs only when its operator
//! declares it capable of key distribution by naming the pre-provisioned `KEK_S` in
//! `HSM_DISTRIBUTION_KEK_ID` (and, for the two-slot scenarios, `HSM_SLOT_ID_2` with
//! `HSM_DISTRIBUTION_KEK_ID_2`), all with the same value on every slot; the test is skipped
//! before touching the KMS otherwise, and every error after that point fails it.
//!
//! Kryoptic stores neither `CKA_UNWRAP_TEMPLATE` nor `CKA_TRUSTED`, so on it these scenarios
//! prove guarantee level 1 (KMS-side) only.

use std::sync::Arc;

use cosmian_kms_access::access::Access;
use cosmian_kms_interfaces::as_hsm_uid;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, CryptographicUsageMask, KeyWrapType, State},
    kmip_2_1::{
        KmipOperation,
        extra::{
            sp800_108::{VENDOR_ATTR_HSM_BOUND, encode_derivation_data},
            tagging::VENDOR_ID_COSMIAN,
        },
        kmip_attributes::Attributes,
        kmip_data_structures::DerivationParameters,
        kmip_objects::{Object, ObjectType},
        kmip_operations::{DeriveKey, Encrypt, Export, Get, Import, ReKey},
        kmip_types::{
            CryptographicAlgorithm, CryptographicParameters, DerivationMethod, LinkType,
            LinkedObjectIdentifier, UniqueIdentifier,
        },
        requests::symmetric_key_create_request,
    },
};
use cosmian_logger::info;
use uuid::Uuid;

use crate::{
    core::KMS,
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::{
        hsm::{
            EMPTY_TAGS, export_object, hsm_clap_config,
            symmetric_dek::{symmetric_decrypt, symmetric_encrypt},
            test_helpers::{get_hsm_model, get_hsm_password, get_hsm_slot_id},
        },
        test_utils::{get_tmp_sqlite_path, test_kms_with_config},
    },
};

pub(super) fn derive_request(
    base_uid: &str,
    kek_uid: &str,
    label: &[u8],
    counter: u32,
    dk_uid: Option<&str>,
) -> KResult<DeriveKey> {
    let data = encode_derivation_data(label, counter)
        .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
    let mut attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(256),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
        ),
        unique_identifier: dk_uid.map(|uid| UniqueIdentifier::TextString(uid.to_owned())),
        ..Attributes::default()
    };
    attributes.set_wrapping_key_id(VENDOR_ID_COSMIAN, kek_uid);
    Ok(DeriveKey {
        object_type: ObjectType::SymmetricKey,
        object_unique_identifier: vec![UniqueIdentifier::TextString(base_uid.to_owned())],
        derivation_method: DerivationMethod::NIST800_108C,
        derivation_parameters: DerivationParameters {
            derivation_data: Some(data.as_slice().into()),
            ..DerivationParameters::default()
        },
        attributes,
    })
}

/// Import the stored (wrapped) DK `object` into the HSM as `target_uid`.
async fn import_into_hsm(
    kms: &Arc<KMS>,
    user: &UserId,
    target_uid: &str,
    object: Object,
    attributes: Attributes,
) -> KResult<String> {
    Ok(kms
        .import(
            Import {
                unique_identifier: UniqueIdentifier::TextString(target_uid.to_owned()),
                object_type: ObjectType::SymmetricKey,
                replace_existing: None,
                key_wrap_type: Some(KeyWrapType::NotWrapped),
                attributes,
                object,
            },
            user,
        )
        .await?
        .unique_identifier
        .to_string())
}

/// The `CKA_ID` of the pre-provisioned distribution KEK: Kryoptic's is created by
/// [`provision_kek`] under a fresh id, any other model's is named by the environment variable.
fn distribution_kek_id(run: &str, variable: &str) -> Option<String> {
    if get_hsm_model().as_deref() == Some("kryoptic") {
        Some(format!("kek-s-{variable}-{run}"))
    } else {
        std::env::var(variable).ok().filter(|id| !id.is_empty())
    }
}

/// The ceremony stand-in for Kryoptic: create `KEK_S` with a known value on `slot`. Other models
/// were provisioned by their operator, before the test.
fn provision_kek(slot: usize, id: &str) -> KResult<()> {
    if get_hsm_model().as_deref() == Some("kryoptic") {
        kryoptic_pkcs11_loader::provision_distribution_kek(
            slot,
            &get_hsm_password()?,
            id,
            &[0x42; 32],
        )
        .map_err(|e| KmsError::Default(e.to_string()))?;
    }
    Ok(())
}

fn counter_of(attributes: &Attributes) -> Option<u32> {
    attributes.derivation_counter(VENDOR_ID_COSMIAN)
}

pub(super) async fn test_hsm_key_distribution() -> KResult<()> {
    let owner = Uuid::new_v4().to_string();
    let user = UserId::from(owner.as_str());
    let run = Uuid::new_v4().simple().to_string();
    let slot = get_hsm_slot_id()?;

    let Some(kek_id) = distribution_kek_id(&run, "HSM_DISTRIBUTION_KEK_ID") else {
        info!("HSM: key_distribution skipped (no distribution KEK: set HSM_DISTRIBUTION_KEK_ID)");
        return Ok(());
    };
    let kek_uid = as_hsm_uid!(slot, kek_id);
    // the second slot, with its own KEK_S: required on Kryoptic, optional elsewhere
    let slot_2 = std::env::var("HSM_SLOT_ID_2")
        .ok()
        .map(|slot| slot.parse::<usize>())
        .transpose()
        .map_err(|e| KmsError::Default(format!("HSM_SLOT_ID_2: {e}")))?;
    let kek_id_2 = distribution_kek_id(&run, "HSM_DISTRIBUTION_KEK_ID_2");
    let slot_2 = match (slot_2, kek_id_2) {
        (Some(slot_2), Some(kek_id_2)) => Some((slot_2, kek_id_2)),
        _ if get_hsm_model().as_deref() == Some("kryoptic") => {
            return Err(KmsError::Default(
                "the Kryoptic key distribution test needs a second slot: set HSM_SLOT_ID_2 \
                 (`mise run test:hsm:kryoptic` does)"
                    .to_owned(),
            ));
        }
        _ => None,
    };

    let mut clap_config = hsm_clap_config(&owner, None)?;
    if let Some((slot_2, _)) = &slot_2 {
        clap_config.hsm.hsm_slot.push(*slot_2);
        clap_config
            .hsm
            .hsm_password
            .push(get_hsm_password()?.into());
    }
    clap_config.db.sqlite_path = get_tmp_sqlite_path();
    let kms = Arc::new(test_kms_with_config(clap_config).await?);

    // The ceremony: KEK_S is provisioned in the HSM out of band, not through the KMS. The
    // loader shares the library the running KMS has initialized.
    provision_kek(slot, &kek_id)?;
    if let Some((slot_2, kek_id_2)) = &slot_2 {
        provision_kek(*slot_2, kek_id_2)?;
    }

    // 1. master key: derive-only
    let mk_uid = as_hsm_uid!(slot, format!("mk-{run}"));
    let mut create = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(mk_uid.clone())),
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        true,
        None,
    )?;
    create.attributes.cryptographic_usage_mask = Some(CryptographicUsageMask::DeriveKey);
    kms.create(create, &user).await?;

    // 2. DeriveKey: counter 42, label `payments`
    let dk_42 = format!("dk-42-{run}");
    let response = kms
        .derive_key(
            derive_request(&mk_uid, &kek_uid, b"payments", 42, Some(&dk_42))?,
            &user,
        )
        .await?;
    assert_eq!(response.unique_identifier.to_string(), dk_42);
    let stored = kms
        .database
        .retrieve_object(&dk_42)
        .await?
        .ok_or_else(|| KmsError::Default("DK_42 not stored".to_owned()))?;
    assert!(stored.attributes().is_hsm_bound(VENDOR_ID_COSMIAN));
    assert_eq!(counter_of(stored.attributes()), Some(42));
    assert_eq!(
        stored.attributes().derivation_label(VENDOR_ID_COSMIAN),
        Some(b"payments".as_slice())
    );
    assert_eq!(
        stored
            .attributes()
            .get_link(LinkType::DerivationBaseObjectLink),
        Some(LinkedObjectIdentifier::TextString(mk_uid.clone()))
    );
    assert_eq!(stored.object().wrapping_key_uid(), Some(kek_uid.clone()));

    // 3. uniqueness: same tuple refused without naming the existing DK, counter 43 accepted
    let err = kms
        .derive_key(
            derive_request(&mk_uid, &kek_uid, b"payments", 42, None)?,
            &user,
        )
        .await
        .expect_err("a duplicate derivation must be refused");
    assert!(err.to_string().contains("already reserved"), "{err}");
    assert!(!err.to_string().contains(&dk_42), "{err}");
    let dk_43 = format!("dk-43-{run}");
    kms.derive_key(
        derive_request(&mk_uid, &kek_uid, b"payments", 43, Some(&dk_43))?,
        &user,
    )
    .await?;

    // 4. distribution: the same blob opened twice in the HSM gives two usable twins
    let exported = export_object(&kms, &owner, &dk_42).await?;
    assert!(exported.is_wrapped());
    let twin_a = as_hsm_uid!(slot, format!("twin-a-{run}"));
    let twin_b = as_hsm_uid!(slot, format!("twin-b-{run}"));
    for twin in [&twin_a, &twin_b] {
        assert_eq!(
            import_into_hsm(&kms, &user, twin, exported.clone(), Attributes::default()).await?,
            *twin
        );
    }
    let ciphertext = symmetric_encrypt(&twin_a, &owner, &kms, b"distributed").await?;
    assert_eq!(
        symmetric_decrypt(&twin_b, &owner, &kms, &ciphertext).await?,
        b"distributed"
    );
    // an imported key is never extractable
    let extractable = Attributes {
        extractable: Some(true),
        ..Attributes::default()
    };
    import_into_hsm(
        &kms,
        &user,
        &as_hsm_uid!(slot, format!("twin-c-{run}")),
        exported.clone(),
        extractable,
    )
    .await
    .expect_err("Extractable=true must be refused");
    // ... and the import cannot overwrite an existing key
    import_into_hsm(
        &kms,
        &user,
        &twin_a,
        exported.clone(),
        Attributes::default(),
    )
    .await
    .expect_err("an existing HSM key must not be replaced");

    // 4a. two slots, each holding KEK_S: the DK derived on slot 1 is opened on slot 2 once the
    // client names that slot's KEK_S, and both twins hold the same key. Naming the slot-1 KEK_S
    // for a slot-2 target is refused: the unwrapping key must be on the target's slot.
    if let Some((slot_2, kek_id_2)) = &slot_2 {
        let (slot_2, kek_uid_2) = (*slot_2, as_hsm_uid!(slot_2, kek_id_2));
        let rewrapped = {
            let mut object = exported.clone();
            if let Some(info) = object
                .key_block_mut()
                .ok()
                .and_then(|key_block| key_block.key_wrapping_data.as_mut())
                .and_then(|data| data.encryption_key_information.as_mut())
            {
                info.unique_identifier = UniqueIdentifier::TextString(kek_uid_2);
            }
            object
        };
        let twin_s2 = as_hsm_uid!(slot_2, format!("twin-s2-{run}"));
        import_into_hsm(&kms, &user, &twin_s2, rewrapped, Attributes::default()).await?;
        let ciphertext = symmetric_encrypt(&twin_a, &owner, &kms, b"two slots").await?;
        assert_eq!(
            symmetric_decrypt(&twin_s2, &owner, &kms, &ciphertext).await?,
            b"two slots"
        );
        let err = import_into_hsm(
            &kms,
            &user,
            &as_hsm_uid!(slot_2, format!("twin-s2-x-{run}")),
            exported.clone(),
            Attributes::default(),
        )
        .await
        .expect_err("a slot-1 KEK_S cannot unwrap into slot 2");
        assert!(err.to_string().contains("same HSM slot"), "{err}");
    }

    // 4b. the marker is client-controlled: a copy stored without it, under a database uid, is
    // still never opened by the KMS, because the unwrapping key is a distribution KEK. This is
    // the only protection on a token that stores no templates (Kryoptic).
    let mut stripped = exported.clone();
    if let Ok(attributes) = stripped.attributes_mut() {
        attributes.remove_vendor_attribute(VENDOR_ID_COSMIAN, VENDOR_ATTR_HSM_BOUND);
    }
    let plain_uid = format!("stripped-{run}");
    kms.import(
        Import {
            unique_identifier: UniqueIdentifier::TextString(plain_uid.clone()),
            object_type: ObjectType::SymmetricKey,
            replace_existing: None,
            key_wrap_type: None,
            attributes: Attributes::default(),
            object: stripped.clone(),
        },
        &user,
    )
    .await?;
    let plain_id = UniqueIdentifier::TextString(plain_uid);
    let refused = |result: KResult<()>, what: &str| match result {
        Err(e) if e.to_string().contains("distribution KEK") => {}
        other => panic!("{what}: expected a `distribution KEK` refusal, got {other:?}"),
    };
    refused(
        kms.export(
            Export {
                unique_identifier: Some(plain_id.clone()),
                key_wrap_type: Some(KeyWrapType::NotWrapped),
                ..Export::default()
            },
            &user,
        )
        .await
        .map(|_| ()),
        "unwrapped Export",
    );
    refused(
        kms.get(
            Get {
                unique_identifier: Some(plain_id),
                key_wrap_type: Some(KeyWrapType::NotWrapped),
                ..Get::default()
            },
            &user,
        )
        .await
        .map(|_| ()),
        "unwrapped Get",
    );
    refused(
        kms.import(
            Import {
                unique_identifier: UniqueIdentifier::TextString(format!("stripped-2-{run}")),
                object_type: ObjectType::SymmetricKey,
                replace_existing: None,
                key_wrap_type: Some(KeyWrapType::NotWrapped),
                attributes: Attributes::default(),
                object: stripped,
            },
            &user,
        )
        .await
        .map(|_| ()),
        "Import NotWrapped",
    );

    // 5. the KMS never opens the DK itself
    let err = symmetric_decrypt(&dk_42, &owner, &kms, &[0_u8; 44])
        .await
        .expect_err("Decrypt with an hsm-bound key must be refused");
    assert!(err.to_string().contains("hsm-bound"), "{err}");

    // 6. renewal of the DK: new derivation with the next counter (44: 43 is taken)
    let renewed = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(dk_42.clone())),
                ..ReKey::default()
            },
            &user,
        )
        .await?
        .unique_identifier
        .to_string();
    let renewed_owm = kms
        .database
        .retrieve_object(&renewed)
        .await?
        .ok_or_else(|| KmsError::Default("renewed DK not stored".to_owned()))?;
    assert_eq!(counter_of(renewed_owm.attributes()), Some(44));
    assert!(renewed_owm.attributes().is_hsm_bound(VENDOR_ID_COSMIAN));
    assert_eq!(
        renewed_owm
            .attributes()
            .get_link(LinkType::ReplacedObjectLink),
        Some(LinkedObjectIdentifier::TextString(dk_42.clone()))
    );
    let old = kms
        .database
        .retrieve_object(&dk_42)
        .await?
        .ok_or_else(|| KmsError::Default("DK_42 vanished".to_owned()))?;
    assert_eq!(
        old.attributes().get_link(LinkType::ReplacementObjectLink),
        Some(LinkedObjectIdentifier::TextString(renewed.clone()))
    );
    let renewed_uid = renewed;

    // 6b. after Re-Key of the master key, Re-Key of the DK derives from the new generation
    let new_mk = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(mk_uid.clone())),
                ..ReKey::default()
            },
            &user,
        )
        .await?
        .unique_identifier
        .to_string();
    assert_ne!(new_mk, mk_uid);
    let renewed_again = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(renewed_uid)),
                ..ReKey::default()
            },
            &user,
        )
        .await?
        .unique_identifier
        .to_string();
    let renewed_again_owm = kms
        .database
        .retrieve_object(&renewed_again)
        .await?
        .ok_or_else(|| KmsError::Default("second renewed DK not stored".to_owned()))?;
    assert_eq!(counter_of(renewed_again_owm.attributes()), Some(45));
    assert_eq!(
        renewed_again_owm
            .attributes()
            .get_link(LinkType::DerivationBaseObjectLink),
        Some(LinkedObjectIdentifier::TextString(new_mk))
    );

    // 6c-bis. the master key checks of DeriveKey apply to Re-Key: a caller with ReKey on the DK
    // but no DeriveKey on the master key learns nothing about it and derives nothing
    let outsider = Uuid::new_v4().to_string();
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(renewed_again.clone())),
            user_id: outsider.clone(),
            operation_types: vec![KmipOperation::Rekey],
        },
        &user,
    )
    .await?;
    // the grant on the wrapping key is given too: DeriveKey on the master key is the only one missing
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(kek_uid.clone())),
            user_id: outsider.clone(),
            operation_types: vec![KmipOperation::Encrypt],
        },
        &user,
    )
    .await?;
    let err = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(renewed_again.clone())),
                ..ReKey::default()
            },
            &UserId::from(outsider.as_str()),
        )
        .await
        .expect_err("Re-Key must not derive from a master key the caller cannot derive from");
    assert!(err.to_string().contains("object not found"), "{err}");

    // 6c. attributes cannot be honoured on a derived key: refused, not dropped
    let err = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(renewed_again.clone())),
                attributes: Some(Attributes::default()),
                ..ReKey::default()
            },
            &user,
        )
        .await
        .expect_err("attributes on an hsm-bound Re-Key must be refused");
    assert!(err.to_string().contains("accepts no attributes"), "{err}");

    // 6d. a zero Offset is what scheduled rotation sends without a Rotate Offset: it derives
    // the next counter
    let renewed_now = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(renewed_again.clone())),
                offset: Some(0),
                ..ReKey::default()
            },
            &user,
        )
        .await?
        .unique_identifier
        .to_string();

    // 6e. a positive Offset delays the Activation Date: the replacement is Pre-Active
    let delayed = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(renewed_now)),
                offset: Some(3600),
                ..ReKey::default()
            },
            &user,
        )
        .await?
        .unique_identifier
        .to_string();
    let delayed_owm = kms
        .database
        .retrieve_object(&delayed)
        .await?
        .expect("stored");
    assert_eq!(delayed_owm.state(), State::PreActive);

    // 7. a database base key has no software SP 800-108 path
    let err = kms
        .derive_key(
            derive_request("some-database-key", &kek_uid, b"payments", 1, None)?,
            &user,
        )
        .await
        .expect_err("NIST800-108-C needs an HSM base key");
    assert!(err.to_string().contains("only supported for HSM base keys"));

    // 8. the derived key is stored in the database: an hsm:: identifier would be routed to the
    // HSM, which would create an unrelated random key
    let err = kms
        .derive_key(
            derive_request(
                &mk_uid,
                &kek_uid,
                b"payments",
                9000,
                Some(&format!("hsm::kryoptic::0::dk-{run}")),
            )?,
            &user,
        )
        .await
        .expect_err("an hsm:: identifier for the derived key must be refused");
    assert!(err.to_string().contains("hsm:: identifier"), "{err}");

    // 9. creating an HSM object is reserved to the HSM admin: the Decrypt grant on KEK_S, enough
    // to open a blob in the HSM, does not allow an import under a chosen identifier
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(kek_uid.clone())),
            user_id: outsider.clone(),
            operation_types: vec![KmipOperation::Decrypt],
        },
        &user,
    )
    .await?;
    let err = import_into_hsm(
        &kms,
        &UserId::from(outsider.as_str()),
        &as_hsm_uid!(slot, format!("twin-outsider-{run}")),
        exported.clone(),
        Attributes::default(),
    )
    .await
    .expect_err("a non-admin must not import into an HSM");
    assert!(err.to_string().contains("Only the HSM Admin"), "{err}");

    // 10. a caller cannot wrap a key of their choosing under KEK_S (it would join the domain)
    let err = kms
        .encrypt(
            Encrypt {
                unique_identifier: Some(UniqueIdentifier::TextString(kek_uid.clone())),
                data: Some(vec![0x42; 32].into()),
                cryptographic_parameters: Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding),
                    ..CryptographicParameters::default()
                }),
                ..Encrypt::default()
            },
            &UserId::from(outsider.as_str()),
        )
        .await
        .expect_err("a key-wrap Encrypt under KEK_S must be refused");
    assert!(err.to_string().contains("distribution KEK"), "{err}");
    Ok(())
}

/// Every model but Kryoptic and Proteccio declares no key templates: the KMS refuses the
/// derive-only master key of `hsm-bound` key distribution on it.
pub(super) async fn test_hsm_key_distribution_unsupported() -> KResult<()> {
    if matches!(get_hsm_model().as_deref(), Some("kryoptic" | "proteccio")) {
        info!("HSM: key_distribution_unsupported skipped (the model supports key distribution)");
        return Ok(());
    }
    let owner = Uuid::new_v4().to_string();
    let user = UserId::from(owner.as_str());
    let mut clap_config = hsm_clap_config(&owner, None)?;
    clap_config.db.sqlite_path = get_tmp_sqlite_path();
    let slot =
        clap_config.hsm.hsm_slot.first().copied().ok_or_else(|| {
            KmsError::Default("the HSM test configuration has no slot".to_owned())
        })?;
    let kms = Arc::new(test_kms_with_config(clap_config).await?);
    let mk_uid = as_hsm_uid!(slot, format!("mk-unsupported-{}", Uuid::new_v4().simple()));
    let mut create = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(mk_uid)),
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        true,
        None,
    )?;
    create.attributes.cryptographic_usage_mask = Some(CryptographicUsageMask::DeriveKey);
    let err = kms
        .create(create, &user)
        .await
        .expect_err("a model without key templates must refuse a derive-only master key");
    assert!(
        err.to_string()
            .contains("does not support CKA_DERIVE_TEMPLATE/CKA_UNWRAP_TEMPLATE"),
        "{err}"
    );
    Ok(())
}
