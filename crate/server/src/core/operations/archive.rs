//! KMIP Archive (2.1 §6.1.4) and Recover (§6.1.42), with the Archive Date attribute (§4.5).
//!
//! Archive is "only an indication from a client" and the server decides when objects move to
//! archival storage. This server keeps every object on-line: Archive records the request by
//! setting the Archive Date, and Recover deletes it, as §4.5 requires. Get, Locate, Export and
//! the cryptographic operations are unaffected.
//!
//! Authorization: the object owner or an active Crypto Officer (§6.1.42: special
//! authorization SHOULD be enforced). A per-object grant is not enough. When OPA is active, the
//! OPA policy decides instead, as for the attribute changed: `set_attribute` for Archive,
//! `delete_attribute` for Recover. HSM objects have no attribute store and are refused with
//! `Feature_Not_Supported`.

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, State},
        kmip_2_1::{
            KmipOperation,
            kmip_operations::{Archive, ArchiveResponse, Recover, RecoverResponse},
            kmip_types::UniqueIdentifier,
        },
        time_normalize,
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};

use crate::{
    core::{
        KMS,
        opa::OpaMode,
        operations::rekey::reject_hsm_uid,
        retrieve_object_utils::{retrieve_object_for_operation, user_has_permission},
        uid_utils::from_request,
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Retrieves the object of an Archive or Recover request, after checking that `user` owns it
/// or is an active Crypto Officer, or, when OPA is active, that the policy allows `operation`.
async fn owned_object(
    kms: &KMS,
    unique_identifier: Option<&UniqueIdentifier>,
    user: &UserId,
    op_name: &str,
    operation: KmipOperation,
) -> KResult<std::sync::Arc<ObjectWithMetadata>> {
    let handle = from_request(unique_identifier, op_name)?;
    reject_hsm_uid(handle, op_name)?;
    let owm = Box::pin(retrieve_object_for_operation(
        handle,
        KmipOperation::GetAttributes,
        kms,
        user,
    ))
    .await?;
    // The GetAttributes lookup returns destroyed objects too: there is nothing to archive.
    if matches!(owm.state(), State::Destroyed | State::Destroyed_Compromised) {
        return Err(KmsError::ItemNotFound(format!(
            "{op_name}: object {} is destroyed",
            owm.id()
        )));
    }
    let authorized = if kms.opa_mode() == OpaMode::Disabled {
        // a Crypto Officer goes through the audited ownership bypass
        owm.owner() == user.as_str()
            || (kms.is_crypto_officer(user).await?
                && kms
                    .user_can_perform_operation(&owm, user, &operation)
                    .await?)
    } else {
        user_has_permission(user, Some(&owm), &operation, kms).await?
    };
    if !authorized {
        return Err(KmsError::Unauthorized(format!(
            "{op_name}: user {user} may not {op_name} object {}",
            owm.id()
        )));
    }
    Ok(owm)
}

/// Executes Archive: sets the Archive Date and Last Change Date of an object that is not
/// already archived (else `Object_Archived`, KMIP 2.1 Table 175).
pub(crate) async fn archive(
    kms: &KMS,
    request: Archive,
    user: &UserId,
) -> KResult<ArchiveResponse> {
    let owm = owned_object(
        kms,
        request.unique_identifier.as_ref(),
        user,
        "Archive",
        KmipOperation::SetAttribute,
    )
    .await?;
    let now = time_normalize()?;
    kms.update_attributes_versioned(&owm, user, "Archive", |current, target| {
        if current.attributes().archive_date.is_some() {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Object_Archived,
                format!("Archive: object {} is already archived", current.id()),
            ));
        }
        target.archive_date = Some(now);
        target.last_change_date = Some(now);
        Ok(())
    })
    .await?;
    Ok(ArchiveResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
    })
}

/// Executes Recover: deletes the Archive Date (KMIP 2.1 §4.5). An object that is not archived
/// is already on-line, which is what Recover guarantees: it succeeds unchanged.
pub(crate) async fn recover(
    kms: &KMS,
    request: Recover,
    user: &UserId,
) -> KResult<RecoverResponse> {
    let owm = owned_object(
        kms,
        request.unique_identifier.as_ref(),
        user,
        "Recover",
        KmipOperation::DeleteAttribute,
    )
    .await?;
    if owm.attributes().archive_date.is_some() {
        let now = time_normalize()?;
        kms.update_attributes_versioned(&owm, user, "Recover", |_, target| {
            target.archive_date = None;
            target.last_change_date = Some(now);
            Ok(())
        })
        .await?;
    }
    Ok(RecoverResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
    })
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_operations::{Archive, Get, Recover},
            kmip_types::{CryptographicAlgorithm, UniqueIdentifier},
            requests::symmetric_key_create_request,
        },
    };

    use super::{archive, recover};
    use crate::{
        core::KMS,
        error::KmsError,
        middlewares::UserId,
        result::KResult,
        tests::test_utils::{https_clap_config, opa_stub, test_kms, test_kms_with_config},
    };

    async fn create_key(kms: &KMS, user: &UserId) -> KResult<UniqueIdentifier> {
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        Ok(kms.create(request, user).await?.unique_identifier)
    }

    fn archive_req(uid: &UniqueIdentifier) -> Archive {
        Archive {
            unique_identifier: Some(uid.clone()),
        }
    }

    fn recover_req(uid: &UniqueIdentifier) -> Recover {
        Recover {
            unique_identifier: Some(uid.clone()),
        }
    }

    #[tokio::test]
    async fn archive_sets_archive_date_and_recover_deletes_it() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("archive_owner@example.com");
        let uid = create_key(&kms, &user).await?;
        let created = kms
            .database
            .retrieve_object(&uid.to_string())
            .await?
            .expect("key");

        archive(&kms, archive_req(&uid), &user).await?;
        let archived = kms
            .database
            .retrieve_object(&uid.to_string())
            .await?
            .expect("key");
        let archive_date = archived.attributes().archive_date.expect("archive date");
        assert_eq!(archived.attributes().last_change_date, Some(archive_date));
        assert_eq!(
            archived.object().attributes()?.archive_date,
            Some(archive_date)
        );
        assert!(created.attributes().archive_date.is_none());
        // The object stays on-line.
        kms.get(
            Get {
                unique_identifier: Some(uid.clone()),
                ..Get::default()
            },
            &user,
        )
        .await?;

        // KMIP 2.1 Table 175: a second Archive is refused.
        let again = archive(&kms, archive_req(&uid), &user).await;
        assert!(
            matches!(
                again,
                Err(KmsError::Kmip21Error(ErrorReason::Object_Archived, _))
            ),
            "{again:?}"
        );

        recover(&kms, recover_req(&uid), &user).await?;
        let recovered = kms
            .database
            .retrieve_object(&uid.to_string())
            .await?
            .expect("key");
        assert!(recovered.attributes().archive_date.is_none());
        assert!(recovered.object().attributes()?.archive_date.is_none());
        let changed = recovered.attributes().last_change_date.expect("changed");
        assert!(changed >= archive_date);

        // Recover of an object that is not archived succeeds and changes nothing.
        recover(&kms, recover_req(&uid), &user).await?;
        let unchanged = kms
            .database
            .retrieve_object(&uid.to_string())
            .await?
            .expect("key");
        assert_eq!(unchanged.version(), recovered.version());
        Ok(())
    }

    #[tokio::test]
    async fn archive_and_recover_refuse_non_owners_and_unknown_objects() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("archive_owner2@example.com");
        let other = UserId::from("archive_other@example.com");
        let uid = create_key(&kms, &owner).await?;
        // A Get grant lets the other user read the object, not archive it.
        kms.database
            .grant_operations(
                &uid.to_string(),
                &other,
                std::collections::HashSet::from([
                    cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::KmipOperation::Get,
                ]),
            )
            .await?;
        for result in [
            archive(&kms, archive_req(&uid), &other).await.map(|_| ()),
            recover(&kms, recover_req(&uid), &other).await.map(|_| ()),
        ] {
            assert!(
                matches!(result, Err(KmsError::Unauthorized(_))),
                "{result:?}"
            );
        }

        let unknown = UniqueIdentifier::TextString("no-such-object".to_owned());
        let result = archive(&kms, archive_req(&unknown), &owner).await;
        assert!(
            matches!(
                result,
                Err(KmsError::Kmip21Error(ErrorReason::Object_Not_Found, _))
            ),
            "{result:?}"
        );
        let result = archive(
            &kms,
            Archive {
                unique_identifier: None,
            },
            &owner,
        )
        .await;
        assert!(
            matches!(result, Err(KmsError::InvalidRequest(_))),
            "{result:?}"
        );

        let hsm = UniqueIdentifier::TextString("hsm::softhsm2::0::key".to_owned());
        let result = recover(&kms, recover_req(&hsm), &owner).await;
        assert!(
            matches!(result, Err(KmsError::NotSupported(_))),
            "{result:?}"
        );
        Ok(())
    }

    /// The replacement generated by a Re-key of an archived key is not archived: only an
    /// Archive of the new key sets its Archive Date (KMIP 2.1 §4.5).
    #[tokio::test]
    async fn rekey_of_an_archived_key_is_not_archived() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::ReKey;

        let kms = test_kms().await?;
        let owner = UserId::from("archive_rekey@example.com");
        let uid = create_key(&kms, &owner).await?;
        archive(&kms, archive_req(&uid), &owner).await?;
        let new_uid = kms
            .rekey(
                ReKey {
                    unique_identifier: Some(uid),
                    ..ReKey::default()
                },
                &owner,
            )
            .await?
            .unique_identifier;
        let new = kms
            .database
            .retrieve_object(&new_uid.to_string())
            .await?
            .expect("replacement");
        assert!(new.attributes().archive_date.is_none());
        assert!(new.object().attributes()?.archive_date.is_none());
        archive(&kms, archive_req(&new_uid), &owner).await?;
        Ok(())
    }

    /// A client-supplied Archive Date on Create, Create Key Pair or Register is dropped: the new
    /// object is not archived and a first Archive succeeds.
    #[tokio::test]
    async fn new_objects_ignore_a_client_archive_date() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::{
            kmip_2_1::{
                kmip_objects::ObjectType,
                kmip_operations::Register,
                kmip_types::RecommendedCurve,
                requests::{
                    EcKeyUsage, create_ec_key_pair_request, create_symmetric_key_kmip_object,
                },
            },
            time_normalize,
        };

        let kms = test_kms().await?;
        let owner = UserId::from("archive_client_date@example.com");
        let past = time_normalize()? - time::Duration::days(1);

        let mut create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        create.attributes.archive_date = Some(past);
        let created = kms.create(create, &owner).await?.unique_identifier;

        let mut key_pair = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            EMPTY_TAGS,
            RecommendedCurve::P256,
            EcKeyUsage::Sign,
            false,
            None,
        )?;
        key_pair
            .common_attributes
            .get_or_insert_with(Default::default)
            .archive_date = Some(past);
        let pair = kms.create_key_pair(key_pair, &owner).await?;

        let mut attributes = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?
        .attributes;
        attributes.archive_date = Some(past);
        let mut object =
            create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &[7; 32], &attributes)?;
        object.attributes_mut()?.archive_date = Some(past);
        let registered = kms
            .register(
                Register {
                    object_type: ObjectType::SymmetricKey,
                    attributes,
                    object,
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;

        for uid in [
            created,
            pair.private_key_unique_identifier,
            pair.public_key_unique_identifier,
            registered,
        ] {
            let owm = kms
                .database
                .retrieve_object(&uid.to_string())
                .await?
                .expect("new object");
            assert!(owm.attributes().archive_date.is_none(), "{uid}");
            assert!(owm.object().attributes()?.archive_date.is_none(), "{uid}");
            archive(&kms, archive_req(&uid), &owner).await?;
        }
        Ok(())
    }

    /// A destroyed object has nothing to archive or recover: both refuse it as not found.
    #[tokio::test]
    async fn archive_and_recover_refuse_destroyed_objects() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::{
            kmip_2_1::kmip_operations::Destroy, time_normalize,
        };

        let kms = test_kms().await?;
        let owner = UserId::from("archive_destroyed@example.com");
        let mut request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        // Pre-Active, so it can be destroyed without a Revoke.
        request.attributes.activation_date = Some(time_normalize()? + time::Duration::hours(1));
        let uid = kms.create(request, &owner).await?.unique_identifier;
        kms.destroy(
            Destroy {
                unique_identifier: Some(uid.clone()),
                ..Destroy::default()
            },
            &owner,
        )
        .await?;
        let result = archive(&kms, archive_req(&uid), &owner).await;
        assert!(
            matches!(result, Err(KmsError::ItemNotFound(_))),
            "{result:?}"
        );
        let result = recover(&kms, recover_req(&uid), &owner).await;
        assert!(
            matches!(result, Err(KmsError::ItemNotFound(_))),
            "{result:?}"
        );
        Ok(())
    }

    /// Archived objects stay on-line (KMIP 2.1 §6.1.4 lets the server decide, see
    /// `documentation/docs/kmip_support/lifecycle.md`): a default Locate returns them and a
    /// Storage Status Mask with only Archival Storage matches nothing. Switching to the spec's
    /// archival storage must change this test on purpose.
    #[tokio::test]
    async fn archived_object_stays_online_for_locate() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::{
            kmip_2_1::{
                kmip_attributes::Attributes,
                kmip_operations::{Destroy, Locate},
                kmip_types::StorageStatusMask,
            },
            time_normalize,
        };

        let kms = test_kms().await?;
        let owner = UserId::from("archive_locate@example.com");
        let locate_with = |uid: &UniqueIdentifier, mask: Option<StorageStatusMask>| Locate {
            storage_status_mask: mask,
            attributes: Attributes {
                unique_identifier: Some(uid.clone()),
                ..Attributes::default()
            },
            ..Locate::default()
        };

        let uid = create_key(&kms, &owner).await?;
        archive(&kms, archive_req(&uid), &owner).await?;
        for (mask, expected) in [
            (None, Some(vec![uid.clone()])),
            (Some(StorageStatusMask::ArchivalStorage), None),
            (
                Some(StorageStatusMask::OnlineStorage | StorageStatusMask::ArchivalStorage),
                Some(vec![uid.clone()]),
            ),
        ] {
            let label = format!("{mask:?}");
            let found = kms
                .locate(locate_with(&uid, mask), &owner)
                .await?
                .unique_identifier;
            assert_eq!(found, expected, "mask {label}");
        }

        // An archived object that is then destroyed is no longer on-line.
        let mut request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        // Pre-Active, so it can be destroyed without a Revoke.
        request.attributes.activation_date = Some(time_normalize()? + time::Duration::hours(1));
        let destroyed = kms.create(request, &owner).await?.unique_identifier;
        archive(&kms, archive_req(&destroyed), &owner).await?;
        kms.destroy(
            Destroy {
                unique_identifier: Some(destroyed.clone()),
                ..Destroy::default()
            },
            &owner,
        )
        .await?;
        let found = kms
            .locate(locate_with(&destroyed, None), &owner)
            .await?
            .unique_identifier;
        assert_eq!(found, None);
        let found = kms
            .locate(
                locate_with(&destroyed, Some(StorageStatusMask::DestroyedStorage)),
                &owner,
            )
            .await?
            .unique_identifier;
        assert_eq!(found, Some(vec![destroyed]));
        Ok(())
    }

    /// A Crypto Officer may archive and recover an object it does not own.
    #[tokio::test]
    async fn crypto_officer_may_archive_any_object() -> KResult<()> {
        let mut config = https_clap_config();
        config.roles.crypto_officer_users = Some(vec![
            "officer1@example.com".to_owned(),
            "officer2@example.com".to_owned(),
        ]);
        let kms = test_kms_with_config(config).await?;
        let owner = UserId::from("officer1@example.com");
        let officer = UserId::from("officer2@example.com");
        let uid = create_key(&kms, &owner).await?;
        archive(&kms, archive_req(&uid), &officer).await?;
        recover(&kms, recover_req(&uid), &officer).await?;
        Ok(())
    }

    /// With OPA active, the policy decides Archive (`set_attribute`) and Recover
    /// (`delete_attribute`): ownership does not bypass a denial, and an allow is enough.
    #[tokio::test]
    async fn opa_decides_archive_and_recover() -> KResult<()> {
        let mut config = https_clap_config();
        config.opa.opa_url =
            Some(opa_stub(|op| matches!(op, "create" | "get_attributes" | "set_attribute")).await?);
        config.opa.opa_mode = "exclusive".to_owned();
        let kms = test_kms_with_config(config).await?;
        let owner = UserId::from("archive_opa_owner@example.com");
        let stranger = UserId::from("archive_opa_stranger@example.com");
        let uid = create_key(&kms, &owner).await?;

        // the policy allows set_attribute to anyone: a non-owner without grant may archive
        archive(&kms, archive_req(&uid), &stranger).await?;
        // it denies delete_attribute, even to the owner
        let result = recover(&kms, recover_req(&uid), &owner).await;
        assert!(
            matches!(result, Err(KmsError::Unauthorized(_))),
            "{result:?}"
        );
        let stored = kms
            .database
            .retrieve_object(&uid.to_string())
            .await?
            .expect("key");
        assert!(stored.attributes().archive_date.is_some());
        Ok(())
    }
}
