//! This module contains tests for setting and removing attributes on a KMIP server.
//!
//! The tests cover various attributes including activation date, cryptographic algorithm,
//! cryptographic length, and link attributes. Each test follows a similar pattern:
//! 1. Verify the attribute is not set initially.
//! 2. Set the attribute.

//! 3. Verify the attribute is set correctly.
//! 4. Remove the attribute.
//! 5. Verify the attribute is removed.
//!
//! The tests use the `KMS` to perform operations and the `GetAttributesResponse` to
//! verify the state of attributes.
//!
//! # Constants
//! - `&UserId::from(USER)`: A constant string representing the user identifier.
//!
//! # Functions
//! - `get_attributes`: Asynchronously retrieves attributes from the KMIP server.
//! - `set_attribute`: Asynchronously sets an attribute on the KMIP server.
//! - `test_set_attribute_server`: The main test function that initializes the server and runs all attribute tests.
//! - `set_activation_date_whose_deletion_is_refused`: Tests that the activation date can be set but not deleted.
//! - `server_managed_attributes_are_rejected`: Tests that server-managed attributes (including the protection storage mask) are refused.
//! - `set_link_attribute_and_remove_it`: Tests setting and removing link attributes.
//! - `set_cryptographic_algorithm_is_rejected_as_read_only`: Tests that setting or deleting the cryptographic algorithm is refused.
//! - `set_cryptographic_length_is_rejected_as_read_only`: Tests that setting or deleting the cryptographic length is refused.
//! - `server_managed_attributes_are_rejected`: Tests that Add/Set/Modify/DeleteAttribute refuse every read-only attribute with the KMIP result reason of each operation and leave the object unchanged.

use std::{collections::HashSet, sync::Arc};

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, HashingAlgorithm},
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_attributes::{Attribute, Attributes},
            kmip_objects::ObjectType,
            kmip_operations::{
                AddAttribute, DeleteAttribute, GetAttributes, GetAttributesResponse,
                ModifyAttribute, SetAttribute,
            },
            kmip_types::{
                AttributeReference, CryptographicAlgorithm, CryptographicDomainParameters, Digest,
                DigitalSignatureAlgorithm, KeyFormatType, Link, LinkType, LinkedObjectIdentifier,
                Name, NameType, NistKeyType, ProtectionStorageMasks, RecommendedCurve, Tag,
                UniqueIdentifier, VendorAttributeValue,
            },
            requests::{create_symmetric_key_kmip_object, symmetric_key_create_request},
        },
    },
    cosmian_kms_crypto::{
        crypto::KmsRng, reexport::cosmian_crypto_core::reexport::rand_core::RngCore,
    },
};
use cosmian_logger::log_init;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    core::KMS, error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms,
};

const USER: &str = "eyJhbGciOiJSUzI1Ni";

async fn get_attributes(kms: &Arc<KMS>, uid: &str, tag: Tag) -> KResult<GetAttributesResponse> {
    kms.get_attributes(
        GetAttributes {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            attribute_reference: Some(vec![AttributeReference::Standard(tag)]),
        },
        &UserId::from(USER),
    )
    .await
}

async fn set_attribute(kms: &Arc<KMS>, uid: &str, attribute: Attribute) -> KResult<()> {
    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            new_attribute: attribute,
        },
        &UserId::from(USER),
    )
    .await?;
    Ok(())
}

async fn delete_attribute(kms: &Arc<KMS>, delete_request: DeleteAttribute) -> KResult<()> {
    kms.delete_attribute(delete_request, &UserId::from(USER))
        .await?;
    Ok(())
}

/// KMIP 2.1 §4.34: NIST Key Type is set by the client at Create or Register only (issue #1686:
/// an Add on an existing object could be lost to a concurrent attribute edit). Add, Set, Modify
/// and Delete are refused with a read-only, not "server-managed", message.
#[tokio::test]
async fn test_set_attribute_nist_key_type_creation_only() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let user = UserId::from(USER);
    let mut create = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    create.attributes.nist_key_type = Some(NistKeyType::SymmetricDataEncryptionKey);
    let uid = kms.create(create, &user).await?.unique_identifier;
    let uid_str = uid.to_string();
    assert_eq!(
        get_attributes(&kms, &uid_str, Tag::NISTKeyType)
            .await?
            .attributes
            .nist_key_type,
        Some(NistKeyType::SymmetricDataEncryptionKey)
    );
    let nist_key_type = Attribute::NistKeyType(NistKeyType::SymmetricDataEncryptionKey);

    let refusals = [
        (
            kms.add_attribute(
                AddAttribute {
                    unique_identifier: uid.clone(),
                    new_attribute: nist_key_type.clone(),
                },
                &user,
            )
            .await
            .err(),
            ErrorReason::Read_Only_Attribute,
            "added",
        ),
        (
            set_attribute(&kms, &uid_str, nist_key_type.clone())
                .await
                .err(),
            ErrorReason::Read_Only_Attribute,
            "set",
        ),
        (
            kms.modify_attribute(
                ModifyAttribute {
                    current_attribute: None,
                    unique_identifier: Some(uid.clone()),
                    new_attribute: nist_key_type.clone(),
                },
                &user,
            )
            .await
            .err(),
            ErrorReason::Attribute_Read_Only,
            "modified",
        ),
        (
            delete_attribute(
                &kms,
                DeleteAttribute {
                    unique_identifier: Some(uid.clone()),
                    current_attribute: Some(nist_key_type.clone()),
                    attribute_references: None,
                },
            )
            .await
            .err(),
            ErrorReason::Attribute_Read_Only,
            "deleted",
        ),
    ];
    for (error, expected, verb) in refusals {
        let message =
            format!("DENIED: this attribute is read-only and cannot be {verb} by a client");
        assert!(
            matches!(&error, Some(KmsError::Kmip21Error(reason, m)) if *reason == expected && *m == message),
            "{verb}: {error:?}"
        );
    }
    Ok(())
}

#[tokio::test]
pub(crate) async fn test_set_attribute_server() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let kms = test_kms().await?;

    let mut rng = KmsRng::new().seeded_csrng()?;

    // Create key
    let mut symmetric_key = vec![0; 32];
    rng.fill_bytes(&mut symmetric_key);
    let sym_key_object = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        symmetric_key.as_slice(),
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Attributes::default()
        },
    )?;
    let uid = Uuid::new_v4().to_string();

    kms.database
        .create(
            Some(uid.clone()),
            &UserId::from(USER),
            &sym_key_object,
            sym_key_object.attributes()?,
            &HashSet::new(),
            "",
        )
        .await?;

    let initial_date = get_attributes(&kms, &uid, Tag::InitialDate).await?;
    let error = set_attribute(
        &kms,
        &uid,
        Attribute::InitialDate(OffsetDateTime::UNIX_EPOCH),
    )
    .await
    .expect_err("setting InitialDate must fail as read-only");
    assert!(matches!(
        error,
        KmsError::Kmip21Error(ErrorReason::Read_Only_Attribute, _)
    ));
    assert_eq!(
        get_attributes(&kms, &uid, Tag::InitialDate)
            .await?
            .attributes
            .initial_date,
        initial_date.attributes.initial_date
    );

    // Start tests
    //
    set_activation_date_whose_deletion_is_refused(&kms, &uid).await?;
    set_cryptographic_algorithm_is_rejected_as_read_only(&kms, &uid).await?;
    set_cryptographic_length_is_rejected_as_read_only(&kms, &uid).await?;
    server_managed_attributes_are_rejected(&kms, &uid).await?;
    set_link_attribute_and_remove_it(&kms, &uid, Tag::LinkType, LinkType::CertificateLink).await?;
    set_link_attribute_and_remove_it(&kms, &uid, Tag::LinkType, LinkType::PKCS12CertificateLink)
        .await?;
    set_link_attribute_and_remove_it(&kms, &uid, Tag::LinkType, LinkType::PrivateKeyLink).await?;
    set_link_attribute_and_remove_it(&kms, &uid, Tag::LinkType, LinkType::PublicKeyLink).await?;

    Ok(())
}

/// KMIP 2.1 §4.1: the Activation Date may be set on a Pre-Active object, but is not
/// deletable by the client.
async fn set_activation_date_whose_deletion_is_refused(kms: &Arc<KMS>, uid: &str) -> KResult<()> {
    // Check no activation date is set
    let get_response = get_attributes(kms, uid, Tag::ActivationDate).await?;
    assert!(get_response.attributes.activation_date.is_none());

    // Set activation date
    let offset_datetime = OffsetDateTime::from_unix_timestamp(42).unwrap();
    set_attribute(kms, uid, Attribute::ActivationDate(offset_datetime)).await?;
    let get_response = get_attributes(kms, uid, Tag::ActivationDate).await?;
    assert_eq!(
        get_response.attributes.activation_date,
        Some(offset_datetime)
    );

    // Neither by value nor by reference can it be deleted
    for delete_request in [
        DeleteAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            current_attribute: Some(Attribute::ActivationDate(offset_datetime)),
            attribute_references: None,
        },
        DeleteAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            current_attribute: None,
            attribute_references: Some(vec![AttributeReference::Standard(Tag::ActivationDate)]),
        },
    ] {
        let error = delete_attribute(kms, delete_request)
            .await
            .expect_err("deleting ActivationDate must fail");
        assert!(
            matches!(
                error,
                KmsError::Kmip21Error(ErrorReason::Attribute_Read_Only, _)
            ),
            "{error}"
        );
    }
    let get_response = get_attributes(kms, uid, Tag::ActivationDate).await?;
    assert_eq!(
        get_response.attributes.activation_date,
        Some(offset_datetime)
    );

    Ok(())
}

async fn set_link_attribute_and_remove_it(
    kms: &Arc<KMS>,
    uid: &str,
    tag: Tag,
    link_type: LinkType,
) -> KResult<()> {
    // Check no link attribute is set
    let get_response = get_attributes(kms, uid, tag).await?;
    assert!(get_response.attributes.link.is_none());

    let link = Link {
        link_type,
        linked_object_identifier: LinkedObjectIdentifier::TextString("my_link".to_owned()),
    };
    set_attribute(kms, uid, Attribute::Link(link.clone())).await?;

    let get_response = get_attributes(kms, uid, tag).await?;
    assert_eq!(get_response.attributes.link, Some(vec![link]));

    kms.delete_attribute(
        DeleteAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            attribute_references: Some(vec![AttributeReference::Standard(tag)]),
            ..DeleteAttribute::default()
        },
        &UserId::from(USER),
    )
    .await?;

    let get_response = get_attributes(kms, uid, tag).await?;
    assert!(get_response.attributes.link.is_none());

    Ok(())
}

/// KMIP 2.1 §4.13: Cryptographic Algorithm is read-only; changing or stripping it would let
/// a key escape the algorithm policy.
async fn set_cryptographic_algorithm_is_rejected_as_read_only(
    kms: &Arc<KMS>,
    uid: &str,
) -> KResult<()> {
    let get_response = get_attributes(kms, uid, Tag::CryptographicAlgorithm).await?;
    assert_eq!(
        get_response.attributes.cryptographic_algorithm,
        Some(CryptographicAlgorithm::AES)
    );

    let error = set_attribute(
        kms,
        uid,
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::ChaCha20),
    )
    .await
    .expect_err("setting CryptographicAlgorithm must fail as read-only");
    assert!(matches!(
        error,
        KmsError::Kmip21Error(ErrorReason::Read_Only_Attribute, _)
    ));

    for delete_request in [
        DeleteAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            current_attribute: Some(Attribute::CryptographicAlgorithm(
                CryptographicAlgorithm::AES,
            )),
            attribute_references: None,
        },
        DeleteAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            current_attribute: None,
            attribute_references: Some(vec![AttributeReference::Standard(
                Tag::CryptographicAlgorithm,
            )]),
        },
    ] {
        let error = delete_attribute(kms, delete_request)
            .await
            .expect_err("deleting CryptographicAlgorithm must fail as read-only");
        assert!(matches!(
            error,
            KmsError::Kmip21Error(ErrorReason::Attribute_Read_Only, _)
        ));
    }

    let get_response = get_attributes(kms, uid, Tag::CryptographicAlgorithm).await?;
    assert_eq!(
        get_response.attributes.cryptographic_algorithm,
        Some(CryptographicAlgorithm::AES)
    );

    Ok(())
}

async fn set_cryptographic_length_is_rejected_as_read_only(
    kms: &Arc<KMS>,
    uid: &str,
) -> KResult<()> {
    // The creation request carries a 256-bit length
    let get_response = get_attributes(kms, uid, Tag::CryptographicLength).await?;
    assert_eq!(get_response.attributes.cryptographic_length, Some(256));

    let error = set_attribute(kms, uid, Attribute::CryptographicLength(64))
        .await
        .expect_err("setting CryptographicLength must fail as read-only");
    assert!(matches!(
        error,
        KmsError::Kmip21Error(ErrorReason::Read_Only_Attribute, _)
    ));

    let get_response = get_attributes(kms, uid, Tag::CryptographicLength).await?;
    assert_eq!(get_response.attributes.cryptographic_length, Some(256));

    let err = delete_attribute(
        kms,
        DeleteAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            current_attribute: Some(Attribute::CryptographicLength(256)),
            attribute_references: None,
        },
    )
    .await
    .expect_err("deleting CryptographicLength must fail as read-only");
    assert!(matches!(
        err,
        KmsError::Kmip21Error(ErrorReason::Attribute_Read_Only, _)
    ));

    let get_response = get_attributes(kms, uid, Tag::CryptographicLength).await?;
    assert_eq!(get_response.attributes.cryptographic_length, Some(256));
    Ok(())
}

/// Every read-only attribute is refused by all four attribute edits, whether or not the object
/// already holds a value: Add/Set with `Read_Only_Attribute` (KMIP 2.1 §6.1.2.1, §6.1.51.1),
/// Modify/Delete with `Attribute_Read_Only` (§6.1.34.1, §6.1.13.1).
async fn server_managed_attributes_are_rejected(kms: &Arc<KMS>, uid: &str) -> KResult<()> {
    let request = GetAttributes {
        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
        attribute_reference: None,
    };
    let before = kms
        .get_attributes(request.clone(), &UserId::from(USER))
        .await?
        .attributes;
    let user = UserId::from(USER);
    let object = UniqueIdentifier::TextString(uid.to_owned());
    for attribute in [
        Attribute::UniqueIdentifier(UniqueIdentifier::TextString("forged".to_owned())),
        Attribute::ObjectType(ObjectType::Certificate),
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::AES),
        Attribute::CryptographicDomainParameters(CryptographicDomainParameters {
            qlength: None,
            recommended_curve: Some(RecommendedCurve::P256),
        }),
        Attribute::CryptographicLength(64),
        Attribute::CertificateLength(64),
        Attribute::KeyFormatType(KeyFormatType::Raw),
        Attribute::DigitalSignatureAlgorithm(DigitalSignatureAlgorithm::ECDSAWithSHA256),
        Attribute::Digest(Digest {
            hashing_algorithm: HashingAlgorithm::SHA256,
            digest_value: Some(vec![0; 32]),
            key_format_type: None,
        }),
        Attribute::DestroyDate(OffsetDateTime::UNIX_EPOCH),
        Attribute::X509CertificateSubject("CN=forged".to_owned()),
        Attribute::InitialDate(OffsetDateTime::UNIX_EPOCH),
        Attribute::LastChangeDate(OffsetDateTime::UNIX_EPOCH),
        Attribute::OriginalCreationDate(OffsetDateTime::UNIX_EPOCH),
        Attribute::ProtectionStorageMask(ProtectionStorageMasks::Software),
        Attribute::Fresh(true),
    ] {
        let results = [
            (
                kms.add_attribute(
                    AddAttribute {
                        unique_identifier: object.clone(),
                        new_attribute: attribute.clone(),
                    },
                    &user,
                )
                .await
                .err(),
                ErrorReason::Read_Only_Attribute,
            ),
            (
                set_attribute(kms, uid, attribute.clone()).await.err(),
                ErrorReason::Read_Only_Attribute,
            ),
            (
                kms.modify_attribute(
                    ModifyAttribute {
                        current_attribute: None,
                        unique_identifier: Some(object.clone()),
                        new_attribute: attribute.clone(),
                    },
                    &user,
                )
                .await
                .err(),
                ErrorReason::Attribute_Read_Only,
            ),
            (
                delete_attribute(
                    kms,
                    DeleteAttribute {
                        unique_identifier: Some(object.clone()),
                        current_attribute: Some(attribute.clone()),
                        attribute_references: None,
                    },
                )
                .await
                .err(),
                ErrorReason::Attribute_Read_Only,
            ),
        ];
        for (error, expected) in results {
            assert!(
                matches!(&error, Some(KmsError::Kmip21Error(reason, _)) if *reason == expected),
                "{attribute}: {error:?}"
            );
        }
    }
    let after = kms
        .get_attributes(request, &UserId::from(USER))
        .await?
        .attributes;
    assert!(after.protection_storage_masks.is_none());
    assert_eq!(after, before);
    Ok(())
}

/// Creates an AES key carrying `user_tags`, then stores the given custom attributes on it
/// directly in the database, as the server or an older client version would have.
async fn create_key_with_custom_attributes(
    kms: &Arc<KMS>,
    user_tags: &[&str],
    custom_attributes: &[(&str, &str)],
) -> KResult<String> {
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        user_tags,
        false,
        None,
    )?;
    let uid = kms
        .create(request, &UserId::from(USER))
        .await?
        .unique_identifier
        .to_string();
    if !custom_attributes.is_empty() {
        let owm = kms
            .database
            .retrieve_object(&uid)
            .await?
            .ok_or_else(|| KmsError::ItemNotFound(uid.clone()))?;
        let mut attributes = owm.attributes().clone();
        for (vendor_identification, attribute_name) in custom_attributes {
            attributes.set_vendor_attribute(
                vendor_identification,
                attribute_name,
                VendorAttributeValue::TextString("value".to_owned()),
            );
        }
        let tags = kms.database.retrieve_tags(&uid).await?;
        kms.database
            .update_object(&uid, owm.object(), &attributes, Some(&tags))
            .await?;
    }
    Ok(uid)
}

/// `DeleteAttribute` of every custom attribute (`Tag::VendorExtension`) with the given
/// extra references.
fn delete_custom_attributes(
    uid: &str,
    extra_references: Vec<AttributeReference>,
) -> DeleteAttribute {
    let mut references = vec![AttributeReference::Standard(Tag::VendorExtension)];
    references.extend(extra_references);
    DeleteAttribute {
        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
        current_attribute: None,
        attribute_references: Some(references),
    }
}

async fn stored_attributes(kms: &Arc<KMS>, uid: &str) -> KResult<Attributes> {
    let (_, _, attributes) = kms
        .database
        .retrieve_object(uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.to_owned()))?
        .into_parts();
    Ok(attributes)
}

/// Issue #1952: deleting every custom attribute succeeds when the only custom attributes left
/// are protected (server-owned ones, the KMS user tags), and keeps them. It fails with
/// `Attribute_Not_Found` only when the object carries no custom attribute a client can see.
#[tokio::test]
async fn test_wildcard_custom_attribute_delete_with_only_protected_ones_left() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;

    // only a server-owned custom attribute: success, and it is kept
    let uid = create_key_with_custom_attributes(&kms, &[], &[("KMIP1", "y-server")]).await?;
    let before = stored_attributes(&kms, &uid).await?;
    delete_attribute(&kms, delete_custom_attributes(&uid, vec![])).await?;
    let after = stored_attributes(&kms, &uid).await?;
    assert!(
        after
            .get_vendor_attribute_value("KMIP1", "y-server")
            .is_some()
    );
    assert_eq!(
        after, before,
        "nothing deletable: the object must not change"
    );

    // only user tags: success, and the tags are kept
    let uid = create_key_with_custom_attributes(&kms, &["blue"], &[]).await?;
    delete_attribute(&kms, delete_custom_attributes(&uid, vec![])).await?;
    assert!(kms.database.retrieve_tags(&uid).await?.contains("blue"));

    // server-owned and client custom attributes: success, only the client one is removed
    let uid = create_key_with_custom_attributes(
        &kms,
        &["blue"],
        &[("KMIP1", "y-server"), ("acme", "client")],
    )
    .await?;
    delete_attribute(&kms, delete_custom_attributes(&uid, vec![])).await?;
    let after = stored_attributes(&kms, &uid).await?;
    assert!(
        after
            .get_vendor_attribute_value("KMIP1", "y-server")
            .is_some()
    );
    assert!(after.get_vendor_attribute_value("acme", "client").is_none());
    assert!(kms.database.retrieve_tags(&uid).await?.contains("blue"));

    // only client custom attributes of another vendor: success, and they are removed
    let uid = create_key_with_custom_attributes(&kms, &[], &[("acme", "client")]).await?;
    delete_attribute(&kms, delete_custom_attributes(&uid, vec![])).await?;
    let after = stored_attributes(&kms, &uid).await?;
    assert!(after.get_vendor_attribute_value("acme", "client").is_none());

    // wildcard plus a Name reference: the Name is removed, the protected attribute kept
    let uid = create_key_with_custom_attributes(&kms, &[], &[("KMIP1", "y-server")]).await?;
    set_attribute(
        &kms,
        &uid,
        Attribute::Name(Name {
            name_value: "wildcard-name".to_owned(),
            name_type: NameType::UninterpretedTextString,
        }),
    )
    .await?;
    delete_attribute(
        &kms,
        delete_custom_attributes(&uid, vec![AttributeReference::Standard(Tag::Name)]),
    )
    .await?;
    let after = stored_attributes(&kms, &uid).await?;
    assert!(after.name.is_none());
    assert!(
        after
            .get_vendor_attribute_value("KMIP1", "y-server")
            .is_some()
    );

    // wildcard plus a Name reference on an object without a Name: the protected attribute
    // left satisfies the wildcard, as with the wildcard alone
    delete_attribute(
        &kms,
        delete_custom_attributes(&uid, vec![AttributeReference::Standard(Tag::Name)]),
    )
    .await?;

    // no custom attribute a client can see (system tags only): still Attribute_Not_Found
    let uid = create_key_with_custom_attributes(&kms, &[], &[]).await?;
    let error = delete_attribute(&kms, delete_custom_attributes(&uid, vec![]))
        .await
        .expect_err("an object without custom attributes has nothing to delete");
    assert!(
        matches!(
            error,
            KmsError::Kmip21Error(ErrorReason::Attribute_Not_Found, _)
        ),
        "{error:?}"
    );
    Ok(())
}
