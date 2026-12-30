//! Application Specific Information is a multi-instance attribute (KMIP 2.1 §4.4, issue #1858):
//! Create, Re-key, Get Attributes, Locate and the attribute operations (§6.1.2, §6.1.13,
//! §6.1.34, §6.1.51) handle several instances.

use std::sync::Arc;

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{ApplicationSpecificInformation, ErrorReason},
    kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_attributes::{Attribute, Attributes},
        kmip_operations::{
            AddAttribute, DeleteAttribute, GetAttributes, Locate, ModifyAttribute, ReKey,
            SetAttribute,
        },
        kmip_types::{AttributeReference, CryptographicAlgorithm, Tag, UniqueIdentifier},
        requests::symmetric_key_create_request,
    },
};

use crate::{
    core::KMS, error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms,
};

const USER: &str = "asi-owner";

fn user() -> UserId {
    UserId::from(USER)
}

fn asi(namespace: &str, data: &str) -> ApplicationSpecificInformation {
    ApplicationSpecificInformation {
        application_namespace: namespace.to_owned(),
        application_data: Some(data.to_owned()),
    }
}

/// Creates an AES-256 key carrying `instances`.
async fn create_key(
    kms: &Arc<KMS>,
    instances: Vec<ApplicationSpecificInformation>,
) -> KResult<UniqueIdentifier> {
    let mut request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        Vec::<String>::new(),
        false,
        None,
    )?;
    request.attributes.application_specific_information = Some(instances);
    Ok(kms.create(request, &user()).await?.unique_identifier)
}

async fn instances(
    kms: &Arc<KMS>,
    uid: &UniqueIdentifier,
) -> KResult<Option<Vec<ApplicationSpecificInformation>>> {
    Ok(kms
        .get_attributes(
            GetAttributes {
                unique_identifier: Some(uid.clone()),
                attribute_reference: Some(vec![AttributeReference::Standard(
                    Tag::ApplicationSpecificInformation,
                )]),
            },
            &user(),
        )
        .await?
        .attributes
        .application_specific_information)
}

async fn locate(
    kms: &Arc<KMS>,
    filter: Vec<ApplicationSpecificInformation>,
) -> KResult<Vec<UniqueIdentifier>> {
    let request = Locate {
        attributes: Attributes {
            application_specific_information: Some(filter),
            ..Attributes::default()
        },
        ..Locate::default()
    };
    Ok(kms
        .locate(request, &user())
        .await?
        .unique_identifier
        .unwrap_or_default())
}

async fn add(
    kms: &Arc<KMS>,
    uid: &UniqueIdentifier,
    value: ApplicationSpecificInformation,
) -> KResult<()> {
    kms.add_attribute(
        AddAttribute {
            unique_identifier: uid.clone(),
            new_attribute: Attribute::ApplicationSpecificInformation(value),
        },
        &user(),
    )
    .await
    .map(drop)
}

async fn set(
    kms: &Arc<KMS>,
    uid: &UniqueIdentifier,
    value: ApplicationSpecificInformation,
) -> KResult<()> {
    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(uid.clone()),
            new_attribute: Attribute::ApplicationSpecificInformation(value),
        },
        &user(),
    )
    .await
    .map(drop)
}

async fn modify(
    kms: &Arc<KMS>,
    uid: &UniqueIdentifier,
    current: Option<ApplicationSpecificInformation>,
    value: ApplicationSpecificInformation,
) -> KResult<()> {
    kms.modify_attribute(
        ModifyAttribute {
            unique_identifier: Some(uid.clone()),
            current_attribute: current.map(Attribute::ApplicationSpecificInformation),
            new_attribute: Attribute::ApplicationSpecificInformation(value),
        },
        &user(),
    )
    .await
    .map(drop)
}

async fn delete(
    kms: &Arc<KMS>,
    uid: &UniqueIdentifier,
    current: Option<ApplicationSpecificInformation>,
) -> KResult<()> {
    let references = current.is_none().then(|| {
        vec![AttributeReference::Standard(
            Tag::ApplicationSpecificInformation,
        )]
    });
    kms.delete_attribute(
        DeleteAttribute {
            unique_identifier: Some(uid.clone()),
            current_attribute: current.map(Attribute::ApplicationSpecificInformation),
            attribute_references: references,
        },
        &user(),
    )
    .await
    .map(drop)
}

fn reason(result: &KResult<()>) -> Option<ErrorReason> {
    match result {
        Err(KmsError::Kmip21Error(reason, _)) => Some(*reason),
        _ => None,
    }
}

/// Create with two instances stores both; Get Attributes and Re-key return both; Locate needs
/// each requested instance to match one stored instance with all its fields.
#[tokio::test]
async fn several_instances_on_create_get_rekey_and_locate() -> KResult<()> {
    let kms = test_kms().await?;
    let both = vec![asi("ns-a", "a"), asi("ns-b", "b")];
    let uid = create_key(&kms, both.clone()).await?;
    assert_eq!(instances(&kms, &uid).await?, Some(both.clone()));

    assert_eq!(
        locate(&kms, vec![asi("ns-b", "b")]).await?,
        vec![uid.clone()]
    );
    assert_eq!(locate(&kms, both.clone()).await?, vec![uid.clone()]);
    assert_eq!(locate(&kms, vec![asi("ns-a", "b")]).await?, vec![]);

    let rekeyed = kms
        .rekey(
            ReKey {
                unique_identifier: Some(uid.clone()),
                ..ReKey::default()
            },
            &user(),
        )
        .await?
        .unique_identifier;
    assert_eq!(instances(&kms, &rekeyed).await?, Some(both));

    // Two equal instances are two instances: §4.4 sets no uniqueness rule.
    let twins = create_key(&kms, vec![asi("ns-a", "a"), asi("ns-a", "a")]).await?;
    assert_eq!(instances(&kms, &twins).await?.map(|v| v.len()), Some(2));
    Ok(())
}

/// Add appends; Set replaces the single instance and refuses several; Modify selects the
/// instance by Current Attribute; Delete removes the selected instance or, by reference, all.
#[tokio::test]
async fn attribute_operations_on_several_instances() -> KResult<()> {
    let kms = test_kms().await?;

    let uid = create_key(&kms, vec![asi("ns-a", "a"), asi("ns-b", "b")]).await?;
    add(&kms, &uid, asi("ns-c", "c")).await?;
    add(&kms, &uid, asi("ns-c", "c")).await?;
    assert_eq!(instances(&kms, &uid).await?.map(|v| v.len()), Some(4));
    delete(&kms, &uid, Some(asi("ns-c", "c"))).await?;
    assert_eq!(
        instances(&kms, &uid).await?,
        Some(vec![asi("ns-a", "a"), asi("ns-b", "b")])
    );

    assert_eq!(
        reason(&set(&kms, &uid, asi("ns-x", "x")).await),
        Some(ErrorReason::Multi_Valued_Attribute)
    );
    assert_eq!(
        reason(&modify(&kms, &uid, None, asi("ns-x", "x")).await),
        Some(ErrorReason::Invalid_Field)
    );
    assert_eq!(
        reason(&modify(&kms, &uid, Some(asi("ns-z", "z")), asi("ns-x", "x")).await),
        Some(ErrorReason::Attribute_Instance_Not_Found)
    );
    modify(&kms, &uid, Some(asi("ns-b", "b")), asi("ns-b", "b2")).await?;
    assert_eq!(
        instances(&kms, &uid).await?,
        Some(vec![asi("ns-a", "a"), asi("ns-b", "b2")])
    );

    delete(&kms, &uid, Some(asi("ns-a", "a"))).await?;
    assert_eq!(instances(&kms, &uid).await?, Some(vec![asi("ns-b", "b2")]));
    assert_eq!(
        reason(&delete(&kms, &uid, Some(asi("ns-a", "a"))).await),
        Some(ErrorReason::Attribute_Instance_Not_Found)
    );
    modify(&kms, &uid, None, asi("ns-b", "b3")).await?;
    set(&kms, &uid, asi("ns-s", "s")).await?;
    assert_eq!(instances(&kms, &uid).await?, Some(vec![asi("ns-s", "s")]));

    // The last instance leaves the attribute absent, not an empty list.
    delete(&kms, &uid, Some(asi("ns-s", "s"))).await?;
    assert_eq!(instances(&kms, &uid).await?, None);
    assert_eq!(
        reason(&delete(&kms, &uid, Some(asi("ns-s", "s"))).await),
        Some(ErrorReason::Attribute_Not_Found)
    );
    assert_eq!(
        reason(&modify(&kms, &uid, None, asi("ns-x", "x")).await),
        Some(ErrorReason::Attribute_Not_Found)
    );
    set(&kms, &uid, asi("ns-s", "s")).await?;
    assert_eq!(instances(&kms, &uid).await?, Some(vec![asi("ns-s", "s")]));

    // An Attribute Reference removes every instance.
    add(&kms, &uid, asi("ns-t", "t")).await?;
    delete(&kms, &uid, None).await?;
    assert_eq!(instances(&kms, &uid).await?, None);
    Ok(())
}
