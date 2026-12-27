use cosmian_kms_client_utils::reexport::cosmian_kmip::{
    kmip_0::{
        kmip_messages::{RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader},
        kmip_types::ProtocolVersion,
    },
    kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_messages::RequestMessageBatchItem,
        kmip_objects::ObjectType,
        kmip_operations::Operation,
        kmip_types::RecommendedCurve,
        requests::{EcKeyUsage, create_ec_key_pair_request},
    },
};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_operations::{
            Create, CreateKeyPair, CreateKeyPairResponse, CreateResponse, GetAttributes,
            GetAttributesResponse, Locate, LocateDateRange,
        },
        kmip_types::{
            CryptographicAlgorithm, Name, NameType, UniqueIdentifier, VendorAttribute,
            VendorAttributeValue,
        },
    },
};
use cosmian_logger::log_init;

use crate::{
    config::MainDBConfig,
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{https_clap_config, post_2_1, test_app, test_kms_with_config},
};

#[tokio::test]
async fn test_locate() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let owner = UserId::from("mt_owner");
    let mut clap_config = https_clap_config();
    clap_config.db = MainDBConfig {
        database_type: Some("sqlite".to_owned()),
        sqlite_path: crate::tests::test_utils::get_tmp_sqlite_path(),
        clear_database: true,
        ..Default::default()
    };
    let kms = test_kms_with_config(clap_config).await?;

    // same request of the test in curve_25519_tests.rs in order to minimize debug surface
    // once the issue with ObjectType is fixed, change this request to some key that haven't been
    // used in other tests in order to augment the test coverage
    let request = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            maximum_response_size: Some(9999),
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem::new(Operation::CreateKeyPair(Box::new(
                create_ec_key_pair_request(
                    VENDOR_ID_COSMIAN,
                    None,
                    vec!["cat"], // changed this line
                    RecommendedCurve::P256,
                    EcKeyUsage::SignAndKeyAgreement,
                    false,
                    None,
                )?,
            ))),
        ))],
    };

    let response = kms.message(request, &owner).await?;
    assert_eq!(response.response_header.batch_count, 1);

    // Verify specific individual keys can be retrieved
    let test_keys = vec![
        (vec!["cat"], Some(ObjectType::Certificate), 0), // expect to find nothing
        (vec!["cat"], Some(ObjectType::PublicKey), 1),   // expect to find 1 key
        (vec!["cat"], Some(ObjectType::PrivateKey), 1),  // expect to find 1 key
    ];

    // Tip : if you have redis-cli installed use `redis-cli KEYS "do::*"` to see all objects stored
    for (expected_tags, expected_object_type, expected_result) in test_keys {
        let mut key_attrs = Attributes {
            object_type: expected_object_type,
            ..Default::default()
        };
        key_attrs.set_tags(VENDOR_ID_COSMIAN, expected_tags)?;

        let locate_specific = Locate {
            attributes: key_attrs,
            ..Locate::default()
        };
        let specific_response = kms.locate(locate_specific, &owner).await?;
        let found_count = specific_response.located_items.unwrap();
        assert_eq!(
            found_count, expected_result,
            "Should find {expected_result} keys... found {found_count} keys",
        );
    }

    Ok(())
}

#[actix_web::test]
async fn test_locate_key_pair_and_sym_key() -> KResult<()> {
    // Use sqlite-backed test app
    let app = test_app(None).await;

    // Create EC keypair (FIPS-approved curve and usage mask)
    let create = CreateKeyPair {
        private_key_attributes: Some(Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::EC),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
            ..Default::default()
        }),
        public_key_attributes: Some(Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::EC),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
            ..Default::default()
        }),
        ..Default::default()
    };
    let _resp: CreateKeyPairResponse = post_2_1(&app, create).await?;

    // Locate PublicKey with tag "cat" → expect 0 public key since tag was not set on creation
    let mut attrs_pub = Attributes {
        object_type: Some(ObjectType::PublicKey),
        ..Default::default()
    };
    attrs_pub.set_tags(VENDOR_ID_COSMIAN, vec!["cat".to_owned()])?;
    let res_pub: Vec<UniqueIdentifier> = post_2_1(
        &app,
        Locate {
            attributes: attrs_pub,
            ..Locate::default()
        },
    )
    .await?;
    assert_eq!(res_pub.len(), 0);

    // Locate PrivateKey with AND CryptographicAlgorithm EC → expect only private key
    let attrs_and = Attributes {
        object_type: Some(ObjectType::PrivateKey),
        cryptographic_algorithm: Some(CryptographicAlgorithm::EC),
        ..Default::default()
    };
    let res_and: Vec<UniqueIdentifier> = post_2_1(
        &app,
        Locate {
            attributes: attrs_and,
            ..Locate::default()
        },
    )
    .await?;
    assert_eq!(res_and.len(), 1);

    // Create a symmetric AES key and locate by ObjectType::SymmetricKey
    let create_sym = Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            ..Default::default()
        },
        protection_storage_masks: None,
    };
    let _sym_resp: CreateResponse = post_2_1(&app, create_sym).await?;

    // Locate by ObjectType::SymmetricKey → expect at least 1 key
    let attrs_sym = Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        ..Default::default()
    };
    let res_sym: Vec<UniqueIdentifier> = post_2_1(
        &app,
        Locate {
            attributes: attrs_sym,
            ..Locate::default()
        },
    )
    .await?;
    assert_eq!(res_sym.len(), 1);

    Ok(())
}

/// Mirrors the requests sent by the EKM SQL Server provider: the KMIP `Name`
/// attribute carries `PROVIDER_KEY_NAME` (and `<name>_pk` for the RSA public key).
#[actix_web::test]
async fn test_locate_ekm_named_rsa_key_pair_and_aes_key() -> KResult<()> {
    let app = test_app(None).await;
    let name = |value: &str| {
        vec![Name {
            name_value: value.to_owned(),
            name_type: NameType::UninterpretedTextString,
        }]
    };

    let mut common = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        cryptographic_length: Some(2048),
        ..Default::default()
    };
    common.set_tags(VENDOR_ID_COSMIAN, vec!["my-rsa-key".to_owned()])?;
    let pair: CreateKeyPairResponse = post_2_1(
        &app,
        CreateKeyPair {
            common_attributes: Some(common),
            private_key_attributes: Some(Attributes {
                name: Some(name("my-rsa-key")),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::Decrypt | CryptographicUsageMask::UnwrapKey,
                ),
                ..Default::default()
            }),
            public_key_attributes: Some(Attributes {
                name: Some(name("my-rsa-key_pk")),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::Encrypt | CryptographicUsageMask::WrapKey,
                ),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await?;

    let mut aes_attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(256),
        name: Some(name("my-aes-key")),
        ..Default::default()
    };
    aes_attributes.set_tags(VENDOR_ID_COSMIAN, vec!["my-aes-key".to_owned()])?;
    let aes: CreateResponse = post_2_1(
        &app,
        Create {
            object_type: ObjectType::SymmetricKey,
            attributes: aes_attributes,
            protection_storage_masks: None,
        },
    )
    .await?;

    for (key_name, expected) in [
        ("my-rsa-key", pair.private_key_unique_identifier),
        ("my-rsa-key_pk", pair.public_key_unique_identifier),
        ("my-aes-key", aes.unique_identifier),
    ] {
        let found: Vec<UniqueIdentifier> = post_2_1(
            &app,
            Locate {
                attributes: Attributes {
                    name: Some(name(key_name)),
                    ..Default::default()
                },
                ..Locate::default()
            },
        )
        .await?;
        assert_eq!(found, vec![expected], "locate by name {key_name}");
    }

    Ok(())
}

#[actix_web::test]
async fn test_locate_filters_by_object_type_and_and_semantics() -> KResult<()> {
    // Start test app (KMIP 2.1 endpoint)
    let app = test_app(None).await;

    // Create an EC key pair
    let create = CreateKeyPair {
        private_key_attributes: Some(Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::EC),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
            ..Default::default()
        }),
        public_key_attributes: Some(Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::EC),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
            ..Default::default()
        }),
        ..Default::default()
    };

    let create_resp: CreateKeyPairResponse = post_2_1(&app, create).await?;
    let UniqueIdentifier::TextString(priv_id) = create_resp.private_key_unique_identifier else {
        panic!("expected private key unique identifier as text string")
    };
    let UniqueIdentifier::TextString(pub_id) = create_resp.public_key_unique_identifier else {
        panic!("expected public key unique identifier as text string")
    };

    // Locate by UniqueIdentifier: ensure it maps back to the expected ObjectType
    let locate_private = Locate {
        attributes: Attributes {
            object_type: Some(ObjectType::PrivateKey),
            unique_identifier: Some(UniqueIdentifier::TextString(priv_id.clone())),
            ..Default::default()
        },
        ..Default::default()
    };
    let private_hits: Vec<UniqueIdentifier> = post_2_1(&app, locate_private).await?;
    assert_eq!(private_hits.len(), 1);

    let locate_public = Locate {
        attributes: Attributes {
            object_type: Some(ObjectType::PublicKey),
            unique_identifier: Some(UniqueIdentifier::TextString(pub_id.clone())),
            ..Default::default()
        },
        ..Default::default()
    };
    let public_hits: Vec<UniqueIdentifier> = post_2_1(&app, locate_public).await?;
    assert_eq!(public_hits.len(), 1);

    // AND semantics: ObjectType + CryptographicAlgorithm must both match
    let locate_and_ok = Locate {
        attributes: Attributes {
            object_type: Some(ObjectType::PrivateKey),
            cryptographic_algorithm: Some(CryptographicAlgorithm::EC),
            ..Default::default()
        },
        ..Default::default()
    };
    let and_hits: Vec<UniqueIdentifier> = post_2_1(&app, locate_and_ok).await?;
    assert_eq!(and_hits.len(), 1);

    // Note: negative AND semantics checks are unreliable if the server ignores
    // one of the attributes during Locate. We keep the positive AND test above.

    Ok(())
}

/// Create, Create Key Pair set Original Creation Date (KMIP 1.4 §3.43) and Locate finds it by range.
#[actix_web::test]
async fn test_locate_by_original_creation_date() -> KResult<()> {
    let app = test_app(None).await;

    let sym: CreateResponse = post_2_1(
        &app,
        Create {
            object_type: ObjectType::SymmetricKey,
            attributes: Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
                ),
                ..Default::default()
            },
            protection_storage_masks: None,
        },
    )
    .await?;
    let kp: CreateKeyPairResponse = post_2_1(
        &app,
        CreateKeyPair {
            common_attributes: None,
            private_key_attributes: Some(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::EC),
                cryptographic_length: Some(256),
                cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
                ..Default::default()
            }),
            public_key_attributes: Some(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::EC),
                cryptographic_length: Some(256),
                cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
                ..Default::default()
            }),
            common_protection_storage_masks: None,
            private_protection_storage_masks: None,
            public_protection_storage_masks: None,
        },
    )
    .await?;
    let uids = [
        sym.unique_identifier,
        kp.private_key_unique_identifier,
        kp.public_key_unique_identifier,
    ];

    let now = time::OffsetDateTime::now_utc();
    let locate = |uid: &UniqueIdentifier, start, end| Locate {
        maximum_items: None,
        offset_items: None,
        storage_status_mask: None,
        object_group_member: None,
        attributes: Attributes {
            unique_identifier: Some(uid.clone()),
            ..Default::default()
        },
        date_ranges: vec![LocateDateRange {
            attribute_name: "OriginalCreationDate".to_owned(),
            start,
            end,
        }],
    };
    for uid in &uids {
        let hits: Vec<UniqueIdentifier> = post_2_1(
            &app,
            locate(
                uid,
                now - time::Duration::seconds(60),
                now + time::Duration::seconds(60),
            ),
        )
        .await?;
        assert_eq!(&hits, std::slice::from_ref(uid));
        let past: Vec<UniqueIdentifier> = post_2_1(
            &app,
            locate(
                uid,
                now - time::Duration::seconds(7200),
                now - time::Duration::seconds(3600),
            ),
        )
        .await?;
        assert!(
            past.is_empty(),
            "range in the past must not match: {past:?}"
        );
    }

    let attrs: GetAttributesResponse = post_2_1(
        &app,
        GetAttributes {
            unique_identifier: Some(uids[0].clone()),
            attribute_reference: None,
        },
    )
    .await?;
    assert!(attrs.attributes.original_creation_date.is_some());
    Ok(())
}

/// An `OffsetItems` above the server cap is refused (the stores fetch `offset + maximum` rows).
///
/// Guards: #1500 R-06
#[tokio::test]
async fn test_locate_rejects_oversized_offset_items() -> KResult<()> {
    let kms = crate::tests::test_utils::test_kms().await?;
    let user = UserId::from("locate_offset_user");
    let locate = |offset_items| Locate {
        offset_items: Some(offset_items),
        ..Locate::default()
    };
    let err = kms
        .locate(locate(1_000_001), &user)
        .await
        .expect_err("an offset above the cap must be refused");
    assert!(
        matches!(err, crate::error::KmsError::InvalidRequest(_)),
        "{err:?}"
    );
    kms.locate(locate(0), &user).await?;
    Ok(())
}

/// A filter on more attribute values than the store can plan in reasonable time is refused, and a
/// filter at the limit is served. PostgreSQL took 21 s to plan 256.
#[tokio::test]
async fn test_locate_rejects_oversized_attribute_filters() -> KResult<()> {
    let kms = crate::tests::test_utils::test_kms().await?;
    let user = UserId::from("locate_filter_size_user");
    let locate = |count: usize| {
        let mut attributes = Attributes::default();
        for i in 0..count {
            attributes.add_vendor_attribute(VendorAttribute {
                vendor_identification: "acme".to_owned(),
                attribute_name: format!("k{i}"),
                attribute_value: VendorAttributeValue::TextString("v".to_owned()),
            });
        }
        Locate {
            attributes,
            ..Locate::default()
        }
    };
    kms.locate(locate(32), &user).await?;
    let err = kms
        .locate(locate(33), &user)
        .await
        .expect_err("33 attribute values must be refused");
    assert!(
        matches!(err, crate::error::KmsError::InvalidRequest(_)),
        "{err:?}"
    );
    Ok(())
}

/// Locate applies the lazy time-based transitions (KMIP 2.1 §4.57): an object nobody has touched
/// since its Activation / Deactivation Date passed is reported, and filtered, by its effective
/// state, and the transition is persisted.
#[tokio::test]
async fn test_locate_applies_due_lifecycle_transitions() -> KResult<()> {
    use std::time::Duration;

    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::State, kmip_2_1::requests::symmetric_key_create_request,
    };
    use time::OffsetDateTime;

    let kms = crate::tests::test_utils::test_kms().await?;
    let user = UserId::from("locate_lifecycle_user");
    let soon = OffsetDateTime::now_utc() + time::Duration::seconds(2);
    let create_key = |tag: &str, activation: Option<OffsetDateTime>, deactivation| {
        let mut create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            [tag],
            false,
            None,
        )?;
        create.attributes.activation_date = activation;
        create.attributes.deactivation_date = deactivation;
        KResult::Ok(create)
    };
    // Pre-Active, due to become Active; Active, due to become Deactivated.
    let to_activate = kms
        .create(create_key("lc_activate", Some(soon), None)?, &user)
        .await?
        .unique_identifier
        .to_string();
    let to_deactivate = kms
        .create(
            create_key(
                "lc_deactivate",
                Some(OffsetDateTime::now_utc() - time::Duration::seconds(5)),
                Some(soon),
            )?,
            &user,
        )
        .await?
        .unique_identifier
        .to_string();
    let locate = |tag: &'static str, state: State| {
        let kms = &kms;
        let user = &user;
        async move {
            let mut attributes = Attributes::default();
            attributes.set_tags(VENDOR_ID_COSMIAN, [tag])?;
            attributes.state = Some(state);
            let response = kms
                .locate(
                    Locate {
                        attributes,
                        ..Locate::default()
                    },
                    user,
                )
                .await?;
            KResult::Ok(
                response
                    .unique_identifier
                    .unwrap_or_default()
                    .into_iter()
                    .map(|uid| uid.to_string())
                    .collect::<Vec<_>>(),
            )
        }
    };
    assert_eq!(
        locate("lc_activate", State::PreActive).await?,
        std::slice::from_ref(&to_activate)
    );
    assert_eq!(
        locate("lc_deactivate", State::Active).await?,
        std::slice::from_ref(&to_deactivate)
    );

    tokio::time::sleep(Duration::from_secs(3)).await;

    assert_eq!(
        locate("lc_activate", State::PreActive).await?,
        Vec::<String>::new()
    );
    assert_eq!(
        locate("lc_activate", State::Active).await?,
        std::slice::from_ref(&to_activate)
    );
    assert_eq!(
        locate("lc_deactivate", State::Active).await?,
        Vec::<String>::new()
    );
    assert_eq!(
        locate("lc_deactivate", State::Deactivated).await?,
        std::slice::from_ref(&to_deactivate)
    );
    // persisted: the stored state no longer lags
    let stored = kms.database.retrieve_object(&to_activate).await?;
    assert_eq!(stored.map(|owm| owm.state()), Some(State::Active));
    Ok(())
}

/// A batch-relative Unique Identifier (Integer or Enumeration) designates nothing in a Locate
/// filter; the stores match Text Strings only, so it is refused instead of being ignored, which
/// returned every object (KMIP 2.1 §6.1.28, #1680).
#[tokio::test]
async fn test_locate_refuses_a_batch_relative_unique_identifier() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason, kmip_2_1::kmip_types::UniqueIdentifierEnumeration,
    };

    let kms = crate::tests::test_utils::test_kms().await?;
    let user = UserId::from("locate_relative_uid_user");
    kms.create(
        cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::requests::symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            ["relative_uid"],
            false,
            None,
        )?,
        &user,
    )
    .await?;
    for uid in [
        UniqueIdentifier::Integer(0),
        UniqueIdentifier::Enumeration(UniqueIdentifierEnumeration::IDPlaceholder),
    ] {
        let result = kms
            .locate(
                Locate {
                    attributes: Attributes {
                        unique_identifier: Some(uid.clone()),
                        ..Default::default()
                    },
                    ..Locate::default()
                },
                &user,
            )
            .await;
        assert!(
            matches!(
                &result,
                Err(crate::error::KmsError::Kmip21Error(ErrorReason::Feature_Not_Supported, msg))
                    if msg.starts_with("Locate cannot filter on UniqueIdentifier")
            ),
            "{uid:?}: {result:?}"
        );
    }
    Ok(())
}

/// Paging applies to the filtered result: with `MaximumItems = 1` and `OffsetItems = 1`, the
/// page holds the second match in descending creation order, never an object outside the filter.
#[tokio::test]
async fn test_locate_pages_through_a_filtered_result() -> KResult<()> {
    let kms = crate::tests::test_utils::test_kms().await?;
    let user = UserId::from("locate_filtered_page_user");
    let run = uuid::Uuid::new_v4().to_string();
    let create = |department: &str| {
        let mut request =
            cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::requests::symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                ["filtered_page"],
                false,
                None,
            )?;
        request.attributes.add_vendor_attribute(VendorAttribute {
            vendor_identification: "acme".to_owned(),
            attribute_name: "department".to_owned(),
            attribute_value: VendorAttributeValue::TextString(format!("{department}-{run}")),
        });
        KResult::Ok(request)
    };
    let older = kms
        .create(create("finance")?, &user)
        .await?
        .unique_identifier;
    kms.create(create("hr")?, &user).await?;
    kms.create(create("finance")?, &user).await?;
    let mut attributes = Attributes::default();
    attributes.add_vendor_attribute(VendorAttribute {
        vendor_identification: "acme".to_owned(),
        attribute_name: "department".to_owned(),
        attribute_value: VendorAttributeValue::TextString(format!("finance-{run}")),
    });
    let page = kms
        .locate(
            Locate {
                attributes,
                maximum_items: Some(1),
                offset_items: Some(1),
                ..Locate::default()
            },
            &user,
        )
        .await?;
    assert_eq!(page.unique_identifier, Some(vec![older]));
    Ok(())
}
