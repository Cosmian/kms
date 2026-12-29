use cosmian_logger::{info, log_init};
use num_bigint_dig::BigInt;

use crate::{
    SafeBigInt, SensitiveBytes,
    kmip_0::{
        kmip_messages::{RequestMessage, RequestMessageBatchItemVersioned},
        kmip_types::{CredentialType, CredentialValue, CryptographicUsageMask},
    },
    kmip_1_4::{
        kmip_attributes::Attribute,
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue, TemplateAttribute},
        kmip_objects::{Object, PrivateKey, SymmetricKey},
        kmip_operations::Locate,
        kmip_types::{
            CryptographicAlgorithm, CryptographicDomainParameters, KeyFormatType, Name, NameType,
            ObjectGroupMember, RecommendedCurve, StorageStatusMask,
        },
    },
    ttlv::{from_ttlv, to_ttlv},
};

#[test]
fn test_template_attributes() {
    log_init(option_env!("RUST_LOG"));

    let template_attribute = TemplateAttribute {
        attribute: Some(vec![
            Attribute::Name(Name {
                name_value: "TestName".to_owned(),
                name_type: NameType::UninterpretedTextString,
            }),
            Attribute::Name(Name {
                name_value: "http://localhost".to_owned(),
                name_type: NameType::URI,
            }),
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::ECDH),
            Attribute::CryptographicLength(128),
            Attribute::CryptographicDomainParameters(CryptographicDomainParameters {
                qlength: Some(256),
                recommended_curve: Some(RecommendedCurve::P256),
            }),
            Attribute::CryptographicUsageMask(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
        ]),
    };

    let ttlv = to_ttlv(&template_attribute).expect("Failed to convert TemplateAttribute to TTLV");
    info!("TTLV: {:#?}", ttlv);

    // Deserialize the TTLV back to TemplateAttribute
    let deserialized_template_attribute: TemplateAttribute =
        from_ttlv(&ttlv).expect("Failed to deserialize TTLV");

    info!(
        "Deserialized TemplateAttribute: {:#?}",
        deserialized_template_attribute
    );
    assert_eq!(
        template_attribute, deserialized_template_attribute,
        "Deserialized TemplateAttribute does not match the original"
    );
}

#[test]
fn test_object_raw() {
    log_init(option_env!("RUST_LOG"));

    let object = Object::SymmetricKey(SymmetricKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(SensitiveBytes::from(vec![0x01, 0x02, 0x03])),
                attribute: None,
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    });

    let ttlv = to_ttlv(&object).expect("Failed to convert Object to TTLV");
    info!("TTLV: {:#?}", ttlv);

    // Deserialize the TTLV back to Object
    let deserialized_object: Object = from_ttlv(&ttlv).expect("Failed to deserialize TTLV");

    info!("Deserialized Object: {:#?}", deserialized_object);
    assert_eq!(
        object, deserialized_object,
        "Deserialized Object does not match the original"
    );

    // JSON Serde
    let json = serde_json::to_string_pretty(&object).expect("Failed to serialize to JSON");
    info!("JSON: {}", json);
    let deserialized_object_json: Object =
        serde_json::from_str(&json).expect("Failed to deserialize from JSON");
    assert_eq!(
        object, deserialized_object_json,
        "Deserialized Object from JSON does not match the original"
    );
}

#[test]
fn test_object_structured_sym() {
    log_init(option_env!("RUST_LOG"));
    let object = Object::SymmetricKey(SymmetricKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::TransparentSymmetricKey,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentSymmetricKey {
                    key: SensitiveBytes::from(vec![0x01, 0x02, 0x03]),
                },
                attribute: None,
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    });

    let ttlv = to_ttlv(&object).expect("Failed to convert Object to TTLV");
    info!("TTLV: {:#?}", ttlv);

    // Deserialize the TTLV back to Object
    let deserialized_object: Object = from_ttlv(&ttlv).expect("Failed to deserialize TTLV");

    info!("Deserialized Object: {:#?}", deserialized_object);
    assert_eq!(
        object, deserialized_object,
        "Deserialized Object does not match the original"
    );

    // JSON Serde
    let json = serde_json::to_string_pretty(&object).expect("Failed to serialize to JSON");
    info!("JSON: {}", json);
    let deserialized_object_json: Object =
        serde_json::from_str(&json).expect("Failed to deserialize from JSON");
    assert_eq!(
        object, deserialized_object_json,
        "Deserialized Object from JSON does not match the original"
    );
}

/// Regression test for GitHub issue #824 (`FortiOS` 7.6.0 / `FortiGate` 40F support).
///
/// `FortiGate` sends KMIP 1.0 binary requests where credentials are nested correctly per spec:
///   `RequestHeader { ... Authentication { Credential { CredentialType, CredentialValue } } ... }`
///
/// The old code modelled `authentication: Option<Vec<Credential>>` which caused the TTLV
/// deserializer to look for `CredentialType` as a direct child of `Authentication`, skipping
/// the `Credential` wrapper and failing with `missing field 'CredentialType'`.
///
/// The fix adds an `Authentication` wrapper struct so the deserialization matches the wire
/// format: `Authentication { credential: Vec<Credential> }`.
#[test]
fn test_kmip_1_0_authentication_fortigate() {
    use crate::ttlv::{KmipEnumerationVariant, TTLV, TTLValue, from_ttlv};

    log_init(option_env!("RUST_LOG"));

    // Build a minimal TTLV structure that mirrors what FortiGate 40F sends over the KMIP
    // socket (port 5696):
    // RequestMessage {
    //   RequestHeader {
    //     ProtocolVersion { Major=1, Minor=0 }
    //     Authentication {
    //       Credential {
    //         CredentialType = UsernameAndPassword (0x1)
    //         CredentialValue { Username="fg-client", Password="password" }
    //       }
    //     }
    //     BatchCount = 1
    //   }
    //   BatchItem {
    //     Operation = Locate (0x8)
    //     RequestPayload { }
    //   }
    // }
    let ttlv = TTLV {
        tag: "RequestMessage".into(),
        value: TTLValue::Structure(vec![
            TTLV {
                tag: "RequestHeader".into(),
                value: TTLValue::Structure(vec![
                    TTLV {
                        tag: "ProtocolVersion".into(),
                        value: TTLValue::Structure(vec![
                            TTLV {
                                tag: "ProtocolVersionMajor".into(),
                                value: TTLValue::Integer(1),
                            },
                            TTLV {
                                tag: "ProtocolVersionMinor".into(),
                                value: TTLValue::Integer(0),
                            },
                        ]),
                    },
                    TTLV {
                        tag: "Authentication".into(),
                        value: TTLValue::Structure(vec![TTLV {
                            tag: "Credential".into(),
                            value: TTLValue::Structure(vec![
                                TTLV {
                                    tag: "CredentialType".into(),
                                    value: TTLValue::Enumeration(KmipEnumerationVariant {
                                        value: 0x0000_0001, // UsernameAndPassword
                                        name: "".into(),
                                    }),
                                },
                                TTLV {
                                    tag: "CredentialValue".into(),
                                    value: TTLValue::Structure(vec![
                                        TTLV {
                                            tag: "Username".into(),
                                            value: TTLValue::TextString("fg-client".to_owned()),
                                        },
                                        TTLV {
                                            tag: "Password".into(),
                                            value: TTLValue::TextString("password".to_owned()),
                                        },
                                    ]),
                                },
                            ]),
                        }]),
                    },
                    TTLV {
                        tag: "BatchCount".into(),
                        value: TTLValue::Integer(1),
                    },
                ]),
            },
            TTLV {
                tag: "BatchItem".into(),
                value: TTLValue::Structure(vec![
                    TTLV {
                        tag: "Operation".into(),
                        value: TTLValue::Enumeration(KmipEnumerationVariant {
                            value: 0x0000_0008, // Locate
                            name: "Locate".into(),
                        }),
                    },
                    TTLV {
                        tag: "RequestPayload".into(),
                        value: TTLValue::Structure(vec![]),
                    },
                ]),
            },
        ]),
    };

    let req: RequestMessage = from_ttlv(&ttlv).expect(
        "Failed to parse KMIP 1.0 RequestMessage with Authentication — FortiGate regression",
    );

    let auth = req
        .request_header
        .authentication
        .expect("Authentication should be present");
    assert_eq!(auth.credential.len(), 1, "Expected exactly one Credential");
    let cred = &auth.credential[0];
    assert_eq!(
        cred.credential_type,
        CredentialType::UsernameAndPassword,
        "CredentialType should be UsernameAndPassword"
    );
    assert!(
        matches!(
            &cred.credential_value,
            CredentialValue::UsernameAndPassword { username, password }
            if username == "fg-client" && password.as_deref() == Some("password")
        ),
        "CredentialValue mismatch: {:?}",
        cred.credential_value
    );
    assert_eq!(
        req.request_header.protocol_version.protocol_version_major,
        1
    );
    assert_eq!(
        req.request_header.protocol_version.protocol_version_minor,
        0
    );
    assert_eq!(req.request_header.batch_count, 1);
    assert_eq!(req.batch_item.len(), 1);
    let RequestMessageBatchItemVersioned::V14(item) = &req.batch_item[0] else {
        panic!("Expected a KMIP 1.4 batch item for protocol version 1.x");
    };
    assert_eq!(
        item.operation,
        crate::kmip_1_4::kmip_types::OperationEnumeration::Locate
    );
}

#[test]
fn test_object_structured_rsa() {
    log_init(option_env!("RUST_LOG"));
    // log_init(Some("trace"));
    let object = Object::PrivateKey(PrivateKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::TransparentRSAPrivateKey,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentRSAPrivateKey {
                    modulus: Box::new(BigInt::from(1)),
                    private_exponent: Some(Box::new(SafeBigInt::from(BigInt::from(1)))),
                    public_exponent: Some(Box::new(BigInt::from(u128::MAX))),
                    p: Some(Box::new(SafeBigInt::from(BigInt::from(2)))),
                    q: Some(Box::new(SafeBigInt::from(BigInt::from(3)))),
                    prime_exponent_p: Some(Box::new(SafeBigInt::from(BigInt::from(4)))),
                    prime_exponent_q: Some(Box::new(SafeBigInt::from(BigInt::from(5)))),
                    crt_coefficient: Some(Box::new(SafeBigInt::from(BigInt::from(6)))),
                },
                attribute: None,
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    });

    let ttlv = to_ttlv(&object).expect("Failed to convert Object to TTLV");
    info!("TTLV: {:#?}", ttlv);

    // Deserialize the TTLV back to Object
    let deserialized_object: Object = from_ttlv(&ttlv).expect("Failed to deserialize TTLV");

    info!("Deserialized Object: {:#?}", deserialized_object);
    assert_eq!(
        object, deserialized_object,
        "Deserialized Object does not match the original"
    );

    // JSON Serde
    let json = serde_json::to_string_pretty(&object).expect("Failed to serialize to JSON");
    info!("JSON: {}", json);
    let deserialized_object_json: Object =
        serde_json::from_str(&json).expect("Failed to deserialize from JSON");
    assert_eq!(
        object, deserialized_object_json,
        "Deserialized Object from JSON does not match the original"
    );
}

/// Regression test for GitHub issue #824 — Locate name filter silently dropped for
/// `FortiGate` 40F clients.
///
/// `FortiGate` (`FortiOS` 7.6, KMIP 1.0/1.1 binary protocol) wraps its `Attribute` filter
/// list inside a `TemplateAttribute` structure within the `RequestPayload`, rather than
/// placing `Attribute` items directly at the payload level as KMIP 1.4 normally does.
///
/// Without the `template_attribute` field on `kmip_1_4::Locate`, the TTLV deserializer
/// silently discards the wrapper and `locate.attribute` remains `None`.  As a result
/// every Locate matched all objects owned by the user and `MaximumItems=1` always
/// returned the same (first) key regardless of the `Name` filter requested.
///
/// This test verifies that:
/// 1. A `Locate` struct with `template_attribute` round-trips through TTLV.
/// 2. The `From<Locate> for kmip_2_1::Locate` conversion merges the template attribute
///    filters into the KMIP 2.1 `Attributes`, so the server can perform name-based
///    filtering correctly.
#[test]
fn test_locate_template_attribute_fortigate() {
    log_init(option_env!("RUST_LOG"));

    let key_name = "fg2-local-id-test-key";

    // Simulate a FortiGate-style KMIP 1.0/1.1 Locate where filter attributes are
    // wrapped in a TemplateAttribute instead of placed directly in the payload.
    let locate_1_4 = Locate {
        maximum_items: Some(1),
        offset_items: Some(1),
        storage_status_mask: Some(
            StorageStatusMask::OnlineStorage | StorageStatusMask::ArchivalStorage,
        ),
        object_group_member: Some(ObjectGroupMember::GroupMemberFresh),
        attribute: None, // no direct attributes — name filter arrives via TemplateAttribute
        template_attribute: Some(TemplateAttribute {
            attribute: Some(vec![Attribute::Name(Name {
                name_value: key_name.to_owned(),
                name_type: NameType::UninterpretedTextString,
            })]),
        }),
    };

    // Verify the struct round-trips through TTLV correctly.
    let ttlv = to_ttlv(&locate_1_4).expect("Failed to serialize Locate to TTLV");
    info!("Locate TTLV: {:#?}", ttlv);
    let deserialized: Locate = from_ttlv(&ttlv).expect("Failed to deserialize Locate from TTLV");
    // KMIP 1.4 Storage Status Mask is an Integer bit mask: a combined value must survive.
    assert_eq!(
        deserialized.storage_status_mask,
        locate_1_4.storage_status_mask
    );

    let ta = deserialized
        .template_attribute
        .expect("TemplateAttribute should survive the TTLV round-trip");
    let attrs = ta
        .attribute
        .expect("TemplateAttribute.attribute should be present");
    assert_eq!(attrs.len(), 1, "Expected exactly one filter attribute");
    let Attribute::Name(name_attr) = &attrs[0] else {
        panic!("Expected Name attribute, got {:?}", attrs[0]);
    };
    assert_eq!(name_attr.name_value, key_name);
    assert_eq!(name_attr.name_type, NameType::UninterpretedTextString);

    // Verify the From conversion merges TemplateAttribute attributes into KMIP 2.1.
    let locate_2_1: crate::kmip_2_1::kmip_operations::Locate = locate_1_4.into();
    let names = locate_2_1
        .attributes
        .name
        .expect("KMIP 2.1 Locate.attributes.name should contain the Name filter");
    assert_eq!(locate_2_1.offset_items, Some(1));
    assert!(matches!(
        locate_2_1.storage_status_mask.as_ref(),
        Some(mask) if mask.contains(crate::kmip_2_1::kmip_types::StorageStatusMask::OnlineStorage)
    ));
    assert_eq!(
        locate_2_1.object_group_member,
        Some(crate::kmip_2_1::kmip_types::ObjectGroupMember::Group_Member_Fresh)
    );
    assert!(
        names.iter().any(|n| n.name_value == key_name),
        "KMIP 2.1 Attributes.name should contain '{key_name}'; got: {names:?}"
    );
}

/// KMIP 1.4 §4.9: two instances of one Date attribute in a Locate are an inclusive range; they
/// become a `LocateDateRange` of the KMIP 2.1 request, and a single instance stays an equality.
#[test]
fn test_locate_1_4_date_range_conversion() {
    use time::OffsetDateTime;

    let ts = |secs| OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let locate_1_4 = Locate {
        maximum_items: None,
        offset_items: None,
        storage_status_mask: None,
        object_group_member: None,
        attribute: Some(vec![
            Attribute::ActivationDate(ts(1_000)),
            Attribute::ActivationDate(ts(2_000)),
            Attribute::ProcessStartDate(ts(500)),
        ]),
        template_attribute: None,
    };
    let locate_2_1: crate::kmip_2_1::kmip_operations::Locate = locate_1_4.into();
    assert_eq!(locate_2_1.date_ranges.len(), 1);
    assert_eq!(locate_2_1.date_ranges[0].attribute_name, "ActivationDate");
    assert_eq!(locate_2_1.date_ranges[0].start, ts(1_000));
    assert_eq!(locate_2_1.date_ranges[0].end, ts(2_000));
    assert_eq!(locate_2_1.attributes.activation_date, None);
    assert_eq!(locate_2_1.attributes.process_start_date, Some(ts(500)));
}

/// Test that KMIP 1.4 `CreateSplitKey` round-trips through TTLV serialization and that
/// the 1.4→2.1 `From` conversion preserves all mandatory fields.
#[test]
fn test_create_split_key_1_4_serialization_and_conversion() {
    use crate::kmip_1_4::{
        kmip_operations::CreateSplitKey,
        kmip_types::{ObjectType, SplitKeyMethod},
    };

    let req = CreateSplitKey {
        object_type: ObjectType::SymmetricKey,
        unique_identifier: Some("my-secret-key".to_owned()),
        split_key_parts: 3,
        split_key_threshold: 2,
        split_key_method: SplitKeyMethod::PolynomialSharingPrimeField,
        prime_field_size: Some(num_bigint_dig::BigInt::from(257_u32)),
        template_attribute: None,
    };

    // Serialise to TTLV and back.
    let ttlv = to_ttlv(&req).expect("CreateSplitKey: TTLV serialization failed");
    let roundtrip: CreateSplitKey =
        from_ttlv(&ttlv).expect("CreateSplitKey: TTLV deserialization failed");
    assert_eq!(roundtrip.split_key_parts, 3);
    assert_eq!(roundtrip.split_key_threshold, 2);
    assert_eq!(
        roundtrip.unique_identifier,
        Some("my-secret-key".to_owned())
    );
    assert_eq!(
        roundtrip.prime_field_size,
        Some(num_bigint_dig::BigInt::from(257_u32))
    );

    // 1.4 → 2.1 conversion.
    let req_2_1: crate::kmip_2_1::kmip_operations::CreateSplitKey = req.into();
    assert_eq!(req_2_1.split_key_parts, 3);
    assert_eq!(req_2_1.split_key_threshold, 2);
    assert_eq!(
        req_2_1.unique_identifier,
        Some(crate::kmip_2_1::kmip_types::UniqueIdentifier::TextString(
            "my-secret-key".to_owned()
        ))
    );
    assert_eq!(
        req_2_1.prime_field_size,
        Some(num_bigint_dig::BigInt::from(257_u32))
    );
}

/// Test that a missing `unique_identifier` in KMIP 1.4 `CreateSplitKey` is mapped to
/// `None` in the 2.1 conversion (server handles absence per spec).
#[test]
fn test_create_split_key_1_4_no_uid_conversion() {
    use crate::kmip_1_4::{
        kmip_operations::CreateSplitKey,
        kmip_types::{ObjectType, SplitKeyMethod},
    };

    let req = CreateSplitKey {
        object_type: ObjectType::SymmetricKey,
        unique_identifier: None,
        split_key_parts: 5,
        split_key_threshold: 3,
        split_key_method: SplitKeyMethod::PolynomialSharingGf28,
        prime_field_size: None,
        template_attribute: None,
    };

    let req_2_1: crate::kmip_2_1::kmip_operations::CreateSplitKey = req.into();
    assert_eq!(
        req_2_1.unique_identifier, None,
        "missing UID should map to None"
    );
}

/// Test that KMIP 1.4 `JoinSplitKey` round-trips through TTLV and that the 1.4→2.1
/// `From` conversion preserves all UIDs and the object type.
#[test]
fn test_derive_key_1_4_single_identifier_round_trip() {
    use crate::{
        kmip_0::kmip_types::HashingAlgorithm,
        kmip_1_4::{
            kmip_attributes::Attribute,
            kmip_data_structures::{
                CryptographicParameters, DerivationParameters, TemplateAttribute,
            },
            kmip_operations::DeriveKey,
            kmip_types::{DerivationMethod, ObjectType},
        },
        ttlv::{from_ttlv, to_ttlv},
    };

    let request = DeriveKey::new_single_base(
        ObjectType::SecretData,
        "base-key",
        DerivationMethod::PBKDF2,
        Some(DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            salt: Some(b"salt".to_vec().into()),
            iteration_count: Some(10_000),
            ..DerivationParameters::default()
        }),
        Some(TemplateAttribute {
            attribute: Some(vec![
                Attribute::ObjectType(ObjectType::SecretData),
                Attribute::CryptographicLength(256),
            ]),
        }),
    );

    let ttlv = to_ttlv(&request).expect("DeriveKey 1.4 TTLV serialization failed");
    let ttlv_roundtrip: DeriveKey =
        from_ttlv(&ttlv).expect("DeriveKey 1.4 TTLV deserialization failed");
    assert!(ttlv_roundtrip == request);

    let json = serde_json::to_string_pretty(&request).expect("DeriveKey 1.4 JSON serialization");
    let json_roundtrip: DeriveKey =
        serde_json::from_str(&json).expect("DeriveKey 1.4 JSON deserialization");
    assert!(json_roundtrip == request);

    let request_2_1: crate::kmip_2_1::kmip_operations::DeriveKey = request.into();
    assert_eq!(request_2_1.object_unique_identifier.len(), 1);
    assert_eq!(
        request_2_1.object_type,
        crate::kmip_2_1::kmip_objects::ObjectType::SecretData
    );
}

#[test]
fn test_derive_key_1_4_repeated_identifiers_round_trip_and_conversion_order() {
    use crate::{
        kmip_1_4::{
            kmip_attributes::Attribute, kmip_data_structures::TemplateAttribute,
            kmip_operations::DeriveKey, kmip_types::ObjectType,
        },
        ttlv::{from_ttlv, to_ttlv},
    };

    let request = DeriveKey::new_asymmetric(
        ObjectType::SecretData,
        "private-key",
        "peer-public-key",
        None,
        Some(TemplateAttribute {
            attribute: Some(vec![
                Attribute::ObjectType(ObjectType::SecretData),
                Attribute::CryptographicLength(256),
            ]),
        }),
    );

    let ttlv = to_ttlv(&request).expect("DeriveKey 1.4 TTLV serialization failed");
    let ttlv_roundtrip: DeriveKey =
        from_ttlv(&ttlv).expect("DeriveKey 1.4 TTLV deserialization failed");
    assert_eq!(ttlv_roundtrip.unique_identifier, request.unique_identifier);

    let json = serde_json::to_string_pretty(&request).expect("DeriveKey 1.4 JSON serialization");
    let json_roundtrip: DeriveKey =
        serde_json::from_str(&json).expect("DeriveKey 1.4 JSON deserialization");
    assert_eq!(json_roundtrip.unique_identifier, request.unique_identifier);

    let request_2_1: crate::kmip_2_1::kmip_operations::DeriveKey = request.into();
    assert_eq!(request_2_1.object_unique_identifier.len(), 2);
    assert_eq!(
        request_2_1.object_unique_identifier[0].to_string(),
        "private-key".to_owned()
    );
    assert_eq!(
        request_2_1.object_unique_identifier[1].to_string(),
        "peer-public-key".to_owned()
    );
}

#[test]
fn test_join_split_key_1_4_serialization_and_conversion() {
    use crate::kmip_1_4::{kmip_operations::JoinSplitKey, kmip_types::ObjectType};

    let req = JoinSplitKey {
        object_type: ObjectType::SecretData,
        unique_identifier: vec!["share-1".to_owned(), "share-2".to_owned()],
        secret_data_type: Some(crate::kmip_0::kmip_types::SecretDataType::Seed),
        template_attribute: None,
    };

    // Serialise to TTLV and back.
    let ttlv = to_ttlv(&req).expect("JoinSplitKey: TTLV serialization failed");
    let roundtrip: JoinSplitKey =
        from_ttlv(&ttlv).expect("JoinSplitKey: TTLV deserialization failed");
    assert_eq!(roundtrip.unique_identifier.len(), 2);
    assert_eq!(roundtrip.unique_identifier[0], "share-1");
    assert_eq!(roundtrip.unique_identifier[1], "share-2");

    // 1.4 → 2.1 conversion.
    let req_2_1: crate::kmip_2_1::kmip_operations::JoinSplitKey = req.into();
    assert_eq!(
        req_2_1.object_type,
        crate::kmip_2_1::kmip_objects::ObjectType::SecretData
    );
    assert_eq!(req_2_1.unique_identifier.len(), 2);
    assert_eq!(
        req_2_1.unique_identifier[0],
        crate::kmip_2_1::kmip_types::UniqueIdentifier::TextString("share-1".to_owned())
    );
    assert_eq!(
        req_2_1.secret_data_type,
        Some(crate::kmip_0::kmip_types::SecretDataType::Seed)
    );
}

/// Test that `CreateSplitKeyResponse` 2.1→1.4 `TryFrom` preserves share UIDs.
#[test]
fn test_create_split_key_response_conversion_2_1_to_1_4() {
    use crate::{
        kmip_1_4::kmip_operations::CreateSplitKeyResponse,
        kmip_2_1::{
            kmip_operations::CreateSplitKeyResponse as Resp21, kmip_types::UniqueIdentifier,
        },
    };

    let resp_2_1 = Resp21 {
        unique_identifier: vec![
            UniqueIdentifier::TextString("share-a".to_owned()),
            UniqueIdentifier::TextString("share-b".to_owned()),
            UniqueIdentifier::TextString("share-c".to_owned()),
        ],
    };

    let resp_1_4: CreateSplitKeyResponse = resp_2_1.try_into().expect("conversion failed");
    assert_eq!(resp_1_4.unique_identifier.len(), 3);
    assert_eq!(resp_1_4.unique_identifier[0], "share-a");
    assert_eq!(resp_1_4.unique_identifier[2], "share-c");
}

/// KMIP 1.4 §4.22 / §4.23: Archive and Recover with and without a Unique Identifier (ID
/// Placeholder) survive binary TTLV and convert to their KMIP 2.1 operation.
#[test]
fn test_archive_recover_1_4_round_trip_and_conversion() {
    use crate::{
        kmip_1_4::kmip_operations::{Archive, Operation, Recover},
        kmip_2_1::{kmip_operations as op21, kmip_types::UniqueIdentifier},
        ttlv::{KmipFlavor, TTLV},
    };

    fn binary_round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(value: &T) -> T {
        let mut ttlv = to_ttlv(value).unwrap();
        // A request payload is encoded under the `RequestPayload` tag in a message.
        ttlv.tag = "RequestPayload".into();
        let bytes = ttlv.to_bytes(KmipFlavor::Kmip1).unwrap();
        from_ttlv(&TTLV::from_bytes(&bytes, KmipFlavor::Kmip1).unwrap()).unwrap()
    }

    for uid in [Some("uid-1".to_owned()), None] {
        let expected = uid.clone().map(UniqueIdentifier::TextString);

        let archive = binary_round_trip(&Archive {
            unique_identifier: uid.clone(),
        });
        assert_eq!(archive.unique_identifier, uid);
        assert_eq!(
            op21::Operation::try_from(Operation::Archive(archive)).unwrap(),
            op21::Operation::Archive(op21::Archive {
                unique_identifier: expected.clone(),
            })
        );

        let recover = binary_round_trip(&Recover {
            unique_identifier: uid.clone(),
        });
        assert_eq!(recover.unique_identifier, uid);
        assert_eq!(
            op21::Operation::try_from(Operation::Recover(recover)).unwrap(),
            op21::Operation::Recover(op21::Recover {
                unique_identifier: expected,
            })
        );
    }
}

/// KMIP 1.4 §4.18: the Get Usage Allocation request carries a Usage Limits Count (Long
/// Integer) and converts to KMIP 2.1.
#[test]
fn test_get_usage_allocation_1_4_payload_and_conversion() {
    use crate::{
        kmip_1_4::kmip_operations::{GetUsageAllocation, Operation},
        kmip_2_1::{kmip_operations as op21, kmip_types::UniqueIdentifier},
        ttlv::{KmipFlavor, TTLV, TTLValue},
    };

    let payload = TTLV {
        tag: "RequestPayload".into(),
        value: TTLValue::Structure(vec![
            TTLV {
                tag: "UniqueIdentifier".into(),
                value: TTLValue::TextString("uid-1".to_owned()),
            },
            TTLV {
                tag: "UsageLimitsCount".into(),
                value: TTLValue::LongInteger(10),
            },
        ]),
    };
    let bytes = payload.to_bytes(KmipFlavor::Kmip1).unwrap();
    let request: GetUsageAllocation =
        from_ttlv(&TTLV::from_bytes(&bytes, KmipFlavor::Kmip1).unwrap()).unwrap();
    assert_eq!(request.unique_identifier.as_deref(), Some("uid-1"));
    assert_eq!(request.usage_limits_count, 10);
    assert_eq!(
        op21::Operation::try_from(Operation::GetUsageAllocation(request)).unwrap(),
        op21::Operation::GetUsageAllocation(op21::GetUsageAllocation {
            unique_identifier: Some(UniqueIdentifier::TextString("uid-1".to_owned())),
            usage_limits_count: 10,
        })
    );

    // The Unique Identifier may be omitted (ID Placeholder).
    let without_uid: GetUsageAllocation = from_ttlv(&TTLV {
        tag: "RequestPayload".into(),
        value: TTLValue::Structure(vec![TTLV {
            tag: "UsageLimitsCount".into(),
            value: TTLValue::LongInteger(1),
        }]),
    })
    .unwrap();
    assert_eq!(without_uid.unique_identifier, None);
}

/// The KMIP 2.1 Archive, Recover and Get Usage Allocation responses convert to KMIP 1.4.
#[test]
fn test_archive_recover_usage_allocation_responses_2_1_to_1_4() {
    use crate::{
        kmip_1_4::kmip_operations::Operation,
        kmip_2_1::{kmip_operations as op21, kmip_types::UniqueIdentifier},
    };

    let uid = || UniqueIdentifier::TextString("uid-1".to_owned());
    let check = |op: op21::Operation| match Operation::try_from(op).unwrap() {
        Operation::ArchiveResponse(r) => r.unique_identifier,
        Operation::RecoverResponse(r) => r.unique_identifier,
        Operation::GetUsageAllocationResponse(r) => r.unique_identifier,
        other => panic!("unexpected KMIP 1.4 operation {other}"),
    };
    for (op, name) in [
        (
            op21::Operation::ArchiveResponse(op21::ArchiveResponse {
                unique_identifier: uid(),
            }),
            "ArchiveResponse",
        ),
        (
            op21::Operation::RecoverResponse(op21::RecoverResponse {
                unique_identifier: uid(),
            }),
            "RecoverResponse",
        ),
        (
            op21::Operation::GetUsageAllocationResponse(op21::GetUsageAllocationResponse {
                unique_identifier: uid(),
            }),
            "GetUsageAllocationResponse",
        ),
    ] {
        let converted = Operation::try_from(op.clone()).unwrap();
        assert_eq!(<&'static str>::from(&converted), name);
        assert_eq!(check(op), "uid-1");
    }
}
