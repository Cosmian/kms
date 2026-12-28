use cosmian_logger::{debug, info, log_init, trace};
use num_bigint_dig::BigInt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use time::OffsetDateTime;

use crate::{
    SafeBigInt, SensitiveBytes,
    error::{KmipError, result::KmipResult},
    kmip_0::{
        kmip_messages::{
            RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
            ResponseMessage, ResponseMessageBatchItemVersioned, ResponseMessageHeader,
        },
        kmip_types::{
            AsynchronousIndicator, AttestationType, Authentication, BatchErrorContinuationOption,
            Credential, CredentialType, CredentialValue, CryptographicUsageMask, ErrorReason,
            MessageExtension, Nonce, ProtocolVersion, ResultStatusEnumeration,
        },
    },
    kmip_2_1::{
        kmip_attributes::{Attribute, Attributes},
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue, SupportedProtectionStorageMasks},
        kmip_messages::{RequestMessageBatchItem, ResponseMessageBatchItem},
        kmip_objects::{Object, ObjectType, PrivateKey, PublicKey, SymmetricKey},
        kmip_operations::{
            Create, DecryptResponse, Encrypt, Import, ImportResponse, Locate, LocateResponse,
            Operation, Query, QueryResponse, SetAttribute,
        },
        kmip_types::{
            CryptographicAlgorithm, KeyFormatType, Link, LinkType, LinkedObjectIdentifier,
            OperationEnumeration, QueryFunction, UniqueIdentifier, VendorAttribute,
            VendorAttributeValue,
        },
    },
    ttlv::{KmipEnumerationVariant, TTLV, TTLValue, from_ttlv, to_ttlv},
};

fn aes_key_material(key_value: &[u8]) -> KeyMaterial {
    KeyMaterial::TransparentSymmetricKey {
        key: SensitiveBytes::from(key_value.to_vec()),
    }
}

fn aes_key_value(key_value: &[u8]) -> KeyValue {
    KeyValue::Structure {
        key_material: aes_key_material(key_value),
        attributes: Some(Box::new(Attributes {
            object_type: Some(ObjectType::SymmetricKey),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(i32::try_from(key_value.len()).unwrap() * 8),
            cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            ..Attributes::default()
        })),
    }
}

fn aes_key_block(key_value: &[u8]) -> KeyBlock {
    KeyBlock {
        key_format_type: KeyFormatType::TransparentSymmetricKey,
        key_compression_type: None,
        key_value: Some(aes_key_value(key_value)),
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(i32::try_from(key_value.len()).unwrap() * 8),
        key_wrapping_data: None,
    }
}

fn aes_key(key_value: &[u8]) -> Object {
    Object::SymmetricKey(SymmetricKey {
        key_block: aes_key_block(key_value),
    })
}

fn aes_key_material_ttlv(key_value: &[u8]) -> TTLV {
    TTLV {
        tag: "KeyMaterial".into(),
        value: TTLValue::Structure(vec![TTLV {
            tag: "Key".into(),
            value: TTLValue::ByteString(key_value.to_vec()),
        }]),
    }
}

fn aes_key_value_ttlv(key_value: &[u8]) -> TTLV {
    TTLV {
        tag: "KeyValue".into(),
        value: TTLValue::Structure(vec![
            aes_key_material_ttlv(key_value),
            TTLV {
                tag: "Attributes".into(),
                value: TTLValue::Structure(vec![
                    TTLV {
                        tag: "CryptographicAlgorithm".into(),
                        value: TTLValue::Enumeration(KmipEnumerationVariant {
                            name: "AES".into(),
                            value: 0,
                        }),
                    },
                    TTLV {
                        tag: "CryptographicLength".into(),
                        value: TTLValue::Integer(i32::try_from(key_value.len()).unwrap() * 8),
                    },
                    TTLV {
                        tag: "CryptographicUsageMask".into(),
                        value: TTLValue::Integer(4),
                    },
                    TTLV {
                        tag: "KeyFormatType".into(),
                        value: TTLValue::Enumeration(KmipEnumerationVariant {
                            name: "TransparentSymmetricKey".into(),
                            value: 0,
                        }),
                    },
                    TTLV {
                        tag: "ObjectType".into(),
                        value: TTLValue::Enumeration(KmipEnumerationVariant {
                            name: "SymmetricKey".into(),
                            value: 0,
                        }),
                    },
                ]),
            },
        ]),
    }
}

fn aes_key_block_ttlv(key_value: &[u8]) -> TTLV {
    TTLV {
        tag: "KeyBlock".into(),
        value: TTLValue::Structure(vec![
            TTLV {
                tag: "KeyFormatType".into(),
                value: TTLValue::Enumeration(KmipEnumerationVariant {
                    name: "TransparentSymmetricKey".into(),
                    value: 0,
                }),
            },
            aes_key_value_ttlv(key_value),
            TTLV {
                tag: "CryptographicAlgorithm".into(),
                value: TTLValue::Enumeration(KmipEnumerationVariant {
                    name: "AES".into(),
                    value: 0,
                }),
            },
            TTLV {
                tag: "CryptographicLength".into(),
                value: TTLValue::Integer(i32::try_from(key_value.len()).unwrap() * 8),
            },
        ]),
    }
}

fn aes_key_ttlv(key_value: &[u8]) -> TTLV {
    TTLV {
        tag: "SymmetricKey".into(),
        value: TTLValue::Structure(vec![aes_key_block_ttlv(key_value)]),
    }
}

#[test]
fn test_ser_aes_key() {
    log_init(option_env!("RUST_LOG"));
    let key_bytes: &[u8] = b"this_is_a_test";
    let aes_key = aes_key(key_bytes);

    // Serializer
    let ttlv = to_ttlv(&aes_key).unwrap();

    // Serialize
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    info!("{}", json);

    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);

    // Deserializer
    let rec: Object = from_ttlv(&ttlv).unwrap();
    assert_eq!(aes_key, rec);

    assert_eq!(aes_key_ttlv(key_bytes), ttlv);
}

#[test]
fn test_des_int() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    #[serde(rename_all = "PascalCase")]
    struct Test {
        an_int: i32,
        another_int: i32,
    }
    log_init(option_env!("RUST_LOG"));

    let ttlv = TTLV {
        tag: "Test".into(),
        value: TTLValue::Structure(vec![
            TTLV {
                tag: "AnInt".into(),
                value: TTLValue::Integer(2),
            },
            TTLV {
                tag: "AnotherInt".into(),
                value: TTLValue::Integer(-44),
            },
        ]),
    };

    let rec: Test = from_ttlv(&ttlv).unwrap();
    assert_eq!(
        &Test {
            an_int: 2,
            another_int: -44
        },
        &rec
    );
}

#[test]
fn test_des_array() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    #[serde(rename_all = "PascalCase")]
    struct Test {
        ints: Vec<i32>,
    }

    log_init(option_env!("RUST_LOG"));
    let ttlv = TTLV {
        tag: "Test".into(),
        value: TTLValue::Structure(vec![
            TTLV {
                tag: "Ints".into(),
                value: TTLValue::Integer(2),
            },
            TTLV {
                tag: "Ints".into(),
                value: TTLValue::Integer(4),
            },
        ]),
    };

    let rec: Test = from_ttlv(&ttlv).unwrap();
    assert_eq!(&Test { ints: vec![2, 4] }, &rec);
}

#[test]
fn test_des_enum() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    #[serde(rename_all = "PascalCase")]
    struct Test {
        crypto_algo: CryptographicAlgorithm,
    }
    log_init(option_env!("RUST_LOG"));

    let ttlv = TTLV {
        tag: "Test".into(),
        value: TTLValue::Structure(vec![TTLV {
            tag: "CryptoAlgo".into(),
            value: TTLValue::Enumeration(KmipEnumerationVariant {
                name: "AES".into(),
                value: 0,
            }),
        }]),
    };

    let rec: Test = from_ttlv(&ttlv).unwrap();
    assert_eq!(
        &Test {
            crypto_algo: CryptographicAlgorithm::AES
        },
        &rec
    );
}

#[test]
fn test_aes_key_block() {
    log_init(option_env!("RUST_LOG"));
    let key_bytes: &[u8] = b"this_is_a_test";
    //
    let json = serde_json::to_value(aes_key_block(key_bytes)).unwrap();
    let kb: KeyBlock = serde_json::from_value(json).unwrap();
    assert_eq!(aes_key_block(key_bytes), kb);
    //
    let ttlv = aes_key_block_ttlv(key_bytes);
    let rec: KeyBlock = from_ttlv(&ttlv).unwrap();
    assert_eq!(aes_key_block(key_bytes), rec);
}

#[test]
fn test_des_aes_key() {
    log_init(option_env!("RUST_LOG"));
    let key_bytes: &[u8] = b"this_is_a_test";

    let key = aes_key(key_bytes);

    // Serializer
    let ttlv = to_ttlv(&key).unwrap();
    info!("{:?}", ttlv);
    assert_eq!(aes_key_ttlv(key_bytes), ttlv);

    // Serialize
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);

    // Deserializer
    let rec: Object = from_ttlv(&ttlv).unwrap();
    assert_eq!(aes_key(key_bytes), rec);
}

#[test]
fn test_object_inside_struct() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    #[serde(rename_all = "PascalCase")]
    struct Wrapper {
        object: Object,
    }
    log_init(option_env!("RUST_LOG"));

    let wrapper = Wrapper {
        object: aes_key(b"this_is_a_test"),
    };

    // Serializer
    let ttlv = to_ttlv(&wrapper).unwrap();
    info!("{:#?}", ttlv);
    // Serialize
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    info!("{}", json);
    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);
    // Deserializer
    let rec: Wrapper = from_ttlv(&ttlv).unwrap();
    assert_eq!(wrapper, rec);
}

#[test]
fn test_vendor_attribute_value() {
    // log_init(Some("trace"));
    log_init(option_env!("RUST_LOG"));
    let vendor_attribute_value =
        VendorAttributeValue::BigInteger(BigInt::from(123_456_789_000_u128));

    // Json
    let json = serde_json::to_string_pretty(&vendor_attribute_value).unwrap();
    info!("JSON:\n{}", json);
    let vendor_attribute_: VendorAttributeValue = serde_json::from_str(&json).unwrap();
    assert_eq!(vendor_attribute_value, vendor_attribute_);

    // Serializer
    let ttlv = to_ttlv(&vendor_attribute_value).unwrap();
    // TTLV supports Debug; keep as-is
    // Serialize
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    info!("JSON TTLV:\n{}", json);
    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);
    // Deserializer
    let rec: VendorAttributeValue = from_ttlv(&ttlv).unwrap();
    assert_eq!(vendor_attribute_value, rec);
}

#[test]
fn test_vendor_attribute() {
    // log_init(Some("trace"));
    log_init(option_env!("RUST_LOG"));

    let vendor_attribute = VendorAttribute {
        vendor_identification: "Test Vendor".to_owned(),
        attribute_name: "Test Attribute".to_owned(),
        attribute_value: VendorAttributeValue::LongInteger(123_456_789),
    };

    // Json
    let json = serde_json::to_string_pretty(&vendor_attribute).unwrap();
    info!("{}", json);
    let vendor_attribute_: VendorAttribute = serde_json::from_str(&json).unwrap();
    assert_eq!(vendor_attribute, vendor_attribute_);

    // Serializer
    let ttlv = to_ttlv(&vendor_attribute).unwrap();
    info!("{:#?}", ttlv);
    // Serialize
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    info!("{}", json);
    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);
    // Deserializer
    let rec: VendorAttribute = from_ttlv(&ttlv).unwrap();
    assert_eq!(vendor_attribute, rec);
}

#[test]
fn test_import_symmetric_key() {
    // log_init(Some("debug"));
    log_init(option_env!("RUST_LOG"));

    let key_bytes: &[u8] = b"this_is_a_test";
    let key = aes_key(key_bytes);
    let mut attributes = key.attributes().unwrap().to_owned();
    attributes.set_vendor_attribute(
        "Vendor",
        "string",
        VendorAttributeValue::TextString("string".to_owned()),
    );
    attributes.set_vendor_attribute(
        "Vendor",
        "long_int",
        VendorAttributeValue::LongInteger(123_456_789),
    );
    attributes.set_vendor_attribute("Vendor", "bool", VendorAttributeValue::Boolean(true));
    attributes.set_vendor_attribute(
        "Vendor",
        "byte_string",
        VendorAttributeValue::ByteString(hex::decode("31323331343536").unwrap()),
    );
    attributes.set_vendor_attribute(
        "Vendor",
        "big_int",
        VendorAttributeValue::BigInteger(BigInt::from(123_456_789)),
    );
    attributes.set_vendor_attribute(
        "Vendor",
        "DateTime",
        VendorAttributeValue::DateTime(OffsetDateTime::now_utc()),
    );
    attributes.set_vendor_attribute("Vendor", "int", VendorAttributeValue::Integer(42));

    let import = Import {
        unique_identifier: UniqueIdentifier::TextString("unique_identifier".to_owned()),
        object_type: ObjectType::SymmetricKey,
        replace_existing: None,
        key_wrap_type: None,
        attributes,
        object: key,
    };

    // JSON serialize
    let json = serde_json::to_string_pretty(&import).unwrap();
    info!("{}", json);
    // JSON deserialize
    let import_from_json = serde_json::from_str::<Import>(&json).unwrap();
    assert_eq!(import, import_from_json);

    // Serializer
    let ttlv = to_ttlv(&import).unwrap();
    info!("{:?}", ttlv);
    // Serialize
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    info!("{}", json);
    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);
    // Deserializer
    let rec: Import = from_ttlv(&ttlv).unwrap();
    assert_eq!(import, rec);
}

#[test]
fn test_object_public_key() {
    log_init(option_env!("RUST_LOG"));
    let key = Object::PublicKey(PublicKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(SensitiveBytes::from(b"1231456".to_vec())),
                attributes: Some(Box::new(Attributes {
                    object_type: Some(ObjectType::PublicKey),
                    cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
                    cryptographic_length: Some(256),
                    cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
                    key_format_type: Some(KeyFormatType::TransparentECPublicKey),
                    ..Attributes::default()
                })),
            }),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            key_wrapping_data: None,
        },
    });
    // Serializer
    let ttlv = to_ttlv(&key).unwrap();
    info!("{:?}", ttlv);
    // Serialize
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    info!("{}", json);
    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);
    // Deserializer
    let rec: Object = from_ttlv(&ttlv).unwrap();
    assert_eq!(key, rec);

    // JSON
    let json = serde_json::to_string_pretty(&key).unwrap();
    info!("{}", json);
    // Deserialize
    let key_from_json = serde_json::from_str::<Object>(&json).unwrap();
    assert_eq!(key, key_from_json);
}

#[test]
fn test_import_public_key() {
    // log_init(Some("trace"));
    log_init(option_env!("RUST_LOG"));
    let key_bytes: &[u8] = b"this_is_a_test";
    let key = Object::PublicKey(PublicKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(SensitiveBytes::from(key_bytes.to_vec())),
                attributes: Some(Box::new(Attributes {
                    object_type: Some(ObjectType::PublicKey),
                    cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
                    cryptographic_length: Some(256),
                    cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
                    key_format_type: Some(KeyFormatType::TransparentECPublicKey),
                    ..Attributes::default()
                })),
            }),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            key_wrapping_data: None,
        },
    });
    let import = Import {
        unique_identifier: UniqueIdentifier::TextString("unique_identifier".to_owned()),
        object_type: ObjectType::PrivateKey,
        replace_existing: None,
        key_wrap_type: None,
        attributes: key.attributes().unwrap().to_owned(),
        object: key,
    };
    // Serializer
    let ttlv = to_ttlv(&import).unwrap();
    info!("{:#?}", ttlv);
    // Serialize
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    info!("{}", json);
    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);
    // Deserializer
    let rec: Import = from_ttlv(&ttlv).unwrap();
    assert_eq!(import, rec);
}

#[test]
fn test_attributes() {
    #[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
    struct Wrapper {
        attrs: Attributes,
    }
    log_init(option_env!("RUST_LOG"));

    let wrapper = Wrapper {
        attrs: Attributes {
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    };
    let ttlv = to_ttlv(&wrapper).unwrap();
    let json = serde_json::to_value(&ttlv).unwrap();
    let ttlv_: TTLV = serde_json::from_value(json).unwrap();
    assert_eq!(ttlv, ttlv_);
    let rec: Wrapper = from_ttlv(&ttlv_).unwrap();
    assert_eq!(wrapper, rec);
}

#[test]
fn test_some_attributes() {
    #[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
    #[serde(untagged)]
    #[expect(
        clippy::large_enum_variant,
        reason = "test-local serde wrapper around a KMIP wire type"
    )]
    enum Wrapper {
        #[serde(rename_all = "PascalCase")]
        Attr {
            // #[serde(skip_serializing_if = "Option::is_none")]
            attrs: Attributes,
        },
        #[serde(rename_all = "PascalCase")]
        NoAttr { whatever: i32 },
    }

    log_init(option_env!("RUST_LOG"));

    let value = Wrapper::Attr {
        attrs: Attributes {
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    };
    let ttlv = to_ttlv(&value).unwrap();
    let json = serde_json::to_value(&ttlv).unwrap();
    let ttlv_: TTLV = serde_json::from_value(json).unwrap();
    assert_eq!(ttlv, ttlv_);
    let rec: Wrapper = from_ttlv(&ttlv_).unwrap();
    assert_eq!(value, rec);
}

#[test]
fn test_untagged_enum() {
    #[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
    #[serde(untagged)]
    enum Untagged {
        #[serde(rename_all = "PascalCase")]
        AnInt { the_int: i32 },
        #[serde(rename_all = "PascalCase")]
        ALong { the_long: i64 },
    }

    log_init(option_env!("RUST_LOG"));

    let value = Untagged::AnInt { the_int: 12 };

    // Serializer
    let ttlv = to_ttlv(&value).unwrap();
    assert_eq!(
        ttlv,
        TTLV {
            tag: "Untagged".into(),
            value: TTLValue::Structure(vec![TTLV {
                tag: "TheInt".into(),
                value: TTLValue::Integer(12)
            }])
        }
    );

    // Serialize
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    info!("{}", json);

    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);

    // Deserializer
    let rec: Untagged = from_ttlv(&ttlv).unwrap();
    assert_eq!(value, rec);
}

#[test]
fn test_java_import_response() {
    log_init(option_env!("RUST_LOG"));
    let ir = ImportResponse {
        unique_identifier: UniqueIdentifier::TextString("blah".to_owned()),
    };
    let json = serde_json::to_string(&to_ttlv(&ir).unwrap()).unwrap();
    let ir_ = from_ttlv(&serde_json::from_str::<TTLV>(&json).unwrap()).unwrap();
    assert_eq!(ir, ir_);
}

#[test]
fn test_aes_key_full() {
    log_init(option_env!("RUST_LOG"));
    let key_bytes: &[u8] = b"this_is_a_test";
    let aes_key = aes_key(key_bytes);
    let ttlv = to_ttlv(&aes_key).unwrap();
    let aes_key_: Object = from_ttlv(&ttlv).unwrap();
    assert_eq!(aes_key, aes_key_);
}

#[test]
fn test_attributes_with_links() {
    log_init(option_env!("RUST_LOG"));
    let attributes = Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        link: Some(vec![
            Link {
                link_type: LinkType::ParentLink,
                linked_object_identifier: LinkedObjectIdentifier::TextString("SK".to_owned()),
            },
            Link {
                link_type: LinkType::CertificateLink,
                linked_object_identifier: LinkedObjectIdentifier::TextString("CERT".to_owned()),
            },
        ]),
        ..Attributes::default()
    };

    // Serializer
    let ttlv = to_ttlv(&attributes).unwrap();
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    info!("{}", json);
    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);
    // Deserializer
    let rec: Attributes = from_ttlv(&ttlv).unwrap();
    assert_eq!(attributes, rec);
}

#[test]
pub(super) fn test_create() {
    log_init(option_env!("RUST_LOG"));
    let attributes = Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        link: Some(vec![Link {
            link_type: LinkType::ParentLink,
            linked_object_identifier: LinkedObjectIdentifier::TextString("SK".to_owned()),
        }]),
        ..Attributes::default()
    };
    let create = Create {
        object_type: ObjectType::SymmetricKey,
        attributes,
        protection_storage_masks: None,
    };
    let ttlv = to_ttlv(&create).unwrap();
    let create_: Create = from_ttlv(&ttlv).unwrap();
    assert_eq!(ObjectType::SymmetricKey, create_.object_type);
    assert_eq!(
        CryptographicAlgorithm::AES,
        create_.attributes.cryptographic_algorithm.unwrap()
    );
    assert_eq!(
        LinkedObjectIdentifier::TextString("SK".to_owned()),
        create_.attributes.link.as_ref().unwrap()[0].linked_object_identifier
    );
}

// Verify that issue https://github.com/Cosmian/kms/issues/92
// is actually fixed
#[test]
fn test_issue_deserialize_object_with_empty_attributes() {
    log_init(option_env!("RUST_LOG"));

    // this works
    serialize_deserialize(&get_key_block()).unwrap();
    trace!("KeyBlock serialize/deserialize OK");

    // this should work too but does not deserialize
    // because of the empty Attributes in the KeyValue
    let object = Object::SymmetricKey(SymmetricKey {
        key_block: get_key_block(),
    });
    let Some(KeyValue::Structure { key_material, .. }) =
        object.key_block().unwrap().clone().key_value
    else {
        panic!("wrong key value type");
    };
    let original_key_material = key_material;
    let object_: Object = serialize_deserialize(&object).unwrap();
    match object_ {
        Object::SymmetricKey(SymmetricKey { key_block }) => {
            let Some(KeyValue::Structure { key_material, .. }) = key_block.key_value else {
                panic!("wrong key value type");
            };
            assert_eq!(original_key_material, key_material);
        }
        _ => panic!("wrong object type"),
    }
}

fn serialize_deserialize<T: DeserializeOwned + Serialize>(object: &T) -> Result<T, KmipError> {
    // serialize
    let object_ttlv = to_ttlv(object)?;
    let json = serde_json::to_string_pretty(&object_ttlv)?;
    // deserialize
    let ttlv: TTLV = serde_json::from_str(&json)?;
    let t: T = from_ttlv(&ttlv)?;
    Ok(t)
}

#[test]
fn test_derive_key_single_identifier_round_trip() {
    use crate::{
        kmip_0::kmip_types::HashingAlgorithm,
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_data_structures::DerivationParameters,
            kmip_objects::ObjectType,
            kmip_operations::DeriveKey,
            kmip_types::{CryptographicParameters, DerivationMethod, UniqueIdentifier},
        },
    };

    let request = DeriveKey::new_single_base(
        ObjectType::SecretData,
        UniqueIdentifier::TextString("base-key".to_owned()),
        DerivationMethod::HKDF,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            derivation_data: Some(SensitiveBytes::from(b"context".to_vec())),
            salt: Some(b"salt".to_vec().into()),
            ..DerivationParameters::default()
        },
        Attributes {
            cryptographic_length: Some(256),
            object_type: Some(ObjectType::SecretData),
            ..Attributes::default()
        },
    );

    let ttlv_roundtrip: DeriveKey = match serialize_deserialize(&request) {
        Ok(roundtrip) => roundtrip,
        Err(error) => panic!("TTLV round-trip failed: {error}"),
    };
    assert_eq!(ttlv_roundtrip.object_unique_identifier.len(), 1);
    assert_eq!(ttlv_roundtrip, request);

    let json = match serde_json::to_string_pretty(&request) {
        Ok(json) => json,
        Err(error) => panic!("JSON serialization failed: {error}"),
    };
    let json_roundtrip: DeriveKey = match serde_json::from_str(&json) {
        Ok(roundtrip) => roundtrip,
        Err(error) => panic!("JSON round-trip failed: {error}"),
    };
    assert_eq!(json_roundtrip, request);
}

#[test]
fn test_derive_key_repeated_identifiers_round_trip() {
    use crate::kmip_2_1::{
        kmip_attributes::Attributes, kmip_data_structures::DerivationParameters,
        kmip_operations::DeriveKey, kmip_types::UniqueIdentifier,
    };

    let request = DeriveKey::new_asymmetric(
        UniqueIdentifier::TextString("private-key".to_owned()),
        UniqueIdentifier::TextString("peer-public-key".to_owned()),
        DerivationParameters::default(),
        Attributes {
            cryptographic_length: Some(256),
            ..Attributes::default()
        },
    );

    let ttlv_roundtrip: DeriveKey = match serialize_deserialize(&request) {
        Ok(roundtrip) => roundtrip,
        Err(error) => panic!("TTLV round-trip failed: {error}"),
    };
    assert_eq!(
        ttlv_roundtrip.object_unique_identifier,
        request.object_unique_identifier
    );

    let json = match serde_json::to_string_pretty(&request) {
        Ok(json) => json,
        Err(error) => panic!("JSON serialization failed: {error}"),
    };
    let json_roundtrip: DeriveKey = match serde_json::from_str(&json) {
        Ok(roundtrip) => roundtrip,
        Err(error) => panic!("JSON round-trip failed: {error}"),
    };
    assert_eq!(
        json_roundtrip.object_unique_identifier,
        request.object_unique_identifier
    );
}

fn get_key_block() -> KeyBlock {
    KeyBlock {
        key_format_type: KeyFormatType::TransparentSymmetricKey,
        key_compression_type: None,
        key_value: Some(KeyValue::Structure {
            key_material: KeyMaterial::TransparentSymmetricKey {
                key: SensitiveBytes::from(
                    hex::decode(
                        b"EC189A82797F0AED1E5AEF9EB0D232E6079A1D3E5C00526DDEE59BCA16242604",
                    )
                    .unwrap(),
                ),
            },
            attributes: Some(Box::new(Attributes::default())),
        }),
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(256),
        key_wrapping_data: None,
    }
}

#[test]
pub(super) fn test_message_enforce_enum() {
    log_init(option_env!("RUST_LOG"));

    // check Message request serializer reinforcement
    let req = RequestMessage {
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
            RequestMessageBatchItem {
                operation: OperationEnumeration::Create,
                ephemeral: None,
                unique_batch_item_id: None,
                // mismatch operation regarding the enum
                request_payload: Operation::Locate(Box::default()),
                message_extension: None,
            },
        ))],
    };
    assert_eq!(
        to_ttlv(&req).unwrap_err().to_string(),
        "operation enum (`Create`) doesn't correspond to request payload (`Locate`)".to_owned()
    );

    let req = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            maximum_response_size: Some(9999),
            // mismatch number of batch items
            batch_count: 15,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem::new(Operation::Locate(Box::default())),
        ))],
    };
    assert_eq!(
        to_ttlv(&req).unwrap_err().to_string(),
        "mismatch count of batch items between header (`15`) and actual items count (`1`)"
            .to_owned()
    );

    let req = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem {
                operation: OperationEnumeration::Decrypt,
                ephemeral: None,
                unique_batch_item_id: None,
                // mismatch operation regarding the enum
                request_payload: Operation::DecryptResponse(DecryptResponse {
                    unique_identifier: UniqueIdentifier::TextString("id_12345".to_owned()),
                    data: Some(SensitiveBytes::from(b"decrypted_data".to_vec())),
                    correlation_value: None,
                }),
                message_extension: None,
            },
        ))],
    };
    assert_eq!(
        to_ttlv(&req).unwrap_err().to_string(),
        "request payload operation is not a request type operation (`Response`)".to_owned()
    );

    // check Message response serializer reinforcement
    let res = ResponseMessage {
        response_header: ResponseMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            time_stamp: OffsetDateTime::from_unix_timestamp(1_697_201_574).unwrap(),
            ..Default::default()
        },
        batch_item: vec![ResponseMessageBatchItemVersioned::V21(Box::new(
            ResponseMessageBatchItem {
                operation: Some(OperationEnumeration::Decrypt),
                unique_batch_item_id: None,
                // mismatch operation regarding the enum
                response_payload: Some(Operation::Locate(Box::default())),
                message_extension: None,
                result_status: ResultStatusEnumeration::OperationPending,
                result_reason: None,
                result_message: None,
                asynchronous_correlation_value: None,
            },
        ))],
    };
    assert_eq!(
        to_ttlv(&res).unwrap_err().to_string(),
        "missing `AsynchronousCorrelationValue` with pending status (`ResultStatus` is set to \
         `OperationPending`)"
            .to_owned()
    );

    let res = ResponseMessage {
        response_header: ResponseMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            time_stamp: OffsetDateTime::from_unix_timestamp(1_697_201_574).unwrap(),
            ..Default::default()
        },
        batch_item: vec![ResponseMessageBatchItemVersioned::V21(Box::new(
            ResponseMessageBatchItem {
                operation: Some(OperationEnumeration::Decrypt),
                unique_batch_item_id: None,
                // mismatch operation regarding the enum
                response_payload: Some(Operation::Locate(Box::default())),
                message_extension: None,
                result_status: ResultStatusEnumeration::OperationPending,
                result_reason: None,
                result_message: None,
                asynchronous_correlation_value: Some("0, 0, 1".to_owned()),
            },
        ))],
    };
    assert_eq!(
        to_ttlv(&res).unwrap_err().to_string(),
        "operation enum (`Decrypt`) doesn't correspond to response payload (`Locate`)".to_owned()
    );

    let res = ResponseMessage {
        response_header: ResponseMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            time_stamp: OffsetDateTime::from_unix_timestamp(1_697_201_574).unwrap(),
            ..Default::default()
        },
        batch_item: vec![ResponseMessageBatchItemVersioned::V21(Box::new(
            ResponseMessageBatchItem::new(ResultStatusEnumeration::OperationPending),
        ))],
    };
    assert_eq!(
        to_ttlv(&res).unwrap_err().to_string(),
        "missing `AsynchronousCorrelationValue` with pending status (`ResultStatus` is set to \
         `OperationPending`)"
            .to_owned()
    );

    let res = ResponseMessage {
        response_header: ResponseMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            client_correlation_value: Some("client_123".to_owned()),
            server_correlation_value: Some("server_234".to_owned()),
            attestation_type: Some(vec![AttestationType::TPM_Quote]),
            time_stamp: OffsetDateTime::from_unix_timestamp(1_697_201_574).unwrap(),
            nonce: Some(Nonce {
                nonce_id: vec![5, 6, 7],
                nonce_value: vec![8, 9, 0],
            }),
            server_hashed_password: Some(b"5e8953ab".to_vec()),
        },
        batch_item: vec![ResponseMessageBatchItemVersioned::V21(Box::new(
            ResponseMessageBatchItem {
                operation: Some(OperationEnumeration::Locate),
                unique_batch_item_id: Some(b"1234".to_vec()),
                // in a message response, we can't have `Operation::Locate`,
                // we could only have an `Operation::LocateResponse`
                response_payload: Some(Operation::Locate(Box::default())),
                message_extension: Some(MessageExtension {
                    vendor_identification: "CosmianVendor".to_owned(),
                    criticality_indicator: false,
                    vendor_extension: crate::kmip_0::kmip_types::VendorExtension {},
                }),
                result_status: ResultStatusEnumeration::OperationPending,
                result_reason: None,
                result_message: None,
                asynchronous_correlation_value: Some("42_u8, 5".to_owned()),
            },
        ))],
    };
    assert_eq!(
        to_ttlv(&res).unwrap_err().to_string(),
        "response payload operation is not a response type operation (`Request`)".to_owned()
    );
}

/// KMIP 2.1 Unique Identifier encodings: a TTLV Integer is a batch index (negative counts back)
/// whatever its value, only a TTLV Enumeration designates an operation.
#[test]
fn test_linked_object_identifier_integer_is_an_index() {
    let link = |kind: &str, value: &str| {
        let json = format!(
            r#"{{"tag":"Link","type":"Structure","value":[
              {{"tag":"LinkType","type":"Enumeration","value":"ParentLink"}},
              {{"tag":"LinkedObjectIdentifier","type":"{kind}","value":{value}}}]}}"#
        );
        let ttlv = serde_json::from_str::<TTLV>(&json).unwrap();
        from_ttlv::<Link>(&ttlv).map(|l| l.linked_object_identifier)
    };
    for index in [-1_i64, 0, 1, 2, 17, 18] {
        assert_eq!(
            link("Integer", &index.to_string()).unwrap(),
            LinkedObjectIdentifier::Index(index)
        );
    }
    assert_eq!(
        link("Enumeration", "\"Create\"").unwrap(),
        LinkedObjectIdentifier::Enumeration(
            crate::kmip_2_1::kmip_types::UniqueIdentifierEnumeration::Create
        )
    );
}

#[test]
fn test_serde_attribute() {
    log_init(option_env!("RUST_LOG"));
    // log_init(Some("trace"));

    let attribute = Attribute::Link(Link {
        link_type: LinkType::PublicKeyLink,
        linked_object_identifier: LinkedObjectIdentifier::TextString("public_key_id".to_owned()),
    });

    // Serializer
    let ttlv = to_ttlv(&attribute).unwrap();
    debug!("ttlv: {:#?}", ttlv);
    // Serialize
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    debug!("{}", json);
    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);
    // Deserializer
    let rec: Attribute = from_ttlv(&ttlv).unwrap();
    assert_eq!(attribute, rec);
}

#[test]
fn test_deserialization_set_attribute() -> KmipResult<()> {
    log_init(option_env!("RUST_LOG"));
    let set_attribute_request = r#"
    {
      "tag": "SetAttribute",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "173cb39b-c95a-4e98-ae0d-3e8079e145e6"
        },
        {
          "tag": "NewAttribute",
          "type": "Structure",
          "value": [
            {
              "tag": "Link",
              "type": "Structure",
              "value": [
                {
                  "tag": "LinkType",
                  "type": "Enumeration",
                  "value": "PublicKeyLink"
                },
                {
                  "tag": "LinkedObjectIdentifier",
                  "type": "TextString",
                  "value": "public_key_id"
                }
              ]
            }
          ]
        }
      ]
    }
    "#;
    let ttlv: TTLV = serde_json::from_str(set_attribute_request)?;
    trace!("ttlv: {:?}", &ttlv);
    let _set_attribute_request: SetAttribute = from_ttlv(&ttlv)?;

    Ok(())
}

#[test]
fn test_deserialization_attribute() -> KmipResult<()> {
    log_init(option_env!("RUST_LOG"));
    // log_init(Some("trace"));
    let attribute_str = r#"
    {
        "tag": "Link",
        "type": "Structure",
        "value": [
            {
                "tag": "LinkType",
                "type": "Enumeration",
                "value": "PublicKeyLink"
            },
            {
                "tag": "LinkedObjectIdentifier",
                "type": "TextString",
                "value": "public_key_id"
            }
        ]
    }
    "#;
    let ttlv: TTLV = serde_json::from_str(attribute_str)?;
    debug!("ttlv: {:?}", ttlv);

    let _unused: Attribute = from_ttlv(&ttlv)?;

    Ok(())
}

#[test]
fn test_deserialization_link() -> KmipResult<()> {
    log_init(option_env!("RUST_LOG"));
    let link_str = r#"
    {
              "tag": "Link",
              "type": "Structure",
              "value": [
                {
                  "tag": "LinkType",
                  "type": "Enumeration",
                  "value": "PublicKeyLink"
                },
                {
                  "tag": "LinkedObjectIdentifier",
                  "type": "TextString",
                  "value": "public_key_id"
                }
              ]
    }
    "#;
    let ttlv: TTLV = serde_json::from_str(link_str)?;
    trace!("ttlv: {:?}", ttlv);

    let _unused: Link = from_ttlv(&ttlv)?;

    Ok(())
}

#[test]
fn test_serialization_set_attribute() -> KmipResult<()> {
    log_init(option_env!("RUST_LOG"));
    // log_init(Some("trace"));
    let set_attribute_request = SetAttribute {
        unique_identifier: Some(UniqueIdentifier::TextString(
            "173cb39b-c95a-4e98-ae0d-3e8079e145e6".to_owned(),
        )),
        new_attribute: Attribute::Link(Link {
            link_type: LinkType::PublicKeyLink,
            linked_object_identifier: LinkedObjectIdentifier::TextString(
                "public_key_id".to_owned(),
            ),
        }),
    };

    let set_attribute = to_ttlv(&set_attribute_request)?;
    debug!("set_attribute: {:#?}", set_attribute);

    let set_attribute_deserialized: SetAttribute = from_ttlv(&set_attribute)?;
    debug!("set_attribute_deserialized: {}", set_attribute_deserialized);

    Ok(())
}

#[test]
fn test_serialization_link() -> KmipResult<()> {
    log_init(option_env!("RUST_LOG"));
    let link_request = vec![Link {
        link_type: LinkType::PublicKeyLink,
        linked_object_identifier: LinkedObjectIdentifier::TextString("public_key_id".to_owned()),
    }];

    let link = to_ttlv(&link_request)?;
    trace!("link: {:#?}", link);

    let link_deserialized: Vec<Link> = from_ttlv(&link)?;
    // Avoid Debug on Link; just check lengths
    trace!(
        "set_attribute_deserialized: count={}",
        link_deserialized.len()
    );

    Ok(())
}

#[test]
fn integer_deserialization_test() -> KmipResult<()> {
    log_init(option_env!("RUST_LOG"));
    let integer_str = r#"
    {
        "tag": "IntegerNumber",
        "type": "Integer",
        "value": 123456789
    }
    "#;
    let ttlv: TTLV = serde_json::from_str(integer_str)?;
    if ttlv.value != TTLValue::Integer(123_456_789) {
        return Err(KmipError::Default("Expected Integer(123456789)".to_owned()));
    }

    let integer_str = r#"
    {
        "tag": "IntegerHex",
        "type": "Integer",
        "value": "0x075bcd15"
    }
    "#;
    let ttlv: TTLV = serde_json::from_str(integer_str)?;
    if ttlv.value != TTLValue::Integer(123_456_789) {
        return Err(KmipError::Default("Expected Integer(123456789)".to_owned()));
    }
    Ok(())
}

#[test]
fn long_integer_deserialization_test() -> KmipResult<()> {
    log_init(option_env!("RUST_LOG"));
    let integer_str = r#"
    {
        "tag": "IntegerNumber",
        "type": "LongInteger",
        "value": 123456789
    }
    "#;
    let ttlv: TTLV = serde_json::from_str(integer_str)?;
    if ttlv.value != TTLValue::LongInteger(123_456_789) {
        return Err(KmipError::Default(
            "Expected LongInteger(123456789)".to_owned(),
        ));
    }

    let integer_str = r#"
    {
        "tag": "IntegerHex",
        "type": "LongInteger",
        "value": "0x00000000075bcd15"
    }
    "#;
    let ttlv: TTLV = serde_json::from_str(integer_str)?;
    if ttlv.value != TTLValue::LongInteger(123_456_789) {
        return Err(KmipError::Default(
            "Expected LongInteger(123456789)".to_owned(),
        ));
    }
    Ok(())
}

#[test]
fn normative_request_message_test() {
    log_init(option_env!("RUST_LOG"));
    let ttlv_string = r#"
{"tag":"RequestMessage", "value":[
  {"tag":"RequestHeader", "value":[
    {"tag":"ProtocolVersion", "value":[
      {"tag":"ProtocolVersionMajor", "type":"Integer", "value":"0x00000002"},
      {"tag":"ProtocolVersionMinor", "type":"Integer", "value":"0x00000001"}
    ]},
    {"tag":"MaximumResponseSize", "type":"Integer", "value":"0x00000100"},
    {"tag":"BatchCount", "type":"Integer", "value":"0x00000001"}
  ]},
  {"tag":"BatchItem", "value":[
    {"tag":"Operation", "type":"Enumeration", "value":"Query"},
    {"tag":"RequestPayload", "value":[
      {"tag":"QueryFunction", "type":"Enumeration","value":"QueryOperations"},
      {"tag":"QueryFunction", "type":"Enumeration", "value":"QueryObjects"}
    ]}
  ]}
]}
    "#;
    // Deserialize
    let ttlv: TTLV = serde_json::from_str(ttlv_string).unwrap();

    // Serialize
    let re_json = serde_json::to_string_pretty(&ttlv).unwrap();

    // Deserialize again
    let ttlv_: TTLV = serde_json::from_str(&re_json).unwrap();
    assert_eq!(ttlv, ttlv_);

    // Deserializer
    let norm_req: RequestMessage = from_ttlv(&ttlv).unwrap();

    // KMIP Request Message in Rust
    let request_message = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            maximum_response_size: Some(256),
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem {
                operation: OperationEnumeration::Query,
                ephemeral: None,
                unique_batch_item_id: None,
                request_payload: Operation::Query(Query {
                    query_function: Some(vec![
                        QueryFunction::QueryOperations,
                        QueryFunction::QueryObjects,
                    ]),
                    ..Default::default()
                }),
                message_extension: None,
            },
        ))],
    };
    assert_eq!(request_message, norm_req);

    // Serializer
    let ttlv__ = to_ttlv(&request_message).unwrap();
    assert_eq!(ttlv__, ttlv);
}

#[test]
fn test_locate_with_empty_attributes() {
    log_init(option_env!("RUST_LOG"));
    let locate = Locate::default();

    // Serializer
    let ttlv = to_ttlv(&locate).unwrap();
    info!("{:#?}", ttlv);

    // Serialize
    let json = serde_json::to_string_pretty(&ttlv).unwrap();
    info!("{}", json);

    // Deserialize
    let ttlv_from_json = serde_json::from_str::<TTLV>(&json).unwrap();
    assert_eq!(ttlv, ttlv_from_json);

    // Deserializer
    let locate_: Locate = from_ttlv(&ttlv).unwrap();
    assert_eq!(locate, locate_);
}

#[test]
fn test_query_response() {
    log_init(option_env!("RUST_LOG"));

    let response_batch_item = ResponseMessageBatchItem {
        operation: Some(OperationEnumeration::Query),
        unique_batch_item_id: None,
        response_payload: Some(Operation::QueryResponse(Box::new(QueryResponse {
            operation: Some(vec![
                OperationEnumeration::Activate,
                OperationEnumeration::Create,
                OperationEnumeration::Get,
            ]),
            protection_storage_masks: Some(SupportedProtectionStorageMasks::default()),
            ..Default::default()
        }))),
        result_status: ResultStatusEnumeration::Success,
        result_reason: None,
        result_message: None,
        asynchronous_correlation_value: None,
        message_extension: None,
    };

    let ttlv = to_ttlv(&response_batch_item).unwrap();
    trace!("batch item: {:#?}", ttlv);

    // KMIP 2.1 Table 283: the requested masks are a Structure, empty when none is supported
    let TTLValue::Structure(batch_item_children) = &ttlv.value else {
        panic!("batch item is not a structure");
    };
    let payload = batch_item_children
        .iter()
        .find(|child| child.tag == "ResponsePayload")
        .expect("missing ResponsePayload");
    let TTLValue::Structure(payload_children) = &payload.value else {
        panic!("ResponsePayload is not a structure");
    };
    let masks = payload_children
        .iter()
        .find(|child| child.tag == "ProtectionStorageMasks")
        .expect("missing ProtectionStorageMasks");
    assert_eq!(masks.value, TTLValue::Structure(vec![]));

    let response_batch_item_: ResponseMessageBatchItem = from_ttlv(&ttlv).unwrap();
    trace!("query_response_deserialized: {}", response_batch_item_);
    assert_eq!(response_batch_item, response_batch_item_);

    // JSON TTLV round trip (the transport used by the ckms client)
    let json = serde_json::to_string(&to_ttlv(&response_batch_item).unwrap()).unwrap();
    let from_json: ResponseMessageBatchItem =
        from_ttlv(&serde_json::from_str::<TTLV>(&json).unwrap()).unwrap();
    assert_eq!(response_batch_item, from_json);

    // binary wire round trip of the empty structure
    let bytes = masks.to_bytes(crate::ttlv::KmipFlavor::Kmip2).unwrap();
    let masks_from_bytes = TTLV::from_bytes(&bytes, crate::ttlv::KmipFlavor::Kmip2).unwrap();
    assert_eq!(*masks, masks_from_bytes);
}

#[test]
pub(super) fn test_simple_message_request() {
    log_init(option_env!("RUST_LOG"));

    let req = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem {
                operation: OperationEnumeration::Query,
                ephemeral: None,
                unique_batch_item_id: None,
                request_payload: Operation::Query(Query {
                    query_function: Some(vec![QueryFunction::QueryOperations]),
                    ..Default::default()
                }),
                message_extension: None,
            },
        ))],
    };
    let ttlv = to_ttlv(&req).unwrap();
    info!("TTLV: {:#?}", ttlv);
    let req_: RequestMessage = from_ttlv(&ttlv).unwrap();
    info!("{}", req_);
    let RequestMessageBatchItemVersioned::V21(batch_item) = &req_.batch_item[0] else {
        panic!("not a v2.1 batch item");
    };
    assert_eq!(batch_item.operation, OperationEnumeration::Query);
    let Operation::Query(query) = &batch_item.request_payload else {
        panic!("not an encrypt operation's request payload: {batch_item}");
    };
    assert_eq!(
        query.query_function,
        Some(vec![QueryFunction::QueryOperations])
    );
    assert_eq!(req, req_);
}

#[test]
pub(super) fn test_message_request() {
    log_init(option_env!("RUST_LOG"));
    // log_init(Some("info,cosmian_kms_server=debug"));

    let req = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            maximum_response_size: Some(9999),
            batch_count: 1,
            client_correlation_value: Some("client_123".to_owned()),
            server_correlation_value: Some("server_234".to_owned()),
            asynchronous_indicator: Some(AsynchronousIndicator::Optional),
            attestation_capable_indicator: Some(true),
            attestation_type: Some(vec![AttestationType::TPM_Quote]),
            authentication: Some(Authentication {
                credential: vec![Credential {
                    credential_type: CredentialType::Attestation,
                    credential_value: CredentialValue::Attestation {
                        nonce: Nonce {
                            nonce_id: vec![9, 8, 7],
                            nonce_value: vec![10, 11, 12],
                        },
                        attestation_type: AttestationType::TCG_Integrity_Report,
                        attestation_measurement: Some(vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
                        attestation_assertion: Some(vec![11, 12, 13, 14, 15, 16, 17, 18, 19, 20]),
                    },
                }],
            }),
            batch_error_continuation_option: Some(BatchErrorContinuationOption::Undo),
            batch_order_option: Some(true),
            time_stamp: Some(OffsetDateTime::from_unix_timestamp(1_950_940_403).unwrap()),
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem {
                operation: OperationEnumeration::Encrypt,
                ephemeral: None,
                unique_batch_item_id: None,
                request_payload: Operation::Encrypt(Box::new(Encrypt {
                    data: Some(SensitiveBytes::from(b"to be enc".to_vec())),
                    ..Default::default()
                })),
                message_extension: Some(vec![MessageExtension {
                    vendor_identification: "CosmianVendor".to_owned(),
                    criticality_indicator: false,
                    vendor_extension: crate::kmip_0::kmip_types::VendorExtension {},
                }]),
            },
        ))],
    };
    let ttlv = to_ttlv(&req).unwrap();
    info!("TTLV: {:#?}", ttlv);
    let req_: RequestMessage = from_ttlv(&ttlv).unwrap();
    let RequestMessageBatchItemVersioned::V21(batch_item) = &req_.batch_item[0] else {
        panic!("not a v2.1 batch item");
    };
    assert_eq!(batch_item.operation, OperationEnumeration::Encrypt);
    let Operation::Encrypt(encrypt) = &batch_item.request_payload else {
        panic!("not an encrypt operation's request payload: {batch_item}");
    };
    assert_eq!(
        encrypt.data,
        Some(SensitiveBytes::from(b"to be enc".to_vec()))
    );
    assert_eq!(req, req_);
}

#[test]
pub(super) fn test_message_response() {
    log_init(option_env!("RUST_LOG"));

    let res = ResponseMessage {
        response_header: ResponseMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 2,
            client_correlation_value: Some("client_123".to_owned()),
            server_correlation_value: Some("server_234".to_owned()),
            attestation_type: Some(vec![AttestationType::TPM_Quote]),
            time_stamp: OffsetDateTime::from_unix_timestamp(1_697_201_574).unwrap(),
            nonce: Some(Nonce {
                nonce_id: vec![5, 6, 7],
                nonce_value: vec![8, 9, 0],
            }),
            server_hashed_password: Some(b"5e8953ab".to_vec()),
        },
        batch_item: vec![
            ResponseMessageBatchItemVersioned::V21(Box::new(ResponseMessageBatchItem {
                operation: Some(OperationEnumeration::Locate),
                unique_batch_item_id: Some(b"1234".to_vec()),
                response_payload: Some(Operation::LocateResponse(LocateResponse {
                    located_items: Some(134),
                    unique_identifier: Some(vec![UniqueIdentifier::TextString(
                        "some_id".to_owned(),
                    )]),
                })),
                message_extension: Some(MessageExtension {
                    vendor_identification: "CosmianVendor".to_owned(),
                    criticality_indicator: false,
                    vendor_extension: crate::kmip_0::kmip_types::VendorExtension {},
                }),
                result_status: ResultStatusEnumeration::OperationPending,
                result_reason: None,
                result_message: None,
                asynchronous_correlation_value: Some("42_u8, 5".to_owned()),
            })),
            ResponseMessageBatchItemVersioned::V21(Box::new(ResponseMessageBatchItem {
                operation: Some(OperationEnumeration::Decrypt),
                unique_batch_item_id: Some(b"1235".to_vec()),
                response_payload: Some(Operation::DecryptResponse(DecryptResponse {
                    unique_identifier: UniqueIdentifier::TextString("id_12345".to_owned()),
                    data: Some(SensitiveBytes::from(b"decrypted_data".to_vec())),
                    correlation_value: Some(vec![9_u8, 13]),
                })),
                message_extension: Some(MessageExtension {
                    vendor_identification: "CosmianVendor".to_owned(),
                    criticality_indicator: true,
                    vendor_extension: crate::kmip_0::kmip_types::VendorExtension {},
                }),
                result_status: ResultStatusEnumeration::OperationUndone,
                result_reason: Some(ErrorReason::Response_Too_Large),
                result_message: Some("oversized data".to_owned()),
                asynchronous_correlation_value: Some("43_u8, 6".to_owned()),
            })),
        ],
    };
    let ttlv = to_ttlv(&res).unwrap();
    let res_: ResponseMessage = from_ttlv(&ttlv).unwrap();
    assert_eq!(res_.batch_item.len(), 2);
    let ResponseMessageBatchItemVersioned::V21(batch_item) = &res_.batch_item[0] else {
        panic!("not a v2.1 batch item");
    };
    assert_eq!(batch_item.operation, Some(OperationEnumeration::Locate));
    assert_eq!(
        batch_item.result_status,
        ResultStatusEnumeration::OperationPending
    );
    let ResponseMessageBatchItemVersioned::V21(batch_item) = &res_.batch_item[1] else {
        panic!("not a v2.1 batch item");
    };
    assert_eq!(batch_item.operation, Some(OperationEnumeration::Decrypt));
    assert_eq!(
        batch_item.result_status,
        ResultStatusEnumeration::OperationUndone
    );

    let Some(Operation::DecryptResponse(decrypt)) = &batch_item.response_payload else {
        panic!("not a decrypt operation's response payload");
    };
    assert_eq!(
        decrypt.data,
        Some(SensitiveBytes::from(b"decrypted_data".to_vec()))
    );
    assert_eq!(
        decrypt.unique_identifier,
        UniqueIdentifier::TextString("id_12345".to_owned())
    );
    assert_eq!(res, res_);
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
                attributes: None,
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

    info!("Deserialized Object: {}", deserialized_object);
    assert!(
        object == deserialized_object,
        "Deserialized Object does not match the original"
    );

    // JSON Serde
    let json = serde_json::to_string_pretty(&object).expect("Failed to serialize to JSON");
    info!("JSON: {}", json);
    let deserialized_object_json: Object =
        serde_json::from_str(&json).expect("Failed to deserialize from JSON");
    assert!(
        object == deserialized_object_json,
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
                attributes: None,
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

    info!("Deserialized Object: {}", deserialized_object);
    assert!(
        object == deserialized_object,
        "Deserialized Object does not match the original"
    );

    // JSON Serde
    let json = serde_json::to_string_pretty(&object).expect("Failed to serialize to JSON");
    info!("JSON: {}", json);
    let deserialized_object_json: Object =
        serde_json::from_str(&json).expect("Failed to deserialize from JSON");
    assert!(
        object == deserialized_object_json,
        "Deserialized Object from JSON does not match the original"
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
                    c_r_t_coefficient: Some(Box::new(SafeBigInt::from(BigInt::from(6)))),
                },
                attributes: None,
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

    info!("Deserialized Object: {}", deserialized_object);
    assert!(
        object == deserialized_object,
        "Deserialized Object does not match the original"
    );

    // JSON Serde
    let json = serde_json::to_string_pretty(&object).expect("Failed to serialize to JSON");
    info!("JSON: {}", json);
    let deserialized_object_json: Object =
        serde_json::from_str(&json).expect("Failed to deserialize from JSON");
    assert!(
        object == deserialized_object_json,
        "Deserialized Object from JSON does not match the original"
    );
}

#[test]
fn test_key_value_ttlv() {
    let key_format_type = KeyFormatType::Raw;
    let kv = KeyValue::Structure {
        key_material: KeyMaterial::ByteString(SensitiveBytes::from(vec![1, 2, 3])),
        attributes: Some(Box::new(Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            vendor_attributes: Some(vec![VendorAttribute {
                vendor_identification: "VENDOR".to_owned(),
                attribute_name: "TEST".to_owned(),
                attribute_value: VendorAttributeValue::BigInteger(BigInt::from(12_345_678)),
            }]),
            ..Default::default()
        })),
    };
    assert_eq!(
        kv,
        KeyValue::from_ttlv_bytes(&kv.to_ttlv_bytes(key_format_type).unwrap(), key_format_type)
            .unwrap()
    );
    let key_format_type = KeyFormatType::TransparentRSAPublicKey;

    // We loose milliseconds in the conversion
    let time = crate::time_normalize().expect("failed to set millisecond");

    let kv = KeyValue::Structure {
        key_material: KeyMaterial::TransparentRSAPublicKey {
            modulus: Box::new(BigInt::from(1)),
            public_exponent: Box::new(BigInt::from(2)),
        },
        attributes: Some(Box::new(Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            vendor_attributes: Some(vec![VendorAttribute {
                vendor_identification: "VENDOR".to_owned(),
                attribute_name: "TEST".to_owned(),
                attribute_value: VendorAttributeValue::DateTime(time),
            }]),
            ..Default::default()
        })),
    };
    assert_eq!(
        kv,
        KeyValue::from_ttlv_bytes(&kv.to_ttlv_bytes(key_format_type).unwrap(), key_format_type)
            .unwrap()
    );
}

#[test]
fn test_key_value_ttlv_round_trip_configurable_kem() {
    for key_format_type in [
        KeyFormatType::ConfigurableKEMSecretKey,
        KeyFormatType::ConfigurableKEMPublicKey,
    ] {
        let kv = KeyValue::Structure {
            key_material: KeyMaterial::ByteString(SensitiveBytes::from(vec![3, 1, 2, 193, 9])),
            attributes: Some(Box::new(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ConfigurableKEM),
                ..Default::default()
            })),
        };
        assert_eq!(
            kv,
            KeyValue::from_ttlv_bytes(&kv.to_ttlv_bytes(key_format_type).unwrap(), key_format_type)
                .unwrap(),
            "TTLV round trip failed for {key_format_type:?}"
        );
    }
}

#[test]
fn test_set_attribute() {
    // log_init(Some("trace"));
    log_init(option_env!("RUST_LOG"));
    let set_attribute = SetAttribute {
        unique_identifier: Some(UniqueIdentifier::TextString(
            "173cb39b-c95a-4e98-ae0d-3e8079e145e6".to_owned(),
        )),
        new_attribute: Attribute::CryptographicAlgorithm(CryptographicAlgorithm::AES),
    };

    let ttlv = to_ttlv(&set_attribute).unwrap();
    info!("TTLV: {:#?}", ttlv);

    // Deserialize the TTLV back to Object
    let deserialized_set_attribute: SetAttribute =
        from_ttlv(&ttlv).expect("Failed to deserialize TTLV");

    info!("Deserialized Object: {}", deserialized_set_attribute);
    assert_eq!(set_attribute, deserialized_set_attribute);

    // JSON Serde
    let json = serde_json::to_string_pretty(&set_attribute).expect("Failed to serialize to JSON");
    info!("JSON: {}", json);
    let deserialized_set_attribute_json: SetAttribute =
        serde_json::from_str(&json).expect("Failed to deserialize from JSON");
    assert_eq!(set_attribute, deserialized_set_attribute_json);
}

#[test]
fn test_set_attribute_with_link() {
    // log_init(option_env!("RUST_LOG"));
    log_init(Some("info"));

    let response_message = ResponseMessage {
        response_header: ResponseMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 1,
                protocol_version_minor: 0,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![ResponseMessageBatchItemVersioned::V21(Box::new(
            ResponseMessageBatchItem {
                result_status: ResultStatusEnumeration::OperationFailed,
                result_reason: Some(ErrorReason::Operation_Not_Supported),
                result_message: Some("Unrecoverable error".to_owned()),
                operation: None,
                unique_batch_item_id: None,
                asynchronous_correlation_value: None,
                response_payload: None,
                message_extension: None,
            },
        ))],
    };

    let ttlv = to_ttlv(&response_message).unwrap();
    info!("TTLV: {:#?}", ttlv);
    let bytes = ttlv
        .to_bytes(crate::ttlv::KmipFlavor::Kmip2)
        .expect("Failed to convert TTLV to bytes");
    info!("Serialized TTLV bytes: {:?}", bytes);
}

/// Login, Set Constraints and Get Constraints (KMIP 2.1 §6.1.30, §6.1.52, §6.1.22) and a
/// Ticket credential survive the binary TTLV and the JSON TTLV encodings.
#[test]
fn test_login_and_constraints_round_trip() {
    use crate::{
        kmip_0::kmip_types::{Ticket, TicketType},
        kmip_2_1::kmip_operations::{
            Constraint, Constraints, GetConstraints, GetConstraintsResponse, Login, LoginResponse,
            ObjectGroups, ObjectTypes, SetConstraints, SetConstraintsResponse,
        },
        ttlv::{Interval, KmipFlavor},
    };

    fn round_trip<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(value: &T) {
        let mut ttlv = to_ttlv(value).unwrap();
        // A response batch item is encoded under the `BatchItem` tag in a message.
        if ttlv.tag == "MessageResponseBatchItem" {
            ttlv.tag = "BatchItem".into();
        }
        let bytes = ttlv.to_bytes(KmipFlavor::Kmip2).unwrap();
        let from_bytes: T =
            from_ttlv(&TTLV::from_bytes(&bytes, KmipFlavor::Kmip2).unwrap()).unwrap();
        assert_eq!(&from_bytes, value);
        let json = serde_json::to_string(&ttlv).unwrap();
        let from_json: T = from_ttlv(&serde_json::from_str::<TTLV>(&json).unwrap()).unwrap();
        assert_eq!(&from_json, value);
    }

    let ticket = Ticket {
        ticket_type: TicketType::Login,
        ticket_value: vec![7; 32],
    };
    let constraints = Constraints {
        constraint: vec![
            Constraint {
                object_types: Some(ObjectTypes {
                    object_type: vec![ObjectType::SymmetricKey],
                }),
                object_groups: Some(ObjectGroups {
                    object_group: vec!["Group1".to_owned()],
                }),
                attributes: Some(Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    cryptographic_length: Some(256),
                    ..Attributes::default()
                }),
            },
            Constraint::default(),
        ],
    };
    let item = |op: Operation| {
        RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(op)))
    };
    let request = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            authentication: Some(Authentication {
                credential: vec![Credential {
                    credential_type: CredentialType::Ticket,
                    credential_value: CredentialValue::Ticket {
                        ticket: ticket.clone(),
                    },
                }],
            }),
            batch_count: 4,
            ..Default::default()
        },
        batch_item: vec![
            item(Operation::Login(Login {
                lease_time: Some(Interval(0)),
                request_count: Some(3),
                usage_limits: None,
            })),
            item(Operation::SetConstraints(SetConstraints {
                constraints: Some(constraints.clone()),
            })),
            item(Operation::SetConstraints(SetConstraints::default())),
            item(Operation::GetConstraints(GetConstraints)),
        ],
    };
    round_trip(&request);

    for response in [
        Operation::LoginResponse(LoginResponse { ticket }),
        Operation::SetConstraintsResponse(SetConstraintsResponse),
        Operation::GetConstraintsResponse(GetConstraintsResponse { constraints }),
        Operation::GetConstraintsResponse(GetConstraintsResponse::default()),
    ] {
        round_trip(&ResponseMessageBatchItem::new_with_response(
            ResultStatusEnumeration::Success,
            response,
        ));
    }
}

/// KMIP 2.1 §6.1.57 Table 340: a Validate request carries Certificate structures (Certificate
/// Type + Certificate Value), not bare byte strings.
#[test]
fn test_validate_certificate_is_a_structure() {
    use crate::{
        kmip_0::kmip_types::CertificateType,
        kmip_2_1::{kmip_objects::Certificate, kmip_operations::Validate},
        ttlv::{KmipFlavor, TTLValue},
    };

    let validate = Validate {
        // Several entries, like a leaf + intermediate + root chain.
        certificate: Some(
            (1_u8..=3)
                .map(|i| Certificate {
                    certificate_type: CertificateType::X509,
                    certificate_value: vec![0x30, 0x03, 0x02, 0x01, i],
                })
                .collect(),
        ),
        unique_identifier: None,
        validity_time: None,
    };
    let mut ttlv = to_ttlv(&validate).unwrap();
    // A request payload is encoded under the `RequestPayload` tag in a message.
    ttlv.tag = "RequestPayload".into();
    let TTLValue::Structure(fields) = &ttlv.value else {
        panic!("Validate must be a structure");
    };
    assert!(
        fields
            .iter()
            .any(|f| f.tag == "Certificate" && matches!(f.value, TTLValue::Structure(_))),
        "Certificate must be encoded as a structure: {fields:?}"
    );
    let direct: Validate = from_ttlv(&ttlv).unwrap();
    assert_eq!(direct, validate, "direct");
    let bytes = ttlv.to_bytes(KmipFlavor::Kmip2).unwrap();
    let decoded: Validate =
        from_ttlv(&TTLV::from_bytes(&bytes, KmipFlavor::Kmip2).unwrap()).unwrap();
    assert_eq!(decoded, validate, "bytes");
}

/// Same for KMIP 1.4 §4.24, whose Validate already used Certificate structures.
#[test]
fn test_validate_certificates_round_trip_1_4() {
    use crate::{
        kmip_0::kmip_types::CertificateType,
        kmip_1_4::{kmip_objects::Certificate, kmip_operations::Validate},
        ttlv::{KmipFlavor, TTLValue},
    };

    let validate = Validate {
        certificate: Some(
            (1_u8..=3)
                .map(|i| Certificate {
                    certificate_type: CertificateType::X509,
                    certificate_value: vec![0x30, 0x03, 0x02, 0x01, i],
                })
                .collect(),
        ),
        unique_identifier: None,
        validity_time: None,
    };
    let mut ttlv = to_ttlv(&validate).unwrap();
    ttlv.tag = "RequestPayload".into();
    let direct: Validate = from_ttlv(&ttlv).unwrap();
    assert!(direct.certificate == validate.certificate, "direct");
    let bytes = ttlv.to_bytes(KmipFlavor::Kmip1).unwrap();
    let decoded: Validate =
        from_ttlv(&TTLV::from_bytes(&bytes, KmipFlavor::Kmip1).unwrap()).unwrap();
    assert!(decoded.certificate == validate.certificate, "bytes");
    let TTLValue::Structure(fields) = &ttlv.value else {
        panic!("Validate must be a structure");
    };
    assert_eq!(fields.iter().filter(|f| f.tag == "Certificate").count(), 3);
}

#[test]
fn test_rotate_name_ttlv_wire_and_json_compat() {
    use crate::{
        kmip_2_1::{
            kmip_operations::{GetAttributesResponse, Locate, SetAttribute},
            kmip_types::{RotateName, RotateNameType},
        },
        ttlv::KmipFlavor,
    };

    // Exact 48-byte RotateName attribute bytes reported in #1645:
    // 0x42016F (Structure, len 40):
    //   0x420170 (TextString, len 14) = "fixture-rotate" (+ 2 pad)
    //   0x420171 (Enumeration, len 4) = 1 (UninterpretedTextString) (+ 4 pad)
    let issue_hex = "42016f0100000028\
                     420170070000000e666978747572652d726f746174650000\
                     42017105000000040000000100000000";
    let issue_bytes = hex::decode(issue_hex).unwrap();
    let rotate_name_ttlv = TTLV::from_bytes(&issue_bytes, KmipFlavor::Kmip2).unwrap();
    assert_eq!(rotate_name_ttlv.tag, "RotateName");

    // Deserializing inside a KMIP 2.1 Locate payload succeeds and preserves both fields.
    let locate_ttlv = TTLV {
        tag: "RequestPayload".into(),
        value: TTLValue::Structure(vec![TTLV {
            tag: "Attributes".into(),
            value: TTLValue::Structure(vec![rotate_name_ttlv]),
        }]),
    };
    let locate: Locate = from_ttlv(&locate_ttlv).unwrap();
    assert_eq!(
        locate.attributes.rotate_name,
        Some(RotateName::new(
            "fixture-rotate",
            RotateNameType::UninterpretedTextString
        ))
    );

    // Re-serializing to binary TTLV emits the exact 48-byte spec Structure.
    let mut reencoded_locate = to_ttlv(&locate).unwrap();
    reencoded_locate.tag = "RequestPayload".into();
    let TTLValue::Structure(payload_children) = &reencoded_locate.value else {
        panic!("Locate payload must be a Structure");
    };
    let attrs_ttlv = payload_children
        .iter()
        .find(|c| c.tag == "Attributes")
        .unwrap();
    let TTLValue::Structure(attr_children) = &attrs_ttlv.value else {
        panic!("Attributes must be a Structure");
    };
    assert_eq!(attr_children.len(), 1);
    assert_eq!(
        attr_children[0].to_bytes(KmipFlavor::Kmip2).unwrap(),
        issue_bytes
    );

    // Partial Locate filter omitting RotateNameType defaults to UninterpretedTextString (§6.1.28).
    let partial_locate_ttlv = TTLV {
        tag: "RequestPayload".into(),
        value: TTLValue::Structure(vec![TTLV {
            tag: "Attributes".into(),
            value: TTLValue::Structure(vec![TTLV {
                tag: "RotateName".into(),
                value: TTLValue::Structure(vec![TTLV {
                    tag: "RotateNameValue".into(),
                    value: TTLValue::TextString("partial-keyset".to_owned()),
                }]),
            }]),
        }]),
    };
    let partial_locate: Locate = from_ttlv(&partial_locate_ttlv).unwrap();
    assert_eq!(
        partial_locate.attributes.rotate_name,
        Some(RotateName::text("partial-keyset"))
    );

    // RotateNameType::URI round-trips on the wire without loss.
    let set_uri = SetAttribute {
        unique_identifier: Some(UniqueIdentifier::TextString("k1".to_owned())),
        new_attribute: Attribute::RotateName(RotateName::new(
            "urn:example:keyset",
            RotateNameType::URI,
        )),
    };
    let mut set_ttlv = to_ttlv(&set_uri).unwrap();
    set_ttlv.tag = "RequestPayload".into();
    let set_bytes = set_ttlv.to_bytes(KmipFlavor::Kmip2).unwrap();
    let set_decoded: SetAttribute =
        from_ttlv(&TTLV::from_bytes(&set_bytes, KmipFlavor::Kmip2).unwrap()).unwrap();
    assert_eq!(set_decoded, set_uri);

    // Legacy flat TextString TTLV (older ckms / test_data vectors) still deserializes cleanly.
    let legacy_set_ttlv = TTLV {
        tag: "RequestPayload".into(),
        value: TTLValue::Structure(vec![
            TTLV {
                tag: "UniqueIdentifier".into(),
                value: TTLValue::TextString("legacy-id".to_owned()),
            },
            TTLV {
                tag: "NewAttribute".into(),
                value: TTLValue::Structure(vec![TTLV {
                    tag: "RotateName".into(),
                    value: TTLValue::TextString("legacy-id".to_owned()),
                }]),
            },
        ]),
    };
    let legacy_set: SetAttribute = from_ttlv(&legacy_set_ttlv).unwrap();
    assert_eq!(
        legacy_set.new_attribute,
        Attribute::RotateName(RotateName::text("legacy-id"))
    );

    // GetAttributesResponse emits the KMIP 2.1 Structure on TTLV wire, while DB serde_json
    // keeps the flat `"RotateName": "..."` string for N-1 compatibility.
    let get_resp = GetAttributesResponse {
        unique_identifier: UniqueIdentifier::TextString("k1".to_owned()),
        attributes: Attributes {
            rotate_name: Some(RotateName::text("k1")),
            ..Attributes::default()
        },
    };
    let db_json = serde_json::to_value(&get_resp.attributes).unwrap();
    assert_eq!(db_json, serde_json::json!({ "RotateName": "k1" }));
    let db_roundtrip: Attributes = serde_json::from_value(db_json).unwrap();
    assert_eq!(db_roundtrip, get_resp.attributes);

    // Future structured DB JSON also deserializes cleanly (forward-compatible for #1650).
    let structured_db_json = serde_json::json!({
        "RotateName": {
            "RotateNameValue": "urn:example:k1",
            "RotateNameType": "URI"
        }
    });
    let structured_attrs: Attributes = serde_json::from_value(structured_db_json).unwrap();
    assert_eq!(
        structured_attrs.rotate_name,
        Some(RotateName::new("urn:example:k1", RotateNameType::URI))
    );

    // KMIP 2.1 §6.1.28: the fields of a structure filter are not all REQUIRED. A Structure with
    // only RotateNameType is a type-only filter (no value); an empty Structure defaults the type.
    let type_only_ttlv = |children: Vec<TTLV>| TTLV {
        tag: "RequestPayload".into(),
        value: TTLValue::Structure(vec![TTLV {
            tag: "Attributes".into(),
            value: TTLValue::Structure(vec![TTLV {
                tag: "RotateName".into(),
                value: TTLValue::Structure(children),
            }]),
        }]),
    };
    let type_child = TTLV {
        tag: "RotateNameType".into(),
        value: TTLValue::Enumeration(KmipEnumerationVariant {
            value: 1,
            name: "UninterpretedTextString".into(),
        }),
    };
    let type_only: Locate = from_ttlv(&type_only_ttlv(vec![type_child])).unwrap();
    assert_eq!(
        type_only.attributes.rotate_name,
        Some(RotateName::type_only(
            RotateNameType::UninterpretedTextString
        ))
    );
    let empty: Locate = from_ttlv(&type_only_ttlv(vec![])).unwrap();
    assert_eq!(
        empty.attributes.rotate_name,
        Some(RotateName::type_only(
            RotateNameType::UninterpretedTextString
        ))
    );

    // A type-only filter re-serializes without a RotateNameValue, never as an empty value.
    let reencoded = to_ttlv(&type_only).unwrap();
    let TTLValue::Structure(children) = &reencoded.value else {
        panic!("Locate payload must be a Structure");
    };
    let TTLValue::Structure(attributes) = &children
        .iter()
        .find(|c| c.tag == "Attributes")
        .unwrap()
        .value
    else {
        panic!("Attributes must be a Structure");
    };
    let TTLValue::Structure(rotate_name) = &attributes[0].value else {
        panic!("RotateName must be a Structure");
    };
    assert_eq!(
        rotate_name.iter().map(|c| &*c.tag).collect::<Vec<_>>(),
        ["RotateNameType"]
    );

    // JSON keeps the flat string for a named value and a structure for a type-only filter.
    let filter_json = serde_json::to_value(&type_only.attributes).unwrap();
    assert_eq!(
        filter_json,
        serde_json::json!({ "RotateName": { "RotateNameType": "UninterpretedTextString" } })
    );
    let filter_roundtrip: Attributes = serde_json::from_value(filter_json).unwrap();
    assert_eq!(filter_roundtrip, type_only.attributes);
}

/// An empty `ByteString` vendor attribute value must keep its type through TTLV and JSON TTLV, as
/// the `ckms` client and the server exchange it: it used to serialize as an empty Structure, which
/// the server rejected with "unknown variant `Structure`".
#[test]
fn vendor_attribute_byte_string_round_trips_through_ttlv_json() {
    for bytes in [vec![], vec![0_u8], vec![1, 2, 255]] {
        let attribute = crate::kmip_2_1::kmip_types::VendorAttribute {
            vendor_identification: "acme".to_owned(),
            attribute_name: "n".to_owned(),
            attribute_value: VendorAttributeValue::ByteString(bytes.clone()),
        };
        let ttlv = crate::ttlv::to_ttlv(&attribute).unwrap();
        let json = serde_json::to_string(&ttlv).unwrap();
        let from_json: crate::ttlv::TTLV = serde_json::from_str(&json).unwrap();
        for ttlv in [ttlv, from_json] {
            let back: crate::kmip_2_1::kmip_types::VendorAttribute =
                crate::ttlv::from_ttlv(&ttlv).unwrap();
            assert_eq!(back, attribute, "bytes {bytes:?}");
        }
    }
}

/// KMIP 2.1 Table 374: an Object Defaults scoped to Object Groups decodes from its wire form,
/// an `ObjectGroups` structure of `ObjectGroup` text strings.
#[test]
fn test_object_defaults_with_object_groups_decode() {
    use crate::{
        kmip_2_1::kmip_operations::{ObjectGroups, SetDefaults},
        ttlv::KmipFlavor,
    };

    let structure = |tag: &'static str, value: Vec<TTLV>| TTLV {
        tag: tag.into(),
        value: TTLValue::Structure(value),
    };
    // A Set Defaults request payload, as carried in a Request Message batch item.
    let ttlv = structure(
        "RequestPayload",
        vec![structure(
            "DefaultsInformation",
            vec![structure(
                "ObjectDefaults",
                vec![
                    TTLV {
                        tag: "ObjectType".into(),
                        value: TTLValue::Enumeration(KmipEnumerationVariant {
                            value: 0x02,
                            name: "SymmetricKey".into(),
                        }),
                    },
                    structure(
                        "ObjectGroups",
                        vec![TTLV {
                            tag: "ObjectGroup".into(),
                            value: TTLValue::TextString("finance".to_owned()),
                        }],
                    ),
                ],
            )],
        )],
    );
    let bytes = ttlv.to_bytes(KmipFlavor::Kmip2).unwrap();
    for ttlv in [ttlv, TTLV::from_bytes(&bytes, KmipFlavor::Kmip2).unwrap()] {
        let request: SetDefaults = from_ttlv(&ttlv).unwrap();
        let defaults = request
            .defaults_information
            .and_then(|d| d.object_defaults)
            .unwrap();
        assert_eq!(
            defaults[0].object_groups,
            Some(ObjectGroups {
                object_group: vec!["finance".to_owned()]
            })
        );
    }
}

/// KMIP 2.1 §6.1.3, §6.1.4, §6.1.23, §6.1.42 and §6.1.53: Adjust Attribute, Archive, Get Usage
/// Allocation, Recover and Set Defaults decode as their own operations (not as unsupported ones)
/// through binary TTLV and JSON TTLV, and the Adjustment Value keeps its TTLV type.
#[test]
fn test_optional_operations_round_trip() {
    use crate::{
        kmip_2_1::{
            kmip_data_structures::{DefaultsInformation, ObjectDefaults},
            kmip_operations::{
                AdjustAttribute, AdjustAttributeResponse, Archive, ArchiveResponse,
                GetUsageAllocation, GetUsageAllocationResponse, ObjectGroups, Recover,
                RecoverResponse, SetDefaults, SetDefaultsResponse,
            },
            kmip_types::{AdjustmentType, AdjustmentValue, AttributeReference, Tag},
        },
        ttlv::KmipFlavor,
    };

    fn round_trip<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(value: &T) {
        let mut ttlv = to_ttlv(value).unwrap();
        // A response batch item is encoded under the `BatchItem` tag in a message.
        if ttlv.tag == "MessageResponseBatchItem" {
            ttlv.tag = "BatchItem".into();
        }
        let bytes = ttlv.to_bytes(KmipFlavor::Kmip2).unwrap();
        let from_bytes: T =
            from_ttlv(&TTLV::from_bytes(&bytes, KmipFlavor::Kmip2).unwrap()).unwrap();
        assert_eq!(&from_bytes, value);
        let json = serde_json::to_string(&ttlv).unwrap();
        let from_json: T = from_ttlv(&serde_json::from_str::<TTLV>(&json).unwrap()).unwrap();
        assert_eq!(&from_json, value);
    }

    let uid = || UniqueIdentifier::TextString("uid-1".to_owned());
    let adjust = |adjustment_type, adjustment_value| {
        Operation::AdjustAttribute(AdjustAttribute {
            unique_identifier: Some(uid()),
            attribute_reference: AttributeReference::Standard(Tag::ProtectionPeriod),
            adjustment_type,
            adjustment_value,
        })
    };
    let requests = vec![
        Operation::Archive(Archive {
            unique_identifier: Some(uid()),
        }),
        Operation::Archive(Archive {
            unique_identifier: None,
        }),
        Operation::Recover(Recover {
            unique_identifier: Some(uid()),
        }),
        Operation::Recover(Recover {
            unique_identifier: None,
        }),
        adjust(
            AdjustmentType::Increment,
            Some(AdjustmentValue::Interval(5)),
        ),
        adjust(
            AdjustmentType::Decrement,
            Some(AdjustmentValue::Integer(-3)),
        ),
        adjust(
            AdjustmentType::Increment,
            Some(AdjustmentValue::LongInteger(i64::MAX)),
        ),
        adjust(AdjustmentType::Negate, None),
        Operation::GetUsageAllocation(GetUsageAllocation {
            unique_identifier: Some(uid()),
            usage_limits_count: 10,
        }),
        Operation::GetUsageAllocation(GetUsageAllocation {
            unique_identifier: None,
            usage_limits_count: 1,
        }),
        Operation::SetDefaults(SetDefaults {
            defaults_information: Some(DefaultsInformation {
                object_defaults: Some(vec![
                    ObjectDefaults {
                        object_type: ObjectType::SymmetricKey,
                        attributes: Some(Attributes {
                            cryptographic_length: Some(256),
                            ..Attributes::default()
                        }),
                        object_groups: None,
                    },
                    ObjectDefaults {
                        object_type: ObjectType::SymmetricKey,
                        attributes: Some(Attributes {
                            cryptographic_length: Some(128),
                            ..Attributes::default()
                        }),
                        object_groups: Some(ObjectGroups {
                            object_group: vec!["finance".to_owned(), "hr".to_owned()],
                        }),
                    },
                ]),
            }),
        }),
        Operation::SetDefaults(SetDefaults::default()),
    ];
    let request = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: i32::try_from(requests.len()).unwrap(),
            ..Default::default()
        },
        batch_item: requests
            .into_iter()
            .map(|op| {
                RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(op)))
            })
            .collect(),
    };
    round_trip(&request);

    for response in [
        Operation::ArchiveResponse(ArchiveResponse {
            unique_identifier: uid(),
        }),
        Operation::RecoverResponse(RecoverResponse {
            unique_identifier: uid(),
        }),
        Operation::AdjustAttributeResponse(AdjustAttributeResponse {
            unique_identifier: uid(),
        }),
        Operation::GetUsageAllocationResponse(GetUsageAllocationResponse {
            unique_identifier: uid(),
        }),
        Operation::SetDefaultsResponse(SetDefaultsResponse),
    ] {
        round_trip(&ResponseMessageBatchItem::new_with_response(
            ResultStatusEnumeration::Success,
            response,
        ));
    }
}

/// The Adjustment Value is encoded with the TTLV type of its variant (a JSON TTLV client sends
/// `{"tag":"AdjustmentValue","type":"Interval","value":5}`); an unknown Adjustment Type or an
/// Adjustment Value of another TTLV type is a decode error.
#[test]
fn test_adjust_attribute_wire_types() {
    use crate::kmip_2_1::{
        kmip_operations::AdjustAttribute,
        kmip_types::{AdjustmentType, AdjustmentValue, AttributeReference, Tag},
    };

    let request = AdjustAttribute {
        unique_identifier: None,
        attribute_reference: AttributeReference::Standard(Tag::ProtectionPeriod),
        adjustment_type: AdjustmentType::Increment,
        adjustment_value: Some(AdjustmentValue::Interval(5)),
    };
    let ttlv = to_ttlv(&request).unwrap();
    let TTLValue::Structure(fields) = &ttlv.value else {
        panic!("AdjustAttribute must be a structure");
    };
    let value = fields.iter().find(|f| f.tag == "AdjustmentValue").unwrap();
    assert_eq!(value.value, TTLValue::Interval(5));

    let with = |tag: &str, value: serde_json::Value| -> TTLV {
        let mut json = serde_json::to_value(&ttlv).unwrap();
        let fields = json["value"].as_array_mut().unwrap();
        let field = fields.iter_mut().find(|f| f["tag"] == tag).unwrap();
        *field = value;
        serde_json::from_value(json).unwrap()
    };
    for (ttlv_type, json_value, expected) in [
        (
            "Interval",
            serde_json::json!(5),
            AdjustmentValue::Interval(5),
        ),
        (
            "Integer",
            serde_json::json!(-2),
            AdjustmentValue::Integer(-2),
        ),
        (
            "LongInteger",
            serde_json::json!(7),
            AdjustmentValue::LongInteger(7),
        ),
    ] {
        let decoded: AdjustAttribute = from_ttlv(&with(
            "AdjustmentValue",
            serde_json::json!({"tag": "AdjustmentValue", "type": ttlv_type, "value": json_value}),
        ))
        .unwrap();
        assert_eq!(decoded.adjustment_value, Some(expected), "{ttlv_type}");
        let reencoded = to_ttlv(&decoded).unwrap();
        let TTLValue::Structure(fields) = &reencoded.value else {
            panic!("AdjustAttribute must be a structure");
        };
        let value = fields.iter().find(|f| f.tag == "AdjustmentValue").unwrap();
        assert_eq!(
            serde_json::to_value(value).unwrap()["type"],
            ttlv_type,
            "{ttlv_type} re-encoded with another type"
        );
    }

    from_ttlv::<AdjustAttribute>(&with(
        "AdjustmentValue",
        serde_json::json!({"tag": "AdjustmentValue", "type": "TextString", "value": "5"}),
    ))
    .unwrap_err();

    // Unknown Adjustment Type, by name (JSON) and by value (binary TTLV).
    from_ttlv::<AdjustAttribute>(&with(
        "AdjustmentType",
        serde_json::json!({"tag": "AdjustmentType", "type": "Enumeration", "value": "Multiply"}),
    ))
    .unwrap_err();
    let mut unknown = with(
        "AdjustmentType",
        serde_json::json!({"tag": "AdjustmentType", "type": "Enumeration", "value": "0x00000007"}),
    );
    unknown.tag = "RequestPayload".into();
    let bytes = unknown.to_bytes(crate::ttlv::KmipFlavor::Kmip2).unwrap();
    from_ttlv::<AdjustAttribute>(
        &TTLV::from_bytes(&bytes, crate::ttlv::KmipFlavor::Kmip2).unwrap(),
    )
    .unwrap_err();
}
