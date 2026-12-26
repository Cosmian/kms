//! KMIP JSON-TTLV input as KMIP Profiles 2.1 §5.5.1 allows it (GitHub #1681): hex and
//! normalized underscore tags, `value` before `type`, and the Unique Identifier Enumeration
//! and Integer encodings.

use std::str::FromStr;

use serde_json::{Value, json};

use crate::{
    kmip_0::kmip_types as k0,
    kmip_2_1::{
        kmip_attributes::Attribute,
        kmip_operations::{Activate, AddAttribute, Create, GetAttributes, ReKeyKeyPair},
        kmip_types::{AttributeReference, Tag, UniqueIdentifier, UniqueIdentifierEnumeration},
    },
    ttlv::{TTLV, TTLValue, from_ttlv},
};

fn json_ttlv(value: Value) -> TTLV {
    serde_json::from_value(value).unwrap()
}

#[test]
fn hex_tags_resolve_to_names() {
    for (hex, name) in [
        ("0x420108", "CertificateSubjectCN"),
        ("0X42000a", "AttributeName"),
        ("0x540001", "CertificateAttributes"),
        // KMIP 1.x tags absent from KMIP 2.1
        ("0x420091", "TemplateAttribute"),
        ("0x42002D", "CustomAttribute"),
        // unknown extension tags pass through
        ("0x54FFFF", "0x54FFFF"),
    ] {
        let ttlv = json_ttlv(json!({"tag": hex, "type": "TextString", "value": "x"}));
        assert_eq!(ttlv.tag, name, "{hex}");
    }
}

#[test]
fn underscore_tags_resolve_to_names() {
    for (normalized, name) in [
        ("PKCS_12FriendlyName", "PKCS12FriendlyName"),
        ("X_509CertificateIdentifier", "X509CertificateIdentifier"),
        ("X_509CertificateIssuer", "X509CertificateIssuer"),
        ("X_509CertificateSubject", "X509CertificateSubject"),
        ("PKCS_11Interface", "PKCS11Interface"),
        ("PKCS_11Function", "PKCS11Function"),
        ("PKCS_11InputParameters", "PKCS11InputParameters"),
        ("PKCS_11OutputParameters", "PKCS11OutputParameters"),
        ("PKCS_11ReturnCode", "PKCS11ReturnCode"),
    ] {
        let ttlv = json_ttlv(json!({"tag": normalized, "type": "TextString", "value": "x"}));
        assert_eq!(ttlv.tag, name);
        assert_eq!(
            Tag::from_str(normalized).map(<&'static str>::from),
            Ok(name)
        );
    }
}

#[test]
fn pkcs12_friendly_name_in_requests() {
    let add: AddAttribute = from_ttlv(&json_ttlv(json!({"tag": "AddAttribute", "value": [
        {"tag": "UniqueIdentifier", "type": "TextString", "value": "k"},
        {"tag": "NewAttribute", "value": [
            {"tag": "PKCS_12FriendlyName", "type": "TextString", "value": "friendly"}
        ]}
    ]})))
    .unwrap();
    assert_eq!(
        add.new_attribute,
        Attribute::Pkcs12FriendlyName("friendly".to_owned())
    );

    let create: Create = from_ttlv(&json_ttlv(json!({"tag": "Create", "value": [
        {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
        {"tag": "Attributes", "value": [
            {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
            {"tag": "PKCS_12FriendlyName", "type": "TextString", "value": "friendly"}
        ]}
    ]})))
    .unwrap();
    assert_eq!(
        create.attributes.pkcs_12_friendly_name.as_deref(),
        Some("friendly")
    );

    let get: GetAttributes = from_ttlv(&json_ttlv(json!({"tag": "GetAttributes", "value": [
        {"tag": "UniqueIdentifier", "type": "TextString", "value": "k"},
        {"tag": "AttributeReference", "type": "Enumeration", "value": "PKCS_12FriendlyName"}
    ]})))
    .unwrap();
    assert_eq!(
        get.attribute_reference,
        Some(vec![AttributeReference::Standard(Tag::PKCS12FriendlyName)])
    );
}

#[test]
fn value_may_precede_type() {
    // Parsed from text: a `serde_json::Value` object would hand its keys over sorted.
    let parse = |text: &str| -> TTLV { serde_json::from_str(text).unwrap() };
    let ttlv = parse(r#"{"value": "SHA256", "type": "Enumeration", "tag": "HashingAlgorithm"}"#);
    assert_eq!(
        from_ttlv::<k0::HashingAlgorithm>(&ttlv).unwrap(),
        k0::HashingAlgorithm::SHA256
    );
    let ttlv = parse(r#"{"value": 256, "tag": "CryptographicLength", "type": "Integer"}"#);
    assert_eq!(ttlv.value, TTLValue::Integer(256));
    // no type: Structure
    let ttlv = parse(
        r#"{"value": [{"value": "AES", "type": "Enumeration", "tag": "CryptographicAlgorithm"}],
            "tag": "Attributes"}"#,
    );
    let TTLValue::Structure(children) = &ttlv.value else {
        panic!("not a structure: {ttlv:?}");
    };
    assert_eq!(
        children.first().map(|c| &c.value),
        Some(&TTLValue::Enumeration(
            crate::ttlv::KmipEnumerationVariant {
                value: 0,
                name: "AES".into(),
            }
        ))
    );
}

#[test]
fn malformed_value_first_objects_are_refused() {
    for text in [
        // unknown type
        r#"{"value": "x", "type": "Bogus", "tag": "Name"}"#,
        // an array is only a Structure
        r#"{"value": [], "type": "TextString", "tag": "Name"}"#,
        // a scalar without a type is decoded as a Structure
        r#"{"value": "x", "tag": "Name"}"#,
        // a value that does not match its type
        r#"{"value": "x", "type": "Integer", "tag": "CryptographicLength"}"#,
        r#"{"value": {}, "type": "TextString", "tag": "Name"}"#,
        r#"{"value": null, "type": "TextString", "tag": "Name"}"#,
        // duplicate keys
        r#"{"value": "a", "type": "TextString", "value": "b", "tag": "Name"}"#,
        r#"{"value": "a", "type": "TextString", "type": "TextString", "tag": "Name"}"#,
        // missing tag or value
        r#"{"value": "a", "type": "TextString"}"#,
        r#"{"type": "TextString", "tag": "Name"}"#,
    ] {
        drop(serde_json::from_str::<TTLV>(text).expect_err(text));
    }
}

#[test]
fn malformed_hex_tags_are_kept_as_sent() {
    for tag in [
        "0x42010",
        "0x4201080",
        "0x42010G",
        "0x+42010",
        "x420108",
        "0x",
    ] {
        let ttlv = json_ttlv(json!({"tag": tag, "type": "TextString", "value": "x"}));
        assert_eq!(ttlv.tag, tag);
    }
}

#[test]
fn unique_identifier_enumeration_and_integer_decode() {
    let activate = |value: Value| -> UniqueIdentifier {
        from_ttlv::<Activate>(&json_ttlv(json!({"tag": "Activate", "value": [value]})))
            .unwrap()
            .unique_identifier
    };
    assert_eq!(
        activate(
            json!({"tag": "UniqueIdentifier", "type": "Enumeration", "value": "IDPlaceholder"})
        ),
        UniqueIdentifier::Enumeration(UniqueIdentifierEnumeration::IDPlaceholder)
    );
    assert_eq!(
        activate(json!({"tag": "UniqueIdentifier", "type": "Enumeration", "value": "ReKey"})),
        UniqueIdentifier::Enumeration(UniqueIdentifierEnumeration::Rekey)
    );
    assert_eq!(
        activate(json!({"tag": "UniqueIdentifier", "type": "Integer", "value": 1})),
        UniqueIdentifier::Integer(1)
    );
    assert_eq!(
        activate(json!({"tag": "UniqueIdentifier", "type": "Integer", "value": -1})),
        UniqueIdentifier::Integer(-1)
    );
    assert_eq!(
        activate(
            json!({"tag": "UniqueIdentifier", "type": "TextString", "value": "IDPlaceholder"})
        ),
        UniqueIdentifier::TextString("IDPlaceholder".to_owned())
    );

    // an Integer Unique Identifier is a 32-bit value
    drop(
        serde_json::from_value::<TTLV>(
            json!({"tag": "UniqueIdentifier", "type": "Integer", "value": 2_147_483_648_i64}),
        )
        .expect_err("an i64 Integer"),
    );

    let rekey: ReKeyKeyPair = from_ttlv(&json_ttlv(json!({"tag": "ReKeyKeyPair", "value": [
        {"tag": "PrivateKeyUniqueIdentifier", "type": "Enumeration", "value": "IDPlaceholder"}
    ]})))
    .unwrap();
    assert_eq!(
        rekey.private_key_unique_identifier,
        Some(UniqueIdentifier::Enumeration(
            UniqueIdentifierEnumeration::IDPlaceholder
        ))
    );
}

/// KMIP Profiles 2.1 §5.5.1.6.4: a mask Integer may be written as `|`-separated mask
/// components, each a normalized bit name or a `0x` hex string of at most 8 digits.
#[test]
fn json_mask_strings() {
    for (tag, value, expected) in [
        (
            "CryptographicUsageMask",
            "Encrypt|Decrypt|CertificateSign",
            0x100C,
        ),
        (
            "CryptographicUsageMask",
            "CertificateSign|0x0000000c",
            0x100C,
        ),
        // the Profiles example, with a 7-digit hex component
        (
            "CryptographicUsageMask",
            "CertificateSign|0x00000004|0x0000008",
            0x100C,
        ),
        ("CryptographicUsageMask", "0x0000100c", 0x100C),
        ("0x42002C", "Encrypt|Decrypt", 0xC),
        ("StorageStatusMask", "OnLineStorage|DestroyedStorage", 5),
        ("ProtectionStorageMask", "Software|Hardware", 3),
        // the high bit gives a negative TTLV Integer
        ("CryptographicUsageMask", "0x80000000", i32::MIN),
    ] {
        let ttlv = json_ttlv(json!({"tag": tag, "type": "Integer", "value": value}));
        assert_eq!(ttlv.value, TTLValue::Integer(expected), "{tag}: {value}");
    }
    // value before type
    let ttlv: TTLV = serde_json::from_str(
        r#"{"value":"Encrypt|Decrypt","type":"Integer","tag":"CryptographicUsageMask"}"#,
    )
    .unwrap();
    assert_eq!(ttlv.value, TTLValue::Integer(12));
    // numbers are unchanged
    let ttlv = json_ttlv(json!({"tag": "CryptographicUsageMask", "type": "Integer", "value": 12}));
    assert_eq!(ttlv.value, TTLValue::Integer(12));

    for value in [
        "Encrypt|Bogus",
        "",
        "|",
        "0x123456789",
        "0x",
        "0x+1",
        "encrypt",
        "Encrypt,Decrypt",
    ] {
        let text =
            json!({"tag": "CryptographicUsageMask", "type": "Integer", "value": value}).to_string();
        drop(serde_json::from_str::<TTLV>(&text).expect_err(value));
    }
    // each mask accepts only its own names, not those of another mask sharing the bit value
    for (tag, value) in [
        ("CryptographicUsageMask", "Software"),
        ("CryptographicUsageMask", "Sign|Hardware"),
        ("CryptographicUsageMask", "OnLineStorage"),
        ("StorageStatusMask", "Encrypt"),
        ("StorageStatusMask", "Sign"),
        ("ProtectionStorageMask", "Encrypt"),
        ("ProtectionStorageMask", "DestroyedStorage"),
    ] {
        let text = json!({"tag": tag, "type": "Integer", "value": value}).to_string();
        drop(serde_json::from_str::<TTLV>(&text).expect_err(&text));
    }
    // mask names on a non-mask Integer tag are refused
    for text in [
        r#"{"tag":"CryptographicLength","type":"Integer","value":"Sign"}"#,
        r#"{"value":"Sign","type":"Integer","tag":"CryptographicLength"}"#,
    ] {
        drop(serde_json::from_str::<TTLV>(text).expect_err(text));
    }
}
