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
