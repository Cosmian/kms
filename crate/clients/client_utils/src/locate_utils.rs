use cosmian_kmip::kmip_2_1::{
    kmip_attributes::Attributes,
    kmip_objects::ObjectType,
    kmip_operations::{LOCATE_DATE_ATTRIBUTES, Locate, LocateDateRange},
    kmip_types::{
        CryptographicAlgorithm, KeyFormatType, LinkType, LinkedObjectIdentifier, VendorAttribute,
        VendorAttributeValue,
    },
};
use time::OffsetDateTime;

use crate::error::UtilsError;

/// Attribute criteria and paging of a `Locate` request.
#[derive(Debug, Clone, Default)]
pub struct LocateCriteria {
    /// Cryptographic algorithm of the object
    pub cryptographic_algorithm: Option<CryptographicAlgorithm>,
    /// Cryptographic length of the object, in bits
    pub cryptographic_length: Option<i32>,
    /// Key format type of the object
    pub key_format_type: Option<KeyFormatType>,
    /// KMIP object type
    pub object_type: Option<ObjectType>,
    /// Custom (Vendor) Attributes the objects must all carry
    pub vendor_attributes: Vec<VendorAttribute>,
    /// Inclusive ranges the objects' Date attributes must fall in
    pub date_ranges: Vec<LocateDateRange>,
    /// KMIP `MaximumItems`: largest number of identifiers to return (the server caps it)
    pub maximum_items: Option<i32>,
    /// KMIP `OffsetItems`: number of matching objects to skip before the first returned one
    pub offset_items: Option<i32>,
}

/// Identifiers of linked objects (certificate, private key, public key) used
/// to locate or to import objects with links.
#[derive(Debug, Clone, Default)]
pub struct ObjectLinkIds {
    /// Identifier of the linked certificate
    pub certificate_id: Option<String>,
    /// Identifier of the linked private key
    pub private_key_id: Option<String>,
    /// Identifier of the linked public key
    pub public_key_id: Option<String>,
}

/// Build a KMIP `Locate` request from tags, attribute criteria, paging and linked object ids.
///
/// # Errors
/// Returns an error if the tags cannot be set on the attributes.
pub fn build_locate_request(
    vendor_id: &str,
    tags: Option<Vec<String>>,
    criteria: &LocateCriteria,
    link_ids: &ObjectLinkIds,
) -> Result<Locate, UtilsError> {
    let mut attributes = Attributes {
        cryptographic_algorithm: criteria.cryptographic_algorithm,
        cryptographic_length: criteria.cryptographic_length,
        key_format_type: criteria.key_format_type,
        object_type: criteria.object_type,
        ..Attributes::default()
    };

    if let Some(public_key_id) = &link_ids.public_key_id {
        attributes.set_link(
            LinkType::PublicKeyLink,
            LinkedObjectIdentifier::TextString(public_key_id.clone()),
        );
    }

    if let Some(private_key_id) = &link_ids.private_key_id {
        attributes.set_link(
            LinkType::PrivateKeyLink,
            LinkedObjectIdentifier::TextString(private_key_id.clone()),
        );
    }

    if let Some(certificate_id) = &link_ids.certificate_id {
        attributes.set_link(
            LinkType::CertificateLink,
            LinkedObjectIdentifier::TextString(certificate_id.clone()),
        );
    }

    if let Some(tags) = tags {
        attributes.set_tags(vendor_id, tags)?;
    }
    for vendor_attribute in &criteria.vendor_attributes {
        attributes.add_vendor_attribute(vendor_attribute.clone());
    }
    Ok(Locate {
        attributes,
        date_ranges: criteria.date_ranges.clone(),
        maximum_items: criteria.maximum_items,
        offset_items: criteria.offset_items,
        ..Default::default()
    })
}

/// Value types of a custom (vendor) attribute, as typed on the command line.
pub const VENDOR_ATTRIBUTE_TYPES: [&str; 9] = [
    "text",
    "integer",
    "long-integer",
    "big-integer",
    "bytes",
    "boolean",
    "date-time",
    "interval",
    "date-time-extended",
];

/// Parse the text `value` of a custom attribute of type `attribute_type` (one of
/// [`VENDOR_ATTRIBUTE_TYPES`], case insensitive). `bytes` values are hex, `date-time` values are
/// Unix seconds and `date-time-extended` values are KMIP microseconds.
///
/// # Errors
/// Returns a message for the user when the type is unknown or `value` is not valid for it.
pub fn parse_vendor_attribute_value(
    attribute_type: &str,
    value: &str,
) -> Result<VendorAttributeValue, String> {
    let canonical = VENDOR_ATTRIBUTE_TYPES
        .iter()
        .find(|t| t.eq_ignore_ascii_case(attribute_type))
        .ok_or_else(|| {
            format!(
                "unknown attribute type '{attribute_type}', expected one of: {}",
                VENDOR_ATTRIBUTE_TYPES.join(", ")
            )
        })?;
    let invalid =
        |e: &dyn std::fmt::Display| format!("'{value}' is not a valid {canonical} value: {e}");
    Ok(match *canonical {
        "text" => VendorAttributeValue::TextString(value.to_owned()),
        "integer" => VendorAttributeValue::Integer(value.parse().map_err(|e| invalid(&e))?),
        "long-integer" => {
            VendorAttributeValue::LongInteger(value.parse().map_err(|e| invalid(&e))?)
        }
        "big-integer" => VendorAttributeValue::BigInteger(value.parse().map_err(|e| invalid(&e))?),
        "bytes" => VendorAttributeValue::ByteString(hex::decode(value).map_err(|e| invalid(&e))?),
        "boolean" => VendorAttributeValue::Boolean(value.parse().map_err(|e| invalid(&e))?),
        "date-time" => VendorAttributeValue::DateTime(
            OffsetDateTime::from_unix_timestamp(value.parse().map_err(|e| invalid(&e))?)
                .map_err(|e| invalid(&e))?,
        ),
        "interval" => VendorAttributeValue::Interval(value.parse().map_err(|e| invalid(&e))?),
        _ => VendorAttributeValue::DateTimeExtended(value.parse().map_err(|e| invalid(&e))?),
    })
}

/// Parse `VENDOR:NAME=[TYPE:]VALUE` into a vendor attribute. `TYPE` is one of
/// [`VENDOR_ATTRIBUTE_TYPES`]; without it the value is hex bytes, the default of
/// `ckms attributes set`. Hex never contains `:`, so the prefix is unambiguous, and a text value
/// may itself contain `:` (`text:a:b`). The type is part of the match when locating: Integer 5
/// is not `LongInteger` 5.
///
/// # Errors
/// Returns a message for the user when the text does not follow the syntax, `TYPE` is unknown or
/// `VALUE` is not valid for it.
pub fn parse_vendor_attribute(value: &str) -> Result<VendorAttribute, String> {
    const SYNTAX: &str = "expected VENDOR:NAME=[TYPE:]VALUE";
    let (vendor_name, typed) = value.split_once('=').ok_or(SYNTAX)?;
    let (vendor_identification, attribute_name) = vendor_name
        .split_once(':')
        .filter(|(vendor, name)| !vendor.is_empty() && !name.is_empty())
        .ok_or(SYNTAX)?;
    let attribute_value = match typed.split_once(':') {
        Some((attribute_type, value)) => parse_vendor_attribute_value(attribute_type, value)?,
        None => parse_vendor_attribute_value("bytes", typed)?,
    };
    Ok(VendorAttribute {
        vendor_identification: vendor_identification.to_owned(),
        attribute_name: attribute_name.to_owned(),
        attribute_value,
    })
}

/// Parse `NAME=START..END` (bounds in Unix seconds) into a Locate date range. `NAME` is one of
/// [`LOCATE_DATE_ATTRIBUTES`], case insensitive.
///
/// # Errors
/// Returns a message for the user when the text does not follow the syntax, `NAME` is not a Date
/// attribute or a bound is not a valid Unix timestamp.
pub fn parse_date_range(value: &str) -> Result<LocateDateRange, String> {
    let (name, bounds) = value.split_once('=').ok_or("expected NAME=START..END")?;
    let attribute_name = LOCATE_DATE_ATTRIBUTES
        .iter()
        .find(|attribute| attribute.eq_ignore_ascii_case(name))
        .ok_or_else(|| {
            format!(
                "unknown Date attribute '{name}', expected one of: {}",
                LOCATE_DATE_ATTRIBUTES.join(", ")
            )
        })?;
    let (start, end) = bounds.split_once("..").ok_or("expected NAME=START..END")?;
    let timestamp = |bound: &str| {
        bound
            .parse::<i64>()
            .map_err(|e| format!("'{bound}' is not a Unix timestamp: {e}"))
            .and_then(|secs| {
                OffsetDateTime::from_unix_timestamp(secs)
                    .map_err(|e| format!("'{bound}' is out of range: {e}"))
            })
    };
    Ok(LocateDateRange {
        attribute_name: (*attribute_name).to_owned(),
        start: timestamp(start)?,
        end: timestamp(end)?,
    })
}

#[cfg(test)]
mod tests {
    use cosmian_kmip::ttlv::to_ttlv;

    use super::*;

    fn locate_with_paging(maximum_items: Option<i32>, offset_items: Option<i32>) -> Locate {
        build_locate_request(
            "cosmian",
            Some(vec!["paging".to_owned()]),
            &LocateCriteria {
                object_type: Some(ObjectType::SymmetricKey),
                maximum_items,
                offset_items,
                ..LocateCriteria::default()
            },
            &ObjectLinkIds::default(),
        )
        .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn paging_criteria_are_copied_into_the_request() {
        let locate = locate_with_paging(Some(2), Some(3));
        assert_eq!(locate.maximum_items, Some(2));
        assert_eq!(locate.offset_items, Some(3));
        // paging does not change the filter
        assert_eq!(locate.attributes, locate_with_paging(None, None).attributes);
        // values are copied as is: the server is the one that validates and caps them
        let edge = locate_with_paging(Some(i32::MAX), Some(0));
        assert_eq!(edge.maximum_items, Some(i32::MAX));
        assert_eq!(edge.offset_items, Some(0));
    }

    #[test]
    fn no_paging_criteria_send_no_paging_fields() {
        let locate = locate_with_paging(None, None);
        assert_eq!(locate.maximum_items, None);
        assert_eq!(locate.offset_items, None);
        let ttlv = format!("{:?}", to_ttlv(&locate).unwrap_or_else(|e| panic!("{e}")));
        assert!(!ttlv.contains("MaximumItems"), "{ttlv}");
        assert!(!ttlv.contains("OffsetItems"), "{ttlv}");
        let paged = format!(
            "{:?}",
            to_ttlv(&locate_with_paging(Some(2), Some(3))).unwrap_or_else(|e| panic!("{e}"))
        );
        assert!(
            paged.contains("MaximumItems") && paged.contains("OffsetItems"),
            "{paged}"
        );
    }

    #[test]
    fn vendor_attribute_is_split_and_hex_decoded() {
        let attribute =
            parse_vendor_attribute("acme:env=70726f64").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(attribute.vendor_identification, "acme");
        assert_eq!(attribute.attribute_name, "env");
        assert_eq!(
            attribute.attribute_value,
            VendorAttributeValue::ByteString(b"prod".to_vec())
        );
    }

    #[test]
    fn vendor_attribute_rejects_malformed_text() {
        for bad in [
            "acme:env",
            "acme=00",
            ":env=00",
            "acme:=00",
            "acme:env=zz",
            "acme:env=0",
            "acme:env=float:1",
            "acme:env=integer:2147483648",
            "acme:env=boolean:yes",
            "acme:env=date-time:x",
        ] {
            assert!(
                parse_vendor_attribute(bad).is_err(),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn typed_vendor_attribute_values_are_parsed() {
        let value = |text: &str| {
            parse_vendor_attribute(&format!("acme:env={text}"))
                .unwrap_or_else(|e| panic!("{text}: {e}"))
                .attribute_value
        };
        assert_eq!(
            value("text:prod"),
            VendorAttributeValue::TextString("prod".to_owned())
        );
        assert_eq!(value("integer:45"), VendorAttributeValue::Integer(45));
        assert_eq!(
            value("long-integer:-7"),
            VendorAttributeValue::LongInteger(-7)
        );
        assert_eq!(
            value("big-integer:123456789012345678901234567890"),
            VendorAttributeValue::BigInteger(
                "123456789012345678901234567890"
                    .parse()
                    .unwrap_or_else(|e| panic!("{e:?}"))
            )
        );
        assert_eq!(
            value("bytes:70726f64"),
            VendorAttributeValue::ByteString(b"prod".to_vec())
        );
        assert_eq!(value("boolean:true"), VendorAttributeValue::Boolean(true));
        assert_eq!(
            value("date-time:86400"),
            VendorAttributeValue::DateTime(
                OffsetDateTime::from_unix_timestamp(86400).unwrap_or_else(|e| panic!("{e}"))
            )
        );
        assert_eq!(value("interval:60"), VendorAttributeValue::Interval(60));
        assert_eq!(
            value("date-time-extended:5"),
            VendorAttributeValue::DateTimeExtended(5)
        );
        assert_eq!(
            value("TEXT:x"),
            VendorAttributeValue::TextString("x".to_owned())
        );
        assert_eq!(
            value("text:a:b"),
            VendorAttributeValue::TextString("a:b".to_owned())
        );
    }

    #[test]
    fn typed_vendor_attribute_edge_values() {
        let value = |t: &str, v: &str| parse_vendor_attribute_value(t, v);
        // i32 bounds: Integer is 32 bits, LongInteger is not
        assert_eq!(
            value("integer", "2147483647"),
            Ok(VendorAttributeValue::Integer(i32::MAX))
        );
        assert_eq!(
            value("integer", "-2147483648"),
            Ok(VendorAttributeValue::Integer(i32::MIN))
        );
        value("integer", "-2147483649").unwrap_err();
        assert_eq!(
            value("long-integer", "2147483648"),
            Ok(VendorAttributeValue::LongInteger(2_147_483_648))
        );
        value("long-integer", "9223372036854775808").unwrap_err();
        // an empty value is a valid (empty) text or byte string, and invalid for every other type
        assert_eq!(
            value("text", ""),
            Ok(VendorAttributeValue::TextString(String::new()))
        );
        assert_eq!(
            value("bytes", ""),
            Ok(VendorAttributeValue::ByteString(Vec::new()))
        );
        assert_eq!(
            parse_vendor_attribute("acme:env=").map(|a| a.attribute_value),
            Ok(VendorAttributeValue::ByteString(Vec::new()))
        );
        for numeric in [
            "integer",
            "long-integer",
            "big-integer",
            "boolean",
            "date-time",
        ] {
            assert!(value(numeric, "").is_err(), "{numeric} must reject ''");
        }
        // hex must have an even length, with or without the type prefix
        value("bytes", "abc").unwrap_err();
        parse_vendor_attribute("acme:env=bytes:abc").unwrap_err();
        // date-time outside the range the date library can represent
        value("date-time", "99999999999999999").unwrap_err();
        value("date-time", "-99999999999999999").unwrap_err();
        value("date-time", "1.5").unwrap_err();
    }

    #[test]
    fn date_range_keeps_bounds_in_the_given_order_and_ignores_case() {
        // neither bound is guaranteed to be the smaller one: the parser must not reorder them
        let range = parse_date_range("activationdate=200..100").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(range.attribute_name, "ActivationDate");
        assert_eq!(range.start.unix_timestamp(), 200);
        assert_eq!(range.end.unix_timestamp(), 100);
    }

    #[test]
    fn date_range_accepts_negative_timestamps() {
        let range = parse_date_range("InitialDate=-10..-5").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(range.start.unix_timestamp(), -10);
        assert_eq!(range.end.unix_timestamp(), -5);
    }

    #[test]
    fn date_range_rejects_malformed_text() {
        for bad in [
            "InitialDate",
            "InitialDate=1",
            "InitialDate=1..",
            "InitialDate=..2",
            "InitialDate=a..2",
            "Birthday=1..2",
            "InitialDate=1..99999999999999",
        ] {
            assert!(parse_date_range(bad).is_err(), "{bad} must be rejected");
        }
    }
}
