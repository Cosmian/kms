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

/// Attribute criteria used to filter objects in a `Locate` request.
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

/// Build a KMIP `Locate` request from tags, attribute criteria and linked object ids.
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
        ..Default::default()
    })
}

/// Parse `VENDOR:NAME=HEX` into a byte-string vendor attribute (`HEX` is the encoding used by
/// `ckms attributes set`).
///
/// # Errors
/// Returns a message for the user when the text does not follow the syntax or `HEX` is not hex.
pub fn parse_vendor_attribute(value: &str) -> Result<VendorAttribute, String> {
    let (vendor_name, hex_value) = value.split_once('=').ok_or("expected VENDOR:NAME=HEX")?;
    let (vendor_identification, attribute_name) = vendor_name
        .split_once(':')
        .filter(|(vendor, name)| !vendor.is_empty() && !name.is_empty())
        .ok_or("expected VENDOR:NAME=HEX")?;
    Ok(VendorAttribute {
        vendor_identification: vendor_identification.to_owned(),
        attribute_name: attribute_name.to_owned(),
        attribute_value: VendorAttributeValue::ByteString(
            hex::decode(hex_value).map_err(|e| format!("the value is not valid hex: {e}"))?,
        ),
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
    use super::*;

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
        ] {
            assert!(
                parse_vendor_attribute(bad).is_err(),
                "{bad} must be rejected"
            );
        }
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
