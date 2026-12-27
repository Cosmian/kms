//! NIST SP 800-108r1 counter-mode derivation data and the metadata that tags a derived key as
//! `hsm-bound` (see the HSM key distribution design, issue #1715).
//!
//! The KMIP `Derivation Data` of the `NIST800_108C` method is `Label || 0x00 || [counter]_32`
//! (big-endian counter). The server, `ckms` and the WASM client share this encoding.

use crate::{
    error::KmipError,
    kmip_2_1::{kmip_attributes::Attributes, kmip_types::VendorAttributeValue},
};

/// Vendor attribute set on a key whose bytes only exist inside an HSM or wrapped by an HSM key.
/// The KMS never unwraps such an object itself.
pub const VENDOR_ATTR_HSM_BOUND: &str = "hsm-bound";
/// Vendor attribute: the operator counter (`u32`) the key was derived with.
pub const VENDOR_ATTR_DERIVATION_COUNTER: &str = "derivation-counter";
/// Vendor attribute: the operator label the key was derived with.
pub const VENDOR_ATTR_DERIVATION_LABEL: &str = "derivation-label";
/// Prefix of the system tag listing the keys derived from a master key keyset:
/// `_derived_from=<MK keyset base UID>`.
pub const SYSTEM_TAG_DERIVED_FROM_PREFIX: &str = "_derived_from=";
/// Longest accepted label, in bytes.
pub const MAX_DERIVATION_LABEL_LEN: usize = 64;

/// The `_derived_from=<base_uid>` system tag.
#[must_use]
pub fn derived_from_tag(base_uid: &str) -> String {
    format!("{SYSTEM_TAG_DERIVED_FROM_PREFIX}{base_uid}")
}

/// `Label || 0x00 || [counter]_32` (big-endian).
///
/// # Errors
/// When the label is longer than [`MAX_DERIVATION_LABEL_LEN`] or contains a `0x00` byte, which
/// would make the separator ambiguous.
pub fn encode_derivation_data(label: &[u8], counter: u32) -> Result<Vec<u8>, KmipError> {
    check_label(label)?;
    let mut data = Vec::with_capacity(label.len() + 5);
    data.extend_from_slice(label);
    data.push(0);
    data.extend_from_slice(&counter.to_be_bytes());
    Ok(data)
}

/// Inverse of [`encode_derivation_data`]: the label and the counter.
///
/// # Errors
/// When `data` is not `Label || 0x00 || [counter]_32` with a valid label.
pub fn parse_derivation_data(data: &[u8]) -> Result<(&[u8], u32), KmipError> {
    let invalid = || {
        KmipError::Derivation(
            "NIST800-108-C derivation data must be Label || 0x00 || [counter]_32".to_owned(),
        )
    };
    let (rest, counter) = data
        .split_last_chunk::<4>()
        .map(|(rest, c)| (rest, u32::from_be_bytes(*c)))
        .ok_or_else(invalid)?;
    let (separator, label) = rest.split_last().ok_or_else(invalid)?;
    if *separator != 0 {
        return Err(invalid());
    }
    check_label(label)?;
    Ok((label, counter))
}

fn check_label(label: &[u8]) -> Result<(), KmipError> {
    if label.len() > MAX_DERIVATION_LABEL_LEN {
        return Err(KmipError::Derivation(format!(
            "NIST800-108-C label is {} bytes: at most {MAX_DERIVATION_LABEL_LEN} are allowed",
            label.len()
        )));
    }
    if label.contains(&0) {
        return Err(KmipError::Derivation(
            "NIST800-108-C label must not contain a 0x00 byte".to_owned(),
        ));
    }
    Ok(())
}

impl Attributes {
    /// `true` unless the `hsm-bound` vendor attribute is absent or an explicit `false`: any other
    /// value (a mistyped one included) keeps the object bound, so it fails closed.
    #[must_use]
    pub fn is_hsm_bound(&self, vendor_id: &str) -> bool {
        !matches!(
            self.get_vendor_attribute_value(vendor_id, VENDOR_ATTR_HSM_BOUND),
            None | Some(VendorAttributeValue::Boolean(false))
        )
    }

    /// Mark the object `hsm-bound`.
    pub fn set_hsm_bound(&mut self, vendor_id: &str) {
        self.set_vendor_attribute(
            vendor_id,
            VENDOR_ATTR_HSM_BOUND,
            VendorAttributeValue::Boolean(true),
        );
    }

    /// Record the label and counter a key was derived with.
    pub fn set_derivation(&mut self, vendor_id: &str, label: &[u8], counter: u32) {
        self.set_vendor_attribute(
            vendor_id,
            VENDOR_ATTR_DERIVATION_COUNTER,
            VendorAttributeValue::LongInteger(i64::from(counter)),
        );
        self.set_vendor_attribute(
            vendor_id,
            VENDOR_ATTR_DERIVATION_LABEL,
            VendorAttributeValue::ByteString(label.to_vec()),
        );
    }

    /// The operator counter a key was derived with, if recorded.
    #[must_use]
    pub fn derivation_counter(&self, vendor_id: &str) -> Option<u32> {
        match self.get_vendor_attribute_value(vendor_id, VENDOR_ATTR_DERIVATION_COUNTER)? {
            VendorAttributeValue::LongInteger(c) => u32::try_from(*c).ok(),
            _ => None,
        }
    }

    /// The operator label a key was derived with, if recorded.
    #[must_use]
    pub fn derivation_label(&self, vendor_id: &str) -> Option<&[u8]> {
        match self.get_vendor_attribute_value(vendor_id, VENDOR_ATTR_DERIVATION_LABEL)? {
            VendorAttributeValue::ByteString(l) => Some(l.as_slice()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kmip_2_1::extra::VENDOR_ID_COSMIAN;

    #[test]
    fn derivation_data_round_trips() {
        let data = encode_derivation_data(b"payments", 42).unwrap_or_default();
        assert_eq!(data, [b"payments".as_slice(), &[0, 0, 0, 0, 42]].concat());
        assert_eq!(
            parse_derivation_data(&data).ok(),
            Some((b"payments".as_slice(), 42))
        );
        // empty label, largest counter
        let data = encode_derivation_data(b"", u32::MAX).unwrap_or_default();
        assert_eq!(data, [0, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(parse_derivation_data(&data).ok(), Some((&[][..], u32::MAX)));
    }

    #[test]
    fn derivation_data_rejects_bad_labels_and_shapes() {
        encode_derivation_data(b"a\0b", 1).unwrap_err();
        encode_derivation_data(&[b'x'; MAX_DERIVATION_LABEL_LEN + 1], 1).unwrap_err();
        encode_derivation_data(&[b'x'; MAX_DERIVATION_LABEL_LEN], 1)
            .expect("a label of the maximum length is valid");
        // too short, missing separator, embedded NUL in the label
        parse_derivation_data(&[0, 0, 0, 1]).unwrap_err();
        parse_derivation_data(&[b'a', 1, 0, 0, 0, 1]).unwrap_err();
        parse_derivation_data(&[b'a', 0, b'b', 0, 0, 0, 0, 1]).unwrap_err();
    }

    #[test]
    fn hsm_bound_and_derivation_attributes() {
        let mut attributes = Attributes::default();
        assert!(!attributes.is_hsm_bound(VENDOR_ID_COSMIAN));
        attributes.set_hsm_bound(VENDOR_ID_COSMIAN);
        attributes.set_derivation(VENDOR_ID_COSMIAN, b"payments", 42);
        assert!(attributes.is_hsm_bound(VENDOR_ID_COSMIAN));
        assert_eq!(attributes.derivation_counter(VENDOR_ID_COSMIAN), Some(42));
        assert_eq!(
            attributes.derivation_label(VENDOR_ID_COSMIAN),
            Some(b"payments".as_slice())
        );
        assert!(!attributes.is_hsm_bound("other"));
    }
}
