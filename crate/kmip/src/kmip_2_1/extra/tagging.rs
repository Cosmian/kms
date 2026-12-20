use std::{collections::HashSet, hash::BuildHasher};

use crate::{
    error::KmipError,
    kmip_2_1::{kmip_attributes::Attributes, kmip_types::VendorAttributeValue},
};

pub const VENDOR_ATTR_TAG: &str = "tag";

/// Constant to use to express there are no tags
pub const EMPTY_TAGS: [&str; 0] = [];

/// The Cosmian vendor identification string
pub const VENDOR_ID_COSMIAN: &str = "cosmian";

/// System tag automatically added by the KMS server to symmetric keys on Create/Import
pub const SYSTEM_TAG_SYMMETRIC_KEY: &str = "_kk";
/// System tag automatically added by the KMS server to private keys on Create/Import
pub const SYSTEM_TAG_PRIVATE_KEY: &str = "_sk";
/// System tag automatically added by the KMS server to public keys on Create/Import
pub const SYSTEM_TAG_PUBLIC_KEY: &str = "_pk";
/// System tag automatically added by the KMS server to X.509 certificates on Import/Certify
pub const SYSTEM_TAG_CERTIFICATE: &str = "_cert";
/// System tag automatically added by the KMS server to secret data objects on Create/Import
pub const SYSTEM_TAG_SECRET_DATA: &str = "_sd";
/// System tag automatically added by the KMS server to opaque objects on Import
pub const SYSTEM_TAG_OPAQUE_OBJECT: &str = "_oo";
/// System tag automatically added by the KMS server to `OpenPGP` keys on Create/Import
pub const SYSTEM_TAG_PGP_KEY: &str = "_pgp";
/// System tag automatically added by the KMS server to `CoverCrypt` user decryption keys
pub const SYSTEM_TAG_COVER_CRYPT_USER_KEY: &str = "_uk";
/// System tag the KMS server keeps on administratively disabled objects (kill-switch), so that
/// `Locate` by tag lists them. The authoritative flag is the [`super::VENDOR_ATTR_DISABLED`]
/// vendor attribute.
pub const SYSTEM_TAG_DISABLED: &str = "_disabled";
/// System tag stamped by the KMS server on keys bound to Azure Managed HSM EKM
pub const SYSTEM_TAG_AZURE_EKM: &str = "_azure_ekm";
/// System tag automatically added by the KMS server to DSA keys
pub const SYSTEM_TAG_DSA: &str = "_dsa";
/// Prefix of the system tag carrying an X.509 certificate serial number, as uppercase hex
/// (same format as `openssl x509 -noout -serial`), e.g. `_serial=0A1B2C`.
pub const SYSTEM_TAG_CERTIFICATE_SERIAL_PREFIX: &str = "_serial=";

/// Return `true` when `tag` is an object-type or object-derived system tag that the server
/// recomputes from the object itself (as opposed to a server-managed feature marker such as
/// `_aws_xks` or `_azure_ekm` that must survive replace-mode imports).
#[must_use]
pub fn is_recomputed_system_tag(tag: &str) -> bool {
    matches!(
        tag,
        SYSTEM_TAG_SYMMETRIC_KEY
            | SYSTEM_TAG_PRIVATE_KEY
            | SYSTEM_TAG_PUBLIC_KEY
            | SYSTEM_TAG_CERTIFICATE
            | SYSTEM_TAG_SECRET_DATA
            | SYSTEM_TAG_OPAQUE_OBJECT
            | SYSTEM_TAG_PGP_KEY
            | SYSTEM_TAG_COVER_CRYPT_USER_KEY
            | SYSTEM_TAG_DSA
    ) || tag.starts_with(SYSTEM_TAG_CERTIFICATE_SERIAL_PREFIX)
}

/// Replace any `_serial=` tag in `tags` with the one for `serial_hex` (computed from the
/// certificate DER). Dropping first defeats client-planted or inherited (`ReCertify`) values.
/// An empty `serial_hex` only removes.
pub fn set_certificate_serial_tag<S: BuildHasher>(tags: &mut HashSet<String, S>, serial_hex: &str) {
    tags.retain(|t| !t.starts_with(SYSTEM_TAG_CERTIFICATE_SERIAL_PREFIX));
    if !serial_hex.is_empty() {
        tags.insert(format!(
            "{SYSTEM_TAG_CERTIFICATE_SERIAL_PREFIX}{}",
            serial_hex.to_ascii_uppercase()
        ));
    }
}

impl Attributes {
    /// Get the tags from the attributes, unioning across all matching `(vendor_id, "tag")`
    /// entries so duplicate vendor attributes cannot hide unvalidated tags.
    #[must_use]
    pub fn get_tags(&self, vendor_id: &str) -> HashSet<String> {
        let Some(vas) = self.vendor_attributes.as_ref() else {
            return HashSet::new();
        };
        let mut tags = HashSet::new();
        for va in vas {
            if va.vendor_identification == vendor_id
                && va.attribute_name == VENDOR_ATTR_TAG
                && let VendorAttributeValue::TextString(value) = &va.attribute_value
                && let Ok(parsed) = serde_json::from_str::<HashSet<String>>(value)
            {
                tags.extend(parsed);
            }
        }
        tags
    }

    /// Set the tags on the attributes, replacing all existing `(vendor_id, "tag")` entries.
    pub fn set_tags<T: IntoIterator<Item = impl AsRef<str>>>(
        &mut self,
        vendor_id: &str,
        tags: T,
    ) -> Result<(), KmipError> {
        drop(self.remove_tags(vendor_id));
        self.add_vendor_attribute(crate::kmip_2_1::kmip_types::VendorAttribute {
            vendor_identification: vendor_id.to_owned(),
            attribute_name: VENDOR_ATTR_TAG.to_owned(),
            attribute_value: VendorAttributeValue::TextString(serde_json::to_string::<
                HashSet<String>,
            >(
                &tags
                    .into_iter()
                    .map(|t| t.as_ref().to_owned())
                    .collect::<HashSet<_>>(),
            )?),
        });
        Ok(())
    }

    /// Check that the user tags are valid i.e. they are not empty and do not start with '_'
    pub fn check_user_tags(tags: &HashSet<String>) -> Result<(), KmipError> {
        for tag in tags {
            if tag.starts_with('_') {
                return Err(KmipError::InvalidTag(
                    "user tags cannot start with _".to_owned(),
                ));
            } else if tag.is_empty() {
                return Err(KmipError::InvalidTag("tags cannot be empty".to_owned()));
            }
        }
        Ok(())
    }

    /// Remove all `(vendor_id, "tag")` entries from the attributes and return their union.
    #[must_use]
    pub fn remove_tags(&mut self, vendor_id: &str) -> Option<HashSet<String>> {
        let vas = self.vendor_attributes.as_mut()?;
        let mut found = false;
        let mut tags = HashSet::new();
        vas.retain(|va| {
            if va.vendor_identification == vendor_id && va.attribute_name == VENDOR_ATTR_TAG {
                found = true;
                if let VendorAttributeValue::TextString(value) = &va.attribute_value
                    && let Ok(parsed) = serde_json::from_str::<HashSet<String>>(value)
                {
                    tags.extend(parsed);
                }
                false
            } else {
                true
            }
        });
        if vas.is_empty() {
            self.vendor_attributes = None;
        }
        found.then_some(tags)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{VENDOR_ATTR_TAG, VENDOR_ID_COSMIAN, set_certificate_serial_tag};
    use crate::kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_types::{VendorAttribute, VendorAttributeValue},
    };

    #[test]
    fn serial_tag_replaces_existing_and_uppercases() {
        let mut tags: HashSet<String> = ["x", "_serial=DEADBEEF"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        set_certificate_serial_tag(&mut tags, "0a");
        let expected: HashSet<String> =
            ["x", "_serial=0A"].into_iter().map(str::to_owned).collect();
        assert_eq!(tags, expected);
        set_certificate_serial_tag(&mut tags, "");
        assert_eq!(tags.len(), 1);
    }

    #[test]
    fn duplicate_tag_vendor_attributes_are_unioned_and_drained() {
        let mut attrs = Attributes::default();
        attrs.add_vendor_attribute(VendorAttribute {
            vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
            attribute_name: VENDOR_ATTR_TAG.to_owned(),
            attribute_value: VendorAttributeValue::TextString("[\"clean\"]".to_owned()),
        });
        attrs.add_vendor_attribute(VendorAttribute {
            vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
            attribute_name: VENDOR_ATTR_TAG.to_owned(),
            attribute_value: VendorAttributeValue::TextString("[\"_aws_xks\"]".to_owned()),
        });

        let tags = attrs.get_tags(VENDOR_ID_COSMIAN);
        assert!(tags.contains("clean"));
        assert!(tags.contains("_aws_xks"));
        assert!(Attributes::check_user_tags(&tags).is_err());

        attrs
            .set_tags(VENDOR_ID_COSMIAN, ["only"])
            .expect("set_tags should succeed");
        let remaining = attrs.get_tags(VENDOR_ID_COSMIAN);
        assert_eq!(remaining, HashSet::from(["only".to_owned()]));
        assert_eq!(attrs.vendor_attributes.as_ref().map(Vec::len), Some(1));

        let removed = attrs.remove_tags(VENDOR_ID_COSMIAN);
        assert_eq!(removed, Some(HashSet::from(["only".to_owned()])));
        assert!(attrs.vendor_attributes.is_none());
    }
}
