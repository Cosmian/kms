mod bulk_data;
mod certificates;

pub mod fips;
pub mod hss;
pub mod sp800_108;
pub mod tagging;
mod wrap_on_create;

pub use bulk_data::BulkData;
pub use tagging::VENDOR_ID_COSMIAN;

use crate::kmip_2_1::{kmip_attributes::Attributes, kmip_types::VendorAttributeValue};

/// The vendor attribute name to use for x.509 extensions
pub const VENDOR_ATTR_X509_EXTENSION: &str = "x509-extension";
/// Vendor attribute carrying the `OpenPGP` User ID packet content for Create.
pub const VENDOR_ATTR_PGP_USER_ID: &str = "pgp-user-id";
/// Read-only vendor attribute returned for HSM keys: the raw PKCS#11 `CKA_LABEL`.
pub const VENDOR_ATTR_HSM_LABEL: &str = "hsm-label";
/// Server-owned vendor attribute (vendor [`VENDOR_ID_COSMIAN`]) set to `true` while an object is
/// administratively disabled: every cryptographic use is refused until it is enabled again.
/// Clients cannot write it (see `is_server_vendor_attribute`).
pub const VENDOR_ATTR_DISABLED: &str = "x-cosmian-disabled";

impl Attributes {
    /// Whether the object is administratively disabled (reversible kill-switch).
    #[must_use]
    pub fn is_disabled(&self) -> bool {
        matches!(
            self.get_vendor_attribute_value(VENDOR_ID_COSMIAN, VENDOR_ATTR_DISABLED),
            Some(VendorAttributeValue::Boolean(true))
        )
    }

    /// Set or clear the administrative-disable flag.
    pub fn set_disabled(&mut self, disabled: bool) {
        if disabled {
            self.set_vendor_attribute(
                VENDOR_ID_COSMIAN,
                VENDOR_ATTR_DISABLED,
                VendorAttributeValue::Boolean(true),
            );
        } else {
            self.remove_vendor_attribute(VENDOR_ID_COSMIAN, VENDOR_ATTR_DISABLED);
        }
    }
}
