mod bulk_data;
mod certificates;

pub mod fips;
pub mod sp800_108;
pub mod tagging;
mod wrap_on_create;

pub use bulk_data::BulkData;
pub use tagging::VENDOR_ID_COSMIAN;

/// The vendor attribute name to use for x.509 extensions
pub const VENDOR_ATTR_X509_EXTENSION: &str = "x509-extension";
/// Vendor attribute carrying the `OpenPGP` User ID packet content for Create.
pub const VENDOR_ATTR_PGP_USER_ID: &str = "pgp-user-id";
/// Read-only vendor attribute returned for HSM keys: the raw PKCS#11 `CKA_LABEL`.
pub const VENDOR_ATTR_HSM_LABEL: &str = "hsm-label";
