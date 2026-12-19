use clap::Parser;
use cosmian_kms_client::{
    kmip_2_1::{
        kmip_attributes::Attributes, kmip_operations::CreateKeyPair, kmip_types::VendorAttribute,
    },
    reexport::cosmian_kms_client_utils::locate_utils::parse_vendor_attribute,
};

/// Optional custom (vendor) attributes that can be added to object creation commands.
///
/// They are sent in the `Create`, `CreateKeyPair` or `Import` request itself, so the object
/// carries all of them from its first instant, whatever their number.
#[derive(Parser, Default, Debug, Clone)]
pub struct VendorAttributeArgs {
    /// Custom (vendor) attribute of the new object, as `VENDOR:NAME=[TYPE:]VALUE`.
    /// `TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
    /// `date-time` (Unix seconds), `interval` or `date-time-extended`.
    /// Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
    /// To set several attributes, use the option multiple times.
    /// On a key pair, both keys carry the attributes.
    #[clap(
        long = "vendor-attribute",
        value_name = "VENDOR:NAME=[TYPE:]VALUE",
        value_parser = parse_vendor_attribute,
        verbatim_doc_comment
    )]
    pub vendor_attributes: Vec<VendorAttribute>,
}

impl VendorAttributeArgs {
    /// Add the attributes to those of a `Create` or `Import` request; no-op when none was given.
    pub fn apply(&self, attributes: &mut Attributes) {
        if !self.vendor_attributes.is_empty() {
            attributes
                .vendor_attributes
                .get_or_insert_with(Vec::new)
                .extend_from_slice(&self.vendor_attributes);
        }
    }

    /// Add the attributes to the common attributes of a `CreateKeyPair` request, which both keys
    /// inherit; no-op when none was given.
    pub fn apply_to_key_pair(&self, request: &mut CreateKeyPair) {
        if !self.vendor_attributes.is_empty() {
            self.apply(
                request
                    .common_attributes
                    .get_or_insert_with(Attributes::default),
            );
        }
    }
}
