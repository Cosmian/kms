//! The `KmipAttributes` trait — version-generic attribute access.
//!
//! KMIP 1.x uses an enum-based `TemplateAttribute` (a Vec of tagged variants).
//! KMIP 2.x/3.x uses a flat `Attributes` struct with `Option<T>` fields.
//!
//! This trait provides typed accessor methods that work across both models.
//! For 1.x, the impl scans the vec; for 2.x/3.x it returns the struct field directly.

use std::any::Any;

use time::OffsetDateTime;

use crate::{
    kmip_0::kmip_types::{
        AlternativeName, ApplicationSpecificInformation, CertificateType, CryptographicUsageMask,
        RevocationReason, State,
    },
    kmip_2_1::kmip_types::{
        CertificateAttributes, CryptographicAlgorithm, CryptographicDomainParameters,
        CryptographicParameters, Digest, DigitalSignatureAlgorithm, KeyFormatType, Link, Name,
        NistKeyType, OpaqueDataType, ProtectionStorageMasks, UniqueIdentifier, UsageLimits,
        VendorAttribute,
    },
};

/// Version-generic access to KMIP managed object attributes.
///
/// Implementors:
/// - `kmip_2::Attributes` (direct field access)
/// - `kmip_3::Attributes` (direct field access)
/// - `kmip_1::TemplateAttribute` (linear scan over attribute enum vec)
pub trait KmipAttributes {
    // ── Identity & lifecycle ────────────────────────────────────────────

    fn activation_date(&self) -> Option<OffsetDateTime>;
    fn deactivation_date(&self) -> Option<OffsetDateTime>;
    fn compromise_date(&self) -> Option<OffsetDateTime>;
    fn compromise_occurrence_date(&self) -> Option<OffsetDateTime>;
    fn destroy_date(&self) -> Option<OffsetDateTime>;
    fn archive_date(&self) -> Option<OffsetDateTime>;
    fn initial_date(&self) -> Option<OffsetDateTime>;
    fn last_change_date(&self) -> Option<OffsetDateTime>;
    fn state(&self) -> Option<State>;
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;

    // ── Naming ──────────────────────────────────────────────────────────

    fn name(&self) -> Option<&Name>;
    fn alternative_name(&self) -> Option<&AlternativeName>;
    fn contact_information(&self) -> Option<&str>;
    fn comment(&self) -> Option<&str>;
    fn description(&self) -> Option<&str>;

    // ── Cryptographic properties ────────────────────────────────────────

    fn cryptographic_algorithm(&self) -> Option<CryptographicAlgorithm>;
    fn cryptographic_length(&self) -> Option<i32>;
    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters>;
    fn cryptographic_domain_parameters(&self) -> Option<&CryptographicDomainParameters>;
    fn cryptographic_usage_mask(&self) -> Option<CryptographicUsageMask>;
    fn digital_signature_algorithm(&self) -> Option<DigitalSignatureAlgorithm>;
    fn key_format_type(&self) -> Option<KeyFormatType>;

    // ── Certificate properties ──────────────────────────────────────────

    fn certificate_type(&self) -> Option<CertificateType>;
    fn certificate_length(&self) -> Option<i32>;
    fn certificate_attributes(&self) -> Option<&CertificateAttributes>;

    // ── Protection & sensitivity ────────────────────────────────────────

    fn sensitive(&self) -> Option<bool>;
    fn always_sensitive(&self) -> Option<bool>;
    fn extractable(&self) -> Option<bool>;
    fn never_extractable(&self) -> Option<bool>;
    fn protection_storage_masks(&self) -> Option<&ProtectionStorageMasks>;

    // ── Usage & limits ──────────────────────────────────────────────────

    fn usage_limits(&self) -> Option<&UsageLimits>;
    fn lease_time(&self) -> Option<i32>;
    fn fresh(&self) -> Option<bool>;

    // ── Links & associations ────────────────────────────────────────────

    fn links(&self) -> Option<&[Link]>;
    fn revocation_reason(&self) -> Option<&RevocationReason>;

    // ── Object classification ───────────────────────────────────────────

    fn object_type(&self) -> Option<crate::kmip_2_1::kmip_objects::ObjectType>;
    fn opaque_data_type(&self) -> Option<OpaqueDataType>;
    fn nist_key_type(&self) -> Option<NistKeyType>;

    // ── Application-specific ────────────────────────────────────────────

    fn application_specific_information(&self) -> Option<&ApplicationSpecificInformation>;
    fn vendor_attributes(&self) -> Option<&[VendorAttribute]>;
    fn digest(&self) -> Option<&Digest>;

    // ── Mutable operations ──────────────────────────────────────────────

    /// Set the cryptographic algorithm.
    fn set_cryptographic_algorithm(&mut self, algo: Option<CryptographicAlgorithm>);

    /// Set the cryptographic length.
    fn set_cryptographic_length(&mut self, len: Option<i32>);

    /// Set the cryptographic usage mask.
    fn set_cryptographic_usage_mask(&mut self, mask: Option<CryptographicUsageMask>);

    /// Set the key format type.
    fn set_key_format_type(&mut self, kft: Option<KeyFormatType>);

    /// Set the activation date.
    fn set_activation_date(&mut self, date: Option<OffsetDateTime>);

    /// Set the state.
    fn set_state(&mut self, state: Option<State>);

    /// Set the object type.
    fn set_object_type(&mut self, obj_type: Option<crate::kmip_2_1::kmip_objects::ObjectType>);

    /// Set a link.
    fn set_links(&mut self, links: Option<Vec<Link>>);

    /// Downcast support for concrete type recovery.
    fn as_any(&self) -> &dyn Any;
}
