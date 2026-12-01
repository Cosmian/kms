//! `KmipAttributes` trait implementation for `kmip_2_1::Attributes`.
//!
//! This covers both KMIP 2.x and 3.x since they use the same flat struct model.

use time::OffsetDateTime;

use super::KmipAttributes;
use crate::{
    kmip_0::kmip_types::{
        AlternativeName, ApplicationSpecificInformation, CertificateType, CryptographicUsageMask,
        RevocationReason, State,
    },
    kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_types::{
            CertificateAttributes, CryptographicAlgorithm, CryptographicDomainParameters,
            CryptographicParameters, Digest, DigitalSignatureAlgorithm, KeyFormatType, Link, Name,
            NistKeyType, OpaqueDataType, ProtectionStorageMasks, UniqueIdentifier, UsageLimits,
            VendorAttribute,
        },
    },
};

impl KmipAttributes for Attributes {
    fn activation_date(&self) -> Option<OffsetDateTime> {
        self.activation_date
    }

    fn deactivation_date(&self) -> Option<OffsetDateTime> {
        self.deactivation_date
    }

    fn compromise_date(&self) -> Option<OffsetDateTime> {
        self.compromise_date
    }

    fn compromise_occurrence_date(&self) -> Option<OffsetDateTime> {
        self.compromise_occurrence_date
    }

    fn destroy_date(&self) -> Option<OffsetDateTime> {
        self.destroy_date
    }

    fn archive_date(&self) -> Option<OffsetDateTime> {
        self.archive_date
    }

    fn initial_date(&self) -> Option<OffsetDateTime> {
        self.initial_date
    }

    fn last_change_date(&self) -> Option<OffsetDateTime> {
        self.last_change_date
    }

    fn state(&self) -> Option<State> {
        self.state
    }

    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn name(&self) -> Option<&Name> {
        self.name.as_ref().and_then(|names| names.first())
    }

    fn alternative_name(&self) -> Option<&AlternativeName> {
        self.alternative_name.as_ref()
    }

    fn contact_information(&self) -> Option<&str> {
        self.contact_information.as_deref()
    }

    fn comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }

    fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    fn cryptographic_algorithm(&self) -> Option<CryptographicAlgorithm> {
        self.cryptographic_algorithm
    }

    fn cryptographic_length(&self) -> Option<i32> {
        self.cryptographic_length
    }

    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters> {
        self.cryptographic_parameters.as_ref()
    }

    fn cryptographic_domain_parameters(&self) -> Option<&CryptographicDomainParameters> {
        self.cryptographic_domain_parameters.as_ref()
    }

    fn cryptographic_usage_mask(&self) -> Option<CryptographicUsageMask> {
        self.cryptographic_usage_mask
    }

    fn digital_signature_algorithm(&self) -> Option<DigitalSignatureAlgorithm> {
        self.digital_signature_algorithm
    }

    fn key_format_type(&self) -> Option<KeyFormatType> {
        self.key_format_type
    }

    fn certificate_type(&self) -> Option<CertificateType> {
        self.certificate_type
    }

    fn certificate_length(&self) -> Option<i32> {
        self.certificate_length
    }

    fn certificate_attributes(&self) -> Option<&CertificateAttributes> {
        self.certificate_attributes.as_ref()
    }

    fn sensitive(&self) -> Option<bool> {
        self.sensitive
    }

    fn always_sensitive(&self) -> Option<bool> {
        self.always_sensitive
    }

    fn extractable(&self) -> Option<bool> {
        self.extractable
    }

    fn never_extractable(&self) -> Option<bool> {
        self.never_extractable
    }

    fn protection_storage_masks(&self) -> Option<&ProtectionStorageMasks> {
        self.protection_storage_masks.as_ref()
    }

    fn usage_limits(&self) -> Option<&UsageLimits> {
        self.usage_limits.as_ref()
    }

    fn lease_time(&self) -> Option<i32> {
        self.lease_time
            .and_then(|lease| i32::try_from(lease.as_secs()).ok())
    }

    fn fresh(&self) -> Option<bool> {
        self.fresh
    }

    fn links(&self) -> Option<&[Link]> {
        self.link.as_deref()
    }

    fn revocation_reason(&self) -> Option<&RevocationReason> {
        self.revocation_reason.as_ref()
    }

    fn object_type(&self) -> Option<ObjectType> {
        self.object_type
    }

    fn opaque_data_type(&self) -> Option<OpaqueDataType> {
        self.opaque_data_type
    }

    fn nist_key_type(&self) -> Option<NistKeyType> {
        self.nist_key_type
    }

    fn application_specific_information(&self) -> Option<&ApplicationSpecificInformation> {
        self.application_specific_information.as_ref()
    }

    fn vendor_attributes(&self) -> Option<&[VendorAttribute]> {
        self.vendor_attributes.as_deref()
    }

    fn digest(&self) -> Option<&Digest> {
        self.digest.as_ref().and_then(|digests| digests.first())
    }

    // ── Mutable operations ──────────────────────────────────────────────

    fn set_cryptographic_algorithm(&mut self, algo: Option<CryptographicAlgorithm>) {
        self.cryptographic_algorithm = algo;
    }

    fn set_cryptographic_length(&mut self, len: Option<i32>) {
        self.cryptographic_length = len;
    }

    fn set_cryptographic_usage_mask(&mut self, mask: Option<CryptographicUsageMask>) {
        self.cryptographic_usage_mask = mask;
    }

    fn set_key_format_type(&mut self, kft: Option<KeyFormatType>) {
        self.key_format_type = kft;
    }

    fn set_activation_date(&mut self, date: Option<OffsetDateTime>) {
        self.activation_date = date;
    }

    fn set_state(&mut self, state: Option<State>) {
        self.state = state;
    }

    fn set_object_type(&mut self, obj_type: Option<ObjectType>) {
        self.object_type = obj_type;
    }

    fn set_links(&mut self, links: Option<Vec<Link>>) {
        self.link = links;
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
