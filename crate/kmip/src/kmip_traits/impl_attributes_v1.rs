//! `KmipAttributes` trait implementation for KMIP 1.x `TemplateAttribute`.
//!
//! KMIP 1.x uses an enum-based attribute model: `TemplateAttribute { attribute: Vec<Attribute> }`.
//! Each accessor scans the vec for the matching variant. Typically < 10 items, so O(n) is fine.

use time::OffsetDateTime;

use super::KmipAttributes;
use crate::{
    kmip_0::kmip_types::{
        AlternativeName, ApplicationSpecificInformation, CertificateType, CryptographicUsageMask,
        RevocationReason, State,
    },
    kmip_1_4::{kmip_attributes::Attribute, kmip_data_structures::TemplateAttribute},
    kmip_2_1::{
        kmip_objects::ObjectType,
        kmip_types::{
            CertificateAttributes, CryptographicAlgorithm, CryptographicDomainParameters,
            CryptographicParameters, Digest, DigitalSignatureAlgorithm, KeyFormatType, Link, Name,
            NistKeyType, OpaqueDataType, ProtectionStorageMasks, UniqueIdentifier, UsageLimits,
            VendorAttribute,
        },
    },
};

/// Helper: iterate over the attribute vec (if present).
macro_rules! find_attr {
    ($self:expr, $variant:ident) => {
        $self.attribute.as_ref().and_then(|attrs| {
            attrs.iter().find_map(|a| match a {
                Attribute::$variant(v) => Some(v),
                _ => None,
            })
        })
    };
}

/// Helper for Copy types (returns Option<T> not Option<&T>).
macro_rules! find_attr_copy {
    ($self:expr, $variant:ident) => {
        $self.attribute.as_ref().and_then(|attrs| {
            attrs.iter().find_map(|a| match a {
                Attribute::$variant(v) => Some(*v),
                _ => None,
            })
        })
    };
}

/// Helper for date/time attributes (`OffsetDateTime` is Copy).
macro_rules! find_date {
    ($self:expr, $variant:ident) => {
        $self.attribute.as_ref().and_then(|attrs| {
            attrs.iter().find_map(|a| match a {
                Attribute::$variant(v) => Some(*v),
                _ => None,
            })
        })
    };
}

impl KmipAttributes for TemplateAttribute {
    fn activation_date(&self) -> Option<OffsetDateTime> {
        find_date!(self, ActivationDate)
    }

    fn deactivation_date(&self) -> Option<OffsetDateTime> {
        find_date!(self, DeactivationDate)
    }

    fn compromise_date(&self) -> Option<OffsetDateTime> {
        find_date!(self, CompromiseDate)
    }

    fn compromise_occurrence_date(&self) -> Option<OffsetDateTime> {
        find_date!(self, CompromiseOccurrenceDate)
    }

    fn destroy_date(&self) -> Option<OffsetDateTime> {
        find_date!(self, DestroyDate)
    }

    fn archive_date(&self) -> Option<OffsetDateTime> {
        find_date!(self, ArchiveDate)
    }

    fn initial_date(&self) -> Option<OffsetDateTime> {
        find_date!(self, InitialDate)
    }

    fn last_change_date(&self) -> Option<OffsetDateTime> {
        find_date!(self, LastChangeDate)
    }

    fn state(&self) -> Option<State> {
        find_attr_copy!(self, State)
    }

    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        // KMIP 1.x stores UIDs as plain strings; we can't return a reference to
        // a UniqueIdentifier without allocation. Return None — UID is typically
        // managed externally in 1.x flows.
        None
    }

    fn name(&self) -> Option<&Name> {
        // KMIP 1.x Name is a different type; we need conversion.
        // For now return None — conversion happens at the wire boundary.
        // TODO: implement when kmip_1_4::Name → kmip_2_1::Name bridge is in place
        None
    }

    fn alternative_name(&self) -> Option<&AlternativeName> {
        find_attr!(self, AlternativeName)
    }

    fn contact_information(&self) -> Option<&str> {
        find_attr!(self, ContactInformation).map(String::as_str)
    }

    fn comment(&self) -> Option<&str> {
        find_attr!(self, Comment).map(String::as_str)
    }

    fn description(&self) -> Option<&str> {
        find_attr!(self, Description).map(String::as_str)
    }

    fn cryptographic_algorithm(&self) -> Option<CryptographicAlgorithm> {
        // KMIP 1.4 CryptographicAlgorithm is a different enum from kmip_2_1's.
        // Return None; actual conversion is handled at the wire boundary.
        None
    }

    fn cryptographic_length(&self) -> Option<i32> {
        find_attr_copy!(self, CryptographicLength)
    }

    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters> {
        // Different struct layout between 1.4 and 2.1; return None.
        // Conversion handled at wire boundary.
        None
    }

    fn cryptographic_domain_parameters(&self) -> Option<&CryptographicDomainParameters> {
        // Different struct between versions
        None
    }

    fn cryptographic_usage_mask(&self) -> Option<CryptographicUsageMask> {
        find_attr_copy!(self, CryptographicUsageMask)
    }

    fn digital_signature_algorithm(&self) -> Option<DigitalSignatureAlgorithm> {
        // 1.4 may not have this; return None
        None
    }

    fn key_format_type(&self) -> Option<KeyFormatType> {
        // KeyFormatType is not a 1.x attribute (it's in KeyBlock)
        None
    }

    fn certificate_type(&self) -> Option<CertificateType> {
        find_attr_copy!(self, CertificateType)
    }

    fn certificate_length(&self) -> Option<i32> {
        find_attr_copy!(self, CertificateLength)
    }

    fn certificate_attributes(&self) -> Option<&CertificateAttributes> {
        // Not in 1.x
        None
    }

    fn sensitive(&self) -> Option<bool> {
        find_attr_copy!(self, Sensitive)
    }

    fn always_sensitive(&self) -> Option<bool> {
        find_attr_copy!(self, AlwaysSensitive)
    }

    fn extractable(&self) -> Option<bool> {
        find_attr_copy!(self, Extractable)
    }

    fn never_extractable(&self) -> Option<bool> {
        find_attr_copy!(self, NeverExtractable)
    }

    fn protection_storage_masks(&self) -> Option<&ProtectionStorageMasks> {
        // Not in 1.x
        None
    }

    fn usage_limits(&self) -> Option<&UsageLimits> {
        // KMIP 1.x uses kmip_0::UsageLimits which differs from kmip_2_1::UsageLimits
        None
    }

    fn lease_time(&self) -> Option<i32> {
        self.attribute.as_ref().and_then(|attrs| {
            attrs.iter().find_map(|a| match a {
                Attribute::LeaseTime(v) => i32::try_from(v.as_secs()).ok(),
                _ => None,
            })
        })
    }

    fn fresh(&self) -> Option<bool> {
        find_attr_copy!(self, Fresh)
    }

    fn links(&self) -> Option<&[Link]> {
        // KMIP 1.x has individual Link attributes, not a Vec<Link>.
        // Would need to collect them. Return None for now.
        None
    }

    fn revocation_reason(&self) -> Option<&RevocationReason> {
        find_attr!(self, RevocationReason)
    }

    fn object_type(&self) -> Option<ObjectType> {
        // 1.x ObjectType is a different enum; convert via discriminant
        None
    }

    fn opaque_data_type(&self) -> Option<OpaqueDataType> {
        None
    }

    fn nist_key_type(&self) -> Option<NistKeyType> {
        // Not in 1.x
        None
    }

    fn application_specific_information(&self) -> Option<&ApplicationSpecificInformation> {
        find_attr!(self, ApplicationSpecificInformation)
    }

    fn vendor_attributes(&self) -> Option<&[VendorAttribute]> {
        // 1.x uses CustomAttribute, not VendorAttribute
        None
    }

    fn digest(&self) -> Option<&Digest> {
        // Different type between versions
        None
    }

    // ── Mutable operations ──────────────────────────────────────────────

    fn set_cryptographic_algorithm(&mut self, _algo: Option<CryptographicAlgorithm>) {
        // Cross-version CryptographicAlgorithm conversion requires
        // explicit mapping; skip for now in the 1.x setter.
        // The wire-level serialization handles this at the boundary.
    }

    fn set_cryptographic_length(&mut self, len: Option<i32>) {
        let attrs = self.attribute.get_or_insert_with(Vec::new);
        attrs.retain(|a| !matches!(a, Attribute::CryptographicLength(_)));
        if let Some(len) = len {
            attrs.push(Attribute::CryptographicLength(len));
        }
    }

    fn set_cryptographic_usage_mask(&mut self, mask: Option<CryptographicUsageMask>) {
        let attrs = self.attribute.get_or_insert_with(Vec::new);
        attrs.retain(|a| !matches!(a, Attribute::CryptographicUsageMask(_)));
        if let Some(mask) = mask {
            attrs.push(Attribute::CryptographicUsageMask(mask));
        }
    }

    fn set_key_format_type(&mut self, _kft: Option<KeyFormatType>) {
        // KeyFormatType is not a 1.x attribute — no-op
    }

    fn set_activation_date(&mut self, date: Option<OffsetDateTime>) {
        let attrs = self.attribute.get_or_insert_with(Vec::new);
        attrs.retain(|a| !matches!(a, Attribute::ActivationDate(_)));
        if let Some(date) = date {
            attrs.push(Attribute::ActivationDate(date));
        }
    }

    fn set_state(&mut self, state: Option<State>) {
        let attrs = self.attribute.get_or_insert_with(Vec::new);
        attrs.retain(|a| !matches!(a, Attribute::State(_)));
        if let Some(state) = state {
            attrs.push(Attribute::State(state));
        }
    }

    fn set_object_type(&mut self, _obj_type: Option<ObjectType>) {
        // ObjectType is version-specific — no-op for 1.x
    }

    fn set_links(&mut self, _links: Option<Vec<Link>>) {
        // Links have different structure in 1.x — no-op for now
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
