//! Implementation of operation traits for `kmip_2_1` wire types.
//!
//! Each `kmip_2_1::kmip_operations::Xxx` struct directly implements the
//! corresponding `XxxRequest` / `XxxResponse` trait.

use time::OffsetDateTime;

use super::{attributes::KmipAttributes, objects::KmipObject, operations};
use crate::{
    KmipError,
    kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason, KeyWrapType, RevocationReason},
    kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_data_structures::DerivationParameters,
        kmip_objects::ObjectType,
        kmip_operations::{
            Activate, ActivateResponse, Certify, CertifyResponse, Check, CheckResponse, Create,
            CreateKeyPair, CreateKeyPairResponse, CreateResponse, Decrypt, DecryptResponse,
            DeriveKey, DeriveKeyResponse, Destroy, DestroyResponse, Encrypt, EncryptResponse,
            Export, ExportResponse, GetAttributes, GetAttributesResponse as GetAttrsResp, Hash,
            HashResponse, Import, ImportResponse, Locate, LocateResponse, MAC, MACResponse,
            MACVerify, MACVerifyResponse, Query, QueryResponse, RNGRetrieve, RNGRetrieveResponse,
            ReKey, ReKeyKeyPair, ReKeyKeyPairResponse, ReKeyResponse, Register, RegisterResponse,
            Revoke, RevokeResponse, Sign, SignResponse, SignatureVerify, SignatureVerifyResponse,
            Validate, ValidateResponse,
        },
        kmip_types::{
            AttributeReference, CertificateRequestType, CryptographicParameters, DerivationMethod,
            KeyCompressionType, KeyFormatType, ObjectGroupMember, OperationEnumeration,
            ProtectionStorageMasks, QueryFunction, StorageStatusMask, UniqueIdentifier,
            ValidityIndicator,
        },
    },
};

// ═══════════════════════════════════════════════════════════════════════════════
// Create
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::CreateRequest for Create {
    type Attrs = Attributes;

    fn object_type(&self) -> ObjectType {
        self.object_type
    }

    fn attributes(&self) -> &Self::Attrs {
        &self.attributes
    }

    fn protection_storage_masks(&self) -> Option<&ProtectionStorageMasks> {
        self.protection_storage_masks.as_ref()
    }
}

impl operations::CreateResponse for CreateResponse {
    fn new(object_type: ObjectType, unique_identifier: UniqueIdentifier) -> Self {
        Self {
            object_type,
            unique_identifier,
        }
    }

    fn object_type(&self) -> ObjectType {
        self.object_type
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// CreateKeyPair
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::CreateKeyPairRequest for CreateKeyPair {
    type Attrs = Attributes;

    fn common_attributes(&self) -> Option<&Self::Attrs> {
        self.common_attributes.as_ref()
    }

    fn private_key_attributes(&self) -> Option<&Self::Attrs> {
        self.private_key_attributes.as_ref()
    }

    fn public_key_attributes(&self) -> Option<&Self::Attrs> {
        self.public_key_attributes.as_ref()
    }

    fn common_protection_storage_masks(&self) -> Option<&ProtectionStorageMasks> {
        self.common_protection_storage_masks.as_ref()
    }

    fn private_protection_storage_masks(&self) -> Option<&ProtectionStorageMasks> {
        self.private_protection_storage_masks.as_ref()
    }

    fn public_protection_storage_masks(&self) -> Option<&ProtectionStorageMasks> {
        self.public_protection_storage_masks.as_ref()
    }
}

impl operations::CreateKeyPairResponse for CreateKeyPairResponse {
    fn new(
        private_key_unique_identifier: UniqueIdentifier,
        public_key_unique_identifier: UniqueIdentifier,
    ) -> Self {
        Self {
            private_key_unique_identifier,
            public_key_unique_identifier,
        }
    }

    fn private_key_unique_identifier(&self) -> &UniqueIdentifier {
        &self.private_key_unique_identifier
    }

    fn public_key_unique_identifier(&self) -> &UniqueIdentifier {
        &self.public_key_unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Get
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::GetRequest for crate::kmip_2_1::kmip_operations::Get {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn key_format_type(&self) -> Option<KeyFormatType> {
        self.key_format_type
    }

    fn key_wrap_type(&self) -> Option<KeyWrapType> {
        self.key_wrap_type
    }

    fn key_compression_type(&self) -> Option<KeyCompressionType> {
        self.key_compression_type
    }
}

impl operations::GetResponse for crate::kmip_2_1::kmip_operations::GetResponse {
    fn from_object(
        object_type: ObjectType,
        unique_identifier: UniqueIdentifier,
        object: &dyn KmipObject,
    ) -> Result<Self, KmipError> {
        // For 2.1, the response embeds the actual Object enum.
        // The caller must ensure `object` is a kmip_2_1::Object.
        let obj = object
            .as_any()
            .downcast_ref::<crate::kmip_2_1::kmip_objects::Object>()
            .ok_or_else(|| {
                KmipError::InvalidKmip21Value(
                    ErrorReason::Invalid_Message,
                    "GetResponse: object is not a kmip_2_1::Object".to_owned(),
                )
            })?;
        Ok(Self {
            object_type,
            unique_identifier,
            object: obj.clone(),
        })
    }

    fn object_type(&self) -> ObjectType {
        self.object_type
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }

    fn object(&self) -> &dyn KmipObject {
        &self.object
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Encrypt
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::EncryptRequest for Encrypt {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters> {
        self.cryptographic_parameters.as_ref()
    }

    fn data(&self) -> Option<&[u8]> {
        self.data.as_ref().map(|z| z.as_slice())
    }

    fn iv_counter_nonce(&self) -> Option<&[u8]> {
        self.i_v_counter_nonce.as_deref().map(Vec::as_slice)
    }

    fn correlation_value(&self) -> Option<&[u8]> {
        self.correlation_value.as_deref()
    }

    fn init_indicator(&self) -> Option<bool> {
        self.init_indicator
    }

    fn final_indicator(&self) -> Option<bool> {
        self.final_indicator
    }

    fn authenticated_encryption_additional_data(&self) -> Option<&[u8]> {
        self.authenticated_encryption_additional_data
            .as_deref()
            .map(Vec::as_slice)
    }
}

impl operations::EncryptResponse for EncryptResponse {
    fn new(
        unique_identifier: UniqueIdentifier,
        data: Option<Vec<u8>>,
        iv_counter_nonce: Option<Vec<u8>>,
        correlation_value: Option<Vec<u8>>,
        authenticated_encryption_tag: Option<Vec<u8>>,
    ) -> Self {
        Self {
            unique_identifier,
            data: data.map(Into::into),
            i_v_counter_nonce: iv_counter_nonce.map(Into::into),
            correlation_value,
            authenticated_encryption_tag: authenticated_encryption_tag.map(Into::into),
        }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }

    fn data(&self) -> Option<&[u8]> {
        self.data.as_deref().map(Vec::as_slice)
    }

    fn iv_counter_nonce(&self) -> Option<&[u8]> {
        self.i_v_counter_nonce.as_deref().map(Vec::as_slice)
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Decrypt
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::DecryptRequest for Decrypt {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters> {
        self.cryptographic_parameters.as_ref()
    }

    fn data(&self) -> Option<&[u8]> {
        self.data.as_deref()
    }

    fn iv_counter_nonce(&self) -> Option<&[u8]> {
        self.i_v_counter_nonce.as_deref().map(Vec::as_slice)
    }

    fn correlation_value(&self) -> Option<&[u8]> {
        self.correlation_value.as_deref()
    }

    fn init_indicator(&self) -> Option<bool> {
        self.init_indicator
    }

    fn final_indicator(&self) -> Option<bool> {
        self.final_indicator
    }

    fn authenticated_encryption_additional_data(&self) -> Option<&[u8]> {
        self.authenticated_encryption_additional_data
            .as_deref()
            .map(Vec::as_slice)
    }

    fn authenticated_encryption_tag(&self) -> Option<&[u8]> {
        self.authenticated_encryption_tag
            .as_deref()
            .map(Vec::as_slice)
    }
}

impl operations::DecryptResponse for DecryptResponse {
    fn new(
        unique_identifier: UniqueIdentifier,
        data: Option<Vec<u8>>,
        correlation_value: Option<Vec<u8>>,
    ) -> Self {
        Self {
            unique_identifier,
            data: data.map(Into::into),
            correlation_value,
        }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }

    fn data(&self) -> Option<&[u8]> {
        self.data.as_ref().map(|z| z.as_slice())
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Sign
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::SignRequest for Sign {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters> {
        self.cryptographic_parameters.as_ref()
    }

    fn data(&self) -> Option<&[u8]> {
        self.data.as_ref().map(|z| z.as_slice())
    }

    fn digested_data(&self) -> Option<&[u8]> {
        self.digested_data.as_deref()
    }

    fn correlation_value(&self) -> Option<&[u8]> {
        self.correlation_value.as_deref()
    }

    fn init_indicator(&self) -> Option<bool> {
        self.init_indicator
    }

    fn final_indicator(&self) -> Option<bool> {
        self.final_indicator
    }
}

impl operations::SignResponse for SignResponse {
    fn new(
        unique_identifier: UniqueIdentifier,
        signature_data: Option<Vec<u8>>,
        correlation_value: Option<Vec<u8>>,
    ) -> Self {
        Self {
            unique_identifier,
            signature_data,
            correlation_value,
        }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }

    fn signature_data(&self) -> Option<&[u8]> {
        self.signature_data.as_deref()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// SignatureVerify
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::SignatureVerifyRequest for SignatureVerify {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters> {
        self.cryptographic_parameters.as_ref()
    }

    fn data(&self) -> Option<&[u8]> {
        self.data.as_deref()
    }

    fn digested_data(&self) -> Option<&[u8]> {
        self.digested_data.as_deref()
    }

    fn signature_data(&self) -> Option<&[u8]> {
        self.signature_data.as_deref()
    }

    fn correlation_value(&self) -> Option<&[u8]> {
        self.correlation_value.as_deref()
    }

    fn init_indicator(&self) -> Option<bool> {
        self.init_indicator
    }

    fn final_indicator(&self) -> Option<bool> {
        self.final_indicator
    }
}

impl operations::SignatureVerifyResponse for SignatureVerifyResponse {
    fn new(
        unique_identifier: UniqueIdentifier,
        validity_indicator: ValidityIndicator,
        data: Option<Vec<u8>>,
        correlation_value: Option<Vec<u8>>,
    ) -> Self {
        Self {
            unique_identifier,
            validity_indicator: Some(validity_indicator),
            data,
            correlation_value,
        }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }

    fn validity_indicator(&self) -> ValidityIndicator {
        self.validity_indicator
            .unwrap_or(ValidityIndicator::Unknown)
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// MAC
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::MACRequest for MAC {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters> {
        self.cryptographic_parameters.as_ref()
    }

    fn data(&self) -> Option<&[u8]> {
        self.data.as_deref()
    }

    fn correlation_value(&self) -> Option<&[u8]> {
        self.correlation_value.as_deref()
    }

    fn init_indicator(&self) -> Option<bool> {
        self.init_indicator
    }

    fn final_indicator(&self) -> Option<bool> {
        self.final_indicator
    }
}

impl operations::MACResponse for MACResponse {
    fn new(
        unique_identifier: UniqueIdentifier,
        mac_data: Option<Vec<u8>>,
        correlation_value: Option<Vec<u8>>,
    ) -> Self {
        Self {
            unique_identifier,
            mac_data,
            correlation_value,
        }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }

    fn mac_data(&self) -> Option<&[u8]> {
        self.mac_data.as_deref()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// MACVerify
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::MACVerifyRequest for MACVerify {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        Some(&self.unique_identifier)
    }

    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters> {
        self.cryptographic_parameters.as_ref()
    }

    fn data(&self) -> Option<&[u8]> {
        Some(&self.data)
    }

    fn mac_data(&self) -> Option<&[u8]> {
        Some(&self.mac_data)
    }

    fn correlation_value(&self) -> Option<&[u8]> {
        None
    }

    fn init_indicator(&self) -> Option<bool> {
        None
    }

    fn final_indicator(&self) -> Option<bool> {
        None
    }
}

impl operations::MACVerifyResponse for MACVerifyResponse {
    fn new(
        unique_identifier: UniqueIdentifier,
        validity_indicator: ValidityIndicator,
        correlation_value: Option<Vec<u8>>,
    ) -> Self {
        Self {
            unique_identifier,
            validity_indicator: Some(validity_indicator),
            correlation_value,
        }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }

    fn validity_indicator(&self) -> ValidityIndicator {
        self.validity_indicator
            .unwrap_or(ValidityIndicator::Unknown)
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Hash
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::HashRequest for Hash {
    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters> {
        Some(&self.cryptographic_parameters)
    }

    fn data(&self) -> Option<&[u8]> {
        self.data.as_deref()
    }

    fn correlation_value(&self) -> Option<&[u8]> {
        self.correlation_value.as_deref()
    }

    fn init_indicator(&self) -> Option<bool> {
        self.init_indicator
    }

    fn final_indicator(&self) -> Option<bool> {
        self.final_indicator
    }
}

impl operations::HashResponse for HashResponse {
    fn new(data: Option<Vec<u8>>, correlation_value: Option<Vec<u8>>) -> Self {
        Self {
            data,
            correlation_value,
        }
    }

    fn data(&self) -> Option<&[u8]> {
        self.data.as_deref()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Locate
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::LocateRequest for Locate {
    type Attrs = Attributes;

    fn maximum_items(&self) -> Option<i32> {
        self.maximum_items
    }

    fn offset_items(&self) -> Option<i32> {
        self.offset_items
    }

    fn storage_status_mask(&self) -> Option<&StorageStatusMask> {
        self.storage_status_mask.as_ref()
    }

    fn object_group_member(&self) -> Option<ObjectGroupMember> {
        self.object_group_member
    }

    fn attributes(&self) -> &Self::Attrs {
        &self.attributes
    }
}

impl operations::LocateResponse for LocateResponse {
    fn new(unique_identifiers: Vec<UniqueIdentifier>) -> Self {
        let located_items = i32::try_from(unique_identifiers.len()).ok();
        Self {
            located_items,
            unique_identifier: if unique_identifiers.is_empty() {
                None
            } else {
                Some(unique_identifiers)
            },
        }
    }

    fn unique_identifiers(&self) -> &[UniqueIdentifier] {
        self.unique_identifier.as_deref().unwrap_or(&[])
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Destroy
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::DestroyRequest for Destroy {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }
}

impl operations::DestroyResponse for DestroyResponse {
    fn new(unique_identifier: UniqueIdentifier) -> Self {
        Self { unique_identifier }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Activate
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::ActivateRequest for Activate {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        Some(&self.unique_identifier)
    }
}

impl operations::ActivateResponse for ActivateResponse {
    fn new(unique_identifier: UniqueIdentifier) -> Self {
        Self { unique_identifier }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Revoke
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::RevokeRequest for Revoke {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn revocation_reason(&self) -> &RevocationReason {
        &self.revocation_reason
    }

    fn compromise_occurrence_date(&self) -> Option<OffsetDateTime> {
        self.compromise_occurrence_date
    }
}

impl operations::RevokeResponse for RevokeResponse {
    fn new(unique_identifier: UniqueIdentifier) -> Self {
        Self { unique_identifier }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Import
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::ImportRequest for Import {
    type Attrs = Attributes;

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }

    fn object_type(&self) -> ObjectType {
        self.object_type
    }

    fn replace_existing(&self) -> Option<bool> {
        self.replace_existing
    }

    fn key_wrap_type(&self) -> Option<KeyWrapType> {
        self.key_wrap_type
    }

    fn attributes(&self) -> &Self::Attrs {
        &self.attributes
    }

    fn object(&self) -> &dyn KmipObject {
        &self.object
    }
}

impl operations::ImportResponse for ImportResponse {
    fn new(unique_identifier: UniqueIdentifier) -> Self {
        Self { unique_identifier }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Export
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::ExportRequest for Export {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn key_format_type(&self) -> Option<KeyFormatType> {
        self.key_format_type
    }

    fn key_wrap_type(&self) -> Option<KeyWrapType> {
        self.key_wrap_type
    }

    fn key_compression_type(&self) -> Option<KeyCompressionType> {
        self.key_compression_type
    }
}

impl operations::ExportResponse for ExportResponse {
    fn from_object(
        object_type: ObjectType,
        unique_identifier: UniqueIdentifier,
        object: &dyn KmipObject,
        attributes: &dyn KmipAttributes,
    ) -> Result<Self, KmipError> {
        let obj = object
            .as_any()
            .downcast_ref::<crate::kmip_2_1::kmip_objects::Object>()
            .ok_or_else(|| {
                KmipError::InvalidKmip21Value(
                    ErrorReason::Invalid_Message,
                    "ExportResponse: object is not a kmip_2_1::Object".to_owned(),
                )
            })?;
        let attrs = attributes
            .as_any()
            .downcast_ref::<Attributes>()
            .ok_or_else(|| {
                KmipError::InvalidKmip21Value(
                    ErrorReason::Invalid_Message,
                    "ExportResponse: attributes is not kmip_2_1::Attributes".to_owned(),
                )
            })?;
        Ok(Self {
            object_type,
            unique_identifier,
            object: obj.clone(),
            attributes: attrs.clone(),
        })
    }

    fn object_type(&self) -> ObjectType {
        self.object_type
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }

    fn object(&self) -> &dyn KmipObject {
        &self.object
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Register
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::RegisterRequest for Register {
    type Attrs = Attributes;

    fn object_type(&self) -> ObjectType {
        self.object_type
    }

    fn attributes(&self) -> &Self::Attrs {
        &self.attributes
    }

    fn object(&self) -> &dyn KmipObject {
        &self.object
    }

    fn protection_storage_masks(&self) -> Option<&ProtectionStorageMasks> {
        self.protection_storage_masks.as_ref()
    }
}

impl operations::RegisterResponse for RegisterResponse {
    fn new(unique_identifier: UniqueIdentifier) -> Self {
        Self { unique_identifier }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// ReKey
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::ReKeyRequest for ReKey {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn offset(&self) -> Option<i32> {
        self.offset.and_then(|offset| i32::try_from(offset).ok())
    }
}

impl operations::ReKeyResponse for ReKeyResponse {
    fn new(unique_identifier: UniqueIdentifier) -> Self {
        Self { unique_identifier }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// ReKeyKeyPair
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::ReKeyKeyPairRequest for ReKeyKeyPair {
    fn private_key_unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.private_key_unique_identifier.as_ref()
    }

    fn offset(&self) -> Option<i32> {
        self.offset.and_then(|offset| i32::try_from(offset).ok())
    }
}

impl operations::ReKeyKeyPairResponse for ReKeyKeyPairResponse {
    fn new(
        private_key_unique_identifier: UniqueIdentifier,
        public_key_unique_identifier: UniqueIdentifier,
    ) -> Self {
        Self {
            private_key_unique_identifier,
            public_key_unique_identifier,
        }
    }

    fn private_key_unique_identifier(&self) -> &UniqueIdentifier {
        &self.private_key_unique_identifier
    }

    fn public_key_unique_identifier(&self) -> &UniqueIdentifier {
        &self.public_key_unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// DeriveKey
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::DeriveKeyRequest for DeriveKey {
    type Attrs = Attributes;

    fn object_type(&self) -> ObjectType {
        self.object_type
    }

    fn object_unique_identifier(&self) -> &[UniqueIdentifier] {
        &self.object_unique_identifier
    }

    fn derivation_method(&self) -> DerivationMethod {
        self.derivation_method
    }

    fn derivation_parameters(&self) -> &DerivationParameters {
        &self.derivation_parameters
    }

    fn attributes(&self) -> &Self::Attrs {
        &self.attributes
    }
}

impl operations::DeriveKeyResponse for DeriveKeyResponse {
    fn new(unique_identifier: UniqueIdentifier) -> Self {
        Self { unique_identifier }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Certify
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::CertifyRequest for Certify {
    type Attrs = Attributes;

    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn attributes(&self) -> Option<&Self::Attrs> {
        self.attributes.as_ref()
    }

    fn certificate_request_type(&self) -> Option<CertificateRequestType> {
        self.certificate_request_type
    }

    fn certificate_request_value(&self) -> Option<&[u8]> {
        self.certificate_request_value.as_deref()
    }
}

impl operations::CertifyResponse for CertifyResponse {
    fn new(unique_identifier: UniqueIdentifier) -> Self {
        Self { unique_identifier }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Validate
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::ValidateRequest for Validate {
    fn certificates(&self) -> Option<Vec<&[u8]>> {
        self.certificate.as_ref().map(|certificates| {
            certificates
                .iter()
                .map(|certificate| certificate.certificate_value.as_slice())
                .collect()
        })
    }

    fn unique_identifiers(&self) -> Option<&[UniqueIdentifier]> {
        self.unique_identifier.as_deref()
    }

    fn validity_time(&self) -> Option<&str> {
        self.validity_time.as_deref()
    }
}

impl operations::ValidateResponse for ValidateResponse {
    fn new(validity_indicator: ValidityIndicator) -> Self {
        Self { validity_indicator }
    }

    fn validity_indicator(&self) -> ValidityIndicator {
        self.validity_indicator
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// GetAttributes
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::GetAttributesRequest for GetAttributes {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn attribute_references(&self) -> Option<&[AttributeReference]> {
        self.attribute_reference.as_deref()
    }
}

impl operations::GetAttributesResponse for GetAttrsResp {
    fn from_storage(
        unique_identifier: UniqueIdentifier,
        attributes: &dyn KmipAttributes,
    ) -> Result<Self, KmipError> {
        let attrs = attributes
            .as_any()
            .downcast_ref::<Attributes>()
            .ok_or_else(|| {
                KmipError::InvalidKmip21Value(
                    ErrorReason::Invalid_Message,
                    "GetAttributesResponse: not kmip_2_1::Attributes".to_owned(),
                )
            })?;
        Ok(Self {
            unique_identifier,
            attributes: attrs.clone(),
        })
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// GetAttributeList
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::GetAttributeListRequest for crate::kmip_2_1::kmip_operations::GetAttributeList {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }
}

impl operations::GetAttributeListResponse
    for crate::kmip_2_1::kmip_operations::GetAttributeListResponse
{
    fn new(
        unique_identifier: UniqueIdentifier,
        attribute_references: Option<Vec<AttributeReference>>,
    ) -> Self {
        Self {
            unique_identifier,
            attribute_references,
        }
    }

    fn unique_identifier(&self) -> &UniqueIdentifier {
        &self.unique_identifier
    }

    fn attribute_references(&self) -> Option<&[AttributeReference]> {
        self.attribute_references.as_deref()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Query
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::QueryRequest for Query {
    fn query_functions(&self) -> &[QueryFunction] {
        self.query_function.as_deref().unwrap_or(&[])
    }
}

impl operations::QueryResponse for QueryResponse {
    fn operations(&self) -> Option<&[OperationEnumeration]> {
        self.operation.as_deref()
    }

    fn vendor_identification(&self) -> Option<&str> {
        self.vendor_identification.as_deref()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// RNGRetrieve
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::RNGRetrieveRequest for RNGRetrieve {
    fn data_length(&self) -> i32 {
        self.data_length
    }
}

impl operations::RNGRetrieveResponse for RNGRetrieveResponse {
    fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    fn data(&self) -> &[u8] {
        &self.data
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Check
// ═══════════════════════════════════════════════════════════════════════════════

impl operations::CheckRequest for Check {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    fn usage_limits_count(&self) -> Option<i64> {
        self.usage_limits_count
    }

    fn cryptographic_usage_mask(&self) -> Option<CryptographicUsageMask> {
        self.cryptographic_usage_mask
    }

    fn lease_time(&self) -> Option<i32> {
        self.lease_time
    }
}

impl operations::CheckResponse for CheckResponse {
    fn new(
        unique_identifier: Option<UniqueIdentifier>,
        usage_limits_count: Option<i64>,
        cryptographic_usage_mask: Option<CryptographicUsageMask>,
        lease_time: Option<i32>,
    ) -> Self {
        Self {
            unique_identifier,
            usage_limits_count,
            cryptographic_usage_mask,
            lease_time,
        }
    }

    fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }
}
