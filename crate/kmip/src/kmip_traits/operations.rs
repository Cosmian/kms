//! Per-operation request/response traits.
//!
//! Each KMIP operation that can be generic across versions gets a pair of traits:
//! - `XxxRequest` — accessor methods for the request payload
//! - `XxxResponse` — builder/accessor for the response payload
//!
//! Version-specific operation structs (in `kmip_1`, `kmip_2`, `kmip_3`) implement
//! these traits directly.

use super::{attributes::KmipAttributes, objects::KmipObject};
use crate::{
    KmipError,
    kmip_0::kmip_types::{CryptographicUsageMask, KeyWrapType, RevocationReason},
    kmip_2_1::{
        kmip_data_structures::DerivationParameters,
        kmip_objects::ObjectType,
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

/// Request to create a new managed cryptographic object.
pub trait CreateRequest {
    type Attrs: KmipAttributes;

    fn object_type(&self) -> ObjectType;
    fn attributes(&self) -> &Self::Attrs;
    fn protection_storage_masks(&self) -> Option<&ProtectionStorageMasks>;
}

/// Response from a Create operation.
pub trait CreateResponse: Sized {
    fn new(object_type: ObjectType, unique_identifier: UniqueIdentifier) -> Self;
    fn object_type(&self) -> ObjectType;
    fn unique_identifier(&self) -> &UniqueIdentifier;
}

// ═══════════════════════════════════════════════════════════════════════════════
// CreateKeyPair
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to generate a new public/private key pair.
pub trait CreateKeyPairRequest {
    type Attrs: KmipAttributes;

    fn common_attributes(&self) -> Option<&Self::Attrs>;
    fn private_key_attributes(&self) -> Option<&Self::Attrs>;
    fn public_key_attributes(&self) -> Option<&Self::Attrs>;
    fn common_protection_storage_masks(&self) -> Option<&ProtectionStorageMasks>;
    fn private_protection_storage_masks(&self) -> Option<&ProtectionStorageMasks>;
    fn public_protection_storage_masks(&self) -> Option<&ProtectionStorageMasks>;
}

/// Response from a `CreateKeyPair` operation.
pub trait CreateKeyPairResponse: Sized {
    fn new(
        private_key_unique_identifier: UniqueIdentifier,
        public_key_unique_identifier: UniqueIdentifier,
    ) -> Self;
    fn private_key_unique_identifier(&self) -> &UniqueIdentifier;
    fn public_key_unique_identifier(&self) -> &UniqueIdentifier;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Get
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to retrieve a managed object.
pub trait GetRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn key_format_type(&self) -> Option<KeyFormatType>;
    fn key_wrap_type(&self) -> Option<KeyWrapType>;
    fn key_compression_type(&self) -> Option<KeyCompressionType>;
}

/// Response from a Get operation.
pub trait GetResponse: Sized {
    fn from_object(
        object_type: ObjectType,
        unique_identifier: UniqueIdentifier,
        object: &dyn KmipObject,
    ) -> Result<Self, KmipError>;
    fn object_type(&self) -> ObjectType;
    fn unique_identifier(&self) -> &UniqueIdentifier;
    fn object(&self) -> &dyn KmipObject;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Encrypt
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to perform encryption.
pub trait EncryptRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters>;
    fn data(&self) -> Option<&[u8]>;
    fn iv_counter_nonce(&self) -> Option<&[u8]>;
    fn correlation_value(&self) -> Option<&[u8]>;
    fn init_indicator(&self) -> Option<bool>;
    fn final_indicator(&self) -> Option<bool>;
    fn authenticated_encryption_additional_data(&self) -> Option<&[u8]>;
}

/// Response from an Encrypt operation.
pub trait EncryptResponse: Sized {
    fn new(
        unique_identifier: UniqueIdentifier,
        data: Option<Vec<u8>>,
        iv_counter_nonce: Option<Vec<u8>>,
        correlation_value: Option<Vec<u8>>,
        authenticated_encryption_tag: Option<Vec<u8>>,
    ) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
    fn data(&self) -> Option<&[u8]>;
    fn iv_counter_nonce(&self) -> Option<&[u8]>;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Decrypt
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to perform decryption.
pub trait DecryptRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters>;
    fn data(&self) -> Option<&[u8]>;
    fn iv_counter_nonce(&self) -> Option<&[u8]>;
    fn correlation_value(&self) -> Option<&[u8]>;
    fn init_indicator(&self) -> Option<bool>;
    fn final_indicator(&self) -> Option<bool>;
    fn authenticated_encryption_additional_data(&self) -> Option<&[u8]>;
    fn authenticated_encryption_tag(&self) -> Option<&[u8]>;
}

/// Response from a Decrypt operation.
pub trait DecryptResponse: Sized {
    fn new(
        unique_identifier: UniqueIdentifier,
        data: Option<Vec<u8>>,
        correlation_value: Option<Vec<u8>>,
    ) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
    fn data(&self) -> Option<&[u8]>;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Sign
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to perform a digital signature operation.
pub trait SignRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters>;
    fn data(&self) -> Option<&[u8]>;
    fn digested_data(&self) -> Option<&[u8]>;
    fn correlation_value(&self) -> Option<&[u8]>;
    fn init_indicator(&self) -> Option<bool>;
    fn final_indicator(&self) -> Option<bool>;
}

/// Response from a Sign operation.
pub trait SignResponse: Sized {
    fn new(
        unique_identifier: UniqueIdentifier,
        signature_data: Option<Vec<u8>>,
        correlation_value: Option<Vec<u8>>,
    ) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
    fn signature_data(&self) -> Option<&[u8]>;
}

// ═══════════════════════════════════════════════════════════════════════════════
// SignatureVerify
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to verify a digital signature.
pub trait SignatureVerifyRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters>;
    fn data(&self) -> Option<&[u8]>;
    fn digested_data(&self) -> Option<&[u8]>;
    fn signature_data(&self) -> Option<&[u8]>;
    fn correlation_value(&self) -> Option<&[u8]>;
    fn init_indicator(&self) -> Option<bool>;
    fn final_indicator(&self) -> Option<bool>;
}

/// Response from a `SignatureVerify` operation.
pub trait SignatureVerifyResponse: Sized {
    fn new(
        unique_identifier: UniqueIdentifier,
        validity_indicator: ValidityIndicator,
        data: Option<Vec<u8>>,
        correlation_value: Option<Vec<u8>>,
    ) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
    fn validity_indicator(&self) -> ValidityIndicator;
}

// ═══════════════════════════════════════════════════════════════════════════════
// MAC
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to compute a MAC.
pub trait MACRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters>;
    fn data(&self) -> Option<&[u8]>;
    fn correlation_value(&self) -> Option<&[u8]>;
    fn init_indicator(&self) -> Option<bool>;
    fn final_indicator(&self) -> Option<bool>;
}

/// Response from a MAC operation.
pub trait MACResponse: Sized {
    fn new(
        unique_identifier: UniqueIdentifier,
        mac_data: Option<Vec<u8>>,
        correlation_value: Option<Vec<u8>>,
    ) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
    fn mac_data(&self) -> Option<&[u8]>;
}

// ═══════════════════════════════════════════════════════════════════════════════
// MACVerify
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to verify a MAC.
pub trait MACVerifyRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters>;
    fn data(&self) -> Option<&[u8]>;
    fn mac_data(&self) -> Option<&[u8]>;
    fn correlation_value(&self) -> Option<&[u8]>;
    fn init_indicator(&self) -> Option<bool>;
    fn final_indicator(&self) -> Option<bool>;
}

/// Response from a `MACVerify` operation.
pub trait MACVerifyResponse: Sized {
    fn new(
        unique_identifier: UniqueIdentifier,
        validity_indicator: ValidityIndicator,
        correlation_value: Option<Vec<u8>>,
    ) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
    fn validity_indicator(&self) -> ValidityIndicator;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Hash
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to perform a hash computation.
pub trait HashRequest {
    fn cryptographic_parameters(&self) -> Option<&CryptographicParameters>;
    fn data(&self) -> Option<&[u8]>;
    fn correlation_value(&self) -> Option<&[u8]>;
    fn init_indicator(&self) -> Option<bool>;
    fn final_indicator(&self) -> Option<bool>;
}

/// Response from a Hash operation.
pub trait HashResponse: Sized {
    fn new(data: Option<Vec<u8>>, correlation_value: Option<Vec<u8>>) -> Self;
    fn data(&self) -> Option<&[u8]>;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Locate
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to locate managed objects by attributes.
pub trait LocateRequest {
    type Attrs: KmipAttributes;

    fn maximum_items(&self) -> Option<i32>;
    fn offset_items(&self) -> Option<i32>;
    fn storage_status_mask(&self) -> Option<&StorageStatusMask>;
    fn object_group_member(&self) -> Option<ObjectGroupMember>;
    fn attributes(&self) -> &Self::Attrs;
}

/// Response from a Locate operation.
pub trait LocateResponse: Sized {
    fn new(unique_identifiers: Vec<UniqueIdentifier>) -> Self;
    fn unique_identifiers(&self) -> &[UniqueIdentifier];
}

// ═══════════════════════════════════════════════════════════════════════════════
// Destroy
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to destroy a managed object.
pub trait DestroyRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
}

/// Response from a Destroy operation.
pub trait DestroyResponse: Sized {
    fn new(unique_identifier: UniqueIdentifier) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Activate
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to activate a managed object.
pub trait ActivateRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
}

/// Response from an Activate operation.
pub trait ActivateResponse: Sized {
    fn new(unique_identifier: UniqueIdentifier) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Revoke
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to revoke a managed object.
pub trait RevokeRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn revocation_reason(&self) -> &RevocationReason;
    fn compromise_occurrence_date(&self) -> Option<OffsetDateTime>;
}

/// Response from a Revoke operation.
pub trait RevokeResponse: Sized {
    fn new(unique_identifier: UniqueIdentifier) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
}

use time::OffsetDateTime;

// ═══════════════════════════════════════════════════════════════════════════════
// Import
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to import an existing managed object.
pub trait ImportRequest {
    type Attrs: KmipAttributes;

    fn unique_identifier(&self) -> &UniqueIdentifier;
    fn object_type(&self) -> ObjectType;
    fn replace_existing(&self) -> Option<bool>;
    fn key_wrap_type(&self) -> Option<KeyWrapType>;
    fn attributes(&self) -> &Self::Attrs;
    fn object(&self) -> &dyn KmipObject;
}

/// Response from an Import operation.
pub trait ImportResponse: Sized {
    fn new(unique_identifier: UniqueIdentifier) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Export
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to export a managed object.
pub trait ExportRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn key_format_type(&self) -> Option<KeyFormatType>;
    fn key_wrap_type(&self) -> Option<KeyWrapType>;
    fn key_compression_type(&self) -> Option<KeyCompressionType>;
}

/// Response from an Export operation.
pub trait ExportResponse: Sized {
    fn from_object(
        object_type: ObjectType,
        unique_identifier: UniqueIdentifier,
        object: &dyn KmipObject,
        attributes: &dyn KmipAttributes,
    ) -> Result<Self, KmipError>;
    fn object_type(&self) -> ObjectType;
    fn unique_identifier(&self) -> &UniqueIdentifier;
    fn object(&self) -> &dyn KmipObject;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Register
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to register an externally-created managed object.
pub trait RegisterRequest {
    type Attrs: KmipAttributes;

    fn object_type(&self) -> ObjectType;
    fn attributes(&self) -> &Self::Attrs;
    fn object(&self) -> &dyn KmipObject;
    fn protection_storage_masks(&self) -> Option<&ProtectionStorageMasks>;
}

/// Response from a Register operation.
pub trait RegisterResponse: Sized {
    fn new(unique_identifier: UniqueIdentifier) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
}

// ═══════════════════════════════════════════════════════════════════════════════
// ReKey
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to re-key a managed object.
pub trait ReKeyRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn offset(&self) -> Option<i32>;
}

/// Response from a `ReKey` operation.
pub trait ReKeyResponse: Sized {
    fn new(unique_identifier: UniqueIdentifier) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
}

// ═══════════════════════════════════════════════════════════════════════════════
// ReKeyKeyPair
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to re-key a key pair.
pub trait ReKeyKeyPairRequest {
    fn private_key_unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn offset(&self) -> Option<i32>;
}

/// Response from a `ReKeyKeyPair` operation.
pub trait ReKeyKeyPairResponse: Sized {
    fn new(
        private_key_unique_identifier: UniqueIdentifier,
        public_key_unique_identifier: UniqueIdentifier,
    ) -> Self;
    fn private_key_unique_identifier(&self) -> &UniqueIdentifier;
    fn public_key_unique_identifier(&self) -> &UniqueIdentifier;
}

// ═══════════════════════════════════════════════════════════════════════════════
// DeriveKey
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to derive a new key from an existing key.
pub trait DeriveKeyRequest {
    type Attrs: KmipAttributes;

    fn object_type(&self) -> ObjectType;
    fn object_unique_identifier(&self) -> &[UniqueIdentifier];
    fn derivation_method(&self) -> DerivationMethod;
    fn derivation_parameters(&self) -> &DerivationParameters;
    fn attributes(&self) -> &Self::Attrs;
}

/// Response from a `DeriveKey` operation.
pub trait DeriveKeyResponse: Sized {
    fn new(unique_identifier: UniqueIdentifier) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Certify
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to sign a certificate request.
pub trait CertifyRequest {
    type Attrs: KmipAttributes;

    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn attributes(&self) -> Option<&Self::Attrs>;
    fn certificate_request_type(&self) -> Option<CertificateRequestType>;
    fn certificate_request_value(&self) -> Option<&[u8]>;
}

/// Response from a Certify operation.
pub trait CertifyResponse: Sized {
    fn new(unique_identifier: UniqueIdentifier) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Validate
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to validate a certificate chain.
pub trait ValidateRequest {
    fn certificates(&self) -> Option<Vec<&[u8]>>;
    fn unique_identifiers(&self) -> Option<&[UniqueIdentifier]>;
    fn validity_time(&self) -> Option<&str>;
}

/// Response from a Validate operation.
pub trait ValidateResponse: Sized {
    fn new(validity_indicator: ValidityIndicator) -> Self;
    fn validity_indicator(&self) -> ValidityIndicator;
}

// ═══════════════════════════════════════════════════════════════════════════════
// GetAttributes
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to get attributes of a managed object.
pub trait GetAttributesRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn attribute_references(&self) -> Option<&[AttributeReference]>;
}

/// Response from a `GetAttributes` operation.
pub trait GetAttributesResponse: Sized {
    fn from_storage(
        unique_identifier: UniqueIdentifier,
        attributes: &dyn KmipAttributes,
    ) -> Result<Self, KmipError>;
    fn unique_identifier(&self) -> &UniqueIdentifier;
}

// ═══════════════════════════════════════════════════════════════════════════════
// GetAttributeList
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to list available attributes of a managed object.
pub trait GetAttributeListRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
}

/// Response from a `GetAttributeList` operation.
pub trait GetAttributeListResponse: Sized {
    fn new(
        unique_identifier: UniqueIdentifier,
        attribute_references: Option<Vec<AttributeReference>>,
    ) -> Self;
    fn unique_identifier(&self) -> &UniqueIdentifier;
    fn attribute_references(&self) -> Option<&[AttributeReference]>;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Query
// ═══════════════════════════════════════════════════════════════════════════════

/// Request for server capabilities.
pub trait QueryRequest {
    fn query_functions(&self) -> &[QueryFunction];
}

/// Response from a Query operation.
pub trait QueryResponse: Sized {
    fn operations(&self) -> Option<&[OperationEnumeration]>;
    fn vendor_identification(&self) -> Option<&str>;
}

// ═══════════════════════════════════════════════════════════════════════════════
// RNGRetrieve
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to retrieve random bytes.
pub trait RNGRetrieveRequest {
    fn data_length(&self) -> i32;
}

/// Response from an `RNGRetrieve` operation.
pub trait RNGRetrieveResponse: Sized {
    fn new(data: Vec<u8>) -> Self;
    fn data(&self) -> &[u8];
}

// ═══════════════════════════════════════════════════════════════════════════════
// Check
// ═══════════════════════════════════════════════════════════════════════════════

/// Request to check properties of a managed object.
pub trait CheckRequest {
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
    fn usage_limits_count(&self) -> Option<i64>;
    fn cryptographic_usage_mask(&self) -> Option<CryptographicUsageMask>;
    fn lease_time(&self) -> Option<i32>;
}

/// Response from a Check operation.
pub trait CheckResponse: Sized {
    fn new(
        unique_identifier: Option<UniqueIdentifier>,
        usage_limits_count: Option<i64>,
        cryptographic_usage_mask: Option<CryptographicUsageMask>,
        lease_time: Option<i32>,
    ) -> Self;
    fn unique_identifier(&self) -> Option<&UniqueIdentifier>;
}
