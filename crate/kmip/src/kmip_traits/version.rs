//! `KmipVersion` and `KmipOps` traits + version structs (`Kmip1`, `Kmip2`, `Kmip3`).
//!
//! `KmipVersion` is the minimal routing/serialization trait.
//! `KmipOps` is the fat supertrait exposing per-operation associated types.

use super::{attributes::KmipAttributes, operations as ops, version_support};

// ═══════════════════════════════════════════════════════════════════════════════
// KmipVersion — minimal trait for routing and serialization
// ═══════════════════════════════════════════════════════════════════════════════

/// Minimal version trait for protocol routing and TTLV serialization/deserialization.
///
/// Each major version (`Kmip1`, `Kmip2`, `Kmip3`) implements this trait.
/// The minor version is carried as a field for boundary validation.
pub trait KmipVersion: KmipOps + Send + Sync + 'static {
    /// Returns the `(major, minor)` protocol version tuple.
    fn protocol_version(&self) -> (u32, u32);

    /// Check whether an operation is valid for this version.
    /// Uses `#[kmip(since, removed_in)]` metadata.
    fn is_operation_supported(&self, operation: &str) -> bool;

    /// Check whether an attribute is valid for this version.
    fn is_attribute_supported(&self, attribute: &str) -> bool;

    /// Check whether an object type is valid for this version.
    fn is_object_type_supported(
        &self,
        object_type: crate::kmip_2_1::kmip_objects::ObjectType,
    ) -> bool;
}

// ═══════════════════════════════════════════════════════════════════════════════
// KmipOps — fat supertrait with per-operation associated types
// ═══════════════════════════════════════════════════════════════════════════════

/// Per-operation associated types for version-generic handlers.
///
/// Each handler is parametrized by `V: KmipOps`:
/// ```ignore
/// async fn create<V: KmipOps>(
///     &self,
///     request: V::CreateReq,
///     user: &str,
/// ) -> KResult<V::CreateResp>
/// ```
pub trait KmipOps: Send + Sync + 'static {
    // ── Attributes ──────────────────────────────────────────────────────
    type Attrs: KmipAttributes + Send + Sync + Clone;

    // ── Create ──────────────────────────────────────────────────────────
    type CreateReq: ops::CreateRequest<Attrs = Self::Attrs> + Send + Sync;
    type CreateResp: ops::CreateResponse + Send + Sync;

    // ── CreateKeyPair ───────────────────────────────────────────────────
    type CreateKeyPairReq: ops::CreateKeyPairRequest<Attrs = Self::Attrs> + Send + Sync;
    type CreateKeyPairResp: ops::CreateKeyPairResponse + Send + Sync;

    // ── Get ─────────────────────────────────────────────────────────────
    type GetReq: ops::GetRequest + Send + Sync;
    type GetResp: ops::GetResponse + Send + Sync;

    // ── Export ──────────────────────────────────────────────────────────
    type ExportReq: ops::ExportRequest + Send + Sync;
    type ExportResp: ops::ExportResponse + Send + Sync;

    // ── Import ──────────────────────────────────────────────────────────
    type ImportReq: ops::ImportRequest<Attrs = Self::Attrs> + Send + Sync;
    type ImportResp: ops::ImportResponse + Send + Sync;

    // ── Register ────────────────────────────────────────────────────────
    type RegisterReq: ops::RegisterRequest<Attrs = Self::Attrs> + Send + Sync;
    type RegisterResp: ops::RegisterResponse + Send + Sync;

    // ── Encrypt ─────────────────────────────────────────────────────────
    type EncryptReq: ops::EncryptRequest + Send + Sync;
    type EncryptResp: ops::EncryptResponse + Send + Sync;

    // ── Decrypt ─────────────────────────────────────────────────────────
    type DecryptReq: ops::DecryptRequest + Send + Sync;
    type DecryptResp: ops::DecryptResponse + Send + Sync;

    // ── Sign ────────────────────────────────────────────────────────────
    type SignReq: ops::SignRequest + Send + Sync;
    type SignResp: ops::SignResponse + Send + Sync;

    // ── SignatureVerify ──────────────────────────────────────────────────
    type SignatureVerifyReq: ops::SignatureVerifyRequest + Send + Sync;
    type SignatureVerifyResp: ops::SignatureVerifyResponse + Send + Sync;

    // ── MAC ─────────────────────────────────────────────────────────────
    type MACReq: ops::MACRequest + Send + Sync;
    type MACResp: ops::MACResponse + Send + Sync;

    // ── MACVerify ───────────────────────────────────────────────────────
    type MACVerifyReq: ops::MACVerifyRequest + Send + Sync;
    type MACVerifyResp: ops::MACVerifyResponse + Send + Sync;

    // ── Hash ────────────────────────────────────────────────────────────
    type HashReq: ops::HashRequest + Send + Sync;
    type HashResp: ops::HashResponse + Send + Sync;

    // ── Locate ──────────────────────────────────────────────────────────
    type LocateReq: ops::LocateRequest<Attrs = Self::Attrs> + Send + Sync;
    type LocateResp: ops::LocateResponse + Send + Sync;

    // ── Destroy ─────────────────────────────────────────────────────────
    type DestroyReq: ops::DestroyRequest + Send + Sync;
    type DestroyResp: ops::DestroyResponse + Send + Sync;

    // ── Activate ────────────────────────────────────────────────────────
    type ActivateReq: ops::ActivateRequest + Send + Sync;
    type ActivateResp: ops::ActivateResponse + Send + Sync;

    // ── Revoke ──────────────────────────────────────────────────────────
    type RevokeReq: ops::RevokeRequest + Send + Sync;
    type RevokeResp: ops::RevokeResponse + Send + Sync;

    // ── ReKey ───────────────────────────────────────────────────────────
    type ReKeyReq: ops::ReKeyRequest + Send + Sync;
    type ReKeyResp: ops::ReKeyResponse + Send + Sync;

    // ── ReKeyKeyPair ────────────────────────────────────────────────────
    type ReKeyKeyPairReq: ops::ReKeyKeyPairRequest + Send + Sync;
    type ReKeyKeyPairResp: ops::ReKeyKeyPairResponse + Send + Sync;

    // ── DeriveKey ───────────────────────────────────────────────────────
    type DeriveKeyReq: ops::DeriveKeyRequest<Attrs = Self::Attrs> + Send + Sync;
    type DeriveKeyResp: ops::DeriveKeyResponse + Send + Sync;

    // ── Certify ─────────────────────────────────────────────────────────
    type CertifyReq: ops::CertifyRequest<Attrs = Self::Attrs> + Send + Sync;
    type CertifyResp: ops::CertifyResponse + Send + Sync;

    // ── Validate ────────────────────────────────────────────────────────
    type ValidateReq: ops::ValidateRequest + Send + Sync;
    type ValidateResp: ops::ValidateResponse + Send + Sync;

    // ── GetAttributes ───────────────────────────────────────────────────
    type GetAttributesReq: ops::GetAttributesRequest + Send + Sync;
    type GetAttributesResp: ops::GetAttributesResponse + Send + Sync;

    // ── GetAttributeList ────────────────────────────────────────────────
    type GetAttributeListReq: ops::GetAttributeListRequest + Send + Sync;
    type GetAttributeListResp: ops::GetAttributeListResponse + Send + Sync;

    // ── Query ───────────────────────────────────────────────────────────
    type QueryReq: ops::QueryRequest + Send + Sync;
    type QueryResp: ops::QueryResponse + Send + Sync;

    // ── RNGRetrieve ─────────────────────────────────────────────────────
    type RNGRetrieveReq: ops::RNGRetrieveRequest + Send + Sync;
    type RNGRetrieveResp: ops::RNGRetrieveResponse + Send + Sync;

    // ── Check ───────────────────────────────────────────────────────────
    type CheckReq: ops::CheckRequest + Send + Sync;
    type CheckResp: ops::CheckResponse + Send + Sync;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Version Structs
// ═══════════════════════════════════════════════════════════════════════════════

/// KMIP major version 1 (covers 1.0, 1.1, 1.2, 1.3, 1.4).
///
/// Uses enum-based `TemplateAttribute` for attributes on the wire.
/// Operations are gated by minor version via validation tables.
#[derive(Debug, Clone, Copy)]
pub struct Kmip1 {
    /// The minor version (0–4).
    pub minor: u32,
}

impl Kmip1 {
    /// All supported minor versions for KMIP 1.x.
    pub const SUPPORTED_MINORS: &'static [u32] = &[0, 1, 2, 3, 4];

    #[must_use]
    pub const fn new(minor: u32) -> Self {
        Self { minor }
    }
}

/// KMIP major version 2 (covers 2.0, 2.1).
///
/// Uses flat `Attributes` struct on the wire.
#[derive(Debug, Clone, Copy)]
pub struct Kmip2 {
    /// The minor version (0–1).
    pub minor: u32,
}

impl Kmip2 {
    /// All supported minor versions for KMIP 2.x.
    pub const SUPPORTED_MINORS: &'static [u32] = &[0, 1];

    #[must_use]
    pub const fn new(minor: u32) -> Self {
        Self { minor }
    }
}

/// KMIP major version 3 (covers 3.0).
///
/// Uses flat `Attributes` struct on the wire. Adds credential/user/group operations.
#[derive(Debug, Clone, Copy)]
pub struct Kmip3 {
    /// The minor version (0).
    pub minor: u32,
}

impl Kmip3 {
    /// All supported minor versions for KMIP 3.x.
    pub const SUPPORTED_MINORS: &'static [u32] = &[0];

    #[must_use]
    pub const fn new(minor: u32) -> Self {
        Self { minor }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// KmipOps & KmipVersion implementations for all versions
// ═══════════════════════════════════════════════════════════════════════════════
//
// All versions share the same handler types (kmip_2_1 wire types).
// Wire-format conversion happens at the message boundary, before handlers are invoked.
// This macro eliminates the 3× repeated `KmipOps` impl blocks.

use crate::kmip_2_1::{
    kmip_attributes::Attributes,
    kmip_operations::{
        Activate, ActivateResponse, Certify, CertifyResponse, Check, CheckResponse, Create,
        CreateKeyPair, CreateKeyPairResponse, CreateResponse, Decrypt, DecryptResponse, DeriveKey,
        DeriveKeyResponse, Destroy, DestroyResponse, Encrypt, EncryptResponse, Export,
        ExportResponse, Get, GetAttributeList, GetAttributeListResponse, GetAttributes,
        GetAttributesResponse, GetResponse, Hash, HashResponse, Import, ImportResponse, Locate,
        LocateResponse, MAC, MACResponse, MACVerify, MACVerifyResponse, Query, QueryResponse,
        RNGRetrieve, RNGRetrieveResponse, ReKey, ReKeyKeyPair, ReKeyKeyPairResponse, ReKeyResponse,
        Register, RegisterResponse, Revoke, RevokeResponse, Sign, SignResponse, SignatureVerify,
        SignatureVerifyResponse, Validate, ValidateResponse,
    },
};

/// Implement `KmipOps` for a version struct using the shared `kmip_2_1` handler types.
macro_rules! impl_kmip_ops {
    ($version:ty) => {
        impl KmipOps for $version {
            type ActivateReq = Activate;
            type ActivateResp = ActivateResponse;
            type Attrs = Attributes;
            type CertifyReq = Certify;
            type CertifyResp = CertifyResponse;
            type CheckReq = Check;
            type CheckResp = CheckResponse;
            type CreateKeyPairReq = CreateKeyPair;
            type CreateKeyPairResp = CreateKeyPairResponse;
            type CreateReq = Create;
            type CreateResp = CreateResponse;
            type DecryptReq = Decrypt;
            type DecryptResp = DecryptResponse;
            type DeriveKeyReq = DeriveKey;
            type DeriveKeyResp = DeriveKeyResponse;
            type DestroyReq = Destroy;
            type DestroyResp = DestroyResponse;
            type EncryptReq = Encrypt;
            type EncryptResp = EncryptResponse;
            type ExportReq = Export;
            type ExportResp = ExportResponse;
            type GetAttributeListReq = GetAttributeList;
            type GetAttributeListResp = GetAttributeListResponse;
            type GetAttributesReq = GetAttributes;
            type GetAttributesResp = GetAttributesResponse;
            type GetReq = Get;
            type GetResp = GetResponse;
            type HashReq = Hash;
            type HashResp = HashResponse;
            type ImportReq = Import;
            type ImportResp = ImportResponse;
            type LocateReq = Locate;
            type LocateResp = LocateResponse;
            type MACReq = MAC;
            type MACResp = MACResponse;
            type MACVerifyReq = MACVerify;
            type MACVerifyResp = MACVerifyResponse;
            type QueryReq = Query;
            type QueryResp = QueryResponse;
            type RNGRetrieveReq = RNGRetrieve;
            type RNGRetrieveResp = RNGRetrieveResponse;
            type ReKeyKeyPairReq = ReKeyKeyPair;
            type ReKeyKeyPairResp = ReKeyKeyPairResponse;
            type ReKeyReq = ReKey;
            type ReKeyResp = ReKeyResponse;
            type RegisterReq = Register;
            type RegisterResp = RegisterResponse;
            type RevokeReq = Revoke;
            type RevokeResp = RevokeResponse;
            type SignReq = Sign;
            type SignResp = SignResponse;
            type SignatureVerifyReq = SignatureVerify;
            type SignatureVerifyResp = SignatureVerifyResponse;
            type ValidateReq = Validate;
            type ValidateResp = ValidateResponse;
        }
    };
}

impl_kmip_ops!(Kmip1);
impl_kmip_ops!(Kmip2);
impl_kmip_ops!(Kmip3);

/// Implement `KmipVersion` for a version struct.
macro_rules! impl_kmip_version {
    ($version:ty, $major:expr) => {
        impl KmipVersion for $version {
            fn protocol_version(&self) -> (u32, u32) {
                ($major, self.minor)
            }

            fn is_operation_supported(&self, operation: &str) -> bool {
                version_support::is_operation_supported($major, self.minor, operation)
            }

            fn is_attribute_supported(&self, _attribute: &str) -> bool {
                true
            }

            fn is_object_type_supported(
                &self,
                _object_type: crate::kmip_2_1::kmip_objects::ObjectType,
            ) -> bool {
                true
            }
        }
    };
}

impl_kmip_version!(Kmip1, 1);
impl_kmip_version!(Kmip2, 2);
impl_kmip_version!(Kmip3, 3);
