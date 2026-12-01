//! The `KmipObject` trait — version-generic access to KMIP managed objects.
//!
//! All KMIP versions (1.0–3.0) share the same core managed object types:
//! `Certificate`, `SymmetricKey`, `PrivateKey`, `PublicKey`, `SecretData`, `SplitKey`, `OpaqueObject`.
//! KMIP 3.0 adds: `DeviceCredential`, `PasswordCredential`, Group, User, etc.
//!
//! A single `Object` enum is used (superset of all versions). Boundary validation
//! ensures that version-inappropriate object types are rejected at the wire boundary.

use std::any::Any;

use crate::kmip_2_1::{kmip_data_structures::KeyBlock, kmip_objects::ObjectType};

/// Version-generic access to a KMIP managed object.
///
/// The underlying `Object` enum is shared across all versions (superset type).
/// Version-specific validation happens at the serialization/deserialization boundary.
pub trait KmipObject {
    /// The type of this managed object.
    fn object_type(&self) -> ObjectType;

    /// Access the key block, if this object contains key material.
    fn key_block(&self) -> Option<&KeyBlock>;

    /// Access a mutable key block, if this object contains key material.
    fn key_block_mut(&mut self) -> Option<&mut KeyBlock>;

    /// Access the raw certificate value (DER bytes), if this is a certificate.
    fn certificate_value(&self) -> Option<&[u8]>;

    /// Access the raw opaque data value, if this is an opaque object.
    fn opaque_data_value(&self) -> Option<&[u8]>;

    /// Downcast support for concrete type recovery.
    fn as_any(&self) -> &dyn Any;
}
