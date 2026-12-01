//! Operation and attribute support tables per KMIP version.
//!
//! This module provides compile-time tables that encode which KMIP operations
//! and object types are valid for each protocol version. The dispatch layer
//! uses these tables to reject unsupported operations before calling handlers.
//!
//! The tables are derived from the KMIP 1.x, 2.1, and 3.0 specifications:
//! - KMIP 1.0 (OASIS, Oct 2010)
//! - KMIP 1.1 (OASIS, Jan 2013) — added `MAC`, `MACVerify`, `Hash`, `RNGRetrieve`, `RNGSeed`
//! - KMIP 1.2 (OASIS, June 2014) — added `DeriveKey`, `SignatureVerify`
//! - KMIP 1.3 (OASIS, Jan 2015) — added `Validate`
//! - KMIP 1.4 (OASIS, Nov 2016) — added `Check`
//! - KMIP 2.0 (OASIS, Nov 2019) — reorganized; dropped `DiscoverVersions`
//! - KMIP 2.1 (OASIS, March 2020)
//! - KMIP 3.0 (OASIS, May 2023) — kept all 2.1 ops

/// Operations supported since a particular KMIP minor version within major version 1.
///
/// Format: `(operation_tag, since_minor)` — operation is supported from 1.`since_minor` onwards.
pub const KMIP_1_OPERATIONS: &[(&str, u32)] = &[
    // KMIP 1.0 (all original operations)
    ("Activate", 0),
    ("Certify", 0),
    ("Check", 4),
    ("Create", 0),
    ("CreateKeyPair", 0),
    ("Decrypt", 0),
    ("DeriveKey", 2),
    ("Destroy", 0),
    ("DiscoverVersions", 0),
    ("Encrypt", 0),
    ("Export", 0), /* not strictly an operation in 1.0 but the server supports Get with key wrapping */
    ("Get", 0),
    ("GetAttributeList", 0),
    ("GetAttributes", 0),
    ("Hash", 1),
    ("Import", 0),
    ("Locate", 0),
    ("MAC", 1),
    ("MACVerify", 1),
    ("Query", 0),
    ("ReKey", 0),
    ("ReKeyKeyPair", 0),
    ("Register", 0),
    ("Revoke", 0),
    ("RNGRetrieve", 1),
    ("RNGSeed", 1),
    ("Sign", 0),
    ("SignatureVerify", 2),
    ("Validate", 3),
];

/// Operations supported in KMIP 2.x.
///
/// All listed operations are available from 2.0 onwards.
/// Format: `(operation_tag, since_minor)`
pub const KMIP_2_OPERATIONS: &[(&str, u32)] = &[
    ("Activate", 0),
    ("AddAttribute", 0),
    ("Certify", 0),
    ("Check", 0),
    ("Create", 0),
    ("CreateKeyPair", 0),
    ("Decrypt", 0),
    ("DeleteAttribute", 0),
    ("DeriveKey", 0),
    ("Destroy", 0),
    ("DiscoverVersions", 0),
    ("Encrypt", 0),
    ("Export", 0),
    ("Get", 0),
    ("GetAttributeList", 0),
    ("GetAttributes", 0),
    ("Hash", 0),
    ("Import", 0),
    ("Locate", 0),
    ("Log", 0),
    ("MAC", 0),
    ("MACVerify", 0),
    ("ModifyAttribute", 0),
    ("PKCS11", 0),
    ("Query", 0),
    ("ReKey", 0),
    ("ReKeyKeyPair", 0),
    ("Register", 0),
    ("Revoke", 0),
    ("RNGRetrieve", 0),
    ("RNGSeed", 0),
    ("SetAttribute", 0),
    ("Sign", 0),
    ("SignatureVerify", 0),
    ("Validate", 0),
];

/// Operations supported in KMIP 3.0.
///
/// KMIP 3.0 is a superset of 2.1 — no operations were removed.
pub const KMIP_3_OPERATIONS: &[(&str, u32)] = &[
    ("Activate", 0),
    ("AddAttribute", 0),
    ("Certify", 0),
    ("Check", 0),
    ("Create", 0),
    ("CreateKeyPair", 0),
    ("Decrypt", 0),
    ("DeleteAttribute", 0),
    ("DeriveKey", 0),
    ("Destroy", 0),
    ("DiscoverVersions", 0),
    ("Encrypt", 0),
    ("Export", 0),
    ("Get", 0),
    ("GetAttributeList", 0),
    ("GetAttributes", 0),
    ("Hash", 0),
    ("Import", 0),
    ("Locate", 0),
    ("Log", 0),
    ("MAC", 0),
    ("MACVerify", 0),
    ("ModifyAttribute", 0),
    ("PKCS11", 0),
    ("Query", 0),
    ("ReKey", 0),
    ("ReKeyKeyPair", 0),
    ("Register", 0),
    ("Revoke", 0),
    ("RNGRetrieve", 0),
    ("RNGSeed", 0),
    ("SetAttribute", 0),
    ("Sign", 0),
    ("SignatureVerify", 0),
    ("Validate", 0),
];

/// Check whether an operation is supported in KMIP `major`.`minor`.
///
/// Returns `true` if the operation is listed in the version's support table
/// and the minor version is >= the operation's `since_minor`.
#[must_use]
pub fn is_operation_supported(major: u32, minor: u32, operation_tag: &str) -> bool {
    let table = match major {
        1 => KMIP_1_OPERATIONS,
        2 => KMIP_2_OPERATIONS,
        3 => KMIP_3_OPERATIONS,
        _ => return false,
    };
    table
        .iter()
        .any(|(op, since)| *op == operation_tag && minor >= *since)
}

/// Object types supported per version.
/// KMIP 3.0 added: `DeviceCredential`, User, Group
pub const KMIP_3_EXTRA_OBJECT_TYPES: &[&str] = &["DeviceCredential", "User", "Group"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kmip_1_operations() {
        // Create is available from 1.0
        assert!(is_operation_supported(1, 0, "Create"));
        assert!(is_operation_supported(1, 4, "Create"));

        // Hash is available from 1.1
        assert!(!is_operation_supported(1, 0, "Hash"));
        assert!(is_operation_supported(1, 1, "Hash"));
        assert!(is_operation_supported(1, 4, "Hash"));

        // DeriveKey is available from 1.2
        assert!(!is_operation_supported(1, 0, "DeriveKey"));
        assert!(!is_operation_supported(1, 1, "DeriveKey"));
        assert!(is_operation_supported(1, 2, "DeriveKey"));

        // Validate is available from 1.3
        assert!(!is_operation_supported(1, 2, "Validate"));
        assert!(is_operation_supported(1, 3, "Validate"));

        // Check is available from 1.4
        assert!(!is_operation_supported(1, 3, "Check"));
        assert!(is_operation_supported(1, 4, "Check"));

        // AddAttribute does NOT exist in 1.x
        assert!(!is_operation_supported(1, 4, "AddAttribute"));
    }

    #[test]
    fn test_kmip_2_operations() {
        assert!(is_operation_supported(2, 0, "Create"));
        assert!(is_operation_supported(2, 1, "AddAttribute"));
        assert!(is_operation_supported(2, 0, "ModifyAttribute"));
        assert!(is_operation_supported(2, 1, "Hash"));
    }

    #[test]
    fn test_kmip_3_operations() {
        assert!(is_operation_supported(3, 0, "Create"));
        assert!(is_operation_supported(3, 0, "AddAttribute"));
        assert!(is_operation_supported(3, 0, "Validate"));
    }

    #[test]
    fn test_unsupported_operations() {
        assert!(!is_operation_supported(1, 4, "FakeOperation"));
        assert!(!is_operation_supported(4, 0, "Create"));
    }

    /// Verify that `KmipOperationMeta` (derived via `#[derive(KmipOperation)]`)
    /// produces consistent results with the manual support tables.
    #[test]
    fn test_operation_meta_trait() {
        use crate::{
            kmip_2_1::kmip_operations::{Check, Create, Hash},
            kmip_traits::KmipOperationMeta,
        };

        // Create: since 1.0, never removed
        assert_eq!(Create::operation_name(), "Create");
        assert_eq!(Create::since(), (1, 0));
        assert_eq!(Create::removed_in(), None);
        assert!(Create::is_supported_in(1, 0));
        assert!(Create::is_supported_in(2, 1));
        assert!(Create::is_supported_in(3, 0));

        // Hash: since 1.1, never removed
        assert_eq!(Hash::operation_name(), "Hash");
        assert_eq!(Hash::since(), (1, 1));
        assert_eq!(Hash::removed_in(), None);
        assert!(!Hash::is_supported_in(1, 0));
        assert!(Hash::is_supported_in(1, 1));
        assert!(Hash::is_supported_in(2, 0));

        // Check: since 1.4, never removed
        assert_eq!(Check::operation_name(), "Check");
        assert_eq!(Check::since(), (1, 4));
        assert_eq!(Check::removed_in(), None);
        assert!(!Check::is_supported_in(1, 3));
        assert!(Check::is_supported_in(1, 4));
        assert!(Check::is_supported_in(2, 0));
    }

    /// Verify all annotated operations have correct metadata.
    #[test]
    fn test_all_operation_meta_annotations() {
        use crate::{
            kmip_2_1::kmip_operations::{
                Activate, AddAttribute, Certify, CreateKeyPair, Decrypt, DeleteAttribute,
                DeriveKey, Destroy, Encrypt, Export, Get, GetAttributeList, GetAttributes, Import,
                Locate, Log, MAC, MACVerify, ModifyAttribute, PKCS11, Query, RNGRetrieve, RNGSeed,
                ReKey, ReKeyKeyPair, Register, Revoke, SetAttribute, Sign, SignatureVerify,
                Validate,
            },
            kmip_traits::KmipOperationMeta,
        };

        // Operations since 1.0
        assert_eq!(Activate::since(), (1, 0));
        assert_eq!(Certify::since(), (1, 0));
        assert_eq!(CreateKeyPair::since(), (1, 0));
        assert_eq!(Decrypt::since(), (1, 0));
        assert_eq!(Destroy::since(), (1, 0));
        assert_eq!(Encrypt::since(), (1, 0));
        assert_eq!(Export::since(), (1, 0));
        assert_eq!(Get::since(), (1, 0));
        assert_eq!(GetAttributeList::since(), (1, 0));
        assert_eq!(GetAttributes::since(), (1, 0));
        assert_eq!(Import::since(), (1, 0));
        assert_eq!(Locate::since(), (1, 0));
        assert_eq!(Query::since(), (1, 0));
        assert_eq!(ReKey::since(), (1, 0));
        assert_eq!(ReKeyKeyPair::since(), (1, 0));
        assert_eq!(Register::since(), (1, 0));
        assert_eq!(Revoke::since(), (1, 0));
        assert_eq!(Sign::since(), (1, 0));

        // Operations since 1.1
        assert_eq!(MAC::since(), (1, 1));
        assert_eq!(MACVerify::since(), (1, 1));
        assert_eq!(RNGRetrieve::since(), (1, 1));
        assert_eq!(RNGSeed::since(), (1, 1));

        // Operations since 1.2
        assert_eq!(DeriveKey::since(), (1, 2));
        assert_eq!(SignatureVerify::since(), (1, 2));

        // Operations since 1.3
        assert_eq!(Validate::since(), (1, 3));

        // Operations since 2.0
        assert_eq!(AddAttribute::since(), (2, 0));
        assert_eq!(DeleteAttribute::since(), (2, 0));
        assert_eq!(ModifyAttribute::since(), (2, 0));
        assert_eq!(SetAttribute::since(), (2, 0));
        assert_eq!(PKCS11::since(), (2, 0));
        assert_eq!(Log::since(), (2, 0));

        // All operations have no removal (still in 3.0)
        assert_eq!(Activate::removed_in(), None);
        assert_eq!(Sign::removed_in(), None);
        assert_eq!(AddAttribute::removed_in(), None);

        // Cross-check: operations not available before their `since` version
        assert!(!MAC::is_supported_in(1, 0));
        assert!(MAC::is_supported_in(1, 1));
        assert!(!DeriveKey::is_supported_in(1, 1));
        assert!(DeriveKey::is_supported_in(1, 2));
        assert!(!Validate::is_supported_in(1, 2));
        assert!(Validate::is_supported_in(1, 3));
        assert!(!AddAttribute::is_supported_in(1, 4));
        assert!(AddAttribute::is_supported_in(2, 0));
    }
}
