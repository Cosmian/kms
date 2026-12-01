//! Operation and attribute support tables per KMIP version.
//!
//! This module provides compile-time tables that encode which KMIP operations
//! and object types are valid for each protocol version. The dispatch layer
//! uses these tables to reject unsupported operations before calling handlers.
//!
//! The tables are derived from the Operation Enumeration table of each specification in `kmip/`
//! (KMIP 1.0 to 1.4, 2.0, 2.1 and 3.0 csd01).

/// Operations defined by KMIP 1.x, with the 1.x minor version that introduced each.
///
/// Generated from the Operation Enumeration table of each OASIS specification in `kmip/`.
/// Format: `(operation_name, since_minor)`.
pub const KMIP_1_OPERATIONS: &[(&str, u32)] = &[
    ("Activate", 0),
    ("AddAttribute", 0),
    ("Archive", 0),
    ("Cancel", 0),
    ("Certify", 0),
    ("Check", 0),
    ("Create", 0),
    ("CreateKeyPair", 0),
    ("CreateSplitKey", 2),
    ("Decrypt", 2),
    ("DeleteAttribute", 0),
    ("DeriveKey", 0),
    ("Destroy", 0),
    ("DiscoverVersions", 1),
    ("Encrypt", 2),
    ("Export", 4),
    ("Get", 0),
    ("GetAttributeList", 0),
    ("GetAttributes", 0),
    ("GetUsageAllocation", 0),
    ("Hash", 2),
    ("Import", 4),
    ("JoinSplitKey", 2),
    ("Locate", 0),
    ("MAC", 2),
    ("MACVerify", 2),
    ("ModifyAttribute", 0),
    ("Notify", 0),
    ("ObtainLease", 0),
    ("Poll", 0),
    ("Put", 0),
    ("Query", 0),
    ("RNGRetrieve", 2),
    ("RNGSeed", 2),
    ("ReCertify", 0),
    ("ReKey", 0),
    ("ReKeyKeyPair", 1),
    ("Recover", 0),
    ("Register", 0),
    ("Revoke", 0),
    ("Sign", 2),
    ("SignatureVerify", 2),
    ("Validate", 0),
];

/// Operations defined by KMIP 2.x, with the 2.x minor version that introduced each.
///
/// Generated from the Operation Enumeration tables of the KMIP 2.0 and 2.1 specifications.
pub const KMIP_2_OPERATIONS: &[(&str, u32)] = &[
    ("Activate", 0),
    ("AddAttribute", 0),
    ("AdjustAttribute", 0),
    ("Archive", 0),
    ("Cancel", 0),
    ("Certify", 0),
    ("Check", 0),
    ("Create", 0),
    ("CreateKeyPair", 0),
    ("CreateSplitKey", 0),
    ("Decrypt", 0),
    ("DelegatedLogin", 0),
    ("DeleteAttribute", 0),
    ("DeriveKey", 0),
    ("Destroy", 0),
    ("DiscoverVersions", 0),
    ("Encrypt", 0),
    ("Export", 0),
    ("Get", 0),
    ("GetAttributeList", 0),
    ("GetAttributes", 0),
    ("GetConstraints", 1),
    ("GetUsageAllocation", 0),
    ("Hash", 0),
    ("Import", 0),
    ("Interop", 0),
    ("JoinSplitKey", 0),
    ("Locate", 0),
    ("Log", 0),
    ("Login", 0),
    ("Logout", 0),
    ("MAC", 0),
    ("MACVerify", 0),
    ("ModifyAttribute", 0),
    ("Notify", 0),
    ("ObtainLease", 0),
    ("PKCS11", 0),
    ("Ping", 1),
    ("Poll", 0),
    ("Process", 1),
    ("Put", 0),
    ("Query", 0),
    ("QueryAsynchronousRequests", 1),
    ("RNGRetrieve", 0),
    ("RNGSeed", 0),
    ("ReCertify", 0),
    ("ReKey", 0),
    ("ReKeyKeyPair", 0),
    ("ReProvision", 0),
    ("Recover", 0),
    ("Register", 0),
    ("Revoke", 0),
    ("SetAttribute", 0),
    ("SetConstraints", 1),
    ("SetDefaults", 1),
    ("SetEndpointRole", 0),
    ("Sign", 0),
    ("SignatureVerify", 0),
    ("Validate", 0),
];

/// Operations defined by KMIP 3.0 (`csd01`): everything of 2.1 plus `Obliterate`, `Deactivate`,
/// `CreateUser`, `CreateGroup` and `CreateCredential`.
pub const KMIP_3_OPERATIONS: &[(&str, u32)] = &[
    ("Activate", 0),
    ("AddAttribute", 0),
    ("AdjustAttribute", 0),
    ("Archive", 0),
    ("Cancel", 0),
    ("Certify", 0),
    ("Check", 0),
    ("Create", 0),
    ("CreateCredential", 0),
    ("CreateGroup", 0),
    ("CreateKeyPair", 0),
    ("CreateSplitKey", 0),
    ("CreateUser", 0),
    ("Deactivate", 0),
    ("Decrypt", 0),
    ("DelegatedLogin", 0),
    ("DeleteAttribute", 0),
    ("DeriveKey", 0),
    ("Destroy", 0),
    ("DiscoverVersions", 0),
    ("Encrypt", 0),
    ("Export", 0),
    ("Get", 0),
    ("GetAttributeList", 0),
    ("GetAttributes", 0),
    ("GetConstraints", 0),
    ("GetUsageAllocation", 0),
    ("Hash", 0),
    ("Import", 0),
    ("Interop", 0),
    ("JoinSplitKey", 0),
    ("Locate", 0),
    ("Log", 0),
    ("Login", 0),
    ("Logout", 0),
    ("MAC", 0),
    ("MACVerify", 0),
    ("ModifyAttribute", 0),
    ("Notify", 0),
    ("Obliterate", 0),
    ("ObtainLease", 0),
    ("PKCS11", 0),
    ("Ping", 0),
    ("Poll", 0),
    ("Process", 0),
    ("Put", 0),
    ("Query", 0),
    ("QueryAsynchronousRequests", 0),
    ("RNGRetrieve", 0),
    ("RNGSeed", 0),
    ("ReCertify", 0),
    ("ReKey", 0),
    ("ReKeyKeyPair", 0),
    ("ReProvision", 0),
    ("Recover", 0),
    ("Register", 0),
    ("Revoke", 0),
    ("SetAttribute", 0),
    ("SetConstraints", 0),
    ("SetDefaults", 0),
    ("SetEndpointRole", 0),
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

/// Check whether the specification of KMIP major version `major` defines the operation, in
/// any of its minor versions.
///
/// A server serves every minor of a supported major (KMIP 1.4 §11.1), so only the major
/// version bounds the operations it refuses.
#[must_use]
pub fn is_operation_defined_in_major(major: u32, operation_name: &str) -> bool {
    let table = match major {
        1 => KMIP_1_OPERATIONS,
        2 => KMIP_2_OPERATIONS,
        3 => KMIP_3_OPERATIONS,
        _ => return false,
    };
    table.iter().any(|(op, _)| *op == operation_name)
}

/// Object types supported per version.
/// KMIP 3.0 added: `DeviceCredential`, User, Group
pub const KMIP_3_EXTRA_OBJECT_TYPES: &[&str] = &["DeviceCredential", "User", "Group"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kmip_1_operations() {
        // Create, Check, Validate and DeriveKey are KMIP 1.0 operations
        assert!(is_operation_supported(1, 0, "Create"));
        assert!(is_operation_supported(1, 0, "Check"));
        assert!(is_operation_supported(1, 0, "Validate"));
        assert!(is_operation_supported(1, 0, "DeriveKey"));

        // DiscoverVersions and ReKeyKeyPair arrive with 1.1
        assert!(!is_operation_supported(1, 0, "DiscoverVersions"));
        assert!(is_operation_supported(1, 1, "DiscoverVersions"));
        assert!(!is_operation_supported(1, 0, "ReKeyKeyPair"));
        assert!(is_operation_supported(1, 1, "ReKeyKeyPair"));

        // The cryptographic operations arrive with 1.2
        for op in [
            "Encrypt",
            "Decrypt",
            "Sign",
            "SignatureVerify",
            "MAC",
            "MACVerify",
        ] {
            assert!(!is_operation_supported(1, 1, op), "{op}");
            assert!(is_operation_supported(1, 2, op), "{op}");
        }
        assert!(!is_operation_supported(1, 1, "Hash"));
        assert!(is_operation_supported(1, 2, "Hash"));
        assert!(!is_operation_supported(1, 1, "RNGSeed"));
        assert!(is_operation_supported(1, 2, "RNGSeed"));

        // Import and Export arrive with 1.4
        assert!(!is_operation_supported(1, 3, "Export"));
        assert!(is_operation_supported(1, 4, "Export"));
        assert!(!is_operation_supported(1, 3, "Import"));
        assert!(is_operation_supported(1, 4, "Import"));

        // AddAttribute is a KMIP 1.0 operation
        assert!(is_operation_supported(1, 0, "AddAttribute"));
        // SetAttribute does not exist in 1.x
        assert!(!is_operation_supported(1, 4, "SetAttribute"));
    }

    #[test]
    fn test_kmip_2_operations() {
        assert!(is_operation_supported(2, 0, "Create"));
        assert!(is_operation_supported(2, 0, "SetAttribute"));
        assert!(is_operation_supported(2, 0, "Login"));
        // Constraints arrive with 2.1
        assert!(!is_operation_supported(2, 0, "SetConstraints"));
        assert!(is_operation_supported(2, 1, "SetConstraints"));
        assert!(is_operation_supported(2, 1, "GetConstraints"));
    }

    #[test]
    fn test_kmip_3_operations() {
        assert!(is_operation_supported(3, 0, "Create"));
        assert!(is_operation_supported(3, 0, "Validate"));
        assert!(is_operation_supported(3, 0, "Obliterate"));
        assert!(is_operation_supported(3, 0, "CreateUser"));
        // KMIP 3.0-only operations do not exist in 2.1
        assert!(!is_operation_supported(2, 1, "Obliterate"));
    }

    #[test]
    fn test_operation_defined_in_major() {
        // Defined by a later minor of the major: still served for any minor
        assert!(is_operation_defined_in_major(1, "Hash"));
        assert!(is_operation_defined_in_major(2, "SetConstraints"));
        // Not defined by any minor of the major
        assert!(!is_operation_defined_in_major(1, "SetAttribute"));
        assert!(!is_operation_defined_in_major(2, "Obliterate"));
        assert!(!is_operation_defined_in_major(4, "Create"));
    }

    #[test]
    fn test_unsupported_operations() {
        assert!(!is_operation_supported(1, 4, "FakeOperation"));
        assert!(!is_operation_supported(4, 0, "Create"));
    }

    /// The `#[kmip(since = ...)]` metadata derived on the operation structs agrees with the
    /// support tables for every KMIP version.
    #[test]
    fn test_operation_meta_matches_support_tables() {
        use crate::{kmip_2_1::kmip_operations::*, kmip_traits::KmipOperationMeta};

        const VERSIONS: [(u32, u32); 8] = [
            (1, 0),
            (1, 1),
            (1, 2),
            (1, 3),
            (1, 4),
            (2, 0),
            (2, 1),
            (3, 0),
        ];
        macro_rules! check {
            ($($op:ty),+ $(,)?) => {$(
                for (major, minor) in VERSIONS {
                    assert_eq!(
                        <$op>::is_supported_in(major, minor),
                        is_operation_supported(major, minor, <$op>::operation_name()),
                        "{} in KMIP {major}.{minor}",
                        <$op>::operation_name()
                    );
                }
            )+};
        }
        check!(
            Activate,
            AddAttribute,
            Certify,
            Check,
            Create,
            CreateKeyPair,
            Decrypt,
            DeleteAttribute,
            DeriveKey,
            Destroy,
            Encrypt,
            Export,
            Get,
            GetAttributeList,
            GetAttributes,
            Hash,
            Import,
            Locate,
            Log,
            MAC,
            MACVerify,
            ModifyAttribute,
            PKCS11,
            Query,
            RNGRetrieve,
            RNGSeed,
            ReKey,
            ReKeyKeyPair,
            Register,
            Revoke,
            SetAttribute,
            Sign,
            SignatureVerify,
            Validate,
        );
    }

    #[test]
    fn test_operation_meta_values() {
        use crate::{
            kmip_2_1::kmip_operations::{Check, Hash},
            kmip_traits::KmipOperationMeta,
        };
        assert_eq!(Check::since(), (1, 0));
        assert_eq!(Hash::since(), (1, 2));
        assert_eq!(Hash::removed_in(), None);
        assert!(!Hash::is_supported_in(1, 1));
        assert!(Hash::is_supported_in(1, 2));
    }
}
