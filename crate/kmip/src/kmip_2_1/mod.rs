use std::fmt;

use serde::{Deserialize, Serialize};
use strum::{EnumCount, FromRepr};

pub mod attribute_policy;
pub mod extra;
pub mod kmip_attributes;
pub mod kmip_data_structures;
pub mod kmip_messages;
pub mod kmip_objects;
pub mod kmip_operations;
pub mod kmip_types;
pub mod requests;

/// Per-object access right: what a user may be granted on a Managed Object
/// (`Grant`/`Revoke` access, ownership checks in operation handlers).
///
/// Deliberately a subset of the KMIP operations and **not** the role policy: role checks
/// cover every KMIP operation through `cosmian_kms_access::access::Role::decide` over
/// [`kmip_types::OperationEnumeration`]. Add a variant only for a new grantable right.
///
/// Persisted, never change or reuse: the `u8` discriminant (Redis-findex permission
/// triples, via `FromRepr`) and the lowercase serde name (SQL permission JSON, REST access
/// API). A new variant takes the next unused discriminant; declaration order is irrelevant.
#[derive(
    Eq,
    PartialEq,
    Serialize,
    Deserialize,
    Copy,
    Clone,
    Hash,
    PartialOrd,
    Ord,
    FromRepr,
    EnumCount,
    strum::Display,
    strum::EnumString,
)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "snake_case")]
#[repr(u8)]
pub enum KmipOperation {
    Create = 0,
    Certify = 1,
    Decrypt = 2,
    DeriveKey = 3,
    Destroy = 4,
    Encrypt = 5,
    Export = 6,
    Get = 7,
    GetAttributes = 8,
    Hash = 9,
    Import = 10,
    Locate = 11,
    MAC = 12,
    Revoke = 13,
    Rekey = 14,
    Sign = 15,
    SignatureVerify = 16,
    Validate = 17,
    SetAttribute = 18,
    ModifyAttribute = 19,
    AddAttribute = 20,
    DeleteAttribute = 21,
    Activate = 22,
}

impl From<KmipOperation> for u8 {
    fn from(op: KmipOperation) -> Self {
        match op {
            KmipOperation::Create => 0,
            KmipOperation::Certify => 1,
            KmipOperation::Decrypt => 2,
            KmipOperation::DeriveKey => 3,
            KmipOperation::Destroy => 4,
            KmipOperation::Encrypt => 5,
            KmipOperation::Export => 6,
            KmipOperation::Get => 7,
            KmipOperation::GetAttributes => 8,
            KmipOperation::Hash => 9,
            KmipOperation::Import => 10,
            KmipOperation::Locate => 11,
            KmipOperation::MAC => 12,
            KmipOperation::Revoke => 13,
            KmipOperation::Rekey => 14,
            KmipOperation::Sign => 15,
            KmipOperation::SignatureVerify => 16,
            KmipOperation::Validate => 17,
            KmipOperation::SetAttribute => 18,
            KmipOperation::ModifyAttribute => 19,
            KmipOperation::AddAttribute => 20,
            KmipOperation::DeleteAttribute => 21,
            KmipOperation::Activate => 22,
        }
    }
}

impl fmt::Debug for KmipOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use strum::EnumCount;

    use super::KmipOperation;

    #[test]
    fn kmip_operation_display_and_from_str_round_trip() {
        let table = [
            (KmipOperation::Create, "create"),
            (KmipOperation::Certify, "certify"),
            (KmipOperation::Decrypt, "decrypt"),
            (KmipOperation::DeriveKey, "derive_key"),
            (KmipOperation::Destroy, "destroy"),
            (KmipOperation::Encrypt, "encrypt"),
            (KmipOperation::Export, "export"),
            (KmipOperation::Get, "get"),
            (KmipOperation::GetAttributes, "get_attributes"),
            (KmipOperation::Hash, "hash"),
            (KmipOperation::Import, "import"),
            (KmipOperation::Locate, "locate"),
            (KmipOperation::MAC, "mac"),
            (KmipOperation::Revoke, "revoke"),
            (KmipOperation::Rekey, "rekey"),
            (KmipOperation::Sign, "sign"),
            (KmipOperation::SignatureVerify, "signature_verify"),
            (KmipOperation::Validate, "validate"),
            (KmipOperation::SetAttribute, "set_attribute"),
            (KmipOperation::ModifyAttribute, "modify_attribute"),
            (KmipOperation::AddAttribute, "add_attribute"),
            (KmipOperation::DeleteAttribute, "delete_attribute"),
            (KmipOperation::Activate, "activate"),
        ];
        assert_eq!(table.len(), KmipOperation::COUNT);
        for (op, s) in table {
            assert_eq!(op.to_string(), s);
            assert_eq!(KmipOperation::from_str(s).ok(), Some(op));
        }
        KmipOperation::from_str("nope").unwrap_err();
    }
}
