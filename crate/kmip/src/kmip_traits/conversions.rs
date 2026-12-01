//! Cross-version type conversions needed by the trait system.
//!
//! These conversions bridge structurally-identical types that live in
//! different version modules (`kmip_0`, `kmip_2_1`, `kmip_3_0`).

use crate::{kmip_0::kmip_types as v0, kmip_2_1::kmip_types as v21};

// ═══════════════════════════════════════════════════════════════════════════════
// UniqueIdentifier: kmip_0 ↔ kmip_2_1
// ═══════════════════════════════════════════════════════════════════════════════

impl From<v0::UniqueIdentifier> for v21::UniqueIdentifier {
    fn from(val: v0::UniqueIdentifier) -> Self {
        match val {
            v0::UniqueIdentifier::TextString(s) => Self::TextString(s),
            v0::UniqueIdentifier::Enumeration(e) => {
                Self::Enumeration(v21::UniqueIdentifierEnumeration::from(e))
            }
            v0::UniqueIdentifier::Integer(i) => Self::Integer(i),
        }
    }
}

impl From<v21::UniqueIdentifier> for v0::UniqueIdentifier {
    fn from(val: v21::UniqueIdentifier) -> Self {
        match val {
            v21::UniqueIdentifier::TextString(s) => Self::TextString(s),
            v21::UniqueIdentifier::Enumeration(e) => {
                Self::Enumeration(v0::UniqueIdentifierEnumeration::from(e))
            }
            v21::UniqueIdentifier::Integer(i) => Self::Integer(i),
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// UniqueIdentifierEnumeration: kmip_0 ↔ kmip_2_1
// ═══════════════════════════════════════════════════════════════════════════════

impl From<v0::UniqueIdentifierEnumeration> for v21::UniqueIdentifierEnumeration {
    fn from(val: v0::UniqueIdentifierEnumeration) -> Self {
        // Both enums have identical discriminants, safe to transmute via repr(u32).
        // Use match for safety and clarity.
        match val {
            v0::UniqueIdentifierEnumeration::IDPlaceholder => Self::IDPlaceholder,
            v0::UniqueIdentifierEnumeration::Certify => Self::Certify,
            v0::UniqueIdentifierEnumeration::Create => Self::Create,
            v0::UniqueIdentifierEnumeration::CreateKeyPair => Self::CreateKeyPair,
            v0::UniqueIdentifierEnumeration::CreateKeyPairPrivateKey => {
                Self::CreateKeyPairPrivateKey
            }
            v0::UniqueIdentifierEnumeration::CreateKeyPairPublicKey => Self::CreateKeyPairPublicKey,
            v0::UniqueIdentifierEnumeration::CreateSplitKey => Self::CreateSplitKey,
            v0::UniqueIdentifierEnumeration::DeriveKey => Self::DeriveKey,
            v0::UniqueIdentifierEnumeration::Import => Self::Import,
            v0::UniqueIdentifierEnumeration::JoinSplitKey => Self::JoinSplitKey,
            v0::UniqueIdentifierEnumeration::Locate => Self::Locate,
            v0::UniqueIdentifierEnumeration::Register => Self::Register,
            v0::UniqueIdentifierEnumeration::Rekey => Self::Rekey,
            v0::UniqueIdentifierEnumeration::Recertify => Self::Recertify,
            v0::UniqueIdentifierEnumeration::RekeyKeyPair => Self::RekeyKeyPair,
            v0::UniqueIdentifierEnumeration::RekeyKeyPairPrivateKey => Self::RekeyKeyPairPrivateKey,
            v0::UniqueIdentifierEnumeration::RekeyKeyPairPublicKey => Self::RekeyKeyPairPublicKey,
        }
    }
}

impl From<v21::UniqueIdentifierEnumeration> for v0::UniqueIdentifierEnumeration {
    fn from(val: v21::UniqueIdentifierEnumeration) -> Self {
        match val {
            v21::UniqueIdentifierEnumeration::IDPlaceholder => Self::IDPlaceholder,
            v21::UniqueIdentifierEnumeration::Certify => Self::Certify,
            v21::UniqueIdentifierEnumeration::Create => Self::Create,
            v21::UniqueIdentifierEnumeration::CreateKeyPair => Self::CreateKeyPair,
            v21::UniqueIdentifierEnumeration::CreateKeyPairPrivateKey => {
                Self::CreateKeyPairPrivateKey
            }
            v21::UniqueIdentifierEnumeration::CreateKeyPairPublicKey => {
                Self::CreateKeyPairPublicKey
            }
            v21::UniqueIdentifierEnumeration::CreateSplitKey => Self::CreateSplitKey,
            v21::UniqueIdentifierEnumeration::DeriveKey => Self::DeriveKey,
            v21::UniqueIdentifierEnumeration::Import => Self::Import,
            v21::UniqueIdentifierEnumeration::JoinSplitKey => Self::JoinSplitKey,
            v21::UniqueIdentifierEnumeration::Locate => Self::Locate,
            v21::UniqueIdentifierEnumeration::Register => Self::Register,
            v21::UniqueIdentifierEnumeration::Rekey => Self::Rekey,
            v21::UniqueIdentifierEnumeration::Recertify => Self::Recertify,
            v21::UniqueIdentifierEnumeration::RekeyKeyPair => Self::RekeyKeyPair,
            v21::UniqueIdentifierEnumeration::RekeyKeyPairPrivateKey => {
                Self::RekeyKeyPairPrivateKey
            }
            v21::UniqueIdentifierEnumeration::RekeyKeyPairPublicKey => Self::RekeyKeyPairPublicKey,
        }
    }
}
