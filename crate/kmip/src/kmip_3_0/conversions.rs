//! Conversion layer between `kmip_3_0` wire types and `kmip_2_1` internal types.
//!
//! KMIP 3.0 requests arrive on the wire as `kmip_3_0` types. The server core
//! (`crate/server/src/core/operations/`) works on `kmip_2_1` types. This module
//! provides `From` / `TryFrom` impls to convert at the dispatch boundary.
//!
//! ## Strategy
//!
//! - **Shared enums** (`CryptographicAlgorithm`, `KeyFormatType`, `RecommendedCurve`,
//!   `DigitalSignatureAlgorithm`): defined once in `kmip_0` and re-exported by both
//!   `kmip_2_1` and `kmip_3_0` — no conversion needed.
//! - **Superset enums** (`ObjectType`, `OperationEnumeration`): `From<2.1→3.0>` (lossless)
//!   and `TryFrom<3.0→2.1>` (3.0-only variants error).
//! - **Complex structs** (`Object`, `Attributes`, `KeyBlock`, `KeyValue`, `KeyMaterial`,
//!   `CryptographicParameters`): TTLV round-trip conversion — both versions serialize to
//!   the same TTLV format, so `serialize→deserialize` is correct and zero-maintenance.
//! - **Operations**: TTLV round-trip (existing pattern).
//!
//! KMIP 3.0-only attributes (`NextLink`, `PreviousLink`, `CredentialLink`, `GroupLink`,
//! `ObjectClass`) are silently dropped when converting to KMIP 2.1 via the `Attributes`
//! struct's `set_attributes` logic.

use crate::{
    KmipError, kmip_2_1,
    kmip_3_0::{
        kmip_messages::{RequestMessageBatchItem as Req3, ResponseMessageBatchItem as Resp3},
        kmip_objects::ObjectType as ObjType3,
        kmip_operations::Operation as Op3,
        kmip_types::OperationEnumeration as OpEnum3,
    },
};

// ── TTLV round-trip helper ────────────────────────────────────────────────────
//
// Both `kmip_2_1` and `kmip_3_0` types derive `Serialize`/`Deserialize` with
// `#[serde(rename_all = "PascalCase")]` and identical TTLV tag assignments.
// Serializing a type from one version and deserializing as the other version
// is therefore a correct, zero-maintenance conversion.

/// Convert any `Serialize` source to a `Deserialize` target via TTLV round-trip.
fn ttlv_convert<S: serde::Serialize, D: serde::de::DeserializeOwned>(
    val: &S,
    type_name: &str,
) -> Result<D, KmipError> {
    let ttlv = crate::ttlv::to_ttlv(val)
        .map_err(|e| KmipError::ConversionError(format!("{type_name}: serialize failed: {e}")))?;
    crate::ttlv::from_ttlv(&ttlv)
        .map_err(|e| KmipError::ConversionError(format!("{type_name}: deserialize failed: {e}")))
}

// ── OperationEnumeration ──────────────────────────────────────────────────────

impl From<OpEnum3> for kmip_2_1::kmip_types::OperationEnumeration {
    fn from(val: OpEnum3) -> Self {
        use crate::kmip_3_0::kmip_types::OperationEnumeration as OE3;
        match val {
            OE3::Create | OE3::CreateUser | OE3::CreateGroup | OE3::CreateCredential => {
                Self::Create
            }
            OE3::CreateKeyPair => Self::CreateKeyPair,
            OE3::Register => Self::Register,
            OE3::ReKey => Self::ReKey,
            OE3::DeriveKey => Self::DeriveKey,
            OE3::Certify => Self::Certify,
            OE3::ReCertify => Self::ReCertify,
            OE3::Locate => Self::Locate,
            OE3::Check => Self::Check,
            OE3::Get => Self::Get,
            OE3::GetAttributes => Self::GetAttributes,
            OE3::GetAttributeList => Self::GetAttributeList,
            OE3::AddAttribute => Self::AddAttribute,
            OE3::SetAttribute => Self::SetAttribute,
            OE3::DeleteAttribute => Self::DeleteAttribute,
            OE3::ModifyAttribute => Self::ModifyAttribute,
            OE3::ObtainLease => Self::ObtainLease,
            OE3::GetUsageAllocation => Self::GetUsageAllocation,
            OE3::Activate => Self::Activate,
            // KMIP 3.0 Deactivate has no 2.1 equivalent; Revoke is the closest
            OE3::Revoke | OE3::Deactivate => Self::Revoke,
            // KMIP 3.0 Obliterate has no 2.1 equivalent; Destroy is the closest
            OE3::Destroy | OE3::Obliterate => Self::Destroy,
            OE3::Archive => Self::Archive,
            OE3::Recover => Self::Recover,
            OE3::Validate => Self::Validate,
            OE3::Query => Self::Query,
            OE3::Cancel => Self::Cancel,
            OE3::Poll => Self::Poll,
            OE3::Notify => Self::Notify,
            OE3::Put => Self::Put,
            OE3::ReKeyKeyPair => Self::ReKeyKeyPair,
            OE3::DiscoverVersions => Self::DiscoverVersions,
            OE3::Encrypt => Self::Encrypt,
            OE3::Decrypt => Self::Decrypt,
            OE3::Sign => Self::Sign,
            OE3::SignatureVerify => Self::SignatureVerify,
            OE3::MAC => Self::MAC,
            OE3::MACVerify => Self::MACVerify,
            OE3::RNGRetrieve => Self::RNGRetrieve,
            OE3::RNGSeed => Self::RNGSeed,
            OE3::Hash => Self::Hash,
            OE3::CreateSplitKey => Self::CreateSplitKey,
            OE3::JoinSplitKey => Self::JoinSplitKey,
            OE3::Import => Self::Import,
            OE3::Export => Self::Export,
            OE3::Log => Self::Log,
            OE3::Login => Self::Login,
            OE3::Logout => Self::Logout,
            OE3::AdjustAttribute => Self::AdjustAttribute,
            OE3::SetEndpointRole => Self::SetEndpointRole,
            OE3::PKCS11 => Self::PKCS11,
            OE3::Interop => Self::Interop,
            OE3::ReProvision => Self::ReProvision,
            OE3::SetDefaults => Self::SetDefaults,
            OE3::SetConstraints => Self::SetConstraints,
            OE3::GetConstraints => Self::GetConstraints,
            OE3::QueryAsynchronousRequests => Self::QueryAsynchronousRequests,
            OE3::Process => Self::Process,
            OE3::Ping => Self::Ping,
            OE3::DelegatedLogin => Self::DelegatedLogin,
        }
    }
}

// ── OperationEnumeration (2.1 → 3.0) ─────────────────────────────────────────

impl From<kmip_2_1::kmip_types::OperationEnumeration> for OpEnum3 {
    fn from(val: kmip_2_1::kmip_types::OperationEnumeration) -> Self {
        use kmip_2_1::kmip_types::OperationEnumeration as OE2;
        match val {
            OE2::Create => Self::Create,
            OE2::CreateKeyPair => Self::CreateKeyPair,
            OE2::Register => Self::Register,
            OE2::ReKey => Self::ReKey,
            OE2::DeriveKey => Self::DeriveKey,
            OE2::Certify => Self::Certify,
            OE2::ReCertify => Self::ReCertify,
            OE2::Locate => Self::Locate,
            OE2::Check => Self::Check,
            OE2::Get => Self::Get,
            OE2::GetAttributes => Self::GetAttributes,
            OE2::GetAttributeList => Self::GetAttributeList,
            OE2::AddAttribute => Self::AddAttribute,
            OE2::SetAttribute => Self::SetAttribute,
            OE2::DeleteAttribute => Self::DeleteAttribute,
            OE2::ModifyAttribute => Self::ModifyAttribute,
            OE2::ObtainLease => Self::ObtainLease,
            OE2::GetUsageAllocation => Self::GetUsageAllocation,
            OE2::Activate => Self::Activate,
            OE2::Revoke => Self::Revoke,
            OE2::Destroy => Self::Destroy,
            OE2::Archive => Self::Archive,
            OE2::Recover => Self::Recover,
            OE2::Validate => Self::Validate,
            OE2::Query => Self::Query,
            OE2::Cancel => Self::Cancel,
            OE2::Poll => Self::Poll,
            OE2::Notify => Self::Notify,
            OE2::Put => Self::Put,
            OE2::ReKeyKeyPair => Self::ReKeyKeyPair,
            OE2::DiscoverVersions => Self::DiscoverVersions,
            OE2::Encrypt => Self::Encrypt,
            OE2::Decrypt => Self::Decrypt,
            OE2::Sign => Self::Sign,
            OE2::SignatureVerify => Self::SignatureVerify,
            OE2::MAC => Self::MAC,
            OE2::MACVerify => Self::MACVerify,
            OE2::RNGRetrieve => Self::RNGRetrieve,
            OE2::RNGSeed => Self::RNGSeed,
            OE2::Hash => Self::Hash,
            OE2::CreateSplitKey => Self::CreateSplitKey,
            OE2::JoinSplitKey => Self::JoinSplitKey,
            OE2::Import => Self::Import,
            OE2::Export => Self::Export,
            OE2::Log => Self::Log,
            OE2::Login => Self::Login,
            OE2::Logout => Self::Logout,
            OE2::AdjustAttribute => Self::AdjustAttribute,
            OE2::SetEndpointRole => Self::SetEndpointRole,
            OE2::PKCS11 => Self::PKCS11,
            OE2::Interop => Self::Interop,
            OE2::ReProvision => Self::ReProvision,
            OE2::SetDefaults => Self::SetDefaults,
            OE2::SetConstraints => Self::SetConstraints,
            OE2::GetConstraints => Self::GetConstraints,
            OE2::QueryAsynchronousRequests => Self::QueryAsynchronousRequests,
            OE2::Process => Self::Process,
            OE2::Ping => Self::Ping,
            OE2::DelegatedLogin => Self::DelegatedLogin,
        }
    }
}

// ── Operation conversion helpers ──────────────────────────────────────────────

/// Normalize KMIP 3.0-only `Attribute` variants into their V21-compatible form.
///
/// Some KMIP 3.0 attributes (e.g. `NextLink`, `PreviousLink`) are flattened
/// into dedicated enum variants, whereas V21 represents them as a generic
/// `Link(Link { link_type, linked_object_identifier })`. This function
/// rewrites those V30-only variants so the TTLV round-trip to V21 succeeds.
fn normalize_v30_attribute(attr: &mut crate::kmip_3_0::kmip_attributes::Attribute) {
    use crate::{
        kmip_0::kmip_types::LinkedObjectIdentifier,
        kmip_3_0::{
            kmip_attributes::Attribute,
            kmip_types::{Link, LinkType},
        },
    };

    let replacement = match attr {
        Attribute::NextLink(uid) => Some(Attribute::Link(Link {
            link_type: LinkType::NextLink,
            linked_object_identifier: LinkedObjectIdentifier::TextString(uid.clone()),
        })),
        Attribute::PreviousLink(uid) => Some(Attribute::Link(Link {
            link_type: LinkType::PreviousLink,
            linked_object_identifier: LinkedObjectIdentifier::TextString(uid.clone()),
        })),
        _ => None,
    };
    if let Some(new_attr) = replacement {
        *attr = new_attr;
    }
}

/// Normalize KMIP 3.0-only `AttributeReference` tags into V21-compatible tags.
///
/// V30 introduces per-link-type tags (`NextLink`, `PreviousLink`, etc.) that
/// have no equivalent in V21's `Tag` enum. This function converts them to the
/// generic `Link` tag so the TTLV round-trip succeeds.
fn normalize_v30_attribute_references(
    refs: &mut Option<Vec<crate::kmip_3_0::kmip_types::AttributeReference>>,
) {
    use crate::kmip_3_0::kmip_types::{AttributeReference, Tag};

    if let Some(ref_list) = refs.as_mut() {
        for r in ref_list.iter_mut() {
            if let AttributeReference::Standard(tag) = r {
                match *tag {
                    Tag::NextLink | Tag::PreviousLink | Tag::CredentialLink | Tag::GroupLink => {
                        *tag = Tag::Link;
                    }
                    _ => {}
                }
            }
        }
        // Deduplicate in case multiple link-type refs collapsed into the same Tag::Link
        ref_list.dedup();
    }
}

/// Convert a `kmip_3_0::Operation` to `kmip_2_1::Operation` using TTLV round-trip.
///
/// For each shared operation, the `kmip_3_0` and `kmip_2_1` operation structs have identical
/// TTLV encodings (same field names, same KMIP-standard discriminants). KMIP 3.0-only
/// operations (`Obliterate`, `CreateUser`, `CreateGroup`, `CreateCredential`) have no 2.1
/// equivalent and return an `Operation_Not_Supported` error.
pub(crate) fn operation_3_to_2(op: Op3) -> Result<kmip_2_1::kmip_operations::Operation, KmipError> {
    use kmip_2_1::kmip_operations as op2;

    use crate::{
        kmip_0::kmip_types::ErrorReason,
        ttlv::{from_ttlv, to_ttlv},
    };

    macro_rules! conv {
        ($inner:expr => $Variant2:ident) => {{
            let ttlv = to_ttlv(&$inner).map_err(|e| {
                KmipError::ConversionError(format!("kmip3->ttlv ({}): {e}", stringify!($Variant2)))
            })?;
            let converted = from_ttlv::<op2::$Variant2>(&ttlv).map_err(|e| {
                KmipError::ConversionError(format!("ttlv->kmip2 ({}): {e}", stringify!($Variant2)))
            })?;
            Ok(op2::Operation::$Variant2(converted))
        }};
        ($inner:expr => Box < $Variant2:ident >) => {{
            let ttlv = to_ttlv(&*$inner).map_err(|e| {
                KmipError::ConversionError(format!("kmip3->ttlv ({}): {e}", stringify!($Variant2)))
            })?;
            let converted = from_ttlv::<op2::$Variant2>(&ttlv).map_err(|e| {
                KmipError::ConversionError(format!("ttlv->kmip2 ({}): {e}", stringify!($Variant2)))
            })?;
            Ok(op2::Operation::$Variant2(Box::new(converted)))
        }};
    }

    use crate::kmip_3_0::kmip_operations::Operation as Op3Inner;
    match op {
        Op3Inner::Activate(inner) => conv!(inner => Activate),
        Op3Inner::ActivateResponse(inner) => conv!(inner => ActivateResponse),
        Op3Inner::AddAttribute(mut inner) => {
            normalize_v30_attribute(&mut inner.new_attribute);
            conv!(inner => AddAttribute)
        }
        Op3Inner::AddAttributeResponse(inner) => conv!(inner => AddAttributeResponse),
        Op3Inner::Certify(inner) => conv!(inner => Box<Certify>),
        Op3Inner::CertifyResponse(inner) => conv!(inner => CertifyResponse),
        Op3Inner::Check(inner) => conv!(inner => Check),
        Op3Inner::CheckResponse(inner) => conv!(inner => CheckResponse),
        Op3Inner::Create(inner) => conv!(inner => Box<Create>),
        Op3Inner::CreateResponse(inner) => conv!(inner => CreateResponse),
        Op3Inner::CreateKeyPair(inner) => conv!(inner => Box<CreateKeyPair>),
        Op3Inner::CreateKeyPairResponse(inner) => conv!(inner => CreateKeyPairResponse),
        Op3Inner::Decrypt(inner) => conv!(inner => Box<Decrypt>),
        Op3Inner::DecryptResponse(inner) => conv!(inner => DecryptResponse),
        Op3Inner::DeleteAttribute(inner) => conv!(inner => DeleteAttribute),
        Op3Inner::DeleteAttributeResponse(inner) => conv!(inner => DeleteAttributeResponse),
        Op3Inner::DeriveKey(inner) => conv!(inner => Box<DeriveKey>),
        Op3Inner::DeriveKeyResponse(inner) => conv!(inner => DeriveKeyResponse),
        Op3Inner::Destroy(inner) => conv!(inner => Destroy),
        Op3Inner::DestroyResponse(inner) => conv!(inner => DestroyResponse),
        Op3Inner::DiscoverVersions(inner) => {
            let ttlv = to_ttlv(&inner).map_err(|e| {
                KmipError::ConversionError(format!("kmip3->ttlv (DiscoverVersions): {e}"))
            })?;
            let converted = from_ttlv::<crate::kmip_0::kmip_operations::DiscoverVersions>(&ttlv)
                .map_err(|e| {
                    KmipError::ConversionError(format!("ttlv->kmip2 (DiscoverVersions): {e}"))
                })?;
            Ok(op2::Operation::DiscoverVersions(converted))
        }
        Op3Inner::DiscoverVersionsResponse(inner) => {
            let ttlv = to_ttlv(&inner).map_err(|e| {
                KmipError::ConversionError(format!("kmip3->ttlv (DiscoverVersionsResponse): {e}"))
            })?;
            let converted =
                from_ttlv::<crate::kmip_0::kmip_operations::DiscoverVersionsResponse>(&ttlv)
                    .map_err(|e| {
                        KmipError::ConversionError(format!(
                            "ttlv->kmip2 (DiscoverVersionsResponse): {e}"
                        ))
                    })?;
            Ok(op2::Operation::DiscoverVersionsResponse(converted))
        }
        Op3Inner::Encrypt(inner) => conv!(inner => Box<Encrypt>),
        Op3Inner::EncryptResponse(inner) => conv!(inner => EncryptResponse),
        Op3Inner::Export(inner) => conv!(inner => Export),
        Op3Inner::ExportResponse(inner) => conv!(inner => Box<ExportResponse>),
        Op3Inner::Get(inner) => conv!(inner => Get),
        Op3Inner::GetResponse(inner) => conv!(inner => Box<GetResponse>),
        Op3Inner::GetAttributeList(inner) => conv!(inner => GetAttributeList),
        Op3Inner::GetAttributeListResponse(inner) => conv!(inner => GetAttributeListResponse),
        Op3Inner::GetAttributes(mut inner) => {
            normalize_v30_attribute_references(&mut inner.attribute_reference);
            conv!(inner => GetAttributes)
        }
        Op3Inner::GetAttributesResponse(inner) => conv!(inner => Box<GetAttributesResponse>),
        Op3Inner::Hash(inner) => conv!(inner => Hash),
        Op3Inner::HashResponse(inner) => conv!(inner => HashResponse),
        Op3Inner::Import(inner) => conv!(inner => Box<Import>),
        Op3Inner::ImportResponse(inner) => conv!(inner => ImportResponse),
        #[cfg(feature = "interop")]
        Op3Inner::Interop(inner) => conv!(inner => Interop),
        #[cfg(feature = "interop")]
        Op3Inner::InteropResponse(inner) => conv!(inner => InteropResponse),
        Op3Inner::Locate(inner) => conv!(inner => Box<Locate>),
        Op3Inner::LocateResponse(inner) => conv!(inner => LocateResponse),
        Op3Inner::Log(inner) => conv!(inner => Log),
        Op3Inner::LogResponse(inner) => conv!(inner => LogResponse),
        Op3Inner::MAC(inner) => conv!(inner => MAC),
        Op3Inner::MACResponse(inner) => conv!(inner => MACResponse),
        Op3Inner::MACVerify(inner) => conv!(inner => MACVerify),
        Op3Inner::MACVerifyResponse(inner) => conv!(inner => MACVerifyResponse),
        Op3Inner::ModifyAttribute(mut inner) => {
            normalize_v30_attribute(&mut inner.new_attribute);
            conv!(inner => ModifyAttribute)
        }
        Op3Inner::ModifyAttributeResponse(inner) => conv!(inner => ModifyAttributeResponse),
        Op3Inner::PKCS11(inner) => conv!(inner => PKCS11),
        Op3Inner::PKCS11Response(inner) => conv!(inner => PKCS11Response),
        Op3Inner::Query(inner) => conv!(inner => Query),
        Op3Inner::QueryResponse(inner) => conv!(inner => Box<QueryResponse>),
        Op3Inner::ReKey(inner) => conv!(inner => Box<ReKey>),
        Op3Inner::ReKeyResponse(inner) => conv!(inner => ReKeyResponse),
        Op3Inner::ReKeyKeyPair(inner) => conv!(inner => Box<ReKeyKeyPair>),
        Op3Inner::ReKeyKeyPairResponse(inner) => conv!(inner => ReKeyKeyPairResponse),
        Op3Inner::Register(inner) => conv!(inner => Box<Register>),
        Op3Inner::RegisterResponse(inner) => conv!(inner => RegisterResponse),
        Op3Inner::Revoke(inner) => conv!(inner => Revoke),
        Op3Inner::RevokeResponse(inner) => conv!(inner => RevokeResponse),
        Op3Inner::RNGRetrieve(inner) => conv!(inner => RNGRetrieve),
        Op3Inner::RNGRetrieveResponse(inner) => conv!(inner => RNGRetrieveResponse),
        Op3Inner::RNGSeed(inner) => conv!(inner => RNGSeed),
        Op3Inner::RNGSeedResponse(inner) => conv!(inner => RNGSeedResponse),
        Op3Inner::SetAttribute(mut inner) => {
            normalize_v30_attribute(&mut inner.new_attribute);
            conv!(inner => SetAttribute)
        }
        Op3Inner::SetAttributeResponse(inner) => conv!(inner => SetAttributeResponse),
        Op3Inner::Sign(inner) => conv!(inner => Sign),
        Op3Inner::SignResponse(inner) => conv!(inner => SignResponse),
        Op3Inner::SignatureVerify(inner) => conv!(inner => SignatureVerify),
        Op3Inner::SignatureVerifyResponse(inner) => conv!(inner => SignatureVerifyResponse),
        Op3Inner::Validate(inner) => conv!(inner => Validate),
        Op3Inner::ValidateResponse(inner) => conv!(inner => ValidateResponse),
        // KMIP 3.0-only operations — no KMIP 2.1 equivalent
        Op3Inner::Obliterate(_) | Op3Inner::ObliterateResponse(_) => {
            Err(KmipError::InvalidKmip21Value(
                ErrorReason::Operation_Not_Supported,
                "Obliterate is a KMIP 3.0-only operation with no KMIP 2.1 equivalent".to_owned(),
            ))
        }
        Op3Inner::CreateCredential(_) | Op3Inner::CreateCredentialResponse(_) => {
            Err(KmipError::InvalidKmip21Value(
                ErrorReason::Operation_Not_Supported,
                "CreateCredential is a KMIP 3.0-only operation with no KMIP 2.1 equivalent"
                    .to_owned(),
            ))
        }
        Op3Inner::CreateGroup(_) | Op3Inner::CreateGroupResponse(_) => {
            Err(KmipError::InvalidKmip21Value(
                ErrorReason::Operation_Not_Supported,
                "CreateGroup is a KMIP 3.0-only operation with no KMIP 2.1 equivalent".to_owned(),
            ))
        }
        Op3Inner::CreateUser(_) | Op3Inner::CreateUserResponse(_) => {
            Err(KmipError::InvalidKmip21Value(
                ErrorReason::Operation_Not_Supported,
                "CreateUser is a KMIP 3.0-only operation with no KMIP 2.1 equivalent".to_owned(),
            ))
        }
    }
}

/// Convert a `kmip_2_1::Operation` to `kmip_3_0::Operation` using TTLV round-trip.
///
/// Every `kmip_2_1` operation has a structurally-identical counterpart in `kmip_3_0`,
/// so this conversion always succeeds for valid 2.1 operations.
pub(crate) fn operation_2_to_3(op: kmip_2_1::kmip_operations::Operation) -> Result<Op3, KmipError> {
    use crate::{
        kmip_3_0::kmip_operations as op3,
        ttlv::{from_ttlv, to_ttlv},
    };

    macro_rules! conv {
        ($inner:expr => $Variant3:ident) => {{
            let ttlv = to_ttlv(&$inner).map_err(|e| {
                KmipError::ConversionError(format!("kmip2->ttlv ({}): {e}", stringify!($Variant3)))
            })?;
            let converted = from_ttlv::<op3::$Variant3>(&ttlv).map_err(|e| {
                KmipError::ConversionError(format!("ttlv->kmip3 ({}): {e}", stringify!($Variant3)))
            })?;
            Ok(Op3::$Variant3(converted))
        }};
        ($inner:expr => Box < $Variant3:ident >) => {{
            let ttlv = to_ttlv(&*$inner).map_err(|e| {
                KmipError::ConversionError(format!("kmip2->ttlv ({}): {e}", stringify!($Variant3)))
            })?;
            let converted = from_ttlv::<op3::$Variant3>(&ttlv).map_err(|e| {
                KmipError::ConversionError(format!("ttlv->kmip3 ({}): {e}", stringify!($Variant3)))
            })?;
            Ok(Op3::$Variant3(Box::new(converted)))
        }};
    }

    use kmip_2_1::kmip_operations::Operation as Op2;
    match op {
        Op2::Activate(inner) => conv!(inner => Activate),
        Op2::ActivateResponse(inner) => conv!(inner => ActivateResponse),
        Op2::AddAttribute(inner) => conv!(inner => AddAttribute),
        Op2::AddAttributeResponse(inner) => conv!(inner => AddAttributeResponse),
        Op2::Certify(inner) => conv!(inner => Box<Certify>),
        Op2::CertifyResponse(inner) => conv!(inner => CertifyResponse),
        Op2::Check(inner) => conv!(inner => Check),
        Op2::CheckResponse(inner) => conv!(inner => CheckResponse),
        Op2::Create(inner) => conv!(inner => Box<Create>),
        Op2::CreateResponse(inner) => conv!(inner => CreateResponse),
        Op2::CreateKeyPair(inner) => conv!(inner => Box<CreateKeyPair>),
        Op2::CreateKeyPairResponse(inner) => conv!(inner => CreateKeyPairResponse),
        Op2::Decrypt(inner) => conv!(inner => Box<Decrypt>),
        Op2::DecryptResponse(inner) => conv!(inner => DecryptResponse),
        Op2::DeleteAttribute(inner) => conv!(inner => DeleteAttribute),
        Op2::DeleteAttributeResponse(inner) => conv!(inner => DeleteAttributeResponse),
        Op2::DeriveKey(inner) => conv!(inner => Box<DeriveKey>),
        Op2::DeriveKeyResponse(inner) => conv!(inner => DeriveKeyResponse),
        Op2::Destroy(inner) => conv!(inner => Destroy),
        Op2::DestroyResponse(inner) => conv!(inner => DestroyResponse),
        Op2::DiscoverVersions(inner) => {
            let ttlv = to_ttlv(&inner).map_err(|e| {
                KmipError::ConversionError(format!("kmip2->ttlv (DiscoverVersions): {e}"))
            })?;
            let converted = from_ttlv::<crate::kmip_0::kmip_operations::DiscoverVersions>(&ttlv)
                .map_err(|e| {
                    KmipError::ConversionError(format!("ttlv->kmip3 (DiscoverVersions): {e}"))
                })?;
            Ok(Op3::DiscoverVersions(converted))
        }
        Op2::DiscoverVersionsResponse(inner) => {
            let ttlv = to_ttlv(&inner).map_err(|e| {
                KmipError::ConversionError(format!("kmip2->ttlv (DiscoverVersionsResponse): {e}"))
            })?;
            let converted =
                from_ttlv::<crate::kmip_0::kmip_operations::DiscoverVersionsResponse>(&ttlv)
                    .map_err(|e| {
                        KmipError::ConversionError(format!(
                            "ttlv->kmip3 (DiscoverVersionsResponse): {e}"
                        ))
                    })?;
            Ok(Op3::DiscoverVersionsResponse(converted))
        }
        Op2::Encrypt(inner) => conv!(inner => Box<Encrypt>),
        Op2::EncryptResponse(inner) => conv!(inner => EncryptResponse),
        Op2::Export(inner) => conv!(inner => Export),
        Op2::ExportResponse(inner) => conv!(inner => Box<ExportResponse>),
        Op2::Get(inner) => conv!(inner => Get),
        Op2::GetResponse(inner) => conv!(inner => Box<GetResponse>),
        Op2::GetAttributeList(inner) => conv!(inner => GetAttributeList),
        Op2::GetAttributeListResponse(inner) => conv!(inner => GetAttributeListResponse),
        Op2::GetAttributes(inner) => conv!(inner => GetAttributes),
        Op2::GetAttributesResponse(inner) => conv!(inner => Box<GetAttributesResponse>),
        Op2::Hash(inner) => conv!(inner => Hash),
        Op2::HashResponse(inner) => conv!(inner => HashResponse),
        Op2::Import(inner) => conv!(inner => Box<Import>),
        Op2::ImportResponse(inner) => conv!(inner => ImportResponse),
        #[cfg(feature = "interop")]
        Op2::Interop(inner) => conv!(inner => Interop),
        #[cfg(feature = "interop")]
        Op2::InteropResponse(inner) => conv!(inner => InteropResponse),
        Op2::Locate(inner) => conv!(inner => Box<Locate>),
        Op2::LocateResponse(inner) => conv!(inner => LocateResponse),
        Op2::Log(inner) => conv!(inner => Log),
        Op2::LogResponse(inner) => conv!(inner => LogResponse),
        Op2::MAC(inner) => conv!(inner => MAC),
        Op2::MACResponse(inner) => conv!(inner => MACResponse),
        Op2::MACVerify(inner) => conv!(inner => MACVerify),
        Op2::MACVerifyResponse(inner) => conv!(inner => MACVerifyResponse),
        Op2::ModifyAttribute(inner) => conv!(inner => ModifyAttribute),
        Op2::ModifyAttributeResponse(inner) => conv!(inner => ModifyAttributeResponse),
        Op2::PKCS11(inner) => conv!(inner => PKCS11),
        Op2::PKCS11Response(inner) => conv!(inner => PKCS11Response),
        Op2::Query(inner) => conv!(inner => Query),
        Op2::QueryResponse(inner) => conv!(inner => Box<QueryResponse>),
        Op2::ReKey(inner) => conv!(inner => Box<ReKey>),
        Op2::ReKeyResponse(inner) => conv!(inner => ReKeyResponse),
        Op2::ReKeyKeyPair(inner) => conv!(inner => Box<ReKeyKeyPair>),
        Op2::ReKeyKeyPairResponse(inner) => conv!(inner => ReKeyKeyPairResponse),
        Op2::Register(inner) => conv!(inner => Box<Register>),
        Op2::RegisterResponse(inner) => conv!(inner => RegisterResponse),
        Op2::Revoke(inner) => conv!(inner => Revoke),
        Op2::RevokeResponse(inner) => conv!(inner => RevokeResponse),
        Op2::RNGRetrieve(inner) => conv!(inner => RNGRetrieve),
        Op2::RNGRetrieveResponse(inner) => conv!(inner => RNGRetrieveResponse),
        Op2::RNGSeed(inner) => conv!(inner => RNGSeed),
        Op2::RNGSeedResponse(inner) => conv!(inner => RNGSeedResponse),
        Op2::SetAttribute(inner) => conv!(inner => SetAttribute),
        Op2::SetAttributeResponse(inner) => conv!(inner => SetAttributeResponse),
        Op2::Sign(inner) => conv!(inner => Sign),
        Op2::SignResponse(inner) => conv!(inner => SignResponse),
        Op2::SignatureVerify(inner) => conv!(inner => SignatureVerify),
        Op2::SignatureVerifyResponse(inner) => conv!(inner => SignatureVerifyResponse),
        Op2::Validate(inner) => conv!(inner => Validate),
        Op2::ValidateResponse(inner) => conv!(inner => ValidateResponse),
        // Operations added to KMIP 2.1 after the 3.0 type model was written (split keys,
        // constraints, login, ...) have no KMIP 3.0 type here
        unsupported => Err(KmipError::InvalidKmip21Value(
            crate::kmip_0::kmip_types::ErrorReason::Operation_Not_Supported,
            format!("{unsupported} has no KMIP 3.0 equivalent"),
        )),
    }
}

// ── RequestMessageBatchItem (3.0 → 2.1) ──────────────────────────────────────

impl TryFrom<Req3> for kmip_2_1::kmip_messages::RequestMessageBatchItem {
    type Error = KmipError;

    fn try_from(item: Req3) -> Result<Self, Self::Error> {
        Ok(Self {
            operation: item.operation.into(),
            ephemeral: item.ephemeral,
            unique_batch_item_id: item.unique_batch_item_id,
            request_payload: operation_3_to_2(item.request_payload)?,
            message_extension: item.message_extension,
        })
    }
}

// ── ResponseMessageBatchItem (2.1 → 3.0) ─────────────────────────────────────

impl TryFrom<kmip_2_1::kmip_messages::ResponseMessageBatchItem> for Resp3 {
    type Error = KmipError;

    fn try_from(
        item: kmip_2_1::kmip_messages::ResponseMessageBatchItem,
    ) -> Result<Self, Self::Error> {
        let response_payload = item.response_payload.map(operation_2_to_3).transpose()?;
        Ok(Self {
            operation: item.operation.map(Into::into),
            unique_batch_item_id: item.unique_batch_item_id,
            result_status: item.result_status,
            result_reason: item.result_reason,
            result_message: item.result_message,
            asynchronous_correlation_value: item.asynchronous_correlation_value,
            response_payload,
            message_extension: item.message_extension,
        })
    }
}

// ══════════════════════════════════════════════════════════════════════════════
//  Core data-type conversions (Phase 1 of KMIP 3.0 migration)
// ══════════════════════════════════════════════════════════════════════════════

// ── ObjectType ────────────────────────────────────────────────────────────────

/// Lossless: every 2.1 variant exists in 3.0.
impl From<kmip_2_1::kmip_objects::ObjectType> for ObjType3 {
    fn from(val: kmip_2_1::kmip_objects::ObjectType) -> Self {
        use kmip_2_1::kmip_objects::ObjectType as OT2;
        match val {
            OT2::Certificate => Self::Certificate,
            OT2::SymmetricKey => Self::SymmetricKey,
            OT2::PublicKey => Self::PublicKey,
            OT2::PrivateKey => Self::PrivateKey,
            OT2::SplitKey => Self::SplitKey,
            OT2::SecretData => Self::SecretData,
            OT2::OpaqueObject => Self::OpaqueObject,
            OT2::PGPKey => Self::PGPKey,
            OT2::CertificateRequest => Self::CertificateRequest,
        }
    }
}

/// Fallible: 3.0 has 6 additional object types with no 2.1 counterpart.
impl TryFrom<ObjType3> for kmip_2_1::kmip_objects::ObjectType {
    type Error = KmipError;

    fn try_from(val: ObjType3) -> Result<Self, Self::Error> {
        use crate::kmip_0::kmip_types::ErrorReason;
        match val {
            ObjType3::Certificate => Ok(Self::Certificate),
            ObjType3::SymmetricKey => Ok(Self::SymmetricKey),
            ObjType3::PublicKey => Ok(Self::PublicKey),
            ObjType3::PrivateKey => Ok(Self::PrivateKey),
            ObjType3::SplitKey => Ok(Self::SplitKey),
            ObjType3::SecretData => Ok(Self::SecretData),
            ObjType3::OpaqueObject => Ok(Self::OpaqueObject),
            ObjType3::PGPKey => Ok(Self::PGPKey),
            ObjType3::CertificateRequest => Ok(Self::CertificateRequest),
            ObjType3::DeviceCredential
            | ObjType3::PasswordCredential
            | ObjType3::Group
            | ObjType3::User
            | ObjType3::HashedPasswordCredential
            | ObjType3::OneTimePasswordCredential => Err(KmipError::InvalidKmip21Value(
                ErrorReason::Invalid_Object_Type,
                format!("{val:?} is a KMIP 3.0-only object type with no KMIP 2.1 equivalent"),
            )),
        }
    }
}

// ── Object (TTLV round-trip) ──────────────────────────────────────────────────

impl TryFrom<kmip_2_1::kmip_objects::Object> for crate::kmip_3_0::kmip_objects::Object {
    type Error = KmipError;

    fn try_from(val: kmip_2_1::kmip_objects::Object) -> Result<Self, Self::Error> {
        ttlv_convert(&val, "Object 2.1→3.0")
    }
}

impl TryFrom<crate::kmip_3_0::kmip_objects::Object> for kmip_2_1::kmip_objects::Object {
    type Error = KmipError;

    fn try_from(val: crate::kmip_3_0::kmip_objects::Object) -> Result<Self, Self::Error> {
        ttlv_convert(&val, "Object 3.0→2.1")
    }
}

// ── Attributes (TTLV round-trip) ──────────────────────────────────────────────
//
// KMIP 3.0 `Attributes` has 5 additional link-shorthand fields (`NextLink`,
// `PreviousLink`, `CredentialLink`, `GroupLink`, `ObjectClass`). When converting
// 3.0→2.1, these fields are silently dropped during TTLV deserialization (the
// 2.1 `Attributes` struct ignores unknown tags via `#[serde(flatten)]`).

impl TryFrom<kmip_2_1::kmip_attributes::Attributes>
    for crate::kmip_3_0::kmip_attributes::Attributes
{
    type Error = KmipError;

    fn try_from(val: kmip_2_1::kmip_attributes::Attributes) -> Result<Self, Self::Error> {
        ttlv_convert(&val, "Attributes 2.1→3.0")
    }
}

impl TryFrom<crate::kmip_3_0::kmip_attributes::Attributes>
    for kmip_2_1::kmip_attributes::Attributes
{
    type Error = KmipError;

    fn try_from(val: crate::kmip_3_0::kmip_attributes::Attributes) -> Result<Self, Self::Error> {
        ttlv_convert(&val, "Attributes 3.0→2.1")
    }
}

// ── KeyBlock (TTLV round-trip) ────────────────────────────────────────────────

impl TryFrom<kmip_2_1::kmip_data_structures::KeyBlock>
    for crate::kmip_3_0::kmip_data_structures::KeyBlock
{
    type Error = KmipError;

    fn try_from(val: kmip_2_1::kmip_data_structures::KeyBlock) -> Result<Self, Self::Error> {
        ttlv_convert(&val, "KeyBlock 2.1→3.0")
    }
}

impl TryFrom<crate::kmip_3_0::kmip_data_structures::KeyBlock>
    for kmip_2_1::kmip_data_structures::KeyBlock
{
    type Error = KmipError;

    fn try_from(val: crate::kmip_3_0::kmip_data_structures::KeyBlock) -> Result<Self, Self::Error> {
        ttlv_convert(&val, "KeyBlock 3.0→2.1")
    }
}

// Note: `KeyValue` and `KeyMaterial` have custom serde implementations (not
// derived) and cannot use TTLV round-trip directly. They are always accessed
// through `KeyBlock` which does support TTLV round-trip conversion.

// ── CryptographicParameters ──────────────────────────────────────────────────
// Shared type defined once in kmip_0 — no conversion needed between 2.1 and 3.0.

// ── KeyWrappingData (TTLV round-trip) ─────────────────────────────────────────

impl TryFrom<kmip_2_1::kmip_data_structures::KeyWrappingData>
    for crate::kmip_3_0::kmip_data_structures::KeyWrappingData
{
    type Error = KmipError;

    fn try_from(val: kmip_2_1::kmip_data_structures::KeyWrappingData) -> Result<Self, Self::Error> {
        ttlv_convert(&val, "KeyWrappingData 2.1→3.0")
    }
}

impl TryFrom<crate::kmip_3_0::kmip_data_structures::KeyWrappingData>
    for kmip_2_1::kmip_data_structures::KeyWrappingData
{
    type Error = KmipError;

    fn try_from(
        val: crate::kmip_3_0::kmip_data_structures::KeyWrappingData,
    ) -> Result<Self, Self::Error> {
        ttlv_convert(&val, "KeyWrappingData 3.0→2.1")
    }
}

// ══════════════════════════════════════════════════════════════════════════════
//  Tests
// ══════════════════════════════════════════════════════════════════════════════

#[cfg(test)]
#[expect(
    clippy::field_reassign_with_default,
    reason = "tests build attributes field by field"
)]
mod tests {
    use super::*;

    #[test]
    fn test_object_type_roundtrip_2_to_3_to_2() {
        use kmip_2_1::kmip_objects::ObjectType as OT2;
        let variants = [
            OT2::Certificate,
            OT2::SymmetricKey,
            OT2::PublicKey,
            OT2::PrivateKey,
            OT2::SplitKey,
            OT2::SecretData,
            OT2::OpaqueObject,
            OT2::PGPKey,
            OT2::CertificateRequest,
        ];
        for ot2 in variants {
            let ot3: ObjType3 = ot2.into();
            let back: OT2 = ot3.try_into().expect("round-trip should succeed");
            assert_eq!(ot2, back);
        }
    }

    #[test]
    fn test_object_type_3_only_fails_to_2() {
        let v3_only = [
            ObjType3::DeviceCredential,
            ObjType3::PasswordCredential,
            ObjType3::Group,
            ObjType3::User,
            ObjType3::HashedPasswordCredential,
            ObjType3::OneTimePasswordCredential,
        ];
        for ot3 in v3_only {
            let result: Result<kmip_2_1::kmip_objects::ObjectType, _> = ot3.try_into();
            assert!(result.is_err(), "{ot3:?} should not convert to 2.1");
        }
    }

    #[test]
    fn test_attributes_roundtrip_via_ttlv() {
        use crate::{
            kmip_2_1::{kmip_attributes::Attributes as Attr2, kmip_types::CryptographicAlgorithm},
            kmip_3_0::kmip_attributes::Attributes as Attr3,
        };

        let mut attr2 = Attr2::default();
        attr2.cryptographic_algorithm = Some(CryptographicAlgorithm::AES);
        attr2.cryptographic_length = Some(256);

        let attr3: Attr3 = attr2.clone().try_into().expect("2.1→3.0");
        let back: Attr2 = attr3.try_into().expect("3.0→2.1");
        assert_eq!(attr2.cryptographic_algorithm, back.cryptographic_algorithm);
        assert_eq!(attr2.cryptographic_length, back.cryptographic_length);
    }

    /// Attributes whose type drifted between 2.1 and 3.0 survive 2.1→3.0→2.1.
    #[test]
    fn test_drifted_attributes_roundtrip_2_to_3_to_2() {
        use crate::{
            kmip_0::kmip_types::{
                DRBGAlgorithm, HashingAlgorithm, KeyValueLocation, KeyValueLocationType,
                RNGAlgorithm,
            },
            kmip_2_1::{
                kmip_attributes::Attributes as Attr2,
                kmip_types::{Digest, KeyFormatType, RandomNumberGenerator},
            },
            kmip_3_0::kmip_attributes::Attributes as Attr3,
            ttlv::Interval,
        };

        let digest = |value: u8, key_format_type| Digest {
            hashing_algorithm: HashingAlgorithm::SHA256,
            digest_value: Some(vec![value; 32]),
            key_format_type: Some(key_format_type),
        };
        let attr2 = Attr2 {
            digest: Some(vec![
                digest(1, KeyFormatType::PKCS1),
                digest(2, KeyFormatType::Raw),
            ]),
            lease_time: Some(Interval(3600)),
            rotate_automatic: Some(true),
            rotate_interval: Some(86_400),
            rotate_offset: Some(60),
            key_value_location: Some(KeyValueLocation {
                key_value_location_value: "HSM-1".to_owned(),
                key_value_location_type: KeyValueLocationType::URI,
            }),
            random_number_generator: Some(RandomNumberGenerator {
                rng_algorithm: RNGAlgorithm::DRBG,
                cryptographic_algorithm: None,
                cryptographic_length: Some(256),
                hashing_algorithm: None,
                drbg_algorithm: Some(DRBGAlgorithm::Hash),
                recommended_curve: None,
                fips186_variation: None,
                prediction_resistance: Some(true),
            }),
            ..Attr2::default()
        };

        let attr3: Attr3 = attr2.clone().try_into().expect("2.1→3.0");
        assert_eq!(attr3.digest.as_ref().map(Vec::len), Some(2));
        let back: Attr2 = attr3.try_into().expect("3.0→2.1");
        assert_eq!(attr2, back);
    }

    #[test]
    fn test_object_roundtrip_via_ttlv() {
        use crate::{
            kmip_2_1::{
                kmip_attributes::Attributes, kmip_objects::Object as Obj2,
                kmip_types::CryptographicAlgorithm, requests::create_symmetric_key_kmip_object,
            },
            kmip_3_0::kmip_objects::Object as Obj3,
        };

        let mut attrs = Attributes::default();
        attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::AES);
        let obj2 =
            create_symmetric_key_kmip_object("cosmian", &[0xAA; 32], &attrs).expect("create obj");
        let obj2_clone = obj2.clone();
        let obj3: Obj3 = obj2.try_into().expect("2.1→3.0");
        let back: Obj2 = obj3.try_into().expect("3.0→2.1");
        assert_eq!(obj2_clone, back);
    }

    #[test]
    fn test_unique_identifier_enumeration_ttlv_roundtrip() {
        // Documents a known limitation: UniqueIdentifier::Enumeration(IDPlaceholder)
        // becomes TextString("IDPlaceholder") after TTLV roundtrip because the TTLV
        // deserializer's deserialize_any calls visitor.visit_str for known enum names,
        // and #[serde(untagged)] with TextString(String) listed first captures it.
        // The server handles this by accepting both forms (see is_id_placeholder).
        use crate::{
            kmip_0::kmip_types::{UniqueIdentifier, UniqueIdentifierEnumeration},
            kmip_2_1::{
                kmip_operations::Get as Get2, kmip_types::UniqueIdentifier as UniqueIdentifier2,
            },
            kmip_3_0::kmip_operations::Get as Get3,
            ttlv::{from_ttlv, to_ttlv},
        };

        let get3 = Get3 {
            unique_identifier: Some(UniqueIdentifier::Enumeration(
                UniqueIdentifierEnumeration::IDPlaceholder,
            )),
            key_format_type: None,
            key_wrap_type: None,
            key_compression_type: None,
            key_wrapping_specification: None,
        };

        let ttlv = to_ttlv(&get3).expect("serialize to TTLV");
        let get2: Get2 = from_ttlv(&ttlv).expect("deserialize from TTLV");

        // Due to the known limitation, it roundtrips as TextString("IDPlaceholder")
        assert!(
            matches!(
                &get2.unique_identifier,
                Some(UniqueIdentifier2::TextString(s)) if s == "IDPlaceholder"
            ),
            "Expected TextString(\"IDPlaceholder\") due to known roundtrip limitation, got: {:?}",
            get2.unique_identifier
        );
    }
}
